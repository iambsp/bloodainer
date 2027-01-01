"""Contract tests for the fail-closed 1.0 release authorization gate."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import sys
import tempfile
import unittest
from typing import Any, Dict, List

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from packaging.release_gate import (  # noqa: E402
    ReleaseGate,
    ReleaseGateError,
    execute_from_files,
)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Contract(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="bloodainer-release-gate-")
        self.root = self._tmp.name
        os.chmod(self.root, 0o700)
        self.now = dt.datetime(2027, 1, 1, 0, 0, 0, tzinfo=dt.timezone.utc)
        self.future = "2027-01-02T00:00:00Z"
        self.past = "2026-12-31T23:59:59Z"

        self.artifact_name = "bloodainer-1.0.0-rc.1-darwin-arm64.tar.gz"
        self.artifact_bytes = b"bloodainer-release-payload-v1\n"
        self.artifact_path = os.path.join(self.root, self.artifact_name)
        with open(self.artifact_path, "wb") as fh:
            fh.write(self.artifact_bytes)
        self.artifact_sha = _sha256_bytes(self.artifact_bytes)

        self.sink_calls: List[Dict[str, Any]] = []
        self.gate = ReleaseGate(self._dummy_sink)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _dummy_sink(self, record: Dict[str, Any]) -> Dict[str, str]:
        self.sink_calls.append(record)
        return {"sink": "dummy", "digest": record["request_digest"]}

    def _base_policy(self) -> Dict[str, Any]:
        return {
            "stage": "rc",
            "target_tag": "v1.0.0-rc.1",
        }

    def _base_request(self) -> Dict[str, Any]:
        return {
            "decision": {
                "status": "APPROVED",
                "expires_at": self.future,
            },
            "stage": "rc",
            "target_tag": "v1.0.0-rc.1",
            "idempotency_key": "rel-v1.0.0-rc.1-001",
            "artifacts": [
                {
                    "path": self.artifact_name,
                    "sha256": self.artifact_sha,
                }
            ],
        }

    def test_fail_closed_gate(self) -> None:
        policy = self._base_policy()

        # 1. Refusal: HOLD decision
        req_hold = self._base_request()
        req_hold["decision"]["status"] = "HOLD"
        with self.assertRaises(ReleaseGateError) as ctx:
            self.gate.execute(req_hold, policy, artifact_root=self.root, now=self.now)
        self.assertEqual(ctx.exception.code, "decision_hold")
        self.assertEqual(len(self.sink_calls), 0)

        # 2. Refusal: missing decision object
        req_no_decision = self._base_request()
        del req_no_decision["decision"]
        with self.assertRaises(ReleaseGateError) as ctx:
            self.gate.execute(req_no_decision, policy, artifact_root=self.root, now=self.now)
        self.assertEqual(ctx.exception.code, "missing_decision")
        self.assertEqual(len(self.sink_calls), 0)

        # 3. Refusal: wrong stage
        req_stage = self._base_request()
        req_stage["stage"] = "ga"
        with self.assertRaises(ReleaseGateError) as ctx:
            self.gate.execute(req_stage, policy, artifact_root=self.root, now=self.now)
        self.assertEqual(ctx.exception.code, "wrong_stage")
        self.assertEqual(len(self.sink_calls), 0)

        # 4. Refusal: wrong target tag
        req_target = self._base_request()
        req_target["target_tag"] = "v1.0.0-rc.2"
        with self.assertRaises(ReleaseGateError) as ctx:
            self.gate.execute(req_target, policy, artifact_root=self.root, now=self.now)
        self.assertEqual(ctx.exception.code, "wrong_target")
        self.assertEqual(len(self.sink_calls), 0)

        # 5. Refusal: expired decision
        req_expired = self._base_request()
        req_expired["decision"]["expires_at"] = self.past
        with self.assertRaises(ReleaseGateError) as ctx:
            self.gate.execute(req_expired, policy, artifact_root=self.root, now=self.now)
        self.assertEqual(ctx.exception.code, "decision_expired")
        self.assertEqual(len(self.sink_calls), 0)

        # 6. Refusal: changed artifact SHA-256
        req_bad_sha = self._base_request()
        req_bad_sha["artifacts"][0]["sha256"] = "0" * 64
        with self.assertRaises(ReleaseGateError) as ctx:
            self.gate.execute(req_bad_sha, policy, artifact_root=self.root, now=self.now)
        self.assertEqual(ctx.exception.code, "artifact_digest_mismatch")
        self.assertEqual(len(self.sink_calls), 0)

        # 7. Refusal: missing artifact file
        req_missing = self._base_request()
        req_missing["artifacts"][0]["path"] = "nonexistent.tar.gz"
        with self.assertRaises(ReleaseGateError) as ctx:
            self.gate.execute(req_missing, policy, artifact_root=self.root, now=self.now)
        self.assertEqual(ctx.exception.code, "missing_artifact")
        self.assertEqual(len(self.sink_calls), 0)

        # 8. Refusal: empty artifact list
        req_empty = self._base_request()
        req_empty["artifacts"] = []
        with self.assertRaises(ReleaseGateError) as ctx:
            self.gate.execute(req_empty, policy, artifact_root=self.root, now=self.now)
        self.assertEqual(ctx.exception.code, "empty_artifacts")
        self.assertEqual(len(self.sink_calls), 0)

        # 9. Positive single-write via file loader
        req_path = os.path.join(self.root, "request.json")
        pol_path = os.path.join(self.root, "policy.json")
        with open(req_path, "w", encoding="utf-8") as fh:
            json.dump(self._base_request(), fh)
        with open(pol_path, "w", encoding="utf-8") as fh:
            json.dump(policy, fh)

        res = execute_from_files(
            req_path,
            pol_path,
            self.gate,
            artifact_root=self.root,
            now=self.now,
        )
        self.assertEqual(res["status"], "PUBLISHED")
        self.assertTrue(res["sink_called"])
        self.assertEqual(len(self.sink_calls), 1)

        # 10. Idempotent replay (identical passes without calling sink; conflicting fails closed)
        replay = self.gate.execute(
            self._base_request(),
            policy,
            artifact_root=self.root,
            now=self.now,
        )
        self.assertEqual(replay["status"], "IDEMPOTENT_REPLAY")
        self.assertFalse(replay["sink_called"])
        self.assertEqual(len(self.sink_calls), 1)

        conflicting = self._base_request()
        conflicting["decision"]["expires_at"] = "2027-01-03T00:00:00Z"
        with self.assertRaises(ReleaseGateError) as ctx:
            self.gate.execute(conflicting, policy, artifact_root=self.root, now=self.now)
        self.assertEqual(ctx.exception.code, "idempotency_conflict")
        self.assertEqual(len(self.sink_calls), 1)


if __name__ == "__main__":
    unittest.main()
