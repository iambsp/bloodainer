#!/usr/bin/env python3
"""Fail-closed 1.0 release authorization verifier with dummy-sink support.

Stdlib-only implementation. Verifies an immutable release request JSON against
a separate trusted policy JSON and invokes the publish sink callback *only*
after every check passes. On any refusal, the sink is called zero times.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
import os
from typing import Any, Callable, Dict, List, Optional, Tuple

ALLOWED_STAGES = frozenset({"alpha", "beta", "rc", "ga"})
APPROVED_STATUS = "APPROVED"
HOLD_STATUS = "HOLD"


class ReleaseGateError(ValueError):
    """Raised when a release request fails closed against trusted policy."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


def _read_json(path: str, label: str) -> Dict[str, Any]:
    if not path or not os.path.isfile(path):
        raise ReleaseGateError("missing_file", f"{label} not found: {path}")
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError) as exc:
        raise ReleaseGateError("invalid_json", f"cannot parse {label}: {exc}") from exc
    if not isinstance(data, dict):
        raise ReleaseGateError("invalid_schema", f"{label} must be a JSON object")
    return data


def _parse_utc(value: Any, field: str) -> _dt.datetime:
    if not isinstance(value, str) or not value.strip():
        raise ReleaseGateError("invalid_timestamp", f"{field} must be a non-empty ISO-8601 UTC string")
    raw = value.strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = _dt.datetime.fromisoformat(raw)
    except ValueError as exc:
        raise ReleaseGateError("invalid_timestamp", f"{field} is not valid ISO-8601: {value!r}") from exc
    if dt.tzinfo is None:
        raise ReleaseGateError("invalid_timestamp", f"{field} must include timezone offset or 'Z': {value!r}")
    return dt.astimezone(_dt.timezone.utc)


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _canonical_digest(payload: Dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _resolve_artifact_path(entry_path: str, artifact_root: Optional[str]) -> str:
    if os.path.isabs(entry_path) or not artifact_root:
        return entry_path
    return os.path.join(artifact_root, entry_path)


def verify_release_request(
    request: Dict[str, Any],
    policy: Dict[str, Any],
    *,
    artifact_root: Optional[str] = None,
    now: Optional[_dt.datetime] = None,
) -> Dict[str, Any]:
    """Validate a release request dict against a trusted policy dict.

    Returns a normalized verification record containing the canonical digest
    and verified artifact digests. Raises ``ReleaseGateError`` on any failure.
    """
    if not isinstance(request, dict) or not isinstance(policy, dict):
        raise ReleaseGateError("invalid_schema", "request and policy must be dicts")

    # 1. Decision status (must be explicitly APPROVED).
    decision = request.get("decision")
    if not isinstance(decision, dict):
        raise ReleaseGateError("missing_decision", "request is missing 'decision' object")
    status = decision.get("status")
    if not isinstance(status, str) or not status.strip():
        raise ReleaseGateError("missing_decision", "decision is missing 'status'")
    status_norm = status.strip().upper()
    if status_norm == HOLD_STATUS:
        raise ReleaseGateError("decision_hold", "release decision status is HOLD")
    if status_norm != APPROVED_STATUS:
        raise ReleaseGateError("decision_not_approved", f"decision status must be APPROVED, got {status!r}")

    # 2. Exact stage check (alpha/beta/rc/ga) and match against trusted policy.
    req_stage = request.get("stage")
    pol_stage = policy.get("stage")
    if not isinstance(req_stage, str) or req_stage not in ALLOWED_STAGES:
        raise ReleaseGateError("wrong_stage", f"invalid request stage: {req_stage!r}")
    if not isinstance(pol_stage, str) or pol_stage not in ALLOWED_STAGES:
        raise ReleaseGateError("wrong_stage", f"invalid policy stage: {pol_stage!r}")
    if req_stage != pol_stage:
        raise ReleaseGateError("wrong_stage", f"stage mismatch: request={req_stage!r} policy={pol_stage!r}")

    # 3. Exact target tag check.
    req_target = request.get("target_tag")
    pol_target = policy.get("target_tag")
    if not isinstance(req_target, str) or not req_target.strip():
        raise ReleaseGateError("wrong_target", "request is missing 'target_tag'")
    if not isinstance(pol_target, str) or not pol_target.strip():
        raise ReleaseGateError("wrong_target", "policy is missing 'target_tag'")
    if req_target != pol_target:
        raise ReleaseGateError("wrong_target", f"target tag mismatch: request={req_target!r} policy={pol_target!r}")

    # 4. UTC expiry check.
    expires_at = _parse_utc(decision.get("expires_at"), "decision.expires_at")
    current = (now or _dt.datetime.now(_dt.timezone.utc)).astimezone(_dt.timezone.utc)
    if expires_at <= current:
        raise ReleaseGateError(
            "decision_expired",
            f"decision expired at {expires_at.isoformat()} (now={current.isoformat()})",
        )

    # 5. Idempotency key.
    idem_key = request.get("idempotency_key")
    if not isinstance(idem_key, str) or not idem_key.strip():
        raise ReleaseGateError("missing_idempotency_key", "request is missing 'idempotency_key'")
    idem_key = idem_key.strip()

    # 6. Non-empty artifact list and exact SHA-256 verification on disk.
    artifacts = request.get("artifacts")
    if not isinstance(artifacts, list) or len(artifacts) == 0:
        raise ReleaseGateError("empty_artifacts", "request must include a non-empty 'artifacts' list")

    verified_artifacts: List[Dict[str, str]] = []
    for idx, entry in enumerate(artifacts):
        if not isinstance(entry, dict):
            raise ReleaseGateError("invalid_artifact", f"artifact[{idx}] must be an object")
        rel_path = entry.get("path")
        expected_sha = entry.get("sha256")
        if not isinstance(rel_path, str) or not rel_path.strip():
            raise ReleaseGateError("invalid_artifact", f"artifact[{idx}] missing 'path'")
        if not isinstance(expected_sha, str) or len(expected_sha.strip()) != 64:
            raise ReleaseGateError("invalid_artifact", f"artifact[{idx}] missing valid 64-hex 'sha256'")
        expected_sha = expected_sha.strip().lower()
        resolved = _resolve_artifact_path(rel_path, artifact_root)
        if not os.path.isfile(resolved):
            raise ReleaseGateError("missing_artifact", f"artifact file not found: {resolved}")
        actual_sha = _sha256_file(resolved)
        if actual_sha != expected_sha:
            raise ReleaseGateError(
                "artifact_digest_mismatch",
                f"SHA-256 mismatch for {rel_path}: got {actual_sha}, expected {expected_sha}",
            )
        verified_artifacts.append({"path": rel_path, "sha256": actual_sha})

    digest_payload = {
        "stage": req_stage,
        "target_tag": req_target,
        "idempotency_key": idem_key,
        "artifacts": sorted(verified_artifacts, key=lambda item: item["path"]),
        "decision_status": status_norm,
        "expires_at": expires_at.isoformat(),
    }
    return {
        "status": "VERIFIED",
        "idempotency_key": idem_key,
        "stage": req_stage,
        "target_tag": req_target,
        "request_digest": _canonical_digest(digest_payload),
        "artifacts": verified_artifacts,
    }


class ReleaseGate:
    """Stateful idempotency wrapper around ``verify_release_request`` and a sink."""

    def __init__(self, sink: Callable[[Dict[str, Any]], Any]) -> None:
        self._sink = sink
        self._ledger: Dict[str, Tuple[str, Any]] = {}

    def execute(
        self,
        request: Dict[str, Any],
        policy: Dict[str, Any],
        *,
        artifact_root: Optional[str] = None,
        now: Optional[_dt.datetime] = None,
    ) -> Dict[str, Any]:
        """Verify request and invoke sink at most once per idempotency key.

        - Any verification failure raises ``ReleaseGateError`` with 0 sink calls.
        - Identical replay returns ``status="IDEMPOTENT_REPLAY"`` with 0 new sink calls.
        - Conflicting replay (same idempotency key, different digest) raises
          ``ReleaseGateError("idempotency_conflict", ...)`` with 0 new sink calls.
        """
        verified = verify_release_request(
            request,
            policy,
            artifact_root=artifact_root,
            now=now,
        )
        key = verified["idempotency_key"]
        digest = verified["request_digest"]

        if key in self._ledger:
            prev_digest, prev_result = self._ledger[key]
            if prev_digest == digest:
                return {
                    **verified,
                    "status": "IDEMPOTENT_REPLAY",
                    "sink_called": False,
                    "sink_result": prev_result,
                }
            raise ReleaseGateError(
                "idempotency_conflict",
                f"idempotency_key {key!r} already used with digest {prev_digest}, got {digest}",
            )

        sink_result = self._sink(verified)
        self._ledger[key] = (digest, sink_result)
        return {
            **verified,
            "status": "PUBLISHED",
            "sink_called": True,
            "sink_result": sink_result,
        }


def execute_from_files(
    request_path: str,
    policy_path: str,
    gate: ReleaseGate,
    *,
    artifact_root: Optional[str] = None,
    now: Optional[_dt.datetime] = None,
) -> Dict[str, Any]:
    """Load request and policy JSON files and execute through ``gate``."""
    request = _read_json(request_path, "release request")
    policy = _read_json(policy_path, "trusted policy")
    return gate.execute(request, policy, artifact_root=artifact_root, now=now)
