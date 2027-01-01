"""Contract tests for ops backup, verify, restore-to-empty, and support bundle."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import sys
import tarfile
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from ops.backup_restore import (  # noqa: E402
    SCHEMA_VERSION,
    create_backup,
    create_support_bundle,
    restore_to_empty,
    verify_backup,
)


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        h.update(fh.read())
    return h.hexdigest()


class Contract(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="bloodainer-ops-")
        self.root = self._tmp.name
        os.chmod(self.root, 0o700)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _make_state_dir(self, name: str = "state") -> str:
        state_dir = os.path.join(self.root, name)
        os.makedirs(os.path.join(state_dir, "containers", "c1"), mode=0o700, exist_ok=True)
        os.makedirs(os.path.join(state_dir, "logs"), mode=0o700, exist_ok=True)
        with open(os.path.join(state_dir, "state.json"), "w", encoding="utf-8") as fh:
            fh.write('{"version": 1, "containers": ["c1"]}\n')
        with open(os.path.join(state_dir, "containers", "c1", "config.json"), "w", encoding="utf-8") as fh:
            fh.write('{"id": "c1", "image": "alpine:latest"}\n')
        with open(os.path.join(state_dir, "logs", "daemon.log"), "w", encoding="utf-8") as fh:
            fh.write(
                "starting daemon\n"
                "token=supersecret123\n"
                "password=hunter2\n"
                "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\n"
                "-----BEGIN RSA PRIVATE KEY-----\n"
                "MIIEowIBAAKCAQEAtestsecretkeymaterial\n"
                "-----END RSA PRIVATE KEY-----\n"
                "daemon ready\n"
            )
        # Temp file should be skipped by backup
        with open(os.path.join(state_dir, "scratch.tmp"), "w", encoding="utf-8") as fh:
            fh.write("ignore me")
        return state_dir

    def test_restore_and_events(self) -> None:
        state_dir = self._make_state_dir("state")
        backup_dir = os.path.join(self.root, "backup")
        restore_dir = os.path.join(self.root, "restored")

        # 1. Full backup -> verify -> restore-to-empty with exact SHA-256 and measured RTO.
        manifest = create_backup(state_dir, backup_dir)
        self.assertEqual(manifest["schema_version"], SCHEMA_VERSION)
        self.assertEqual(stat.S_IMODE(os.stat(backup_dir).st_mode), 0o700)
        self.assertEqual(manifest["total_files"], 3)

        verified = verify_backup(backup_dir)
        self.assertEqual(verified["total_files"], 3)

        result = restore_to_empty(backup_dir, restore_dir)
        self.assertEqual(result["restored_files"], 3)
        self.assertIsInstance(result["rto_ms"], float)
        self.assertGreaterEqual(result["rto_ms"], 0.0)

        for entry in manifest["files"]:
            src = os.path.join(state_dir, *entry["path"].split("/"))
            dst = os.path.join(restore_dir, *entry["path"].split("/"))
            self.assertEqual(_sha256(src), _sha256(dst))

        # 2. Simulated interrupted migration (before & after commit) restores cleanly.
        partial_dir = os.path.join(self.root, "migrating")
        os.makedirs(partial_dir, mode=0o700)
        with open(os.path.join(partial_dir, "state.json"), "w", encoding="utf-8") as fh:
            fh.write('{"version": 2, "partial": true}\n')
        # Before commit: restore to fresh empty dir from last committed snapshot
        rollback_before = os.path.join(self.root, "rollback_before")
        res_before = restore_to_empty(backup_dir, rollback_before)
        self.assertEqual(res_before["restored_files"], 3)
        with open(os.path.join(rollback_before, "state.json"), "r", encoding="utf-8") as fh:
            self.assertIn('"version": 1', fh.read())

        # After commit: restore to fresh empty dir from last committed snapshot
        backup_v2 = os.path.join(self.root, "backup_v2")
        create_backup(partial_dir, backup_v2)
        rollback_after = os.path.join(self.root, "rollback_after")
        res_after = restore_to_empty(backup_dir, rollback_after)
        self.assertEqual(res_after["restored_files"], 3)
        with open(os.path.join(rollback_after, "state.json"), "r", encoding="utf-8") as fh:
            self.assertIn('"version": 1', fh.read())

        # 3. Refusal on non-empty restore target.
        non_empty = os.path.join(self.root, "non_empty")
        os.makedirs(non_empty, mode=0o700)
        with open(os.path.join(non_empty, "existing.txt"), "w", encoding="utf-8") as fh:
            fh.write("occupied")
        with self.assertRaises(ValueError):
            restore_to_empty(backup_dir, non_empty)

        # 4. Refusal on corrupt snapshot (tampered file bytes).
        corrupt_dir = os.path.join(self.root, "backup_corrupt")
        create_backup(state_dir, corrupt_dir)
        tampered = os.path.join(corrupt_dir, "files", "state.json")
        with open(tampered, "a", encoding="utf-8") as fh:
            fh.write("CORRUPT")
        with self.assertRaises(ValueError):
            verify_backup(corrupt_dir)
        with self.assertRaises(ValueError):
            restore_to_empty(corrupt_dir, os.path.join(self.root, "restore_corrupt"))

        # 5. Refusal on missing file.
        missing_dir = os.path.join(self.root, "backup_missing")
        create_backup(state_dir, missing_dir)
        os.unlink(os.path.join(missing_dir, "files", "state.json"))
        with self.assertRaises(ValueError):
            verify_backup(missing_dir)

        # 6. Refusal on extra tampered file.
        extra_dir = os.path.join(self.root, "backup_extra")
        create_backup(state_dir, extra_dir)
        with open(os.path.join(extra_dir, "files", "injected.txt"), "w", encoding="utf-8") as fh:
            fh.write("tamper")
        with self.assertRaises(ValueError):
            verify_backup(extra_dir)

        # 7. Refusal on symlink inside state dir.
        sym_state = os.path.join(self.root, "sym_state")
        os.makedirs(sym_state, mode=0o700)
        target_file = os.path.join(self.root, "outside.txt")
        with open(target_file, "w", encoding="utf-8") as fh:
            fh.write("outside")
        os.symlink(target_file, os.path.join(sym_state, "link.txt"))
        with self.assertRaises(ValueError):
            create_backup(sym_state, os.path.join(self.root, "sym_backup"))

        # 8. Support bundle redaction (tar.gz and JSON) asserts zero leaked secrets.
        bundle_path = os.path.join(self.root, "support.tar.gz")
        create_support_bundle(state_dir, bundle_path)
        with tarfile.open(bundle_path, "r:gz") as tf:
            raw_bundle = tf.extractfile("bundle.json").read().decode("utf-8")
        self._assert_no_secrets(raw_bundle)

        json_bundle_path = os.path.join(self.root, "support.json")
        create_support_bundle(state_dir, json_bundle_path)
        with open(json_bundle_path, "r", encoding="utf-8") as fh:
            parsed = json.load(fh)
        self._assert_no_secrets(json.dumps(parsed))

    def _assert_no_secrets(self, text: str) -> None:
        for secret in (
            "supersecret123",
            "hunter2",
            "eyJhbGciOiJIUzI1NiJ9.payload.sig",
            "MIIEowIBAAKCAQEAtestsecretkeymaterial",
        ):
            self.assertNotIn(secret, text)
        self.assertIn("[REDACTED]", text)


if __name__ == "__main__":
    unittest.main()
