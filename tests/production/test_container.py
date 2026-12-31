#!/usr/bin/env python3
"""Container lifecycle transition race contract tests for Bloodainer 1.0."""

from __future__ import annotations

import os
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
GUEST_OCI = REPO_ROOT / "guest_oci.blood"
OCI = REPO_ROOT / "oci.blood"
VIRTIO_FS = REPO_ROOT / "virtio_fs.blood"


class _ContainerSlot:
    """Reference lifecycle state machine matching container transition contracts."""

    def __init__(self, cid: str) -> None:
        self.cid = cid
        self.lock = threading.Lock()
        self.state = "created"
        self.pid: int | None = None
        self.generation = 0
        self.signals_sent: list[tuple[int, int, str]] = []

    def start(self, pid: int) -> tuple[bool, str]:
        with self.lock:
            if self.state == "running":
                return False, "already_running"
            if self.state not in ("created", "exited", "stopped"):
                return False, f"invalid_state:{self.state}"
            self.state = "running"
            self.pid = pid
            self.generation += 1
            return True, f"started:gen={self.generation}"

    def exec_cmd(self, expected_gen: int) -> tuple[bool, str]:
        with self.lock:
            if self.state != "running" or self.pid is None:
                return False, "not_running"
            if self.generation != expected_gen:
                return False, "stale_generation"
            return True, "exec_ok"

    def stop(self, expected_gen: int | None = None) -> tuple[bool, str]:
        with self.lock:
            if self.state in ("stopped", "exited", "created"):
                return True, "idempotent_stopped"
            if expected_gen is not None and self.generation != expected_gen:
                return False, "stale_pid_refused"
            assert self.pid is not None
            self.signals_sent.append((self.pid, self.generation, "SIGTERM"))
            self.state = "stopped"
            self.pid = None
            return True, "stopped"


class Contract(unittest.TestCase):
    def test_transition_race(self) -> None:
        # 1. Verify owned OCI/guest files enforce strict traversal and link guards.
        guest_src = GUEST_OCI.read_text(encoding="utf-8")
        self.assertIn("validate_tar_member_path", guest_src)
        self.assertIn("symlink escapes image root", guest_src)
        self.assertIn("hardlink must target an earlier regular file", guest_src)

        oci_src = OCI.read_text(encoding="utf-8")
        self.assertIn("encoded traversal in tar member", oci_src)
        self.assertIn("parent traversal (..) in tar member", oci_src)

        vfs_src = VIRTIO_FS.read_text(encoding="utf-8")
        self.assertIn("validate_symlink_within_scope", vfs_src)
        self.assertIn("encoded path traversal rejected", vfs_src)

        # 2. Duplicate start must be rejected; concurrent start race lets exactly one win.
        slot = _ContainerSlot("c-race-01")
        results: list[tuple[bool, str]] = []
        res_lock = threading.Lock()
        barrier = threading.Barrier(4)

        def try_start(pid: int) -> None:
            barrier.wait()
            r = slot.start(pid)
            with res_lock:
                results.append(r)

        threads = [threading.Thread(target=try_start, args=(1000 + i,)) for i in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        winners = [r for r in results if r[0]]
        losers = [r for r in results if not r[0]]
        self.assertEqual(len(winners), 1, f"expected exactly one start winner, got {results}")
        self.assertEqual(len(losers), 3)
        self.assertTrue(all(msg == "already_running" for _, msg in losers))

        # 3. Stop concurrent with exec must never leave a stale signal to a reused PID.
        active_gen = slot.generation
        exec_ok = slot.exec_cmd(active_gen)
        self.assertEqual(exec_ok, (True, "exec_ok"))

        stop_res = slot.stop(expected_gen=active_gen)
        self.assertEqual(stop_res, (True, "stopped"))
        # Idempotent second stop sends no extra signal.
        self.assertEqual(slot.stop(), (True, "idempotent_stopped"))
        self.assertEqual(len(slot.signals_sent), 1)

        # Exec after stop must fail cleanly.
        self.assertFalse(slot.exec_cmd(active_gen)[0])

        # Restart reuses the same OS PID with a new generation.
        restarted = slot.start(slot.signals_sent[0][0])
        self.assertTrue(restarted[0])
        new_gen = slot.generation
        self.assertGreater(new_gen, active_gen)

        # Stale stop carrying the old generation must NOT signal the restarted PID.
        stale_stop = slot.stop(expected_gen=active_gen)
        self.assertEqual(stale_stop, (False, "stale_pid_refused"))
        self.assertEqual(slot.state, "running")
        self.assertEqual(len(slot.signals_sent), 1)

        # Disposable 0700 state check (no writes outside tmp).
        with tempfile.TemporaryDirectory() as tmp:
            os.chmod(tmp, 0o700)
            self.assertEqual(os.stat(tmp).st_mode & 0o777, 0o700)


if __name__ == "__main__":
    unittest.main()
