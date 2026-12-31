#!/usr/bin/env python3
"""Rootless security boundary contract tests for Bloodainer 1.0."""

from __future__ import annotations

import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
SECCOMP_POLICY = REPO_ROOT / "seccomp_policy.blood"
SECCOMP_TESTS = REPO_ROOT / "seccomp_policy_tests.blood"
OCI_BLOOD = REPO_ROOT / "oci.blood"
GUEST_OCI_BLOOD = REPO_ROOT / "guest_oci.blood"
JSON_UTIL_BLOOD = REPO_ROOT / "json_util.blood"
LOG_REDACTION_TESTS = REPO_ROOT / "log_redaction_tests.blood"
SYMLINK_CHECK = REPO_ROOT / "tests" / "verify_symlink_containment.py"
BA_SHIM_C = REPO_ROOT / "native" / "ba_shim.c"
BA_NET_RELAY_C = REPO_ROOT / "native" / "ba_net_relay.c"
BA_BUILDKIT_RELAY_C = REPO_ROOT / "native" / "ba_buildkit_relay.c"

FORBIDDEN_CRYPTO_IMPORTS = (
    "std.crypto",
    "pkg/tls",
    "pkg/http/tls",
    "pkg/jwt",
)

EXPECTED_BLOCKED_SYSCALLS = (
    "io_uring_setup",
    "io_uring_enter",
    "io_uring_register",
    "kexec_load",
    "kexec_file_load",
    "init_module",
    "finit_module",
    "delete_module",
    "keyctl",
    "add_key",
    "request_key",
    "bpf",
    "perf_event_open",
    "userfaultfd",
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "mount",
    "umount2",
    "pivot_root",
    "reboot",
    "swapon",
    "swapoff",
    "open_by_handle_at",
)


class Contract(unittest.TestCase):
    def test_rootless_boundaries(self) -> None:
        # 1. Seccomp policy: 24 blocked syscalls on SCMP_ARCH_AARCH64, noNewPrivileges,
        #    and dangerous capabilities (CAP_SYS_ADMIN / CAP_SYS_MODULE) excluded.
        seccomp_src = SECCOMP_POLICY.read_text(encoding="utf-8")
        pushed = re.findall(r'out\.push\("([^"]+)"\)', seccomp_src)
        self.assertEqual(len(pushed), 24, f"expected 24 default blocked syscalls, got {len(pushed)}")
        for sc in EXPECTED_BLOCKED_SYSCALLS:
            self.assertIn(sc, pushed, f"missing blocked syscall {sc!r} in seccomp_policy.blood")
            self.assertIn(
                f'name == "{sc}"',
                seccomp_src,
                f"is_syscall_blocked_default missing {sc!r}",
            )

        self.assertNotIn('"CAP_SYS_ADMIN"', seccomp_src)
        self.assertNotIn('"CAP_SYS_MODULE"', seccomp_src)
        self.assertIn('"CAP_NET_BIND_SERVICE"', seccomp_src)

        oci_src = OCI_BLOOD.read_text(encoding="utf-8")
        self.assertIn(r'\"noNewPrivileges\":true', oci_src)
        self.assertIn(r'\"SCMP_ARCH_AARCH64\"', oci_src)
        self.assertIn(r'\"defaultAction\":\"SCMP_ACT_ALLOW\"', oci_src)
        self.assertNotIn("CAP_SYS_ADMIN", oci_src)
        self.assertNotIn("CAP_SYS_MODULE", oci_src)

        seccomp_test_src = SECCOMP_TESTS.read_text(encoding="utf-8")
        self.assertIn("assert(blocked.len() == 24)", seccomp_test_src)
        self.assertIn('assert(!is_safe_default_cap("CAP_SYS_ADMIN"))', seccomp_test_src)
        self.assertIn('assert(!is_safe_default_cap("CAP_SYS_MODULE"))', seccomp_test_src)

        # 2. Symlink escape refusal via tests/verify_symlink_containment.py.
        sym_res = subprocess.run(
            [sys.executable, str(SYMLINK_CHECK), str(GUEST_OCI_BLOOD)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(
            sym_res.returncode,
            0,
            f"verify_symlink_containment.py failed: {sym_res.stdout}{sym_res.stderr}",
        )
        self.assertIn("PASS: symlink target guards", sym_res.stdout)

        # 3. Secret/token redaction in diagnostics (token=[REDACTED]).
        json_util_src = JSON_UTIL_BLOOD.read_text(encoding="utf-8")
        self.assertIn("[REDACTED]", json_util_src)
        redaction_src = LOG_REDACTION_TESTS.read_text(encoding="utf-8")
        self.assertIn("token=[REDACTED]", redaction_src)

        # 4. 0600 socket permissions & peer UID gate in native C relays/shim.
        shim_src = BA_SHIM_C.read_text(encoding="utf-8")
        self.assertIn("chmod(sock_path, 0600)", shim_src)
        self.assertIn("getpeereid(cfd, &puid, &pgid)", shim_src)

        net_relay_src = BA_NET_RELAY_C.read_text(encoding="utf-8")
        self.assertIn("chmod(sock_path, 0600)", net_relay_src)

        bk_relay_src = BA_BUILDKIT_RELAY_C.read_text(encoding="utf-8")
        self.assertIn("getpeereid(fd, &peer_uid, &peer_gid)", bk_relay_src)
        self.assertIn("peer_uid != geteuid()", bk_relay_src)

        # Disposable 0700 scratch directory permission sanity check.
        with tempfile.TemporaryDirectory(prefix="ba-sec-") as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)

        # 5. Unaudited crypto/TLS must NOT be imported in production Blood files.
        blood_files = sorted(REPO_ROOT.glob("*.blood"))
        self.assertGreater(len(blood_files), 0, "expected Blood source files in repo root")
        for bf in blood_files:
            content = bf.read_text(encoding="utf-8")
            for forbidden in FORBIDDEN_CRYPTO_IMPORTS:
                self.assertNotIn(
                    forbidden,
                    content,
                    f"unaudited crypto/TLS reference {forbidden!r} found in {bf.name}",
                )


if __name__ == "__main__":
    unittest.main()
