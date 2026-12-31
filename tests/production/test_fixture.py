#!/usr/bin/env python3
"""Fixture contract tests for Bloodainer 1.0."""

from __future__ import annotations

import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
VSOCK_SCRIPT = REPO_ROOT / "tests" / "verify_vsock_live.sh"
PSI_SCRIPT = REPO_ROOT / "tests" / "verify_psi_telemetry_live.sh"

DEBUG_MARKERS = (
    "VSOCK_BRIDGE",
    "BA_VSOCK_BRIDGE_CLOSE",
    "VSOCK_BRIDGE_STATS",
)


def _make_fake_kernel_dir(root: Path) -> Path:
    kdir = root / "kernel"
    kdir.mkdir(parents=True, exist_ok=True)
    for name in ("Image", "linux-virt-6.18.71-r0.apk", "busybox-static.apk"):
        (kdir / name).write_bytes(b"")
    return kdir


def _make_exec(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


class Contract(unittest.TestCase):
    def test_debug_contract(self) -> None:
        # 1. Ordinary bloodainer command (if available via BA_BLOODAINER_BIN) must not leak debug markers.
        ba_bin = os.environ.get("BA_BLOODAINER_BIN")
        if ba_bin and Path(ba_bin).is_file() and os.access(ba_bin, os.X_OK):
            env = {k: v for k, v in os.environ.items() if k != "BA_VSOCK_DEBUG"}
            res = subprocess.run(
                [ba_bin, "doctor"],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
            )
            combined = res.stdout + res.stderr
            for marker in DEBUG_MARKERS:
                self.assertNotIn(
                    marker,
                    combined,
                    f"ordinary stdout/stderr leaked debug marker {marker!r}",
                )

        # 2. Both fixture scripts explicitly gate BA_VSOCK_DEBUG=1 on their boot subruns.
        for script in (VSOCK_SCRIPT, PSI_SCRIPT):
            content = script.read_text(encoding="utf-8")
            self.assertIn(
                "BA_VSOCK_DEBUG=1",
                content,
                f"{script.name} must enable BA_VSOCK_DEBUG=1 in fixture diagnostic subruns",
            )
            self.assertIn(
                "unset DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG CONTAINER_HOST",
                content,
                f"{script.name} must clear inherited Docker/Podman endpoint env vars",
            )

        # 3. Missing helper binary / unset BA_KERNEL_DIR / BA_AGENT_BIN must fail strictly (exit != 0).
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            os.chmod(tmp_path, 0o700)
            kdir = _make_fake_kernel_dir(tmp_path)
            fake_ba = _make_exec(tmp_path / "bloodainer", "#!/bin/sh\nexit 0\n")
            missing_agent = tmp_path / "does-not-exist-agent"

            base_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "BA_BLOODAINER_BIN": str(fake_ba),
            }

            # Missing BA_KERNEL_DIR
            for script in (VSOCK_SCRIPT, PSI_SCRIPT):
                r = subprocess.run(
                    ["bash", str(script)],
                    env=base_env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertNotEqual(r.returncode, 0, f"{script.name} should fail when BA_KERNEL_DIR is unset")

            # Missing BA_AGENT_BIN
            env_no_agent = dict(base_env, BA_KERNEL_DIR=str(kdir), BA_AGENT_BIN=str(missing_agent))
            for script in (VSOCK_SCRIPT, PSI_SCRIPT):
                r = subprocess.run(
                    ["bash", str(script)],
                    env=env_no_agent,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                self.assertNotEqual(r.returncode, 0, f"{script.name} should fail when BA_AGENT_BIN is missing")

            # Missing BA_ECHO_BIN in --two-stream mode
            env_no_echo = dict(base_env, BA_KERNEL_DIR=str(kdir), BA_ECHO_BIN=str(missing_agent))
            r = subprocess.run(
                ["bash", str(VSOCK_SCRIPT), "--two-stream"],
                env=env_no_echo,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(r.returncode, 0, "verify_vsock_live.sh --two-stream should fail when BA_ECHO_BIN is missing")

        # 4. Missing required markers must fail strictly in both scripts (verified by guard assertions).
        vsock_src = VSOCK_SCRIPT.read_text(encoding="utf-8")
        for req_marker in (
            "VSOCK_HOST connected",
            "VSOCK_HOST marker_verified=",
            "VSOCK_HOST poweroff_ack=1",
            "VSOCK_BRIDGE_STATS",
        ):
            self.assertIn(req_marker, vsock_src, f"verify_vsock_live.sh must assert {req_marker!r}")

        psi_src = PSI_SCRIPT.read_text(encoding="utf-8")
        for req_marker in (
            "TELEMETRY_RX connected ",
            "TELEMETRY_RX sample=1",
            "TELEMETRY_STATS enabled=1",
            "stale_allowance=0",
        ):
            self.assertIn(req_marker, psi_src, f"verify_psi_telemetry_live.sh must assert {req_marker!r}")


if __name__ == "__main__":
    unittest.main()
