#!/usr/bin/env python3
"""Clean-machine packaging, SBOM, checksum, and client-refusal contract tests."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
BUILD_SCRIPT = REPO_ROOT / "packaging" / "build-release-bundle.sh"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


class Contract(unittest.TestCase):
    def test_clean_install_bundle(self) -> None:
        version = "v0.0.0-test"
        archive_name = f"bloodainer-{version}-macos-arm64.tar.gz"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            out_dir = root / "out"
            out_dir.mkdir(mode=0o700)

            build = subprocess.run(
                ["bash", str(BUILD_SCRIPT), str(out_dir), version],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                build.returncode,
                0,
                f"build-release-bundle.sh failed:\nSTDOUT:\n{build.stdout}\nSTDERR:\n{build.stderr}",
            )

            archive_path = out_dir / archive_name
            outer_sums = out_dir / "SHA256SUMS.txt"
            self.assertTrue(archive_path.is_file(), f"missing archive: {archive_path}")
            self.assertTrue(outer_sums.is_file(), f"missing outer SHA256SUMS.txt: {outer_sums}")

            # Verify outer SHA256SUMS.txt
            sum_check = subprocess.run(
                ["shasum", "-a", "256", "-c", "SHA256SUMS.txt"],
                cwd=str(out_dir),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                sum_check.returncode,
                0,
                f"outer SHA256SUMS verification failed: {sum_check.stdout}\n{sum_check.stderr}",
            )

            # Verify archive has no __pycache__, *.pyc, or .DS_Store entries
            tar_list = subprocess.run(
                ["tar", "-tzf", str(archive_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(tar_list.returncode, 0, f"tar list failed: {tar_list.stderr}")
            bad_entries = [
                line
                for line in tar_list.stdout.splitlines()
                if "__pycache__" in line.split("/")
                or line.endswith(".pyc")
                or line.endswith(".DS_Store")
            ]
            self.assertEqual(bad_entries, [], f"release tarball contains junk entries: {bad_entries}")

            # Extract into clean simulated HOME + PREFIX
            fake_home = root / "home"
            prefix = root / "prefix"
            fake_home.mkdir(mode=0o700)
            prefix.mkdir(mode=0o700)

            extract = subprocess.run(
                ["tar", "-xzf", str(archive_path), "-C", str(prefix)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(extract.returncode, 0, f"tar extract failed: {extract.stderr}")

            # Verify internal SHA256SUMS.txt
            inner_sum_check = subprocess.run(
                ["shasum", "-a", "256", "-c", "SHA256SUMS.txt"],
                cwd=str(prefix),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                inner_sum_check.returncode,
                0,
                f"inner SHA256SUMS verification failed: {inner_sum_check.stdout}\n{inner_sum_check.stderr}",
            )

            # Verify SBOM.spdx.json schema and digests
            sbom_path = prefix / "SBOM.spdx.json"
            self.assertTrue(sbom_path.is_file(), "missing SBOM.spdx.json")
            sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
            for key in ("spdxVersion", "name", "documentNamespace", "creationInfo", "packages"):
                self.assertIn(key, sbom, f"SBOM missing required field: {key}")
            self.assertEqual(sbom["spdxVersion"], "SPDX-2.3")
            self.assertEqual(sbom["name"], f"bloodainer-{version}-macos-arm64")

            pkgs_by_name = {pkg["name"]: pkg for pkg in sbom["packages"]}
            for required_pkg in (
                "bloodainer",
                "blood-compiler",
                "Hypervisor.framework",
                "CommonCrypto",
                "bloodainerctl",
                "LICENSE",
                "README.md",
            ):
                self.assertIn(required_pkg, pkgs_by_name, f"SBOM missing package: {required_pkg}")

            # Verify MIT license on bloodainer package
            self.assertEqual(pkgs_by_name["bloodainer"]["licenseConcluded"], "MIT")

            # Verify bloodainer artifact SHA-256 matches extracted binary
            ba_bin = prefix / "bloodainer"
            ba_ctl = prefix / "bloodainerctl"
            self.assertTrue(ba_bin.is_file())
            self.assertTrue(ba_ctl.is_file())
            expected_ba_sha = _sha256_file(ba_bin)
            artifact_pkgs = [
                pkg
                for pkg in sbom["packages"]
                if pkg.get("SPDXID") == "SPDXRef-Artifact-bloodainer"
            ]
            self.assertEqual(len(artifact_pkgs), 1)
            self.assertEqual(
                artifact_pkgs[0]["checksums"][0]["checksumValue"],
                expected_ba_sha,
            )

            # Verify native C shims are listed
            native_pkgs = [name for name in pkgs_by_name if name.startswith("native/")]
            self.assertGreater(len(native_pkgs), 0, "SBOM should list native/ C shims")

            # Verify codesign --verify --strict
            cs = subprocess.run(
                ["codesign", "--verify", "--strict", str(ba_bin)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(cs.returncode, 0, f"codesign verify failed: {cs.stderr}")

            # Clean environment: env -i
            clean_env = [
                "env",
                "-i",
                "PATH=/usr/bin:/bin",
                f"HOME={fake_home}",
            ]

            # Verify bloodainer doctor runs in empty env
            doc = subprocess.run(
                [*clean_env, str(ba_bin), "doctor"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                doc.returncode,
                0,
                f"bloodainer doctor failed:\nSTDOUT:\n{doc.stdout}\nSTDERR:\n{doc.stderr}",
            )

            # Verify bloodainerctl refuses unreachable endpoint with zero VM/daemon startup
            missing_sock = root / "missing.sock"
            ctl = subprocess.run(
                [
                    "env",
                    "-i",
                    "PATH=/usr/bin:/bin",
                    f"HOME={fake_home}",
                    f"BLOODAINER_HOST=unix://{missing_sock}",
                    str(ba_ctl),
                    "ps",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertNotEqual(
                ctl.returncode,
                0,
                f"bloodainerctl unexpectedly succeeded on unreachable socket:\n{ctl.stdout}\n{ctl.stderr}",
            )
            self.assertFalse(
                (fake_home / ".bloodainer").exists(),
                "bloodainerctl must not create ~/.bloodainer or start a daemon/VM",
            )


if __name__ == "__main__":
    unittest.main()
