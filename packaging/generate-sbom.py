#!/usr/bin/env python3
"""Generate a deterministic SPDX-style JSON SBOM for a Bloodainer release bundle.

Uses only the Python standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def git_output(repo_root: Path, *args: str) -> str:
    try:
        r = subprocess.run(
            ["git", *args],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=True,
        )
        return r.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def blood_compiler_info(blood_bin: str | None) -> tuple[str, str, str]:
    resolved = blood_bin or shutil.which("blood")
    if not resolved:
        return ("unknown", "", "blood")
    path = Path(resolved).resolve()
    version = "0.0.26"
    try:
        r = subprocess.run(
            [str(path), "--version"],
            capture_output=True,
            text=True,
            check=False,
        )
        out = (r.stdout or r.stderr).strip()
        if out:
            version = out.splitlines()[0]
    except OSError:
        pass
    digest = sha256_file(path) if path.is_file() else ""
    return (version, digest, str(path))


def parse_artifact(spec: str) -> tuple[str, Path]:
    if "=" not in spec:
        raise argparse.ArgumentTypeError(f"artifact must be NAME=PATH, got {spec!r}")
    name, raw_path = spec.split("=", 1)
    return name.strip(), Path(raw_path.strip())


def build_sbom(
    repo_root: Path,
    version: str,
    created: str | None,
    blood_bin: str | None,
    artifacts: list[tuple[str, Path]],
) -> dict[str, object]:
    commit_sha = git_output(repo_root, "rev-parse", "HEAD")
    if not created:
        commit_ts = git_output(repo_root, "show", "-s", "--format=%cI", "HEAD")
        created = commit_ts if commit_ts and commit_ts != "unknown" else "1970-01-01T00:00:00Z"

    blood_version, blood_sha256, blood_path = blood_compiler_info(blood_bin)

    packages: list[dict[str, object]] = [
        {
            "SPDXID": "SPDXRef-Package-bloodainer",
            "name": "bloodainer",
            "versionInfo": version,
            "downloadLocation": "https://github.com/iambsp/bloodainer",
            "licenseConcluded": "MIT",
            "licenseDeclared": "MIT",
            "externalRefs": [
                {
                    "referenceCategory": "OTHER",
                    "referenceType": "vcs",
                    "referenceLocator": f"git+{commit_sha}",
                }
            ],
            "comment": f"Bloodainer source revision {commit_sha}",
        },
        {
            "SPDXID": "SPDXRef-Package-blood-compiler",
            "name": "blood-compiler",
            "versionInfo": blood_version,
            "downloadLocation": "https://blood-lang.org",
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "checksums": (
                [{"algorithm": "SHA256", "checksumValue": blood_sha256}]
                if blood_sha256
                else []
            ),
            "comment": f"Compiler binary: {blood_path}",
        },
        {
            "SPDXID": "SPDXRef-Package-Hypervisor.framework",
            "name": "Hypervisor.framework",
            "versionInfo": "macos-system",
            "downloadLocation": "NOASSERTION",
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "comment": "macOS system framework for Apple Silicon virtualization",
        },
        {
            "SPDXID": "SPDXRef-Package-CommonCrypto",
            "name": "CommonCrypto",
            "versionInfo": "macos-system",
            "downloadLocation": "NOASSERTION",
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "comment": "macOS system cryptographic library",
        },
    ]

    native_dir = repo_root / "native"
    if native_dir.is_dir():
        for entry in sorted(native_dir.iterdir()):
            if entry.is_file() and entry.suffix in {".c", ".h"}:
                packages.append(
                    {
                        "SPDXID": f"SPDXRef-Native-{entry.name}",
                        "name": f"native/{entry.name}",
                        "versionInfo": commit_sha,
                        "downloadLocation": "NOASSERTION",
                        "licenseConcluded": "MIT",
                        "licenseDeclared": "MIT",
                        "checksums": [
                            {
                                "algorithm": "SHA256",
                                "checksumValue": sha256_file(entry),
                            }
                        ],
                        "comment": "Bloodainer native C shim source/header",
                    }
                )

    for name, path in sorted(artifacts, key=lambda item: item[0]):
        if not path.is_file():
            raise FileNotFoundError(f"artifact not found: {path}")
        packages.append(
            {
                "SPDXID": f"SPDXRef-Artifact-{name.replace('/', '-')}",
                "name": name,
                "versionInfo": version,
                "downloadLocation": "NOASSERTION",
                "licenseConcluded": "MIT",
                "licenseDeclared": "MIT",
                "checksums": [
                    {
                        "algorithm": "SHA256",
                        "checksumValue": sha256_file(path),
                    }
                ],
                "comment": "Release bundle artifact",
            }
        )

    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"bloodainer-{version}-macos-arm64",
        "documentNamespace": (
            f"https://github.com/iambsp/bloodainer/releases/tag/{version}/sbom/{commit_sha}"
        ),
        "creationInfo": {
            "created": created,
            "creators": ["Tool: bloodainer-generate-sbom.py"],
        },
        "packages": packages,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate SPDX-style JSON SBOM for Bloodainer")
    parser.add_argument("--repo-root", type=Path, default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--version", required=True, help="Release version (e.g. v0.8.1)")
    parser.add_argument("--output", type=Path, required=True, help="Output JSON file path")
    parser.add_argument("--created", default=None, help="ISO-8601 creation timestamp")
    parser.add_argument("--blood-bin", default=os.environ.get("BLOOD_BIN"), help="Path to blood compiler")
    parser.add_argument(
        "--artifact",
        action="append",
        type=parse_artifact,
        default=[],
        help="Artifact entry as NAME=PATH (repeatable)",
    )
    args = parser.parse_args(argv)

    sbom = build_sbom(
        repo_root=args.repo_root.resolve(),
        version=args.version,
        created=args.created,
        blood_bin=args.blood_bin,
        artifacts=args.artifact,
    )
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(sbom, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
