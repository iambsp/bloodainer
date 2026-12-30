#!/usr/bin/env python3
"""Build temporary OCI layouts with Blood and validate every emitted object."""
import concurrent.futures
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent
RECIPE = """FROM scratch
COPY probe /probe
COPY marker /marker
ENTRYPOINT ["/probe"]
CMD ["37"]
"""


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def verify(layout, marker, probe, command="37"):
    def blob(descriptor):
        payload = (layout / "blobs/sha256" / descriptor["digest"][7:]).read_bytes()
        assert len(payload) == descriptor["size"]
        assert digest(payload) == descriptor["digest"]
        return payload

    assert json.loads((layout / "oci-layout").read_bytes()) == {"imageLayoutVersion": "1.0.0"}
    index = json.loads((layout / "index.json").read_bytes())
    assert index["schemaVersion"] == 2
    descriptor, = index["manifests"]
    assert descriptor["annotations"]["org.opencontainers.image.ref.name"] == "probe"
    assert descriptor["platform"] == {"os": "linux", "architecture": "arm64"}
    manifest = json.loads(blob(descriptor))
    assert manifest["mediaType"] == descriptor["mediaType"] == "application/vnd.oci.image.manifest.v1+json"
    assert manifest["schemaVersion"] == 2
    config = json.loads(blob(manifest["config"]))
    assert manifest["config"]["mediaType"] == "application/vnd.oci.image.config.v1+json"
    assert (config["os"], config["architecture"]) == ("linux", "arm64")
    assert config["config"] == {"Entrypoint": ["/probe"], "Cmd": [command]}
    layer, = manifest["layers"]
    assert layer["mediaType"] == "application/vnd.oci.image.layer.v1.tar"
    assert config["rootfs"] == {"type": "layers", "diff_ids": [layer["digest"]]}
    with tarfile.open(fileobj=io.BytesIO(blob(layer)), mode="r:") as archive:
        assert archive.getnames() == ["probe", "marker"]
        for name, contents, mode in (("probe", probe, 0o755), ("marker", marker, 0o644)):
            member = archive.getmember(name)
            assert member.isfile()
            assert (member.uid, member.gid, member.mode, member.mtime) == (0, 0, mode, 0)
            assert archive.extractfile(member).read() == contents
    return descriptor["digest"]


def main():
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, help="Optional static linux/arm64 probe executable")
    options = parser.parse_args()
    probe = options.probe.read_bytes() if options.probe else bytes(range(256))
    with tempfile.TemporaryDirectory(prefix="ba-image-verify-") as directory:
        root = Path(directory)
        binary = root / "builder"
        subprocess.run([ROOT / "compile.sh", binary], check=True)
        context = root / "context"
        context.mkdir()
        (context / "probe").write_bytes(probe)
        (context / "probe").chmod(0o711)
        (context / "marker").write_bytes(b"marker-one\n")
        recipe = context / "Dockerfile"
        recipe.write_text(RECIPE)

        def invoke(name):
            return subprocess.run(
                [binary, context, "Dockerfile", root / name, "probe"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )

        def build(name):
            result = invoke(name)
            assert result.returncode == 0, result.stderr
            return result.stdout.strip()

        def rejects(name, message):
            result = invoke(name)
            assert result.returncode != 0 and message in result.stderr, result
            assert not (root / name).exists()
            assert not list(root.glob(".ba-image-*"))

        first = build("first")
        assert verify(root / "first", b"marker-one\n", probe) == first
        os.utime(context / "probe", (5000, 9000))
        (context / "probe").chmod(0o755)
        assert build("repeat") == first
        files = [p.relative_to(root / "first") for p in (root / "first").rglob("*") if p.is_file()]
        assert all((root / "first" / p).read_bytes() == (root / "repeat" / p).read_bytes() for p in files)

        with concurrent.futures.ThreadPoolExecutor() as pool:
            concurrent_results = list(pool.map(invoke, ["race", "race"]))
        assert sorted(result.returncode for result in concurrent_results) == [0, 1], concurrent_results
        assert verify(root / "race", b"marker-one\n", probe) == first
        assert not list(root.glob(".ba-image-*"))

        (context / "marker").write_bytes(b"marker-two\n")
        changed = build("changed")
        assert changed != first
        assert verify(root / "changed", b"marker-two\n", probe) == changed
        recipe.write_text(RECIPE.replace('["37"]', '["41"]'))
        new_command = build("new-cmd")
        assert verify(root / "new-cmd", b"marker-two\n", probe, "41") == new_command
        recipe.write_text(RECIPE + "RUN touch SHOULD_NOT_EXIST\n")
        rejects("run", "requires an isolated guest")
        recipe.write_text(RECIPE.replace("FROM scratch", "FROM alpine"))
        rejects("base", "FROM scratch")
        recipe.write_text(RECIPE.replace("COPY probe", "COPY ../probe"))
        rejects("traversal", "literal relative file")
        recipe.write_text(RECIPE.replace("/marker", "/probe/marker"))
        rejects("overlap", "overlaps")
        recipe.write_text(RECIPE.replace('["37"]', '["37",]'))
        rejects("json", "JSON string array")
        recipe.write_text(RECIPE)

        ignore = context / ".dockerignore"
        ignore.write_text("**/mar?er\n")
        rejects("ignored", "excluded")
        ignore.write_text("**/mar?er\n!marker\n")
        assert build("negated") == changed
        ignore.write_text("marker\n")
        (context / ".containerignore").write_text("# precedence\n")
        assert build("containerignore") == changed
        (context / "Dockerfile.dockerignore").write_text("marker\n")
        rejects("recipe-ignore", "excluded")
        (context / "Dockerfile.dockerignore").write_text("[a-z]*\n")
        rejects("unsupported-ignore", "unsupported ignore")
        (context / "Dockerfile.dockerignore").unlink()

        (context / "marker").unlink()
        outside = root / "outside"
        outside.write_text("outside\n")
        (context / "marker").symlink_to(outside)
        rejects("symlink", "regular, singly linked")
        (context / "marker").unlink()
        (context / "marker").hardlink_to(outside)
        rejects("hardlink", "regular, singly linked")
        (context / "marker").unlink()
        with (context / "marker").open("wb") as stream:
            stream.truncate(8 * 1024 * 1024 + 1)
        rejects("file-limit", "8 MiB")
        assert invoke("first").returncode != 0
        assert verify(root / "first", b"marker-one\n", probe) == first
        print(f"OCI SHA-256, descriptor sizes, config, tar bytes, reproducibility and rejection checks passed ({first})")


if __name__ == "__main__":
    main()
