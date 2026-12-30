#!/usr/bin/env python3
"""Opt-in live anonymous Docker Hub OCI pull and local cache verification."""
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parent


def digest(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def verify(layout, reference):
    blobs = layout / "blobs/sha256"

    def read(descriptor):
        payload = (blobs / descriptor["digest"][7:]).read_bytes()
        assert (len(payload), digest(payload)) == (descriptor["size"], descriptor["digest"])
        return payload

    metadata = json.loads((layout / "oci-layout").read_bytes())
    assert metadata == {"imageLayoutVersion": "1.0.0"}
    selected, = json.loads((layout / "index.json").read_bytes())["manifests"]
    assert selected["platform"] == {"os": "linux", "architecture": "arm64"}
    assert selected["annotations"]["org.opencontainers.image.ref.name"] == reference
    manifest = json.loads(read(selected))
    config = json.loads(read(manifest["config"]))
    assert (config["os"], config["architecture"]) == ("linux", "arm64")
    unpacked = []
    paths = []
    for layer in manifest["layers"]:
        content = read(layer)
        if layer["mediaType"].endswith("+gzip"):
            content = gzip.decompress(content)
        unpacked.append(digest(content))
        with tarfile.open(fileobj=io.BytesIO(content), mode="r:") as archive:
            assert archive.getnames()
        paths.append(blobs / layer["digest"][7:])
    assert config["rootfs"]["diff_ids"] == unpacked
    assert paths
    return selected["digest"], paths


def main():
    with tempfile.TemporaryDirectory(prefix="ba-pull-verify-") as directory:
        root = Path(directory)
        binary = root / "driver"
        subprocess.run([ROOT / "compile.sh", binary], check=True)
        store = root / "state.images"
        store.mkdir(mode=0o700)
        cache = root / "cache"
        cache.mkdir(mode=0o700)

        def request(selector, output, cache_dir=cache, mode="directory"):
            return subprocess.run(
                [binary, "pull", "library/busybox", selector, output, "image", cache_dir, mode],
                text=True, capture_output=True,
            )

        def pulled(result):
            assert result.returncode == 0, result.stderr
            return dict(line.split("=", 1) for line in result.stdout.splitlines())

        tagged = pulled(request("1.37.0", store, mode="digest"))
        first = Path(tagged["layout"])
        assert first == store / tagged["manifest"][7:]
        assert tagged["layer_cache_hits"] == "0"
        manifest, layers = verify(first, "image")
        assert tagged["registry"] != tagged["manifest"] == manifest

        indexed = pulled(request(tagged["registry"], store / "index-digest"))
        assert indexed["registry"] == tagged["registry"]
        assert indexed["manifest"] == manifest
        assert int(indexed["layer_cache_hits"]) == len(layers)
        assert verify(store / "index-digest", "image")[0] == manifest
        for layer in layers:
            assert os.path.samefile(layer, cache / layer.name)
            assert os.path.samefile(layer, store / "index-digest/blobs/sha256" / layer.name)

        direct = pulled(request(manifest, store / "manifest-digest"))
        assert direct["registry"] == direct["manifest"] == manifest
        assert int(direct["layer_cache_hits"]) == len(layers)
        assert verify(store / "manifest-digest", "image")[0] == manifest
        for file in (p for p in first.rglob("*") if p.is_file()):
            assert file.read_bytes() == (store / "manifest-digest" / file.relative_to(first)).read_bytes()

        corrupt = root / "corrupt-cache"
        corrupt.mkdir(mode=0o700)
        for layer in layers:
            shutil.copyfile(layer, corrupt / layer.name)
        with (corrupt / layers[0].name).open("r+b") as stream:
            original = stream.read(1)
            stream.seek(0)
            stream.write(bytes([original[0] ^ 1]))
        failed = request(manifest, store / "rejected", cache_dir=corrupt)
        assert failed.returncode != 0 and "digest mismatch" in failed.stderr, failed
        assert not (store / "rejected").exists()

        occupied = request(manifest, store / "manifest-digest")
        assert occupied.returncode != 0 and "publication failed" in occupied.stderr, occupied
        assert verify(store / "manifest-digest", "image")[0] == manifest
        assert not list(store.glob(".ba-image-*"))
        print(f"Anonymous OCI tag, index digest and direct manifest selection passed ({manifest})")
        print(f"Verified {len(layers)} compressed and uncompressed layer digest(s), cache reuse and failed publication")


if __name__ == "__main__":
    main()
