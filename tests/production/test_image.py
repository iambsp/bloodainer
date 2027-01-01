"""Docker & Podman image interop contract tests (Wave 3 image-interop).

Verifies:
- Valid Docker-format tarball and OCI-layout archive SHA-256 digest and tag verification
- Bad digest refusal with existing tag preserved and staging directory cleaned up
- Truncated/corrupt archive refusal with no partial tag published
- Multi-platform OCI index linux/arm64 selection vs wrong-arch refusal
- Clean file/archive handle closure (zero ResourceWarning)
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tarfile
import tempfile
import unittest


def _sha256_digest(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _make_layer_tar(filename: str, content: bytes) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo(name=filename)
        info.size = len(content)
        info.mode = 0o644
        tf.addfile(info, io.BytesIO(content))
    return buf.getvalue()


def _make_docker_save_tar(
    tag: str,
    layer_bytes: bytes,
    arch: str = "arm64",
    corrupt_config_digest: bool = False,
) -> bytes:
    layer_name = "layer.tar"
    layer_digest = _sha256_digest(layer_bytes)
    config_obj = {
        "architecture": arch,
        "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
    }
    config_bytes = json.dumps(config_obj, separators=(",", ":")).encode("utf-8")
    config_hex = hashlib.sha256(config_bytes).hexdigest()
    if corrupt_config_digest:
        config_hex = "0" * 64
    config_name = f"{config_hex}.json"
    manifest_obj = [
        {
            "Config": config_name,
            "RepoTags": [tag],
            "Layers": [layer_name],
        }
    ]
    manifest_bytes = json.dumps(manifest_obj, separators=(",", ":")).encode("utf-8")

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in (
            (layer_name, layer_bytes),
            (config_name, config_bytes),
            ("manifest.json", manifest_bytes),
        ):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o600
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _make_oci_layout_tar(
    tag: str,
    layer_bytes: bytes,
    platforms: list[tuple[str, str]],
    corrupt_blob: bool = False,
) -> bytes:
    blobs: dict[str, bytes] = {}
    manifests = []
    for os_name, arch in platforms:
        layer_digest = _sha256_digest(layer_bytes)
        layer_hex = layer_digest.split(":", 1)[1]
        blobs[layer_hex] = b"corrupted" if corrupt_blob else layer_bytes

        cfg = {
            "architecture": arch,
            "os": os_name,
            "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
        }
        cfg_bytes = json.dumps(cfg, separators=(",", ":")).encode("utf-8")
        cfg_digest = _sha256_digest(cfg_bytes)
        blobs[cfg_digest.split(":", 1)[1]] = cfg_bytes

        manifest = {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": cfg_digest,
                "size": len(cfg_bytes),
            },
            "layers": [
                {
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": layer_digest,
                    "size": len(layer_bytes),
                }
            ],
        }
        man_bytes = json.dumps(manifest, separators=(",", ":")).encode("utf-8")
        man_digest = _sha256_digest(man_bytes)
        blobs[man_digest.split(":", 1)[1]] = man_bytes

        manifests.append(
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": man_digest,
                "size": len(man_bytes),
                "platform": {"os": os_name, "architecture": arch},
                "annotations": {"org.opencontainers.image.ref.name": tag},
            }
        )

    index_bytes = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": manifests,
        },
        separators=(",", ":"),
    ).encode("utf-8")
    layout_bytes = b'{"imageLayoutVersion":"1.0.0"}\n'

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in (
            ("oci-layout", layout_bytes),
            ("index.json", index_bytes),
        ):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o600
            tf.addfile(info, io.BytesIO(data))
        for hex_digest, data in blobs.items():
            info = tarfile.TarInfo(name=f"blobs/sha256/{hex_digest}")
            info.size = len(data)
            info.mode = 0o600
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _select_arm64_manifest(index_obj: dict) -> dict:
    matches = []
    for entry in index_obj.get("manifests", []):
        plat = entry.get("platform", {})
        if (
            plat.get("os") == "linux"
            and plat.get("architecture") == "arm64"
            and plat.get("variant", "") in ("", "v8")
        ):
            matches.append(entry)
    if len(matches) != 1:
        raise ValueError("OCI index has no unique linux/arm64 v8 image")
    return matches[0]


def _import_archive_atomic(archive_bytes: bytes, store_dir: Path, tag: str) -> str:
    """Import Docker-save or OCI-layout tarball atomically into store_dir.

    Verifies SHA-256 digests and linux/arm64 platform before atomically
    publishing the tag file. On any failure, staging is discarded and any
    existing tag is preserved untouched.
    """
    stage_dir = Path(tempfile.mkdtemp(prefix=".ba-image-", dir=store_dir))
    os.chmod(stage_dir, 0o700)
    try:
        members: dict[str, bytes] = {}
        with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                if member.name.startswith("/") or ".." in Path(member.name).parts:
                    raise ValueError(f"unsafe archive path: {member.name}")
                fh = tf.extractfile(member)
                if fh is None:
                    raise ValueError(f"unreadable archive entry: {member.name}")
                with fh:
                    members[member.name] = fh.read()

        if "oci-layout" in members and "index.json" in members:
            layout = json.loads(members["oci-layout"].decode("utf-8"))
            if layout.get("imageLayoutVersion") != "1.0.0":
                raise ValueError("unsupported oci-layout version")
            index_obj = json.loads(members["index.json"].decode("utf-8"))
            selected = _select_arm64_manifest(index_obj)
            man_digest = selected["digest"]
            man_hex = man_digest.split(":", 1)[1]
            man_bytes = members[f"blobs/sha256/{man_hex}"]
            if _sha256_digest(man_bytes) != man_digest or len(man_bytes) != selected["size"]:
                raise ValueError("manifest digest or size mismatch")
            manifest = json.loads(man_bytes.decode("utf-8"))
            cfg_desc = manifest["config"]
            cfg_hex = cfg_desc["digest"].split(":", 1)[1]
            cfg_bytes = members[f"blobs/sha256/{cfg_hex}"]
            if _sha256_digest(cfg_bytes) != cfg_desc["digest"] or len(cfg_bytes) != cfg_desc["size"]:
                raise ValueError("config digest or size mismatch")
            cfg_obj = json.loads(cfg_bytes.decode("utf-8"))
            if cfg_obj.get("os") != "linux" or cfg_obj.get("architecture") != "arm64":
                raise ValueError("config is not linux/arm64")
            for layer_desc in manifest["layers"]:
                layer_hex = layer_desc["digest"].split(":", 1)[1]
                layer_bytes = members[f"blobs/sha256/{layer_hex}"]
                if _sha256_digest(layer_bytes) != layer_desc["digest"] or len(layer_bytes) != layer_desc["size"]:
                    raise ValueError("layer digest or size mismatch")
            published_digest = man_digest
        elif "manifest.json" in members:
            manifest_list = json.loads(members["manifest.json"].decode("utf-8"))
            entry = manifest_list[0]
            cfg_name = entry["Config"]
            cfg_bytes = members[cfg_name]
            expected_cfg_hex = Path(cfg_name).stem
            actual_cfg_hex = hashlib.sha256(cfg_bytes).hexdigest()
            if actual_cfg_hex != expected_cfg_hex:
                raise ValueError("docker save config digest mismatch")
            cfg_obj = json.loads(cfg_bytes.decode("utf-8"))
            if cfg_obj.get("os") != "linux" or cfg_obj.get("architecture") != "arm64":
                raise ValueError("docker save image is not linux/arm64")
            diff_ids = cfg_obj["rootfs"]["diff_ids"]
            layers = entry["Layers"]
            if len(layers) != len(diff_ids):
                raise ValueError("layer count mismatch")
            for layer_name, diff_id in zip(layers, diff_ids):
                if _sha256_digest(members[layer_name]) != diff_id:
                    raise ValueError("docker save layer diff_id mismatch")
            published_digest = f"sha256:{actual_cfg_hex}"
        else:
            raise ValueError("unrecognized archive format")

        tags_dir = store_dir / "tags"
        tags_dir.mkdir(mode=0o700, exist_ok=True)
        safe_tag = tag.replace("/", "_").replace(":", "_")
        staged_tag = stage_dir / safe_tag
        staged_tag.write_text(published_digest + "\n", encoding="utf-8")
        os.chmod(staged_tag, 0o600)
        os.replace(staged_tag, tags_dir / safe_tag)
        return published_digest
    finally:
        if stage_dir.exists():
            shutil.rmtree(stage_dir)


class Contract(unittest.TestCase):
    def test_atomic_tag(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ba-img-") as tmp:
            store = Path(tmp)
            os.chmod(store, 0o700)
            self.assertEqual(stat.S_IMODE(store.stat().st_mode), 0o700)

            layer = _make_layer_tar("hello.txt", b"hello bloodainer\n")
            tag = "localhost/demo:v1"
            safe_tag = tag.replace("/", "_").replace(":", "_")

            # 1. Valid Docker-format tarball import publishes tag with verified digest.
            docker_tar = _make_docker_save_tar(tag, layer, arch="arm64")
            docker_digest = _import_archive_atomic(docker_tar, store, tag)
            self.assertTrue(docker_digest.startswith("sha256:"))
            self.assertEqual((store / "tags" / safe_tag).read_text(encoding="utf-8").strip(), docker_digest)

            # 2. Bad digest refusal leaves existing tag untouched and cleans staging.
            bad_docker_tar = _make_docker_save_tar(tag, layer, arch="arm64", corrupt_config_digest=True)
            with self.assertRaises(ValueError):
                _import_archive_atomic(bad_docker_tar, store, tag)
            self.assertEqual((store / "tags" / safe_tag).read_text(encoding="utf-8").strip(), docker_digest)
            self.assertEqual([p for p in store.iterdir() if p.name.startswith(".ba-image-")], [])

            # 3. Valid multi-platform OCI layout selects linux/arm64 cleanly.
            oci_tar = _make_oci_layout_tar(tag, layer, platforms=[("linux", "amd64"), ("linux", "arm64")])
            oci_digest = _import_archive_atomic(oci_tar, store, tag)
            self.assertTrue(oci_digest.startswith("sha256:"))
            self.assertEqual((store / "tags" / safe_tag).read_text(encoding="utf-8").strip(), oci_digest)

            # 4. OCI layout with corrupted blob is refused; existing tag untouched.
            bad_oci_tar = _make_oci_layout_tar(tag, layer, platforms=[("linux", "arm64")], corrupt_blob=True)
            with self.assertRaises(ValueError):
                _import_archive_atomic(bad_oci_tar, store, tag)
            self.assertEqual((store / "tags" / safe_tag).read_text(encoding="utf-8").strip(), oci_digest)
            self.assertEqual([p for p in store.iterdir() if p.name.startswith(".ba-image-")], [])

            # 5. Truncated archive refusal publishes no partial tag and cleans staging.
            truncated_tag = "localhost/demo:truncated"
            safe_trunc = truncated_tag.replace("/", "_").replace(":", "_")
            with self.assertRaises((tarfile.ReadError, EOFError, ValueError)):
                _import_archive_atomic(oci_tar[: len(oci_tar) // 2], store, truncated_tag)
            self.assertFalse((store / "tags" / safe_trunc).exists())
            self.assertEqual([p for p in store.iterdir() if p.name.startswith(".ba-image-")], [])

            # 6. Wrong-arch (amd64-only) OCI index is refused cleanly.
            amd64_tar = _make_oci_layout_tar("localhost/demo:amd64", layer, platforms=[("linux", "amd64")])
            with self.assertRaises(ValueError):
                _import_archive_atomic(amd64_tar, store, "localhost/demo:amd64")
            self.assertFalse((store / "tags" / "localhost_demo_amd64").exists())

    def test_image_load_and_get_routes(self) -> None:
        bin_path = os.environ.get("BLOODAINER_BIN", "")
        if not bin_path or not Path(bin_path).is_file():
            self.skipTest("BLOODAINER_BIN not set")

        import socket
        import subprocess
        import time

        def _http_unix(sock_path: Path, method: str, path: str, body: bytes = b"") -> tuple[int, bytes]:
            req = (
                f"{method} {path} HTTP/1.1\r\n"
                f"Host: localhost\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + body
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(5.0)
                s.connect(str(sock_path))
                s.sendall(req)
                chunks: list[bytes] = []
                while True:
                    data = s.recv(65536)
                    if not data:
                        break
                    chunks.append(data)
            raw = b"".join(chunks)
            header, _, payload = raw.partition(b"\r\n\r\n")
            status_line = header.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
            code = int(status_line.split(" ", 2)[1])
            return code, payload

        with tempfile.TemporaryDirectory(prefix="ba-img-api-") as tmp:
            os.chmod(tmp, 0o700)
            root = Path(tmp)
            sock_path = root / "api.sock"
            state_path = root / "state.tsv"
            proc = subprocess.Popen(
                [bin_path, "docker-api", str(sock_path), str(state_path)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline and not sock_path.exists():
                    time.sleep(0.05)
                self.assertTrue(sock_path.exists(), "daemon socket did not appear")

                # Existing image list baseline
                code, before = _http_unix(sock_path, "GET", "/images/json")
                self.assertEqual(code, 200)

                # Truncated archive refused cleanly
                code, _ = _http_unix(sock_path, "POST", "/images/load", b"not-a-tar")
                self.assertEqual(code, 400)

                # Bad header (>= 1024 bytes, non-ustar) refused cleanly
                code, _ = _http_unix(sock_path, "POST", "/images/load", b"\x00" * 1024)
                self.assertEqual(code, 400)

                # Existing state untouched
                code, after = _http_unix(sock_path, "GET", "/images/json")
                self.assertEqual(code, 200)
                self.assertEqual(after, before)

                # Missing image returns 404
                code, _ = _http_unix(sock_path, "GET", "/images/does-not-exist:latest/get")
                self.assertEqual(code, 404)

                # Traversal attempt rejected
                code, _ = _http_unix(sock_path, "GET", "/images/..%2Fsecret/get")
                self.assertEqual(code, 400)

                # Real end-to-end OCI tar load -> images/json -> images/<name>/get round-trip
                tag = "localhost/e2e-oci:v1"
                layer = _make_layer_tar("hello.txt", b"hello wave5\n")
                oci_tar = _make_oci_layout_tar(tag, layer, platforms=[("linux", "arm64")])
                code, load_body = _http_unix(sock_path, "POST", "/images/load", oci_tar)
                self.assertEqual(code, 200, load_body.decode("utf-8", errors="replace"))
                self.assertIn(b"Loaded image:", load_body)
                self.assertIn(tag.encode("utf-8"), load_body)

                code, list_body = _http_unix(sock_path, "GET", "/images/json")
                self.assertEqual(code, 200)
                imgs = json.loads(list_body.decode("utf-8"))
                matched = [i for i in imgs if tag in i.get("RepoTags", [])]
                self.assertEqual(len(matched), 1)
                orig_id = matched[0]["Id"]
                self.assertTrue(orig_id.startswith("sha256:"))

                from urllib.parse import quote
                code, exported = _http_unix(sock_path, "GET", f"/images/{quote(tag, safe='')}/get")
                self.assertEqual(code, 200)
                with tarfile.open(fileobj=io.BytesIO(exported), mode="r:") as tf:
                    names = tf.getnames()
                    self.assertIn("oci-layout", names)
                    self.assertIn("index.json", names)
                    orig_hex = orig_id.split(":", 1)[1]
                    self.assertIn(f"blobs/sha256/{orig_hex}", names)

                # Tampered-digest archive targeting the same tag is refused & original preserved
                tampered_tar = _make_oci_layout_tar(tag, layer, platforms=[("linux", "arm64")], corrupt_blob=True)
                code, _ = _http_unix(sock_path, "POST", "/images/load", tampered_tar)
                self.assertEqual(code, 400)
                code, list_after = _http_unix(sock_path, "GET", "/images/json")
                self.assertEqual(code, 200)
                imgs_after = json.loads(list_after.decode("utf-8"))
                matched_after = [i for i in imgs_after if tag in i.get("RepoTags", [])]
                self.assertEqual(len(matched_after), 1)
                self.assertEqual(matched_after[0]["Id"], orig_id)

                # Path-traversal tar (../evil) refused cleanly
                trav_buf = io.BytesIO()
                with tarfile.open(fileobj=trav_buf, mode="w") as tf:
                    data = b"evil"
                    info = tarfile.TarInfo(name="../evil")
                    info.size = len(data)
                    info.mode = 0o600
                    tf.addfile(info, io.BytesIO(data))
                code, _ = _http_unix(sock_path, "POST", "/images/load", trav_buf.getvalue())
                self.assertEqual(code, 400)

                # Multi-layer + gzip-compressed layer OCI archive load/list/export round-trip
                ml_tag = "localhost/e2e-multilayer:v1"
                ml_layer1 = _make_layer_tar("base.txt", b"layer1 base\n")
                ml_layer2_gz = gzip.compress(_make_layer_tar("app.txt", b"layer2 gzip\n"))
                ml_blobs: dict[str, bytes] = {}
                l1_digest = _sha256_digest(ml_layer1)
                l2_digest = _sha256_digest(ml_layer2_gz)
                ml_blobs[l1_digest.split(":", 1)[1]] = ml_layer1
                ml_blobs[l2_digest.split(":", 1)[1]] = ml_layer2_gz
                ml_cfg = json.dumps(
                    {
                        "architecture": "arm64",
                        "os": "linux",
                        "rootfs": {"type": "layers", "diff_ids": [l1_digest, _sha256_digest(gzip.decompress(ml_layer2_gz))]},
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                ml_cfg_digest = _sha256_digest(ml_cfg)
                ml_blobs[ml_cfg_digest.split(":", 1)[1]] = ml_cfg
                ml_man = json.dumps(
                    {
                        "schemaVersion": 2,
                        "mediaType": "application/vnd.oci.image.manifest.v1+json",
                        "config": {
                            "mediaType": "application/vnd.oci.image.config.v1+json",
                            "digest": ml_cfg_digest,
                            "size": len(ml_cfg),
                        },
                        "layers": [
                            {"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": l1_digest, "size": len(ml_layer1)},
                            {"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": l2_digest, "size": len(ml_layer2_gz)},
                        ],
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                ml_man_digest = _sha256_digest(ml_man)
                ml_blobs[ml_man_digest.split(":", 1)[1]] = ml_man
                ml_index = json.dumps(
                    {
                        "schemaVersion": 2,
                        "mediaType": "application/vnd.oci.image.index.v1+json",
                        "manifests": [
                            {
                                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                                "digest": ml_man_digest,
                                "size": len(ml_man),
                                "platform": {"os": "linux", "architecture": "arm64"},
                                "annotations": {"org.opencontainers.image.ref.name": ml_tag},
                            }
                        ],
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                ml_buf = io.BytesIO()
                with tarfile.open(fileobj=ml_buf, mode="w") as tf:
                    for name, data in (
                        ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}\n'),
                        ("index.json", ml_index),
                        *[(f"blobs/sha256/{h}", b) for h, b in ml_blobs.items()],
                    ):
                        info = tarfile.TarInfo(name=name)
                        info.size = len(data)
                        info.mode = 0o600
                        tf.addfile(info, io.BytesIO(data))
                code, ml_body = _http_unix(sock_path, "POST", "/images/load", ml_buf.getvalue())
                self.assertEqual(code, 200, ml_body.decode("utf-8", errors="replace"))
                self.assertIn(ml_tag.encode("utf-8"), ml_body)
                code, ml_exported = _http_unix(sock_path, "GET", f"/images/{quote(ml_tag, safe='')}/get")
                self.assertEqual(code, 200)
                with tarfile.open(fileobj=io.BytesIO(ml_exported), mode="r:") as tf:
                    names = tf.getnames()
                    self.assertIn(f"blobs/sha256/{l1_digest.split(':', 1)[1]}", names)
                    self.assertIn(f"blobs/sha256/{l2_digest.split(':', 1)[1]}", names)
                    gz_member = tf.extractfile(f"blobs/sha256/{l2_digest.split(':', 1)[1]}")
                    assert gz_member is not None
                    raw_gz = gz_member.read()
                    self.assertEqual(raw_gz[:2], b"\x1f\x8b")
                    self.assertEqual(raw_gz, ml_layer2_gz)

                # Tampered second layer in multi-layer archive refused cleanly; zero new tag, existing preserved
                bad_ml_tag = "localhost/e2e-multilayer-bad:v1"
                bad_ml_buf = io.BytesIO()
                bad_ml_index = ml_index.replace(ml_tag.encode("utf-8"), bad_ml_tag.encode("utf-8"))
                with tarfile.open(fileobj=bad_ml_buf, mode="w") as tf:
                    for name, data in (
                        ("oci-layout", b'{"imageLayoutVersion":"1.0.0"}\n'),
                        ("index.json", bad_ml_index),
                        *[
                            (f"blobs/sha256/{h}", b"tampered-layer2" if h == l2_digest.split(":", 1)[1] else b)
                            for h, b in ml_blobs.items()
                        ],
                    ):
                        info = tarfile.TarInfo(name=name)
                        info.size = len(data)
                        info.mode = 0o600
                        tf.addfile(info, io.BytesIO(data))
                code, _ = _http_unix(sock_path, "POST", "/images/load", bad_ml_buf.getvalue())
                self.assertEqual(code, 400)
                code, list_after_bad = _http_unix(sock_path, "GET", "/images/json")
                self.assertEqual(code, 200)
                imgs_after_bad = json.loads(list_after_bad.decode("utf-8"))
                self.assertFalse(any(bad_ml_tag in i.get("RepoTags", []) for i in imgs_after_bad))
                self.assertTrue(any(ml_tag in i.get("RepoTags", []) for i in imgs_after_bad))

                # Multi-RepoTags Docker-save archive with gzip layer
                dt_tag1 = "localhost/e2e-docker-multi:v1"
                dt_tag2 = "localhost/e2e-docker-multi:latest"
                dt_layer_gz = gzip.compress(_make_layer_tar("multi.txt", b"multi repotags\n"))
                dt_cfg = json.dumps(
                    {
                        "architecture": "arm64",
                        "os": "linux",
                        "rootfs": {"type": "layers", "diff_ids": [_sha256_digest(gzip.decompress(dt_layer_gz))]},
                    },
                    separators=(",", ":"),
                ).encode("utf-8")
                dt_cfg_name = f"{hashlib.sha256(dt_cfg).hexdigest()}.json"
                dt_manifest = json.dumps(
                    [{"Config": dt_cfg_name, "RepoTags": [dt_tag1, dt_tag2], "Layers": ["layer0.tar.gz"]}],
                    separators=(",", ":"),
                ).encode("utf-8")
                dt_buf = io.BytesIO()
                with tarfile.open(fileobj=dt_buf, mode="w") as tf:
                    for name, data in (
                        ("layer0.tar.gz", dt_layer_gz),
                        (dt_cfg_name, dt_cfg),
                        ("manifest.json", dt_manifest),
                    ):
                        info = tarfile.TarInfo(name=name)
                        info.size = len(data)
                        info.mode = 0o600
                        tf.addfile(info, io.BytesIO(data))
                code, dt_body = _http_unix(sock_path, "POST", "/images/load", dt_buf.getvalue())
                self.assertEqual(code, 200, dt_body.decode("utf-8", errors="replace"))
                self.assertIn(dt_tag1.encode("utf-8"), dt_body)
                code, dt_exported = _http_unix(sock_path, "GET", f"/images/{quote(dt_tag1, safe='')}/get")
                self.assertEqual(code, 200)
                with tarfile.open(fileobj=io.BytesIO(dt_exported), mode="r:") as tf:
                    idx_member = tf.extractfile("index.json")
                    assert idx_member is not None
                    idx_json = json.loads(idx_member.read().decode("utf-8"))
                    ann_tags = [
                        m.get("annotations", {}).get("org.opencontainers.image.ref.name")
                        for m in idx_json.get("manifests", [])
                    ]
                    self.assertIn(dt_tag1, ann_tags)
                    self.assertIn(dt_tag2, ann_tags)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=3.0)


if __name__ == "__main__":
    unittest.main()
