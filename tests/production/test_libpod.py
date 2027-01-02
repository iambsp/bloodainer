#!/usr/bin/env python3
"""Live HTTP contract tests for Bloodainer's Libpod REST API surface."""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import tarfile
import tempfile
import time
import unittest
from urllib.parse import quote

REPO_ROOT = Path(__file__).resolve().parents[2]


def _resolve_bloodainer_bin() -> Path | None:
    for var in ("BLOODAINER_BIN", "BA_BLOODAINER_BIN"):
        env_bin = os.environ.get(var)
        if env_bin:
            candidate = Path(env_bin)
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return candidate
    repo_bin = REPO_ROOT / "bloodainer"
    if repo_bin.is_file() and os.access(repo_bin, os.X_OK):
        return repo_bin
    return None


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path: str, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.sock_path = sock_path

    def connect(self) -> None:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.sock_path)
        self.sock = s


def _api_req(
    sock_path: str,
    method: str,
    path: str,
    body: dict | list | bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    conn = _UnixHTTPConnection(sock_path)
    try:
        hdrs = dict(headers or {})
        payload: bytes | None = None
        if body is not None:
            if isinstance(body, (dict, list)):
                payload = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            else:
                payload = body
        conn.request(method, path, body=payload, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read().decode("utf-8", errors="replace")
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, data
    finally:
        conn.close()


def _wait_for_daemon(sock_path: str, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(sock_path):
            try:
                status, _, _ = _api_req(sock_path, "GET", "/_ping")
                if status == 200:
                    return
            except OSError:
                pass
        time.sleep(0.05)
    raise TimeoutError(f"bloodainer daemon did not become ready on {sock_path}")


def _sha256_digest(data: bytes) -> str:
    return f"sha256:{hashlib.sha256(data).hexdigest()}"


def _make_minimal_oci_tar(tag: str, marker: bytes = b"wave15\n") -> bytes:
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as tf:
        info = tarfile.TarInfo(name="marker.txt")
        info.size = len(marker)
        info.mode = 0o644
        tf.addfile(info, io.BytesIO(marker))
    layer_bytes = layer_buf.getvalue()
    layer_digest = _sha256_digest(layer_bytes)

    cfg = {
        "architecture": "arm64",
        "os": "linux",
        "rootfs": {"type": "layers", "diff_ids": [layer_digest]},
    }
    cfg_bytes = json.dumps(cfg, separators=(",", ":")).encode("utf-8")
    cfg_digest = _sha256_digest(cfg_bytes)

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

    index = {
        "schemaVersion": 2,
        "manifests": [
            {
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": man_digest,
                "size": len(man_bytes),
                "platform": {"os": "linux", "architecture": "arm64"},
                "annotations": {"org.opencontainers.image.ref.name": tag},
            }
        ],
    }
    index_bytes = json.dumps(index, separators=(",", ":")).encode("utf-8")
    layout_bytes = json.dumps({"imageLayoutVersion": "1.0.0"}).encode("utf-8")

    blobs = {
        layer_digest.split(":", 1)[1]: layer_bytes,
        cfg_digest.split(":", 1)[1]: cfg_bytes,
        man_digest.split(":", 1)[1]: man_bytes,
    }
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as tf:
        for name, data in (
            ("oci-layout", layout_bytes),
            ("index.json", index_bytes),
            *[(f"blobs/sha256/{h}", b) for h, b in blobs.items()],
        ):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return out.getvalue()


class Contract(unittest.TestCase):
    def test_libpod_core_surface(self) -> None:
        bin_path = _resolve_bloodainer_bin()
        if bin_path is None:
            self.skipTest("set BA_BLOODAINER_BIN to a built bloodainer binary")

        with tempfile.TemporaryDirectory(prefix="ba-libpod-") as td:
            os.chmod(td, 0o700)
            sock = os.path.join(td, "api.sock")
            state = os.path.join(td, "state.tsv")
            proc = subprocess.Popen(
                [str(bin_path), "docker-api", sock, state],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                _wait_for_daemon(sock)

                # 1. Ping (unversioned & /v6.2.1/ prefixed, GET & HEAD)
                for path in ("/libpod/_ping", "/v6.2.1/libpod/_ping"):
                    st, hdrs, body = _api_req(sock, "GET", path)
                    self.assertEqual(st, 200, path)
                    self.assertEqual(body, "OK", path)
                    self.assertEqual(hdrs.get("libpod-api-version"), "6.2.1")
                    self.assertEqual(hdrs.get("x-bloodainer-rootless"), "true")

                st, _, body = _api_req(sock, "HEAD", "/libpod/_ping")
                self.assertEqual(st, 200)
                self.assertEqual(body, "")

                # 2. Version
                for path in ("/libpod/version", "/v6.2.1/libpod/version"):
                    st, hdrs, body = _api_req(sock, "GET", path)
                    self.assertEqual(st, 200, path)
                    self.assertEqual(hdrs.get("content-type"), "application/json")
                    ver = json.loads(body)
                    for key in ("Version", "APIVersion", "Os", "Arch", "OsArch"):
                        self.assertIn(key, ver, f"missing {key} in {path}")
                    self.assertEqual(ver["Os"], "linux")
                    self.assertEqual(ver["Arch"], "arm64")

                # 3. Info
                for path in ("/libpod/info", "/v6.2.1/libpod/info"):
                    st, _, body = _api_req(sock, "GET", path)
                    self.assertEqual(st, 200, path)
                    info = json.loads(body)
                    self.assertTrue(info["host"]["security"]["rootless"])
                    self.assertEqual(info["host"]["arch"], "arm64")
                    self.assertEqual(info["host"]["os"], "linux")
                    self.assertIn("imageStore", info["store"])
                    self.assertIn("containerStore", info["store"])
                    self.assertEqual(info["version"]["APIVersion"], "6.2.1")

                # 4. Images (list, missing inspect/exists/get, empty load, policy=never pull)
                st, _, body = _api_req(sock, "GET", "/libpod/images/json")
                self.assertEqual(st, 200)
                self.assertIsInstance(json.loads(body), list)

                for path in (
                    "/libpod/images/nonexistent/json",
                    "/libpod/images/nonexistent/exists",
                    "/libpod/images/nonexistent/get",
                ):
                    st, _, body = _api_req(sock, "GET", path)
                    self.assertEqual(st, 404, path)
                    self.assertIn("message", json.loads(body))

                st, _, body = _api_req(sock, "POST", "/libpod/images/load", b"")
                self.assertEqual(st, 400)
                self.assertIn("message", json.loads(body))

                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/libpod/images/pull?reference=alpine:latest&policy=never",
                )
                self.assertEqual(st, 404)
                self.assertIn("message", json.loads(body))

                # 5. Volumes full CRUD + prune
                st, _, body = _api_req(sock, "GET", "/libpod/volumes/json")
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(body), [])

                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/libpod/volumes/create",
                    {"Name": "auditvol", "Labels": {"env": "test"}},
                )
                self.assertEqual(st, 201)
                created = json.loads(body)
                self.assertEqual(created["Name"], "auditvol")
                self.assertEqual(created["Labels"], {"env": "test"})

                st, _, body = _api_req(sock, "GET", "/libpod/volumes/auditvol/exists")
                self.assertEqual(st, 204)
                self.assertEqual(body, "")

                st, _, body = _api_req(sock, "GET", "/libpod/volumes/auditvol/json")
                self.assertEqual(st, 200)
                inspected = json.loads(body)
                self.assertEqual(inspected["Name"], "auditvol")
                self.assertEqual(inspected["Driver"], "local")
                self.assertEqual(inspected["Labels"], {"env": "test"})
                self.assertIn("Mountpoint", inspected)

                st, _, body = _api_req(sock, "GET", "/libpod/volumes/missing/exists")
                self.assertEqual(st, 404)
                self.assertIn("message", json.loads(body))

                st, _, body = _api_req(sock, "GET", "/libpod/volumes/missing/json")
                self.assertEqual(st, 404)
                self.assertIn("message", json.loads(body))

                st, _, body = _api_req(sock, "DELETE", "/libpod/volumes/auditvol")
                self.assertEqual(st, 204)

                # Lowercase "name" key accepted on /libpod/volumes/create
                st, _, body = _api_req(
                    sock, "POST", "/libpod/volumes/create", {"name": "auditvol2"}
                )
                self.assertEqual(st, 201)
                self.assertEqual(json.loads(body)["Name"], "auditvol2")

                st, _, body = _api_req(sock, "POST", "/libpod/volumes/prune")
                self.assertEqual(st, 200)
                pruned = json.loads(body)
                self.assertEqual(pruned, [{"Id": "auditvol2", "Size": 0}])

                # 6. Containers list in control-plane mode (no kernel/base initramfs)
                st, _, body = _api_req(sock, "GET", "/libpod/containers/json")
                self.assertEqual(st, 501)
                self.assertIn("message", json.loads(body))

                # 7. Path traversal refusal across Libpod routes (including early image dispatch)
                for bad_path in (
                    "/libpod/volumes/%2e%2e/json",
                    "/v6.2.1/libpod/volumes/..%2fetc/json",
                    "/libpod/containers/%00/json",
                    "/libpod/containers/%2e%2e/exists",
                    "/libpod/images/%2e%2e/json",
                    "/libpod/images/%2e%2e/exists",
                    "/libpod/images/%2e%2e/get",
                    "/images/%2e%2e/json",
                ):
                    st, _, body = _api_req(sock, "GET", bad_path)
                    self.assertEqual(st, 400, bad_path)
                    self.assertIn("traversal", json.loads(body)["message"].lower())

                # 8. Container exists (204 when present, 404 when missing)
                st, _, body = _api_req(sock, "GET", "/libpod/containers/no-such-ctr/exists")
                self.assertEqual(st, 404)
                self.assertIn("message", json.loads(body))

                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/containers/create?name=libpod-exists-ctr",
                    {"Image": "alpine:latest"},
                )
                self.assertEqual(st, 201)
                ctr_id = json.loads(body)["Id"]
                st, _, body = _api_req(sock, "GET", "/libpod/containers/libpod-exists-ctr/exists")
                self.assertEqual(st, 204)
                self.assertEqual(body, "")
                st, _, body = _api_req(sock, "GET", f"/libpod/containers/{ctr_id}/exists")
                self.assertEqual(st, 204)
                self.assertEqual(body, "")

                # 9. Libpod networks full CRUD + exists + connect/disconnect + prune
                st, _, body = _api_req(sock, "GET", "/libpod/networks/json")
                self.assertEqual(st, 200)
                nets = json.loads(body)
                self.assertIsInstance(nets, list)

                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/libpod/networks/create",
                    {"name": "auditnet", "labels": {"tier": "backend"}},
                )
                self.assertEqual(st, 201)
                net = json.loads(body)
                self.assertEqual(net["name"], "auditnet")
                self.assertEqual(net["driver"], "bridge")
                self.assertEqual(net["labels"], {"tier": "backend"})

                st, _, body = _api_req(sock, "POST", "/libpod/networks/create", {"name": "auditnet"})
                self.assertEqual(st, 409)

                st, _, body = _api_req(sock, "GET", "/libpod/networks/auditnet/exists")
                self.assertEqual(st, 204)
                self.assertEqual(body, "")

                st, _, body = _api_req(sock, "GET", "/libpod/networks/missing-net/exists")
                self.assertEqual(st, 404)

                st, _, body = _api_req(sock, "GET", "/libpod/networks/auditnet/json")
                self.assertEqual(st, 200)
                net_info = json.loads(body)
                self.assertEqual(net_info["name"], "auditnet")
                self.assertEqual(net_info["labels"], {"tier": "backend"})

                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/libpod/networks/auditnet/connect",
                    {"container": "no-such-container"},
                )
                self.assertEqual(st, 404)

                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/libpod/networks/auditnet/disconnect",
                    {"container": "no-such-container"},
                )
                self.assertEqual(st, 404)

                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/networks/auditnet/connect",
                    {"Container": "no-such-container"},
                )
                self.assertEqual(st, 404)

                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/networks/auditnet/disconnect",
                    {"Container": "no-such-container"},
                )
                self.assertEqual(st, 404)

                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/libpod/networks/auditnet/connect",
                    {"container": "libpod-exists-ctr"},
                )
                self.assertEqual(st, 200)

                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/libpod/networks/auditnet/disconnect",
                    {"container": "libpod-exists-ctr"},
                )
                self.assertEqual(st, 200)

                st, _, body = _api_req(sock, "DELETE", "/libpod/networks/auditnet")
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(body), [{"Name": "auditnet", "Err": None}])

                st, _, body = _api_req(sock, "POST", "/libpod/networks/create", {"name": "auditnet2"})
                self.assertEqual(st, 201)
                st, _, body = _api_req(sock, "POST", "/libpod/networks/prune")
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(body), [{"Name": "auditnet2", "Err": None}])

                # 10. Libpod system/df and events
                st, _, body = _api_req(sock, "GET", "/libpod/system/df")
                self.assertEqual(st, 200)
                df = json.loads(body)
                self.assertIn("Summary", df)
                self.assertIn("Images", df)
                self.assertIn("Containers", df)
                self.assertIn("Volumes", df)

                st, _, body = _api_req(sock, "GET", "/libpod/events")
                self.assertEqual(st, 200)
                lines = [ln for ln in body.splitlines() if ln.strip()]
                self.assertTrue(len(lines) >= 1, "expected at least one event in /libpod/events")
                json.loads(lines[0])

                # Cleanup test container
                st, _, _ = _api_req(sock, "DELETE", "/containers/libpod-exists-ctr?force=1")
                self.assertEqual(st, 204)
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

    def test_wave15_images_stats_top_and_play_kube(self) -> None:
        bin_path = _resolve_bloodainer_bin()
        if bin_path is None:
            self.skipTest("set BA_BLOODAINER_BIN to a built bloodainer binary")

        with tempfile.TemporaryDirectory(prefix="ba-w15-test-") as td:
            os.chmod(td, 0o700)
            sock = os.path.join(td, "api.sock")
            state = os.path.join(td, "state.tsv")
            proc = subprocess.Popen(
                [str(bin_path), "docker-api", sock, state],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                _wait_for_daemon(sock)

                # --- 1. Image tag / rm / prune ---
                base_tag = "localhost/w15-base:v1"
                enc_base = quote(base_tag, safe="")
                alt_tag = "localhost/w15-alt:v2"
                enc_alt = quote(alt_tag, safe="")

                # Load base image
                oci_tar = _make_minimal_oci_tar(base_tag, b"wave15-image-1\n")
                st, _, body = _api_req(sock, "POST", "/libpod/images/load", oci_tar)
                self.assertEqual(st, 200, body)

                st, _, body = _api_req(sock, "GET", "/libpod/images/json")
                self.assertEqual(st, 200)
                imgs = json.loads(body)
                self.assertEqual(len(imgs), 1)
                img_hex = imgs[0]["Id"]
                self.assertEqual(len(img_hex), 64)

                # Tag 404 on missing source image
                st, _, body = _api_req(
                    sock, "POST", "/libpod/images/no-such-img/tag?repo=localhost/x&tag=v1"
                )
                self.assertEqual(st, 404, body)

                # Tag 400 on traversal / missing repo / bad tag
                for bad_tag_path in (
                    "/libpod/images/%2e%2e/tag?repo=localhost/x&tag=v1",
                    f"/libpod/images/{enc_base}/tag?repo=..%2fevil&tag=v1",
                    f"/libpod/images/{enc_base}/tag?repo=localhost/x&tag=..bad",
                    f"/libpod/images/{enc_base}/tag?tag=v1",
                    f"/libpod/images/{enc_base}/tag?repo=localhost/bad:colon&tag=v1",
                ):
                    st, _, body = _api_req(sock, "POST", bad_tag_path)
                    self.assertEqual(st, 400, f"{bad_tag_path} -> {st}: {body}")

                # Positive tag
                st, _, body = _api_req(
                    sock,
                    "POST",
                    f"/libpod/images/{enc_base}/tag?repo=localhost/w15-alt&tag=v2",
                )
                self.assertEqual(st, 201, body)

                st, _, _ = _api_req(sock, "GET", f"/libpod/images/{enc_alt}/exists")
                self.assertEqual(st, 204)

                st, _, body = _api_req(sock, "GET", "/libpod/images/json")
                self.assertEqual(st, 200)
                imgs = json.loads(body)
                self.assertEqual(len(imgs), 1)
                self.assertEqual(imgs[0]["Id"], img_hex)
                self.assertIn(base_tag, imgs[0]["RepoTags"])
                self.assertIn(alt_tag, imgs[0]["RepoTags"])

                # Delete traversal & 404
                st, _, body = _api_req(sock, "DELETE", "/libpod/images/%2e%2e")
                self.assertEqual(st, 400, body)
                st, _, body = _api_req(sock, "DELETE", "/libpod/images/no-such-img")
                self.assertEqual(st, 404, body)

                # Create container referencing alt_tag -> DELETE without force must 409
                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/containers/create?name=w15-holder",
                    {"Image": alt_tag},
                )
                self.assertEqual(st, 201, body)
                st, _, body = _api_req(sock, "DELETE", f"/libpod/images/{enc_alt}")
                self.assertEqual(st, 409, body)

                # Untag unreferenced base_tag while alt_tag remains -> Deleted must be []
                st, _, body = _api_req(sock, "DELETE", f"/libpod/images/{enc_base}")
                self.assertEqual(st, 200, body)
                rm1 = json.loads(body)
                self.assertEqual(rm1["Deleted"], [])
                self.assertEqual(rm1["Untagged"], [base_tag])

                # Prune default (no dangling) and prune all (in-use image preserved)
                st, _, body = _api_req(sock, "POST", "/libpod/images/prune")
                self.assertEqual(st, 200, body)
                self.assertEqual(json.loads(body), [])

                st, _, body = _api_req(sock, "POST", "/libpod/images/prune?all=true")
                self.assertEqual(st, 200, body)
                self.assertEqual(json.loads(body), [])

                # Force-remove holder container then prune unused image with all=true
                st, _, _ = _api_req(sock, "DELETE", "/containers/w15-holder?force=1")
                self.assertEqual(st, 204)

                # Load a second image and delete its sole tag to verify Deleted contains hex ID
                solo_tag = "localhost/w15-solo:v1"
                enc_solo = quote(solo_tag, safe="")
                st, _, body = _api_req(
                    sock, "POST", "/libpod/images/load", _make_minimal_oci_tar(solo_tag, b"solo\n")
                )
                self.assertEqual(st, 200, body)
                st, _, body = _api_req(sock, "DELETE", f"/libpod/images/{enc_solo}")
                self.assertEqual(st, 200, body)
                rm2 = json.loads(body)
                self.assertEqual(len(rm2["Deleted"]), 1)
                self.assertEqual(len(rm2["Deleted"][0]), 64)
                self.assertEqual(rm2["Untagged"], [solo_tag])

                # P3 #2: percent-encoded %00 in image route query params rejected at HTTP boundary
                for bad_q in (
                    "/libpod/images/json?filter=a%00b",
                    "/libpod/images/remove?images=foo%00bar",
                ):
                    st, _, body = _api_req(sock, "GET" if "json" in bad_q else "DELETE", bad_q)
                    self.assertEqual(st, 400, f"{bad_q} -> {st}: {body}")

                # P3 #3: batch DELETE /libpod/images/remove?images=a&images=b removes all images
                batch_a = "localhost/w18-batch-a:v1"
                batch_b = "localhost/w18-batch-b:v1"
                st, _, body = _api_req(
                    sock, "POST", "/libpod/images/load", _make_minimal_oci_tar(batch_a, b"batch-a\n")
                )
                self.assertEqual(st, 200, body)
                st, _, body = _api_req(
                    sock, "POST", "/libpod/images/load", _make_minimal_oci_tar(batch_b, b"batch-b\n")
                )
                self.assertEqual(st, 200, body)
                st, _, body = _api_req(sock, "DELETE", "/libpod/images/remove")
                self.assertEqual(st, 400, body)
                enc_a = quote(batch_a, safe="")
                enc_b = quote(batch_b, safe="")
                st, _, body = _api_req(
                    sock, "DELETE", f"/libpod/images/remove?images={enc_a}&images={enc_b}"
                )
                self.assertEqual(st, 200, body)
                rm_batch = json.loads(body)
                self.assertEqual(sorted(rm_batch["Untagged"]), sorted([batch_a, batch_b]))
                self.assertEqual(len(rm_batch["Deleted"]), 2)
                for tag_enc in (enc_a, enc_b):
                    st, _, _ = _api_req(sock, "GET", f"/libpod/images/{tag_enc}/exists")
                    self.assertEqual(st, 404)

                # Now prune?all=true removes the remaining unused alt_tag image
                st, _, body = _api_req(sock, "POST", "/libpod/images/prune?all=true")
                self.assertEqual(st, 200, body)
                pruned = json.loads(body)
                self.assertEqual(len(pruned), 1)
                self.assertEqual(pruned[0]["Id"], img_hex)

                # --- 2. Container top & stats (404, 400 traversal, 409 stopped, 501 running) ---
                for suffix in ("top", "stats"):
                    st, _, body = _api_req(sock, "GET", f"/libpod/containers/no-such-ctr/{suffix}")
                    self.assertEqual(st, 404, body)
                    st, _, body = _api_req(sock, "GET", f"/libpod/containers/%2e%2e/{suffix}")
                    self.assertEqual(st, 400, body)

                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/containers/create?name=w15-ctr",
                    {"Image": "alpine:latest"},
                )
                self.assertEqual(st, 201, body)

                # Stopped/created -> honest 409 Conflict
                for suffix in ("top", "stats"):
                    st, _, body = _api_req(sock, "GET", f"/libpod/containers/w15-ctr/{suffix}")
                    self.assertEqual(st, 409, f"{suffix} when created -> {st}: {body}")

                # Running -> honest 501 Not Implemented (no fabricated metrics)
                st, _, _ = _api_req(sock, "POST", "/containers/w15-ctr/start")
                self.assertEqual(st, 204)
                for suffix in ("top", "stats"):
                    st, _, body = _api_req(sock, "GET", f"/libpod/containers/w15-ctr/{suffix}")
                    self.assertEqual(st, 501, f"{suffix} when running -> {st}: {body}")
                    self.assertIn("message", json.loads(body))

                st, _, _ = _api_req(sock, "DELETE", "/containers/w15-ctr?force=1")
                self.assertEqual(st, 204)

                # --- 3. Play Kube MVP (create, verify, dup 409, delete, 404, 501 kind, 400 invalid) ---
                pod_yaml = (
                    "apiVersion: v1\n"
                    "kind: Pod\n"
                    "metadata:\n"
                    "  name: w15-kube-pod\n"
                    "spec:\n"
                    "  containers:\n"
                    "    - name: app\n"
                    "      image: alpine:latest\n"
                ).encode("utf-8")

                st, _, body = _api_req(sock, "POST", "/libpod/play/kube", pod_yaml)
                self.assertEqual(st, 200, body)
                report = json.loads(body)
                self.assertEqual(len(report["Pods"]), 1)
                pod_id = report["Pods"][0]["ID"]
                self.assertEqual(len(pod_id), 64)
                self.assertEqual(report["Pods"][0]["ContainerErrors"], [])

                st, _, _ = _api_req(sock, "GET", "/libpod/pods/w15-kube-pod/exists")
                self.assertEqual(st, 204)
                st, _, body = _api_req(sock, "GET", "/libpod/pods/w15-kube-pod/json")
                self.assertEqual(st, 200, body)
                self.assertEqual(json.loads(body)["Id"], pod_id)

                # Duplicate -> 409
                st, _, body = _api_req(sock, "POST", "/libpod/play/kube", pod_yaml)
                self.assertEqual(st, 409, body)

                # Delete via play/kube
                st, _, body = _api_req(sock, "DELETE", "/libpod/play/kube", pod_yaml)
                self.assertEqual(st, 200, body)
                del_report = json.loads(body)
                self.assertEqual(del_report["Pods"], [{"ID": pod_id, "ContainerErrors": []}])

                st, _, _ = _api_req(sock, "GET", "/libpod/pods/w15-kube-pod/exists")
                self.assertEqual(st, 404)

                # Delete missing -> 404
                st, _, body = _api_req(sock, "DELETE", "/libpod/play/kube", pod_yaml)
                self.assertEqual(st, 404, body)

                # P3 #1: nested name: inside metadata.labels/annotations must not overwrite pod_name
                nested_yaml = (
                    "apiVersion: v1\n"
                    "kind: Pod\n"
                    "metadata:\n"
                    "  name: w18-real-pod\n"
                    "  labels:\n"
                    "    name: wrong-label-name\n"
                    "  annotations:\n"
                    "    name: wrong-annot-name\n"
                    "spec:\n"
                    "  containers:\n"
                    "    - name: app\n"
                    "      image: alpine:latest\n"
                ).encode("utf-8")
                st, _, body = _api_req(sock, "POST", "/libpod/play/kube", nested_yaml)
                self.assertEqual(st, 200, body)
                st, _, _ = _api_req(sock, "GET", "/libpod/pods/w18-real-pod/exists")
                self.assertEqual(st, 204)
                st, _, _ = _api_req(sock, "GET", "/libpod/pods/wrong-label-name/exists")
                self.assertEqual(st, 404)
                st, _, _ = _api_req(sock, "GET", "/libpod/pods/wrong-annot-name/exists")
                self.assertEqual(st, 404)
                st, _, body = _api_req(sock, "DELETE", "/libpod/play/kube", nested_yaml)
                self.assertEqual(st, 200, body)

                # Unsupported kind -> 501
                deploy_yaml = (
                    "apiVersion: apps/v1\n"
                    "kind: Deployment\n"
                    "metadata:\n"
                    "  name: w15-deploy\n"
                ).encode("utf-8")
                st, _, body = _api_req(sock, "POST", "/libpod/play/kube", deploy_yaml)
                self.assertEqual(st, 501, body)

                # Invalid YAML / traversal -> 400
                for bad_yaml in (
                    b"",
                    b"metadata:\n  name: no-kind\n",
                    b"kind: Pod\nmetadata:\n  name: ../evil\n",
                    b"kind: Pod\nmetadata:\n\tname: tabbed\n",
                    b"kind: Pod\nmetadata:\n  name: bad-img\nspec:\n  containers:\n    - name: c\n      image: ../evil:latest\n",
                ):
                    st, _, body = _api_req(sock, "POST", "/libpod/play/kube", bad_yaml)
                    self.assertEqual(st, 400, f"{bad_yaml!r} -> {st}: {body}")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

    def test_wave19_atomic_batch_remove_and_new_routes(self) -> None:
        ba_bin = _resolve_bloodainer_bin()
        if ba_bin is None:
            self.skipTest("bloodainer binary not available")

        with tempfile.TemporaryDirectory(prefix="ba-w19-libpod-") as tmp:
            os.chmod(tmp, 0o700)
            sock = os.path.join(tmp, "podman.sock")
            state = os.path.join(tmp, "state.tsv")
            proc = subprocess.Popen(
                [str(ba_bin), "docker-api", sock, state],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                _wait_for_daemon(sock)

                # --- 1. Atomic batch DELETE /libpod/images/remove (P3 #1) ---
                tag_unused = "w19-unused:v1"
                tag_used = "w19-used:v1"
                tar_unused = _make_minimal_oci_tar(tag_unused, b"w19-unused\n")
                tar_used = _make_minimal_oci_tar(tag_used, b"w19-used\n")

                st, _, body = _api_req(sock, "POST", "/v5.0.0/libpod/images/load", tar_unused)
                self.assertEqual(st, 200, body)
                st, _, body = _api_req(sock, "POST", "/v5.0.0/libpod/images/load", tar_used)
                self.assertEqual(st, 200, body)

                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/containers/create?name=w19-holder",
                    {"Image": tag_used},
                )
                self.assertEqual(st, 201, body)

                # Batch remove with unused FIRST and in-use SECOND must return 409
                # WITHOUT deleting the earlier unused image!
                enc_unused = quote(tag_unused, safe="")
                enc_used = quote(tag_used, safe="")
                st, _, body = _api_req(
                    sock,
                    "DELETE",
                    f"/v5.0.0/libpod/images/remove?images={enc_unused}&images={enc_used}",
                )
                self.assertEqual(st, 409, body)

                st, _, _ = _api_req(sock, "GET", f"/libpod/images/{enc_unused}/exists")
                self.assertEqual(st, 204, "unused image must be preserved on atomic 409")
                st, _, _ = _api_req(sock, "GET", f"/libpod/images/{enc_used}/exists")
                self.assertEqual(st, 204, "in-use image must still exist")

                # Batch remove with nonexistent second image must return 404 and preserve first
                st, _, body = _api_req(
                    sock,
                    "DELETE",
                    f"/v5.0.0/libpod/images/remove?images={enc_unused}&images=no-such:v1",
                )
                self.assertEqual(st, 404, body)
                st, _, _ = _api_req(sock, "GET", f"/libpod/images/{enc_unused}/exists")
                self.assertEqual(st, 204)

                # --- 2. Container restart, rename, pause, unpause, prune ---
                st, _, _ = _api_req(sock, "POST", "/v5.0.0/libpod/containers/missing-ctr/restart")
                self.assertEqual(st, 404)
                st, _, _ = _api_req(sock, "POST", "/v5.0.0/libpod/containers/%2e%2e/restart")
                self.assertEqual(st, 400)

                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/containers/create?name=w19-ctr",
                    {"Image": "alpine:latest"},
                )
                self.assertEqual(st, 201, body)
                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/containers/create?name=w19-stopped",
                    {"Image": "alpine:latest"},
                )
                self.assertEqual(st, 201, body)

                # Restart created -> running (idempotent)
                st, _, body = _api_req(sock, "POST", "/v5.0.0/libpod/containers/w19-ctr/restart")
                self.assertEqual(st, 204, body)
                st, _, body = _api_req(sock, "POST", "/v5.0.0/libpod/containers/w19-ctr/restart")
                self.assertEqual(st, 204, body)
                st, _, body = _api_req(sock, "GET", "/containers/w19-ctr/json")
                self.assertEqual(st, 200, body)
                self.assertEqual(json.loads(body)["State"]["Status"], "running")

                # Rename validation (404, 400, 409, 204)
                st, _, _ = _api_req(sock, "POST", "/v5.0.0/libpod/containers/missing/rename?name=new")
                self.assertEqual(st, 404)
                st, _, _ = _api_req(sock, "POST", "/v5.0.0/libpod/containers/w19-ctr/rename?name=../evil")
                self.assertEqual(st, 400)
                st, _, _ = _api_req(sock, "POST", "/v5.0.0/libpod/containers/w19-ctr/rename?name=w19-holder")
                self.assertEqual(st, 409)
                st, _, body = _api_req(sock, "POST", "/v5.0.0/libpod/containers/w19-ctr/rename?name=w19-renamed")
                self.assertEqual(st, 204, body)
                st, _, _ = _api_req(sock, "GET", "/libpod/containers/w19-ctr/exists")
                self.assertEqual(st, 404)
                st, _, _ = _api_req(sock, "GET", "/libpod/containers/w19-renamed/exists")
                self.assertEqual(st, 204)

                # Pause / unpause (404, 409 wrong state, 501 freezer unavailable)
                st, _, _ = _api_req(sock, "POST", "/v5.0.0/libpod/containers/missing/pause")
                self.assertEqual(st, 404)
                st, _, _ = _api_req(sock, "POST", "/v5.0.0/libpod/containers/w19-stopped/pause")
                self.assertEqual(st, 409)
                st, _, body = _api_req(sock, "POST", "/v5.0.0/libpod/containers/w19-renamed/pause")
                self.assertEqual(st, 501, body)
                st, _, _ = _api_req(sock, "POST", "/v5.0.0/libpod/containers/missing/unpause")
                self.assertEqual(st, 404)
                st, _, _ = _api_req(sock, "POST", "/v5.0.0/libpod/containers/w19-renamed/unpause")
                self.assertEqual(st, 409)

                # Container prune removes stopped/created, skips running
                st, _, body = _api_req(sock, "POST", "/v5.0.0/libpod/containers/prune")
                self.assertEqual(st, 200, body)
                pruned = json.loads(body)
                self.assertEqual(len(pruned), 2)
                st, _, _ = _api_req(sock, "GET", "/libpod/containers/w19-renamed/exists")
                self.assertEqual(st, 204)
                st, _, _ = _api_req(sock, "GET", "/libpod/containers/w19-stopped/exists")
                self.assertEqual(st, 404)

                # --- 3. Image untag, history, search ---
                st, _, body = _api_req(
                    sock,
                    "POST",
                    f"/v5.0.0/libpod/images/{enc_unused}/tag?repo=w19-alias&tag=t1",
                )
                self.assertEqual(st, 201, body)
                st, _, _ = _api_req(sock, "POST", "/v5.0.0/libpod/images/missing/untag?repo=r&tag=t")
                self.assertEqual(st, 404)
                st, _, _ = _api_req(sock, "POST", f"/v5.0.0/libpod/images/{enc_unused}/untag?repo=../bad&tag=t")
                self.assertEqual(st, 400)
                st, _, _ = _api_req(sock, "POST", f"/v5.0.0/libpod/images/{enc_unused}/untag?repo=&tag=t1")
                self.assertEqual(st, 400)
                st, _, _ = _api_req(sock, "POST", f"/v5.0.0/libpod/images/{enc_unused}/untag?repo=w19-alias&tag=nope")
                self.assertEqual(st, 404)
                st, _, body = _api_req(
                    sock,
                    "POST",
                    f"/v5.0.0/libpod/images/{enc_unused}/untag?repo=w19-alias&tag=t1",
                )
                self.assertEqual(st, 200, body)
                st, _, _ = _api_req(sock, "GET", f"/libpod/images/{enc_unused}/exists")
                self.assertEqual(st, 204)
                st, _, _ = _api_req(sock, "GET", "/libpod/images/w19-alias%3At1/exists")
                self.assertEqual(st, 404)

                # Empty repo/tag query params (matching podman 6.2.1 CLI `podman untag <ref>`)
                st, _, body = _api_req(
                    sock,
                    "POST",
                    f"/v5.0.0/libpod/images/{enc_unused}/tag?repo=w19-alias&tag=t2",
                )
                self.assertEqual(st, 201, body)
                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/v5.0.0/libpod/images/w19-alias%3At2/untag?repo=&tag=",
                )
                self.assertEqual(st, 200, body)
                st, _, _ = _api_req(sock, "GET", f"/libpod/images/{enc_unused}/exists")
                self.assertEqual(st, 204)
                st, _, _ = _api_req(sock, "GET", "/libpod/images/w19-alias%3At2/exists")
                self.assertEqual(st, 404)

                # Repo without tag defaults tag to latest
                st, _, body = _api_req(
                    sock,
                    "POST",
                    f"/v5.0.0/libpod/images/{enc_unused}/tag?repo=w19-alias&tag=latest",
                )
                self.assertEqual(st, 201, body)
                st, _, body = _api_req(
                    sock,
                    "POST",
                    f"/v5.0.0/libpod/images/{enc_unused}/untag?repo=w19-alias",
                )
                self.assertEqual(st, 200, body)
                st, _, _ = _api_req(sock, "GET", "/libpod/images/w19-alias%3Alatest/exists")
                self.assertEqual(st, 404)

                # History
                st, _, _ = _api_req(sock, "GET", "/v5.0.0/libpod/images/missing/history")
                self.assertEqual(st, 404)
                st, _, body = _api_req(sock, "GET", f"/v5.0.0/libpod/images/{enc_unused}/history")
                self.assertEqual(st, 200, body)
                hist = json.loads(body)
                self.assertIsInstance(hist, list)
                self.assertGreaterEqual(len(hist), 1)
                self.assertIn("id", hist[0])
                self.assertIn("size", hist[0])
                self.assertIn("created_by", hist[0])

                # Search -> honest 501 offline
                st, _, body = _api_req(sock, "GET", "/v5.0.0/libpod/images/search?term=alpine")
                self.assertEqual(st, 501, body)

                # --- 4. System prune (default keeps volumes/networks; flags prune them) ---
                st, _, body = _api_req(sock, "POST", "/containers/create?name=w19-sys-stop", {"Image": "alpine:latest"})
                self.assertEqual(st, 201, body)
                st, _, body = _api_req(sock, "POST", "/libpod/volumes/create", {"Name": "w19-vol"})
                self.assertEqual(st, 201, body)
                st, _, body = _api_req(sock, "POST", "/libpod/networks/create", {"name": "w19-net"})
                self.assertEqual(st, 201, body)

                # Untag sole tag of w19-unused so it becomes dangling
                st, _, body = _api_req(
                    sock,
                    "POST",
                    f"/v5.0.0/libpod/images/{enc_unused}/untag?repo=w19-unused&tag=v1",
                )
                self.assertEqual(st, 200, body)

                st, _, body = _api_req(sock, "POST", "/v5.0.0/libpod/system/prune")
                self.assertEqual(st, 200, body)
                sys_report = json.loads(body)
                self.assertEqual(len(sys_report["ContainerPruneReports"]), 1)
                self.assertEqual(len(sys_report["ImagePruneReports"]), 1)
                self.assertEqual(len(sys_report["NetworkPruneReports"]), 0)
                self.assertEqual(len(sys_report["VolumePruneReports"]), 0)
                st, _, _ = _api_req(sock, "GET", "/libpod/volumes/w19-vol/exists")
                self.assertEqual(st, 204)
                st, _, _ = _api_req(sock, "GET", "/libpod/networks/w19-net/exists")
                self.assertEqual(st, 204)

                # With volumes=true&networks=true
                st, _, body = _api_req(
                    sock,
                    "POST",
                    "/v5.0.0/libpod/system/prune?volumes=true&networks=true&all=true",
                )
                self.assertEqual(st, 200, body)
                sys_report2 = json.loads(body)
                self.assertEqual(len(sys_report2["NetworkPruneReports"]), 1)
                self.assertEqual(len(sys_report2["VolumePruneReports"]), 1)

                # --- 5. Generate Kube (404, 400, pod + container round-trip with play/kube) ---
                st, _, _ = _api_req(sock, "GET", "/v5.0.0/libpod/generate/missing/kube")
                self.assertEqual(st, 404)
                st, _, _ = _api_req(sock, "GET", "/v5.0.0/libpod/generate/%2e%2e/kube")
                self.assertEqual(st, 400)

                st, _, body = _api_req(sock, "POST", "/v5.0.0/libpod/pods/create", {"name": "w19-gen-pod"})
                self.assertEqual(st, 201, body)
                st, _, yaml_body = _api_req(sock, "GET", "/v5.0.0/libpod/generate/w19-gen-pod/kube")
                self.assertEqual(st, 200, yaml_body)
                self.assertIn("kind: Pod", yaml_body)
                self.assertIn("w19-gen-pod", yaml_body)

                # Round-trip with play/kube
                st, _, _ = _api_req(sock, "DELETE", "/v5.0.0/libpod/pods/w19-gen-pod")
                self.assertEqual(st, 200)
                st, _, body = _api_req(sock, "POST", "/v5.0.0/libpod/play/kube", yaml_body.encode("utf-8"))
                self.assertEqual(st, 200, body)
                st, _, _ = _api_req(sock, "GET", "/libpod/pods/w19-gen-pod/exists")
                self.assertEqual(st, 204)

                # Generate kube for container
                st, _, ctr_yaml = _api_req(sock, "GET", "/v5.0.0/libpod/generate/w19-renamed/kube")
                self.assertEqual(st, 200, ctr_yaml)
                self.assertIn("kind: Pod", ctr_yaml)
                self.assertIn("w19-renamed", ctr_yaml)

                # --- 6. Real arm64 podman 6.2.1 CLI smoke ---
                podman_bin = Path("/tmp/ba-ge.SRLeoH/client-tools/podman-6.2.1/usr/bin/podman")
                if podman_bin.is_file():
                    url = f"unix://{sock}"
                    # Reload an image for image history/untag smoke (previous all=true prune removed unused images)
                    st, _, body = _api_req(sock, "POST", "/v5.0.0/libpod/images/load", tar_used)
                    self.assertEqual(st, 200, body)

                    r = subprocess.run(
                        [str(podman_bin), "--url", url, "generate", "kube", "w19-gen-pod"],
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(r.returncode, 0, f"generate kube failed: {r.stderr}")
                    self.assertIn("kind: Pod", r.stdout)

                    r = subprocess.run(
                        [str(podman_bin), "--url", url, "image", "history", tag_used],
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(r.returncode, 0, f"image history failed: {r.stderr}")

                    r = subprocess.run(
                        [str(podman_bin), "--url", url, "image", "search", "alpine"],
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertNotEqual(r.returncode, 0, "offline search must fail honestly")
                    self.assertIn("501", r.stderr + r.stdout) if "501" in (r.stderr + r.stdout) else self.assertIn("offline", (r.stderr + r.stdout).lower())

                    r = subprocess.run(
                        [str(podman_bin), "--url", url, "system", "prune", "-f"],
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(r.returncode, 0, f"system prune failed: {r.stderr}")

                    r = subprocess.run(
                        [str(podman_bin), "--url", url, "container", "prune", "-f"],
                        capture_output=True, text=True, timeout=10,
                    )
                    self.assertEqual(r.returncode, 0, f"container prune failed: {r.stderr}")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    unittest.main()
