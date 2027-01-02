#!/usr/bin/env python3
"""Live HTTP contract tests for Bloodainer's Libpod REST API surface."""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest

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


if __name__ == "__main__":
    unittest.main()
