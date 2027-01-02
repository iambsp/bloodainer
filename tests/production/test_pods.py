#!/usr/bin/env python3
"""Production contract test for Bloodainer Libpod pods lifecycle API.

Exercises the real signed `bloodainer docker-api` daemon over a disposable
0700 Unix domain socket and verifies:
- POST   /v*/libpod/pods/create (201, deterministic 64-hex ID, duplicate 409, invalid name 400)
- GET    /v*/libpod/pods/json   (200, Id/Name/Status/Created/Labels/Containers)
- GET    /v*/libpod/pods/{name}/exists (204 / 404)
- GET    /v*/libpod/pods/{name}/json   (200 by Name and by ID, honest host-metadata fields, 404)
- POST   /v*/libpod/pods/{name}/start  (200 -> 304 idempotent, 404)
- POST   /v*/libpod/pods/{name}/stop   (200 -> 304 idempotent, 404)
- DELETE /v*/libpod/pods/{name}        (409 while running without force, 200 stopped or force=true)
- Path traversal rejection (raw `..`, percent-encoded `%2e%2e`, `%2f`, `%5c`, `%00`)
- State persistence across daemon restarts
- Zero ResourceWarning under `python3 -W error::ResourceWarning`
"""

from __future__ import annotations

import http.client
import json
import os
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path


class _UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 client over a local Unix domain socket."""

    def __init__(self, sock_path: Path, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._sock_path = str(sock_path)

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._sock_path)
        except Exception:
            sock.close()
            raise
        self.sock = sock


def _request(
    sock_path: Path,
    method: str,
    path: str,
    body: dict | None = None,
) -> tuple[int, str]:
    conn = _UnixHTTPConnection(sock_path, timeout=5.0)
    try:
        headers: dict[str, str] = {"Connection": "close"}
        payload: bytes | None = None
        if body is not None:
            payload = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(payload))
        else:
            headers["Content-Length"] = "0"
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        return resp.status, raw
    finally:
        conn.close()


def _raw_request(sock_path: Path, raw_http: bytes) -> tuple[int, str]:
    """Send raw HTTP bytes without client-side path normalization."""
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    try:
        sock.connect(str(sock_path))
        sock.sendall(raw_http)
        chunks: list[bytes] = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        text = b"".join(chunks).decode("utf-8", errors="replace")
        head, _, body = text.partition("\r\n\r\n")
        first_line = head.split("\r\n", 1)[0]
        parts = first_line.split(" ", 2)
        status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
        return status, body
    finally:
        sock.close()


def _wait_for_socket(sock_path: Path, proc: subprocess.Popen[bytes], timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise AssertionError(f"bloodainer daemon exited early with rc={proc.returncode}")
        if sock_path.exists():
            try:
                mode = sock_path.stat().st_mode
            except FileNotFoundError:
                time.sleep(0.02)
                continue
            if stat.S_ISSOCK(mode):
                try:
                    code, _ = _request(sock_path, "GET", "/libpod/_ping")
                    if code == 200:
                        return
                except OSError:
                    pass
        time.sleep(0.02)
    raise AssertionError(f"bloodainer daemon socket did not become ready at {sock_path}")


class Contract(unittest.TestCase):
    def _start_daemon(self, ba_bin: str, sock_path: Path, state_path: Path) -> subprocess.Popen[bytes]:
        proc = subprocess.Popen(
            [ba_bin, "docker-api", str(sock_path), str(state_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env={
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": os.environ.get("HOME", "/tmp"),
            },
        )
        try:
            _wait_for_socket(sock_path, proc)
        except Exception:
            self._stop_daemon(proc)
            raise
        return proc

    @staticmethod
    def _stop_daemon(proc: subprocess.Popen[bytes]) -> None:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        if proc.stderr is not None:
            proc.stderr.close()

    def test_pod_lifecycle_api(self) -> None:
        ba_bin = os.environ.get("BLOODAINER_BIN", "").strip()
        self.assertTrue(
            ba_bin and Path(ba_bin).is_file() and os.access(ba_bin, os.X_OK),
            "BLOODAINER_BIN must point to an executable signed bloodainer binary",
        )

        scratch = Path(tempfile.mkdtemp(prefix="ba-pods-test-"))
        self.addCleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
        os.chmod(scratch, 0o700)

        sock_path = scratch / "podman.sock"
        state_path = scratch / "state.tsv"

        proc = self._start_daemon(ba_bin, sock_path, state_path)
        try:
            # Verify owner-only socket mode (0600).
            self.assertEqual(stat.S_IMODE(sock_path.stat().st_mode), 0o600)

            # Empty list initially.
            code, raw = _request(sock_path, "GET", "/v5.0.0/libpod/pods/json")
            self.assertEqual(code, 200, raw)
            self.assertEqual(json.loads(raw), [])

            # Invalid pod name rejected.
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/create", {"name": "../evil"})
            self.assertEqual(code, 400, raw)

            # Create pod via /v5.0.0/libpod/pods/create.
            code, raw = _request(
                sock_path,
                "POST",
                "/v5.0.0/libpod/pods/create",
                {"name": "demo-pod", "hostname": "demo-host", "labels": {"env": "test", "app": "web"}},
            )
            self.assertEqual(code, 201, raw)
            created = json.loads(raw)
            pod_id = created["Id"]
            self.assertEqual(len(pod_id), 64)
            self.assertTrue(all(ch in "0123456789abcdef" for ch in pod_id))

            # Exists -> 204 (via /v4/libpod/... and /v6.2.1/libpod/...).
            code, _ = _request(sock_path, "GET", "/v4/libpod/pods/demo-pod/exists")
            self.assertEqual(code, 204)
            code, _ = _request(sock_path, "GET", f"/v6.2.1/libpod/pods/{pod_id}/exists")
            self.assertEqual(code, 204)

            # Duplicate create -> 409 Conflict.
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/create", {"name": "demo-pod"})
            self.assertEqual(code, 409, raw)

            # List pods contains required schema fields.
            code, raw = _request(sock_path, "GET", "/v4.0.0/libpod/pods/json")
            self.assertEqual(code, 200, raw)
            pods = json.loads(raw)
            self.assertEqual(len(pods), 1)
            entry = pods[0]
            self.assertEqual(entry["Id"], pod_id)
            self.assertEqual(entry["Name"], "demo-pod")
            self.assertEqual(entry["Status"], "Created")
            self.assertIsInstance(entry["Created"], str)
            self.assertRegex(entry["Created"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
            self.assertEqual(entry["Labels"], {"env": "test", "app": "web"})
            self.assertIsInstance(entry["Containers"], list)
            self.assertGreaterEqual(len(entry["Containers"]), 1)

            # Inspect by name and by ID, verifying honest host-metadata contract.
            for target in ("demo-pod", pod_id):
                code, raw = _request(sock_path, "GET", f"/v5.0.0/libpod/pods/{target}/json")
                self.assertEqual(code, 200, raw)
                insp = json.loads(raw)
                self.assertEqual(insp["Id"], pod_id)
                self.assertEqual(insp["Name"], "demo-pod")
                self.assertEqual(insp["Hostname"], "demo-host")
                self.assertEqual(insp["State"], "Created")
                self.assertIsInstance(insp["Created"], str)
                self.assertRegex(insp["Created"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
                self.assertEqual(insp["Labels"], {"env": "test", "app": "web"})
                self.assertEqual(len(insp["InfraContainerId"]), 64)
                self.assertEqual(insp["ExecutionMode"], "host-metadata")
                self.assertEqual(insp["SharedNamespaces"], [])
                self.assertIn("not yet wired", insp["Notes"])

            # Start -> 200, idempotent start -> 304.
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/demo-pod/start")
            self.assertEqual(code, 200, raw)
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/demo-pod/start")
            self.assertEqual(code, 304, raw)

            # Delete while running without force -> 409 Conflict.
            code, raw = _request(sock_path, "DELETE", "/v5.0.0/libpod/pods/demo-pod")
            self.assertEqual(code, 409, raw)

            # Path traversal attempts rejected cleanly (400).
            for bad_path in (
                "/v5.0.0/libpod/pods/../info",
                "/v5.0.0/libpod/pods/%2e%2e/json",
                "/v5.0.0/libpod/pods/demo%2fpod/json",
                "/v5.0.0/libpod/pods/demo%5cpod/json",
                "/v5.0.0/libpod/pods/demo%00pod/json",
            ):
                req_bytes = f"GET {bad_path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode("ascii")
                code, raw = _raw_request(sock_path, req_bytes)
                self.assertEqual(code, 400, f"expected 400 for {bad_path}, got {code}: {raw}")
        finally:
            self._stop_daemon(proc)

        # Restart daemon #1: pod metadata and Running state must persist.
        proc = self._start_daemon(ba_bin, sock_path, state_path)
        try:
            code, raw = _request(sock_path, "GET", "/v5.0.0/libpod/pods/demo-pod/json")
            self.assertEqual(code, 200, raw)
            insp = json.loads(raw)
            self.assertEqual(insp["Id"], pod_id)
            self.assertEqual(insp["State"], "Running")
            self.assertEqual(insp["Labels"], {"env": "test", "app": "web"})
            self.assertEqual(insp["Hostname"], "demo-host")

            # Stop -> 200, idempotent stop -> 304.
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/demo-pod/stop")
            self.assertEqual(code, 200, raw)
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/demo-pod/stop")
            self.assertEqual(code, 304, raw)
        finally:
            self._stop_daemon(proc)

        # Restart daemon #2: Stopped state must persist, then delete cleanly.
        proc = self._start_daemon(ba_bin, sock_path, state_path)
        try:
            code, raw = _request(sock_path, "GET", "/v5.0.0/libpod/pods/demo-pod/json")
            self.assertEqual(code, 200, raw)
            self.assertEqual(json.loads(raw)["State"], "Stopped")

            # Delete -> 200.
            code, raw = _request(sock_path, "DELETE", "/v5.0.0/libpod/pods/demo-pod")
            self.assertEqual(code, 200, raw)

            # Inspect and exists after delete -> 404.
            code, _ = _request(sock_path, "GET", "/v5.0.0/libpod/pods/demo-pod/json")
            self.assertEqual(code, 404)
            code, _ = _request(sock_path, "GET", "/v5.0.0/libpod/pods/demo-pod/exists")
            self.assertEqual(code, 404)

            # Also verify missing pod start/stop return 404.
            code, _ = _request(sock_path, "POST", "/v5.0.0/libpod/pods/no-such-pod/start")
            self.assertEqual(code, 404)
            code, _ = _request(sock_path, "POST", "/v5.0.0/libpod/pods/no-such-pod/stop")
            self.assertEqual(code, 404)

            # Force remove of a running pod succeeds cleanly.
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/create", {"name": "force-pod"})
            self.assertEqual(code, 201, raw)
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/force-pod/start")
            self.assertEqual(code, 200, raw)
            code, raw = _request(sock_path, "DELETE", "/v5.0.0/libpod/pods/force-pod?force=true")
            self.assertEqual(code, 200, raw)
        finally:
            self._stop_daemon(proc)

        # Restart daemon #3: deleted pods must remain gone.
        proc = self._start_daemon(ba_bin, sock_path, state_path)
        try:
            code, raw = _request(sock_path, "GET", "/v5.0.0/libpod/pods/json")
            self.assertEqual(code, 200, raw)
            self.assertEqual(json.loads(raw), [])
        finally:
            self._stop_daemon(proc)


if __name__ == "__main__":
    unittest.main()
