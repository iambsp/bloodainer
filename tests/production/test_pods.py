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
import struct
import subprocess
import tempfile
import threading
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


class _MockBav1Agent:
    """Minimal BAV1 AF_UNIX control server standing in for guest/bloodainer-agent.c."""

    MAGIC = 0x42415631
    KIND_CONTROL = 1

    def __init__(self, sock_path: Path) -> None:
        self.sock_path = sock_path
        self.commands: list[str] = []
        self.create_resp = ""
        self.inspect_resp = ""
        self.stop_event = threading.Event()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(str(sock_path))
        os.chmod(sock_path, 0o600)
        self._srv.listen(8)
        self._srv.settimeout(0.1)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _recv_exact(self, conn: socket.socket, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                return b""
            buf.extend(chunk)
        return bytes(buf)

    def _serve(self) -> None:
        while not self.stop_event.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                hdr_bytes = self._recv_exact(conn, 16)
                if len(hdr_bytes) != 16:
                    continue
                magic, _sid, kind, _flags, _rsv, length = struct.unpack("<IIBBHI", hdr_bytes)
                if magic != self.MAGIC or kind != self.KIND_CONTROL or length > 65536:
                    continue
                payload = self._recv_exact(conn, length).decode("utf-8", errors="replace")
                self.commands.append(payload)
                if payload.startswith("POD_CREATE "):
                    reply = self.create_resp or "ERR not_configured\n"
                elif payload.startswith("POD_INSPECT "):
                    reply = self.inspect_resp or "OK pod id=unknown infra_pid=0 running=0 shared=\n"
                elif payload.startswith("POD_STOP "):
                    parts = payload.split()
                    pid_id = parts[1] if len(parts) >= 2 else "unknown"
                    reply = f"OK pod_stopped id={pid_id}\n"
                elif payload.startswith("POD_REMOVE "):
                    parts = payload.split()
                    pid_id = parts[1] if len(parts) >= 2 else "unknown"
                    reply = f"OK pod_removed id={pid_id}\n"
                else:
                    reply = "ERR unknown_cmd\n"
                rbytes = reply.encode("utf-8")
                rhdr = struct.pack("<IIBBHI", self.MAGIC, 0, self.KIND_CONTROL, 0, 0, len(rbytes))
                conn.sendall(rhdr + rbytes)
            finally:
                conn.close()

    def close(self) -> None:
        self.stop_event.set()
        self._thread.join(timeout=2.0)
        self._srv.close()


class Contract(unittest.TestCase):
    def _start_daemon(
        self,
        ba_bin: str,
        sock_path: Path,
        state_path: Path,
        extra_env: dict[str, str] | None = None,
    ) -> subprocess.Popen[bytes]:
        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": os.environ.get("HOME", "/tmp"),
        }
        if extra_env:
            env.update(extra_env)
        proc = subprocess.Popen(
            [ba_bin, "docker-api", str(sock_path), str(state_path)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            env=env,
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
                self.assertEqual(insp["InfraPid"], 0)
                self.assertEqual(insp["ExecutionMode"], "host-metadata")
                self.assertEqual(insp["SharedNamespaces"], [])
                self.assertIn("no live guest infra container", insp["Notes"])

            # Invalid shared namespace token rejected (400).
            code, raw = _request(
                sock_path,
                "POST",
                "/v5.0.0/libpod/pods/create",
                {"name": "bad-ns-pod", "shared_namespaces": ["ipc", "user-host-bypass"]},
            )
            self.assertEqual(code, 400, raw)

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

    def test_pod_guest_infra_namespaces_and_restart_honesty(self) -> None:
        ba_bin = os.environ.get("BLOODAINER_BIN", "").strip()
        self.assertTrue(
            ba_bin and Path(ba_bin).is_file() and os.access(ba_bin, os.X_OK),
            "BLOODAINER_BIN must point to an executable signed bloodainer binary",
        )

        scratch = Path(tempfile.mkdtemp(prefix="ba-pods-ns-"))
        self.addCleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
        os.chmod(scratch, 0o700)

        agent_sock = scratch / "guest-bav1.sock"
        agent = _MockBav1Agent(agent_sock)
        self.addCleanup(agent.close)

        sock_path = scratch / "podman.sock"
        state_path = scratch / "state.tsv"

        proc = self._start_daemon(ba_bin, sock_path, state_path, {"BA_POD_VSOCK_UDS": str(agent_sock)})
        try:
            code, raw = _request(
                sock_path,
                "POST",
                "/v5.0.0/libpod/pods/create",
                {"name": "ns-pod", "shared_namespaces": ["ipc", "net", "uts", "pid"]},
            )
            self.assertEqual(code, 201, raw)
            pod_id = json.loads(raw)["Id"]

            # Guest verifies ipc,net,uts (deliberately omitting pid); daemon MUST report only verified ones.
            agent.create_resp = f"OK pod_created id={pod_id} infra_pid=4242 shared=ipc,net,uts\n"
            agent.inspect_resp = f"OK pod id={pod_id} infra_pid=4242 running=1 shared=ipc,net,uts\n"
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/ns-pod/start")
            self.assertEqual(code, 200, raw)
            self.assertTrue(any(c == f"POD_CREATE {pod_id} ipc,net,uts,pid" for c in agent.commands), agent.commands)

            code, raw = _request(sock_path, "GET", "/v5.0.0/libpod/pods/ns-pod/json")
            self.assertEqual(code, 200, raw)
            insp = json.loads(raw)
            self.assertEqual(insp["ExecutionMode"], "guest-infra")
            self.assertEqual(insp["InfraPid"], 4242)
            self.assertEqual(insp["SharedNamespaces"], ["ipc", "net", "uts"])

            # If guest later reports infra died, inspect must drop SharedNamespaces back to [].
            agent.inspect_resp = f"OK pod id={pod_id} infra_pid=0 running=0 shared=\n"
            code, raw = _request(sock_path, "GET", "/v5.0.0/libpod/pods/ns-pod/json")
            self.assertEqual(code, 200, raw)
            insp = json.loads(raw)
            self.assertEqual(insp["ExecutionMode"], "host-metadata")
            self.assertEqual(insp["InfraPid"], 0)
            self.assertEqual(insp["SharedNamespaces"], [])
            self.assertEqual(insp["State"], "Stopped")

            # Restarting start when guest returns ERR must fail 502 with empty SharedNamespaces.
            agent.create_resp = "ERR infra_spawn_failed\n"
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/ns-pod/start")
            self.assertEqual(code, 502, raw)
            code, raw = _request(sock_path, "GET", "/v5.0.0/libpod/pods/ns-pod/json")
            self.assertEqual(code, 200, raw)
            insp = json.loads(raw)
            self.assertEqual(insp["SharedNamespaces"], [])
            self.assertEqual(insp["InfraPid"], 0)

            # Successful start followed by stop + remove sends POD_STOP and POD_REMOVE.
            agent.create_resp = f"OK pod_created id={pod_id} infra_pid=5150 shared=ipc,net,uts,pid\n"
            agent.inspect_resp = f"OK pod id={pod_id} infra_pid=5150 running=1 shared=ipc,net,uts,pid\n"
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/ns-pod/start")
            self.assertEqual(code, 200, raw)
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/ns-pod/stop")
            self.assertEqual(code, 200, raw)
            self.assertTrue(any(c == f"POD_STOP {pod_id}" for c in agent.commands), agent.commands)
            code, raw = _request(sock_path, "DELETE", "/v5.0.0/libpod/pods/ns-pod")
            self.assertEqual(code, 200, raw)
        finally:
            self._stop_daemon(proc)

    def test_podman_cli_pods_if_present(self) -> None:
        ba_bin = os.environ.get("BLOODAINER_BIN", "").strip()
        podman_bin = Path("/tmp/ba-ge.SRLeoH/client-tools/podman-6.2.1/usr/bin/podman")
        if not podman_bin.is_file():
            self.skipTest("podman 6.2.1 CLI not present")

        scratch = Path(tempfile.mkdtemp(prefix="ba-pods-cli-"))
        self.addCleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
        os.chmod(scratch, 0o700)

        sock_path = scratch / "podman.sock"
        state_path = scratch / "state.tsv"
        proc = self._start_daemon(ba_bin, sock_path, state_path)
        try:
            url = f"unix://{sock_path}"
            base = [str(podman_bin), "--url", url, "pod"]
            r = subprocess.run([*base, "create", "--name", "cli-pod"], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"pod create failed: {r.stderr}")
            r = subprocess.run([*base, "ls"], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"pod ls failed: {r.stderr}")
            self.assertIn("cli-pod", r.stdout)
            r = subprocess.run([*base, "inspect", "cli-pod"], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"pod inspect failed: {r.stderr}")
            r = subprocess.run([*base, "start", "cli-pod"], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"pod start failed: {r.stderr}")
            r = subprocess.run([*base, "stop", "cli-pod"], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"pod stop failed: {r.stderr}")
            r = subprocess.run([*base, "rm", "cli-pod"], capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 0, f"pod rm failed: {r.stderr}")
        finally:
            self._stop_daemon(proc)

    def test_wave19_pod_prune_kill_restart_and_cli(self) -> None:
        ba_bin = os.environ.get("BLOODAINER_BIN", "").strip()
        self.assertTrue(
            ba_bin and Path(ba_bin).is_file() and os.access(ba_bin, os.X_OK),
            "BLOODAINER_BIN must point to an executable signed bloodainer binary",
        )
        scratch = Path(tempfile.mkdtemp(prefix="ba-pods-w19-"))
        self.addCleanup(lambda: shutil.rmtree(scratch, ignore_errors=True))
        os.chmod(scratch, 0o700)

        sock_path = scratch / "podman.sock"
        state_path = scratch / "state.tsv"
        proc = self._start_daemon(ba_bin, sock_path, state_path)
        try:
            # Missing pod -> 404
            code, _ = _request(sock_path, "POST", "/v5.0.0/libpod/pods/missing/kill")
            self.assertEqual(code, 404)
            code, _ = _request(sock_path, "POST", "/v5.0.0/libpod/pods/missing/restart")
            self.assertEqual(code, 404)

            # Create two pods
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/create", {"name": "w19-p-run"})
            self.assertEqual(code, 201, raw)
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/create", {"name": "w19-p-idle"})
            self.assertEqual(code, 201, raw)

            # Kill on non-running pod -> 409
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/w19-p-idle/kill")
            self.assertEqual(code, 409, raw)

            # Restart sets running
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/w19-p-run/restart")
            self.assertEqual(code, 200, raw)
            code, raw = _request(sock_path, "GET", "/v5.0.0/libpod/pods/w19-p-run/json")
            self.assertEqual(code, 200, raw)
            self.assertEqual(json.loads(raw)["State"], "Running")

            # Kill on running pod -> 200, stopped
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/w19-p-run/kill")
            self.assertEqual(code, 200, raw)
            code, raw = _request(sock_path, "GET", "/v5.0.0/libpod/pods/w19-p-run/json")
            self.assertEqual(code, 200, raw)
            self.assertEqual(json.loads(raw)["State"], "Stopped")

            # Start w19-p-run so prune keeps it and removes w19-p-idle
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/w19-p-run/start")
            self.assertEqual(code, 200, raw)
            code, raw = _request(sock_path, "POST", "/v5.0.0/libpod/pods/prune")
            self.assertEqual(code, 200, raw)
            pruned = json.loads(raw)
            self.assertEqual(len(pruned), 1)
            code, _ = _request(sock_path, "GET", "/v5.0.0/libpod/pods/w19-p-run/exists")
            self.assertEqual(code, 204)
            code, _ = _request(sock_path, "GET", "/v5.0.0/libpod/pods/w19-p-idle/exists")
            self.assertEqual(code, 404)

            # Real arm64 podman 6.2.1 CLI smoke for pod kill, restart, prune
            podman_bin = Path("/tmp/ba-ge.SRLeoH/client-tools/podman-6.2.1/usr/bin/podman")
            if podman_bin.is_file():
                url = f"unix://{sock_path}"
                base = [str(podman_bin), "--url", url, "pod"]
                r = subprocess.run([*base, "restart", "w19-p-run"], capture_output=True, text=True, timeout=10)
                self.assertEqual(r.returncode, 0, f"pod restart failed: {r.stderr}")
                r = subprocess.run([*base, "kill", "w19-p-run"], capture_output=True, text=True, timeout=10)
                self.assertEqual(r.returncode, 0, f"pod kill failed: {r.stderr}")
                r = subprocess.run([*base, "prune", "-f"], capture_output=True, text=True, timeout=10)
                self.assertEqual(r.returncode, 0, f"pod prune failed: {r.stderr}")
                code, _ = _request(sock_path, "GET", "/v5.0.0/libpod/pods/w19-p-run/exists")
                self.assertEqual(code, 404)
        finally:
            self._stop_daemon(proc)


if __name__ == "__main__":
    unittest.main()
