#!/usr/bin/env python3
"""Verify the Bloodainer host-side BuildKit /grpc and /session relay.

Uses a private Unix domain socket test peer (NOT a real BuildKit guest).
Clearly separates fixture relay results from real guest Buildx builds.
"""

import hashlib
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path


def wait_for_sock(path: str, proc: subprocess.Popen, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        if proc.poll() is not None:
            raise RuntimeError(f"daemon exited early with {proc.returncode}")
        time.sleep(0.05)
    raise RuntimeError(f"timed out waiting for socket {path}")


def read_http_head(sock: socket.socket) -> tuple[bytes, bytes]:
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError(f"EOF before HTTP header end: {buf!r}")
        buf += chunk
    head, rest = buf.split(b"\r\n\r\n", 1)
    return head + b"\r\n\r\n", rest


def http_get(sock_path: str, path: str, timeout: float = 3.0) -> bytes:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(sock_path)
        s.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode())
        chunks = []
        while True:
            data = s.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def upgrade_request(sock_path: str, path: str, extra_headers: str = "") -> tuple[socket.socket, bytes, bytes]:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(sock_path)
    req = (
        f"POST {path} HTTP/1.1\r\n"
        f"Host: localhost\r\n"
        f"Connection: Upgrade\r\n"
        f"Upgrade: h2c\r\n"
        f"Content-Length: 0\r\n"
        f"{extra_headers}"
        f"\r\n"
    ).encode()
    s.sendall(req)
    head, rest = read_http_head(s)
    return s, head, rest


def start_daemon(binary: str, sock: str, state: str, env_extra: dict[str, str]) -> subprocess.Popen:
    env = os.environ.copy()
    env.pop("BLOODAINER_BUILDKIT_GUEST_SOCK", None)
    env.update(env_extra)
    return subprocess.Popen(
        [binary, "docker-api", sock, state],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )


def stop_daemon(proc: subprocess.Popen) -> None:
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


class EchoGuestPeer:
    """Private test peer that verifies the forwarded HTTP head, echoes opaque bytes,
    and respects half-close by sending a trailing marker after client EOF."""

    def __init__(self, path: str):
        self.path = path
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(path)
        os.chmod(path, 0o600)
        self.srv.listen(16)
        self.srv.settimeout(0.2)
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.heads: list[bytes] = []
        self.errors: list[str] = []
        self.active = 0
        self.max_active = 0
        self.thread = threading.Thread(target=self._accept_loop, daemon=True)
        self.thread.start()

    def _accept_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                conn, _ = self.srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            t.start()

    def _handle(self, conn: socket.socket) -> None:
        with self.lock:
            self.active += 1
            if self.active > self.max_active:
                self.max_active = self.active
        try:
            conn.settimeout(5.0)
            head, rest = read_http_head(conn)
            with self.lock:
                self.heads.append(head)
            h = hashlib.sha256()
            if rest:
                h.update(rest)
                conn.sendall(rest)
            while True:
                data = conn.recv(16384)
                if not data:
                    break
                h.update(data)
                conn.sendall(data)
            # Send trailing digest after observing client half-close (EOF).
            conn.sendall(b"TRAILER:" + h.hexdigest().encode())
            conn.shutdown(socket.SHUT_WR)
        except Exception as exc:
            with self.lock:
                self.errors.append(str(exc))
        finally:
            conn.close()
            with self.lock:
                self.active -= 1

    def close(self) -> None:
        self.stop_event.set()
        self.srv.close()
        self.thread.join(timeout=2)


def test_unconfigured_fails_501(binary: str, root: Path) -> None:
    sock = str(root / "no-backend.sock")
    state = str(root / "no-backend.state")
    proc = start_daemon(binary, sock, state, {})
    try:
        wait_for_sock(sock, proc)
        for path in ("/grpc", "/session"):
            s, head, _ = upgrade_request(sock, path)
            s.close()
            assert b"501 Not Implemented" in head, f"expected 501 for {path}, got {head!r}"
        ping = http_get(sock, "/_ping")
        assert b"200 OK" in ping and b"OK" in ping
    finally:
        stop_daemon(proc)
    print("PASS: unconfigured backend returns 501 for /grpc and /session")


def test_invalid_backend_fails_503(binary: str, root: Path) -> None:
    sock = str(root / "bad-backend.sock")
    state = str(root / "bad-backend.state")
    proc = start_daemon(
        binary,
        sock,
        state,
        {"BLOODAINER_BUILDKIT_GUEST_SOCK": str(root / "does-not-exist.sock")},
    )
    try:
        wait_for_sock(sock, proc)
        s, head, _ = upgrade_request(sock, "/grpc")
        s.close()
        assert b"503 Service Unavailable" in head, f"expected 503, got {head!r}"
    finally:
        stop_daemon(proc)
    print("PASS: unreachable backend returns 503")


def test_concurrent_opaque_relay_and_half_close(binary: str, root: Path) -> None:
    guest_sock = str(root / "guest.sock")
    api_sock = str(root / "api.sock")
    state = str(root / "api.state")
    peer = EchoGuestPeer(guest_sock)
    proc = start_daemon(
        binary,
        api_sock,
        state,
        {
            "BLOODAINER_BUILDKIT_GUEST_SOCK": guest_sock,
            "BLOODAINER_BUILDKIT_IDLE_TIMEOUT_MS": "5000",
        },
    )
    try:
        wait_for_sock(api_sock, proc)

        # Open /grpc and /session simultaneously.
        s_grpc, h_grpc, r_grpc = upgrade_request(api_sock, "/grpc")
        s_sess, h_sess, r_sess = upgrade_request(
            api_sock,
            "/session",
            "X-Docker-Expose-Session-Uuid: test-uuid-1234\r\n",
        )
        assert b"101 Switching Protocols" in h_grpc, h_grpc
        assert b"Upgrade: h2c" in h_grpc, h_grpc
        assert b"101 Switching Protocols" in h_sess, h_sess

        # Ordinary API requests must remain responsive while both upgrades are open.
        ping = http_get(api_sock, "/_ping")
        assert b"200 OK" in ping, ping

        # Stream > 128 KiB (exceeds 64 KiB ring buffer) on both channels simultaneously.
        payload_grpc = bytes((i * 37 + 11) & 0xFF for i in range(196608))
        payload_sess = bytes((i * 53 + 7) & 0xFF for i in range(163840))
        results: dict[str, tuple[bytes, bytes]] = {}
        errors: list[str] = []

        def run_channel(name: str, sock: socket.socket, initial: bytes, payload: bytes) -> None:
            try:
                def sender() -> None:
                    sock.sendall(payload)
                    sock.shutdown(socket.SHUT_WR)

                st = threading.Thread(target=sender, daemon=True)
                st.start()
                received = bytearray(initial)
                while True:
                    chunk = sock.recv(16384)
                    if not chunk:
                        break
                    received.extend(chunk)
                st.join(timeout=5)
                results[name] = (payload, bytes(received))
            except Exception as exc:
                errors.append(f"{name}: {exc}")
            finally:
                sock.close()

        t1 = threading.Thread(target=run_channel, args=("grpc", s_grpc, r_grpc, payload_grpc))
        t2 = threading.Thread(target=run_channel, args=("session", s_sess, r_sess, payload_sess))
        t1.start()
        t2.start()
        t1.join(timeout=10)
        t2.join(timeout=10)
        assert not errors, errors

        for name in ("grpc", "session"):
            sent, got = results[name]
            expected_trailer = b"TRAILER:" + hashlib.sha256(sent).hexdigest().encode()
            assert got.startswith(sent), f"{name}: echoed bytes mismatch (len {len(got)} vs {len(sent)})"
            assert got[len(sent):] == expected_trailer, f"{name}: half-close trailer mismatch: {got[len(sent):]!r}"

        assert peer.max_active >= 2, f"expected concurrent relay channels, max_active={peer.max_active}"
        assert not peer.errors, peer.errors
        assert any(b"POST /grpc HTTP/1.1" in h for h in peer.heads)
        assert any(b"POST /session HTTP/1.1" in h and b"X-Docker-Expose-Session-Uuid: test-uuid-1234" in h for h in peer.heads)
    finally:
        stop_daemon(proc)
        peer.close()
    print("PASS: concurrent /grpc + /session opaque relay, >128KiB flow control, half-close, API responsiveness (fixture peer)")


def main() -> int:
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} /path/to/signed/bloodainer", file=sys.stderr)
        return 2
    binary = os.path.realpath(sys.argv[1])
    with tempfile.TemporaryDirectory(prefix="ba-relay-") as td:
        root = Path(td)
        test_unconfigured_fails_501(binary, root)
        test_invalid_backend_fails_503(binary, root)
        test_concurrent_opaque_relay_and_half_close(binary, root)
    print("ALL FIXTURE RELAY TESTS PASSED (no real guest BuildKit worker exercised)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
