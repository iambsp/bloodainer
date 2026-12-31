#!/usr/bin/env python3
"""Standalone CLI client endpoint precedence and refusal contract tests."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path


class _MockUnixHttpServer:
    """Minimal disposable UDS HTTP/1.1 mock server for client contract tests."""

    def __init__(self, sock_path: Path, body: bytes, status: str = "200 OK") -> None:
        self.sock_path = sock_path
        self.body = body
        self.status = status
        self.requests: list[str] = []
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(sock_path))
        self._sock.listen(8)
        self._sock.settimeout(0.2)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(1.0)
                try:
                    data = conn.recv(4096)
                except OSError:
                    continue
                if data:
                    first_line = data.split(b"\r\n", 1)[0].decode("utf-8", "replace")
                    self.requests.append(first_line)
                resp = (
                    f"HTTP/1.1 {self.status}\r\n"
                    "Content-Type: application/json\r\n"
                    f"Content-Length: {len(self.body)}\r\n"
                    "Connection: close\r\n"
                    "\r\n"
                ).encode("utf-8") + self.body
                try:
                    conn.sendall(resp)
                except OSError:
                    pass

    def close(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2.0)
        self._sock.close()
        try:
            self.sock_path.unlink()
        except FileNotFoundError:
            pass

    def __enter__(self) -> "_MockUnixHttpServer":
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _clean_env(home: Path, **extra: str) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
    }
    env.update(extra)
    return env


class Contract(unittest.TestCase):
    def test_clean_client(self) -> None:
        ba_bin = os.environ.get("BA_BLOODAINER_BIN")
        if not ba_bin or not Path(ba_bin).is_file() or not os.access(ba_bin, os.X_OK):
            self.skipTest("BA_BLOODAINER_BIN is not set to an executable bloodainer binary")

        payload = json.dumps([{"Id": "deadbeef1234"}], separators=(",", ":")).encode("utf-8")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            fake_home = root / "home"
            default_dir = fake_home / ".bloodainer"
            default_dir.mkdir(parents=True, mode=0o700)

            default_sock = default_dir / "docker.sock"
            bh_sock = root / "bloodainer.sock"
            ch_sock = root / "podman.sock"
            dh_sock = root / "docker.sock"
            missing_sock = root / "missing.sock"

            with (
                _MockUnixHttpServer(default_sock, payload) as srv_default,
                _MockUnixHttpServer(bh_sock, payload) as srv_bh,
                _MockUnixHttpServer(ch_sock, payload) as srv_ch,
                _MockUnixHttpServer(dh_sock, payload) as srv_dh,
            ):
                # 1. Precedence: BLOODAINER_HOST > CONTAINER_HOST > DOCKER_HOST > default
                r = subprocess.run(
                    [ba_bin, "ps", "-q"],
                    env=_clean_env(
                        fake_home,
                        BLOODAINER_HOST=f"unix://{bh_sock}",
                        CONTAINER_HOST=f"unix://{ch_sock}",
                        DOCKER_HOST=f"unix://{dh_sock}",
                    ),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("deadbeef1234", r.stdout)
                self.assertEqual(len(srv_bh.requests), 1)
                self.assertEqual(len(srv_ch.requests), 0)
                self.assertEqual(len(srv_dh.requests), 0)
                self.assertEqual(len(srv_default.requests), 0)

                # 2. CONTAINER_HOST > DOCKER_HOST > default
                r = subprocess.run(
                    [ba_bin, "images", "-q"],
                    env=_clean_env(
                        fake_home,
                        CONTAINER_HOST=f"unix://{ch_sock}",
                        DOCKER_HOST=f"unix://{dh_sock}",
                    ),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("deadbeef1234", r.stdout)
                self.assertEqual(len(srv_ch.requests), 1)
                self.assertEqual(len(srv_dh.requests), 0)
                self.assertEqual(len(srv_default.requests), 0)

                # 3. DOCKER_HOST > default
                r = subprocess.run(
                    [ba_bin, "ps", "-q"],
                    env=_clean_env(fake_home, DOCKER_HOST=f"unix://{dh_sock}"),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertIn("deadbeef1234", r.stdout)
                self.assertEqual(len(srv_dh.requests), 1)
                self.assertEqual(len(srv_default.requests), 0)

                # 4. Unreachable selected endpoint must refuse cleanly with ZERO fallback.
                r = subprocess.run(
                    [ba_bin, "ps", "-q"],
                    env=_clean_env(fake_home, BLOODAINER_HOST=f"unix://{missing_sock}"),
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                self.assertNotEqual(r.returncode, 0)
                self.assertIn("refusing fallback", r.stderr)
                self.assertEqual(len(srv_default.requests), 0)

                # 5. Invalid/unsupported endpoint schemes must refuse cleanly with ZERO fallback.
                for bad in (
                    "tcp://127.0.0.1:2375",
                    "ssh://user@host",
                    "unix://relative/path.sock",
                    "unix://",
                    "relative/path.sock",
                ):
                    r = subprocess.run(
                        [ba_bin, "ps", "-q"],
                        env=_clean_env(fake_home, DOCKER_HOST=bad),
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertNotEqual(r.returncode, 0, f"expected refusal for DOCKER_HOST={bad!r}")
                    self.assertEqual(len(srv_default.requests), 0, f"unexpected fallback for {bad!r}")


if __name__ == "__main__":
    unittest.main()
