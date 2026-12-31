#!/usr/bin/env python3
"""Bloodainer Desktop UI control surface & accessibility contract tests."""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DESKTOP_DIR = REPO_ROOT / "desktop"
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from desktop.app import create_server, redact_secrets  # noqa: E402


class _MockEngineSocket:
    """Minimal disposable UDS HTTP/1.1 mock matching the Bloodainer Engine API."""

    def __init__(self, sock_path: Path) -> None:
        self.sock_path = sock_path
        self.requests: list[str] = []
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(str(sock_path))
        self._sock.listen(8)
        self._sock.settimeout(0.1)
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self) -> None:
        self._thread.start()

    def _route(self, method: str, target: str) -> tuple[str, str, bytes]:
        if target == "/_ping":
            return "200 OK", "text/plain", b"OK"
        if target == "/version":
            body = {"Version": "1.0.0", "ApiVersion": "1.45", "Arch": "arm64"}
            return "200 OK", "application/json", json.dumps(body).encode("utf-8")
        if target == "/info":
            body = {
                "MemTotal": 4294967296,
                "EffectiveMem": 3221225472,
                "PsiSomeAvg10": "0.12",
                "api_key": "should-never-leak",
            }
            return "200 OK", "application/json", json.dumps(body).encode("utf-8")
        if target.startswith("/containers/json"):
            body = [
                {
                    "Id": "abc123def4567890",
                    "Names": ["/demo-app"],
                    "Image": "alpine:latest",
                    "State": "running",
                }
            ]
            return "200 OK", "application/json", json.dumps(body).encode("utf-8")
        if target == "/images/json":
            body = [
                {"Id": "sha256:deadbeef00112233", "RepoTags": ["alpine:latest"], "Size": 8192}
            ]
            return "200 OK", "application/json", json.dumps(body).encode("utf-8")
        if target == "/volumes":
            body = {"Volumes": [{"Name": "data-vol", "Driver": "local", "Mountpoint": "/var/lib/data"}]}
            return "200 OK", "application/json", json.dumps(body).encode("utf-8")
        if target == "/networks":
            body = [{"Id": "net0011223344", "Name": "bridge", "Driver": "bridge", "Scope": "local"}]
            return "200 OK", "application/json", json.dumps(body).encode("utf-8")
        if method == "POST" and target.endswith("/stop"):
            return "204 No Content", "application/json", b""
        if method == "DELETE" and target.startswith("/containers/"):
            return "204 No Content", "application/json", b""
        return "404 Not Found", "application/json", b'{"message":"not found"}'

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
                if not data:
                    continue
                first_line = data.split(b"\r\n", 1)[0].decode("utf-8", "replace")
                self.requests.append(first_line)
                parts = first_line.split(" ")
                method = parts[0] if len(parts) > 0 else "GET"
                target = parts[1] if len(parts) > 1 else "/"
                status, ctype, body = self._route(method, target)
                resp = (
                    f"HTTP/1.1 {status}\r\n"
                    f"Content-Type: {ctype}\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("utf-8") + body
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

    def __enter__(self) -> "_MockEngineSocket":
        self.start()
        return self

    def __exit__(self, *_: object) -> None:
        self.close()


def _http_req(
    host: str,
    port: int,
    method: str,
    path: str,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
) -> tuple[int, dict[str, object]]:
    conn = http.client.HTTPConnection(host, port, timeout=5.0)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        raw = resp.read()
        return resp.status, (json.loads(raw.decode("utf-8")) if raw else {})
    finally:
        conn.close()


class Contract(unittest.TestCase):
    def test_accessible_reconcile(self) -> None:
        # 1. Accessibility & offline-safety invariants on static assets.
        html = (DESKTOP_DIR / "index.html").read_text(encoding="utf-8")
        css = (DESKTOP_DIR / "style.css").read_text(encoding="utf-8")
        js = (DESKTOP_DIR / "app.js").read_text(encoding="utf-8")

        for token in (
            "<header",
            "<nav",
            "<main",
            'class="skip-link"',
            'role="tablist"',
            'role="tab"',
            'aria-selected="true"',
            'aria-live="polite"',
        ):
            self.assertIn(token, html, f"index.html missing accessibility token {token!r}")

        self.assertIn("prefers-reduced-motion: reduce", css)
        self.assertIn(":focus-visible", css)
        self.assertIn("ArrowRight", js)
        self.assertIn("ArrowLeft", js)

        # Zero external CDN URLs.
        ext_url_re = re.compile(r"https?://", re.IGNORECASE)
        for name, content in (("index.html", html), ("style.css", css), ("app.js", js)):
            self.assertIsNone(ext_url_re.search(content), f"{name} must not contain external URLs")

        # 2. Secret redaction helper.
        redacted = redact_secrets({"api_key": "abc", "Env": ["SECRET_TOKEN=xyz", "PATH=/bin"]})
        self.assertEqual(redacted["api_key"], "[REDACTED]")
        self.assertEqual(redacted["Env"][0], "SECRET_TOKEN=[REDACTED]")
        self.assertEqual(redacted["Env"][1], "PATH=/bin")

        # 3. Live reconciliation, CSRF enforcement, traversal refusal, and unreachable socket.
        os.environ["BLOODAINER_DESKTOP_QUIET"] = "1"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            sock_path = root / "engine.sock"
            missing_sock = root / "missing.sock"

            with _MockEngineSocket(sock_path):
                httpd, state = create_server(str(sock_path), socket_source="--socket", port=0)
                host, port = httpd.server_address
                self.assertEqual(host, "127.0.0.1")
                t = threading.Thread(target=httpd.serve_forever, daemon=True)
                t.start()
                try:
                    # Meta & CSRF token
                    st, meta = _http_req(host, port, "GET", "/api/meta")
                    self.assertEqual(st, 200)
                    self.assertEqual(meta["bind"], "127.0.0.1")
                    self.assertEqual(meta["socket_source"], "--socket")
                    csrf = str(meta["csrf_token"])
                    self.assertTrue(len(csrf) >= 16)

                    # Reconcile core engine endpoints
                    st, ping = _http_req(host, port, "GET", "/api/ping")
                    self.assertEqual(st, 200)
                    self.assertEqual(ping["text"], "OK")

                    st, ver = _http_req(host, port, "GET", "/api/version")
                    self.assertEqual(st, 200)
                    self.assertEqual(ver["Version"], "1.0.0")

                    st, containers = _http_req(host, port, "GET", "/api/containers")
                    self.assertEqual(st, 200)
                    self.assertEqual(containers[0]["Id"], "abc123def4567890")

                    st, images = _http_req(host, port, "GET", "/api/images")
                    self.assertEqual(st, 200)
                    self.assertEqual(images[0]["RepoTags"], ["alpine:latest"])

                    st, vols = _http_req(host, port, "GET", "/api/volumes")
                    self.assertEqual(st, 200)
                    self.assertEqual(vols["Volumes"][0]["Name"], "data-vol")

                    st, nets = _http_req(host, port, "GET", "/api/networks")
                    self.assertEqual(st, 200)
                    self.assertEqual(nets[0]["Name"], "bridge")

                    # Secret field redacted in /api/resources
                    st, res = _http_req(host, port, "GET", "/api/resources")
                    self.assertEqual(st, 200)
                    self.assertEqual(res["api_key"], "[REDACTED]")

                    # Mutating action without CSRF token rejected (403)
                    st, err = _http_req(host, port, "POST", "/api/containers/abc123def4567890/stop")
                    self.assertEqual(st, 403)
                    self.assertEqual(err["error"], "forbidden")

                    # Mutating action with valid CSRF token succeeds (204)
                    st, _ = _http_req(
                        host,
                        port,
                        "POST",
                        "/api/containers/abc123def4567890/stop",
                        headers={"X-Bloodainer-CSRF": csrf},
                    )
                    self.assertEqual(st, 204)

                    # Traversal path rejected (400)
                    st, _ = _http_req(host, port, "GET", "/api/containers/..%2fetc/json")
                    self.assertEqual(st, 400)

                    # Switch to unreachable socket -> explicit 503 stale error
                    body = json.dumps({"socket": str(missing_sock)}).encode("utf-8")
                    st, _ = _http_req(
                        host,
                        port,
                        "POST",
                        "/api/settings/socket",
                        headers={"X-Bloodainer-CSRF": csrf, "Content-Type": "application/json"},
                        body=body,
                    )
                    self.assertEqual(st, 200)

                    st, stale = _http_req(host, port, "GET", "/api/ping")
                    self.assertEqual(st, 503)
                    self.assertEqual(stale["error"], "unreachable")
                    self.assertTrue(stale["stale"])
                    self.assertEqual(stale["socket_source"], "settings-ui")
                    self.assertEqual(state.socket_path, str(missing_sock))
                finally:
                    httpd.shutdown()
                    httpd.server_close()
                    t.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
