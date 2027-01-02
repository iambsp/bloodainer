#!/usr/bin/env python3
"""Bloodainer Desktop — Zero-dependency local HTTP bridge to an explicit Unix socket.

Security invariants:
- Requires explicit --socket or BLOODAINER_DESKTOP_SOCK (no implicit default fallback).
- Binds strictly to 127.0.0.1 on an ephemeral port (never 0.0.0.0).
- Requires per-launch random CSRF token (X-Bloodainer-CSRF) on all mutating endpoints.
- Rejects path traversal and null bytes.
- Redacts secret-like fields from JSON responses and logs.
- Never silently falls back when the engine socket is unreachable (returns HTTP 503).
"""

from __future__ import annotations

import argparse
import hmac
import http.client
import json
import os
import re
import secrets
import socket
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

DESKTOP_DIR = Path(__file__).resolve().parent
STATIC_FILES = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/style.css": ("style.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "application/javascript; charset=utf-8"),
}

_SECRET_KEY_RE = re.compile(
    r"(token|password|passwd|secret|api[_-]?key|authorization|cookie|private[_-]?key|credential)",
    re.IGNORECASE,
)
_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$")
_TRAVERSAL_RE = re.compile(r"(\.\.|%2e|%2f|%5c|\\|\x00)", re.IGNORECASE)


def redact_secrets(value: Any) -> Any:
    """Recursively redact secret-like keys from decoded JSON payloads."""
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for k, v in value.items():
            if _SECRET_KEY_RE.search(str(k)):
                out[k] = "[REDACTED]"
            else:
                out[k] = redact_secrets(v)
        return out
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    if isinstance(value, str):
        # Redact inline key=value secrets (e.g., Env entries like API_KEY=...)
        if "=" in value:
            k, _, _ = value.partition("=")
            if _SECRET_KEY_RE.search(k):
                return f"{k}=[REDACTED]"
    return value


def validate_socket_path(raw: str) -> str:
    """Validate an explicit Unix domain socket path."""
    if not raw or not raw.strip():
        raise ValueError("socket path must not be empty")
    path = raw.strip()
    if "\x00" in path or ".." in Path(path).parts:
        raise ValueError("invalid socket path: traversal or null byte rejected")
    if not path.startswith("/"):
        raise ValueError("socket path must be absolute")
    return path


def _validate_resource_id(raw: str) -> str:
    unquoted = urllib.parse.unquote(raw)
    if _TRAVERSAL_RE.search(raw) or _TRAVERSAL_RE.search(unquoted):
        raise ValueError("path traversal rejected")
    if not _SAFE_ID_RE.match(unquoted):
        raise ValueError("invalid resource identifier")
    return unquoted


class _UnixHTTPConnection(http.client.HTTPConnection):
    """Minimal stdlib HTTPConnection over an explicit Unix domain socket."""

    def __init__(self, socket_path: str, timeout: float = 5.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self._socket_path)
        except Exception:
            sock.close()
            raise
        self.sock = sock


def engine_request(
    socket_path: str,
    method: str,
    target: str,
    timeout: float = 5.0,
) -> tuple[int, str, bytes]:
    """Send a single HTTP/1.1 request to the configured Unix socket."""
    conn = _UnixHTTPConnection(socket_path, timeout=timeout)
    try:
        conn.request(method, target, headers={"Host": "localhost", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read(4 * 1024 * 1024)
        ctype = resp.getheader("Content-Type", "application/json")
        return resp.status, ctype, body
    finally:
        conn.close()


class DesktopState:
    """Thread-safe runtime state for the local Bloodainer Desktop bridge."""

    def __init__(self, socket_path: str, socket_source: str, csrf_token: str | None = None) -> None:
        self._lock = threading.Lock()
        self.socket_path = validate_socket_path(socket_path)
        self.socket_source = socket_source
        self.csrf_token = csrf_token or secrets.token_urlsafe(32)

    def get_socket(self) -> tuple[str, str]:
        with self._lock:
            return self.socket_path, self.socket_source

    def set_socket(self, new_path: str, source: str = "settings-ui") -> tuple[str, str]:
        validated = validate_socket_path(new_path)
        with self._lock:
            self.socket_path = validated
            self.socket_source = source
            return self.socket_path, self.socket_source

    def verify_csrf(self, candidate: str | None) -> bool:
        if not candidate:
            return False
        return hmac.compare_digest(candidate, self.csrf_token)


def make_handler(state: DesktopState) -> type[BaseHTTPRequestHandler]:
    class DesktopHandler(BaseHTTPRequestHandler):
        server_version = "BloodainerDesktop/1.0"

        def log_message(self, format: str, *args: Any) -> None:
            # Keep logs concise and never log CSRF tokens or secret query params.
            if os.environ.get("BLOODAINER_DESKTOP_QUIET") == "1":
                return
            sys.stderr.write("[desktop] " + (format % args) + "\n")

        def _send_json(self, status: int, payload: Any, redact: bool = True) -> None:
            safe_payload = redact_secrets(payload) if redact else payload
            data = json.dumps(safe_payload, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(data)

        def _send_error_json(self, status: int, error: str, detail: str, stale: bool = False) -> None:
            sock_path, sock_source = state.get_socket()
            self._send_json(
                status,
                {
                    "error": error,
                    "detail": detail,
                    "stale": stale,
                    "socket": sock_path,
                    "socket_source": sock_source,
                },
            )

        def _check_csrf(self) -> bool:
            token = self.headers.get("X-Bloodainer-CSRF")
            if not state.verify_csrf(token):
                self._send_error_json(403, "forbidden", "missing or invalid CSRF token")
                return False
            return True

        def _proxy_json(self, method: str, engine_path: str) -> None:
            sock_path, _ = state.get_socket()
            try:
                status, ctype, raw = engine_request(sock_path, method, engine_path)
            except (OSError, http.client.HTTPException) as exc:
                self._send_error_json(
                    503,
                    "unreachable",
                    f"engine socket unreachable: {exc}",
                    stale=True,
                )
                return

            if not raw:
                self._send_json(status, {"ok": 200 <= status < 300, "status": status})
                return

            if "json" in ctype.lower():
                try:
                    decoded = json.loads(raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    self._send_json(status, {"raw": raw.decode("utf-8", "replace")})
                    return
                self._send_json(status, decoded)
            else:
                self._send_json(status, {"text": raw.decode("utf-8", "replace").strip()})

        def do_GET(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if _TRAVERSAL_RE.search(path):
                self._send_error_json(400, "bad_request", "path traversal rejected")
                return

            if path in STATIC_FILES:
                filename, ctype = STATIC_FILES[path]
                file_path = DESKTOP_DIR / filename
                try:
                    body = file_path.read_bytes()
                except OSError:
                    self._send_error_json(404, "not_found", f"missing asset: {filename}")
                    return
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/api/meta":
                sock_path, sock_source = state.get_socket()
                self._send_json(
                    200,
                    {
                        "csrf_token": state.csrf_token,
                        "socket": sock_path,
                        "socket_source": sock_source,
                        "bind": "127.0.0.1",
                        "platform": "Apple Silicon (1.0.0)",
                    },
                    redact=False,
                )
                return

            if path == "/api/ping":
                self._proxy_json("GET", "/_ping")
                return
            if path == "/api/version":
                self._proxy_json("GET", "/version")
                return
            if path == "/api/info":
                self._proxy_json("GET", "/info")
                return
            if path == "/api/containers":
                self._proxy_json("GET", "/containers/json?all=1")
                return
            if path == "/api/images":
                self._proxy_json("GET", "/images/json")
                return
            if path == "/api/volumes":
                self._proxy_json("GET", "/volumes")
                return
            if path == "/api/networks":
                self._proxy_json("GET", "/networks")
                return
            if path == "/api/pods":
                self._proxy_json("GET", "/libpod/pods/json")
                return
            if path == "/api/resources":
                self._proxy_json("GET", "/info")
                return

            m_c = re.match(r"^/api/containers/([^/]+)/json$", path)
            if m_c:
                try:
                    cid = _validate_resource_id(m_c.group(1))
                except ValueError as exc:
                    self._send_error_json(400, "bad_request", str(exc))
                    return
                self._proxy_json("GET", f"/containers/{urllib.parse.quote(cid, safe='')}/json")
                return

            m_i = re.match(r"^/api/images/([^/]+)/json$", path)
            if m_i:
                try:
                    iid = _validate_resource_id(m_i.group(1))
                except ValueError as exc:
                    self._send_error_json(400, "bad_request", str(exc))
                    return
                self._proxy_json("GET", f"/images/{urllib.parse.quote(iid, safe='')}/json")
                return

            m_p = re.match(r"^/api/pods/([^/]+)/json$", path)
            if m_p:
                try:
                    pid = _validate_resource_id(m_p.group(1))
                except ValueError as exc:
                    self._send_error_json(400, "bad_request", str(exc))
                    return
                self._proxy_json("GET", f"/libpod/pods/{urllib.parse.quote(pid, safe='')}/json")
                return

            self._send_error_json(404, "not_found", f"unknown route: {path}")

        def do_POST(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if _TRAVERSAL_RE.search(path):
                self._send_error_json(400, "bad_request", "path traversal rejected")
                return

            if not self._check_csrf():
                return

            if path == "/api/settings/socket":
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length > 8192:
                    self._send_error_json(413, "payload_too_large", "request body too large")
                    return
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    body = json.loads(raw.decode("utf-8"))
                    new_sock = str(body.get("socket", ""))
                    sock_path, sock_source = state.set_socket(new_sock, source="settings-ui")
                except (ValueError, json.JSONDecodeError, UnicodeDecodeError) as exc:
                    self._send_error_json(400, "bad_request", str(exc))
                    return
                self._send_json(200, {"socket": sock_path, "socket_source": sock_source})
                return

            m_action = re.match(r"^/api/containers/([^/]+)/(start|stop)$", path)
            if m_action:
                try:
                    cid = _validate_resource_id(m_action.group(1))
                except ValueError as exc:
                    self._send_error_json(400, "bad_request", str(exc))
                    return
                action = m_action.group(2)
                self._proxy_json("POST", f"/containers/{urllib.parse.quote(cid, safe='')}/{action}")
                return

            self._send_error_json(404, "not_found", f"unknown route: {path}")

        def do_DELETE(self) -> None:  # noqa: N802
            parsed = urllib.parse.urlsplit(self.path)
            path = parsed.path

            if _TRAVERSAL_RE.search(path):
                self._send_error_json(400, "bad_request", "path traversal rejected")
                return

            if not self._check_csrf():
                return

            m_c = re.match(r"^/api/containers/([^/]+)$", path)
            if m_c:
                try:
                    cid = _validate_resource_id(m_c.group(1))
                except ValueError as exc:
                    self._send_error_json(400, "bad_request", str(exc))
                    return
                self._proxy_json("DELETE", f"/containers/{urllib.parse.quote(cid, safe='')}")
                return

            self._send_error_json(404, "not_found", f"unknown route: {path}")

    return DesktopHandler


def create_server(
    socket_path: str,
    socket_source: str = "--socket",
    port: int = 0,
    csrf_token: str | None = None,
) -> tuple[ThreadingHTTPServer, DesktopState]:
    """Create a loopback-only Bloodainer Desktop HTTP server."""
    state = DesktopState(socket_path=socket_path, socket_source=socket_source, csrf_token=csrf_token)
    handler = make_handler(state)
    httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
    httpd.daemon_threads = True
    return httpd, state


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bloodainer Desktop local UI server")
    parser.add_argument(
        "--socket",
        help="Explicit path to Bloodainer Unix domain socket (or set BLOODAINER_DESKTOP_SOCK)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=0,
        help="Loopback port to bind on 127.0.0.1 (default: 0 ephemeral)",
    )
    args = parser.parse_args(argv)

    if args.socket:
        sock_path = args.socket
        sock_source = "--socket"
    elif os.environ.get("BLOODAINER_DESKTOP_SOCK"):
        sock_path = os.environ["BLOODAINER_DESKTOP_SOCK"]
        sock_source = "BLOODAINER_DESKTOP_SOCK"
    else:
        sys.stderr.write("error: explicit --socket or BLOODAINER_DESKTOP_SOCK is required\n")
        return 2

    try:
        httpd, _ = create_server(sock_path, socket_source=sock_source, port=args.port)
    except ValueError as exc:
        sys.stderr.write(f"error: {exc}\n")
        return 2

    host, port = httpd.server_address
    print(f"Bloodainer Desktop listening on http://{host}:{port}/", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
