#!/usr/bin/env python3
"""Bloodainer Desktop UI control surface & accessibility contract tests."""

from __future__ import annotations

import hashlib
import http.client
import io
import json
import os
import re
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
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
        if target == "/libpod/pods/json":
            body = [
                {
                    "Id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "Name": "demo-pod",
                    "Status": "Created",
                    "Created": 1700000000,
                    "Labels": {"env": "test"},
                    "Containers": [],
                }
            ]
            return "200 OK", "application/json", json.dumps(body).encode("utf-8")
        if target.startswith("/libpod/pods/") and target.endswith("/json"):
            body = {
                "Id": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                "Name": "demo-pod",
                "State": "Created",
                "ExecutionMode": "host-metadata",
                "SharedNamespaces": [],
                "Notes": "guest namespace sharing not yet wired",
            }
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
            'role="tabpanel"',
            'aria-selected="true"',
            'aria-controls="panel-pods"',
            'aria-labelledby="tab-pods"',
            'aria-live="polite"',
            'role="alert"',
            'aria-describedby="confirm-text"',
            'aria-describedby="socket-hint"',
            "host-metadata",
            "SharedNamespaces: []",
        ):
            self.assertIn(token, html, f"index.html missing accessibility token {token!r}")

        # Verify strict 1:1 aria-controls / aria-labelledby linkage across all tabs and tabpanels.
        tab_pairs = re.findall(
            r'<button[^>]*role="tab"[^>]*id="([^"]+)"[^>]*aria-controls="([^"]+)"',
            html,
        )
        panel_pairs = re.findall(
            r'<section[^>]*id="([^"]+)"[^>]*role="tabpanel"[^>]*aria-labelledby="([^"]+)"',
            html,
        )
        self.assertGreaterEqual(len(tab_pairs), 8)
        self.assertEqual(len(tab_pairs), len(panel_pairs))
        panel_map = dict(panel_pairs)
        for tab_id, panel_id in tab_pairs:
            self.assertIn(panel_id, panel_map, f"tab {tab_id} points to missing tabpanel {panel_id}")
            self.assertEqual(
                panel_map[panel_id],
                tab_id,
                f"tabpanel {panel_id} aria-labelledby must reference {tab_id}",
            )

        self.assertIn("prefers-reduced-motion: reduce", css)
        self.assertIn(":focus-visible", css)
        self.assertIn("ArrowRight", js)
        self.assertIn("ArrowLeft", js)
        self.assertIn('"Escape"', js)
        self.assertIn('"cancel"', js)
        self.assertIn("lastTriggerEl", js)
        self.assertIn('th.scope = "col"', js)
        self.assertIn("/api/pods", js)

        # Verify WCAG 2.1 AA contrast ratios (>= 4.5:1) for light and dark palettes.
        def _contrast(fg_hex: str, bg_hex: str) -> float:
            def _lum(hx: str) -> float:
                h = hx.lstrip("#")
                r, g, b = (int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))
                ch = lambda c: c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4
                return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b)

            l1, l2 = _lum(fg_hex), _lum(bg_hex)
            return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)

        def _parse_vars(block: str) -> dict[str, str]:
            return dict(re.findall(r"(--[a-z-]+):\s*(#[0-9a-fA-F]{6})\s*;", block))

        light_block, _, dark_rest = css.partition("@media (prefers-color-scheme: dark)")
        dark_block = dark_rest.split("}", 1)[0]
        light_vars = _parse_vars(light_block)
        dark_vars = dict(light_vars)
        dark_vars.update(_parse_vars(dark_block))
        for theme_name, tv in (("light", light_vars), ("dark", dark_vars)):
            for fg_key, bg_key in (
                ("--text", "--bg"),
                ("--text", "--surface"),
                ("--muted", "--bg"),
                ("--muted", "--surface"),
                ("--accent", "--surface"),
                ("--accent-text", "--accent"),
                ("--accent-text", "--accent-hover"),
                ("--ok-text", "--ok-bg"),
                ("--err-text", "--err-bg"),
                ("--focus", "--surface"),
            ):
                ratio = _contrast(tv[fg_key], tv[bg_key])
                self.assertGreaterEqual(
                    ratio,
                    4.5,
                    f"{theme_name} theme {fg_key} ({tv[fg_key]}) on {bg_key} ({tv[bg_key]}) contrast {ratio:.2f}:1 < 4.5:1",
                )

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

                    st, pods = _http_req(host, port, "GET", "/api/pods")
                    self.assertEqual(st, 200)
                    self.assertEqual(pods[0]["Name"], "demo-pod")

                    st, pod_insp = _http_req(host, port, "GET", "/api/pods/demo-pod/json")
                    self.assertEqual(st, 200)
                    self.assertEqual(pod_insp["ExecutionMode"], "host-metadata")
                    self.assertEqual(pod_insp["SharedNamespaces"], [])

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
                    st, _ = _http_req(host, port, "GET", "/api/pods/..%2fetc/json")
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

    def test_live_daemon_reconcile(self) -> None:
        ba_bin = os.environ.get("BLOODAINER_BIN")
        if not ba_bin:
            self.skipTest("BLOODAINER_BIN not set")
        self.assertTrue(Path(ba_bin).is_file() and os.access(ba_bin, os.X_OK), f"BLOODAINER_BIN not executable: {ba_bin}")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            os.chmod(root, 0o700)
            sock_path = root / "engine.sock"
            state_path = root / "state.tsv"

            daemon_env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "HOME": str(root),
            }
            daemon = subprocess.Popen(
                [ba_bin, "docker-api", str(sock_path), str(state_path)],
                env=daemon_env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            desktop_proc: subprocess.Popen[str] | None = None
            try:
                # Wait for real daemon UDS socket to become ready.
                deadline = time.monotonic() + 10.0
                ready = False
                while time.monotonic() < deadline:
                    if sock_path.exists():
                        try:
                            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                            try:
                                s.settimeout(0.5)
                                s.connect(str(sock_path))
                                s.sendall(b"GET /_ping HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                                data = s.recv(1024)
                                if b"200 OK" in data:
                                    ready = True
                                    break
                            finally:
                                s.close()
                        except OSError:
                            pass
                    if daemon.poll() is not None:
                        self.fail(f"bloodainer daemon exited early with code {daemon.returncode}")
                    time.sleep(0.05)
                self.assertTrue(ready, "bloodainer daemon did not become ready on UDS socket")

                # Load a synthetic Docker-format image into the live daemon via /images/load.
                layer_buf = io.BytesIO()
                with tarfile.open(fileobj=layer_buf, mode="w") as tf:
                    payload = b"hello bloodainer desktop\n"
                    info = tarfile.TarInfo(name="hello.txt")
                    info.size = len(payload)
                    info.mode = 0o644
                    tf.addfile(info, io.BytesIO(payload))
                layer_bytes = layer_buf.getvalue()
                layer_digest = "sha256:" + hashlib.sha256(layer_bytes).hexdigest()
                cfg_bytes = json.dumps(
                    {"architecture": "arm64", "os": "linux", "rootfs": {"type": "layers", "diff_ids": [layer_digest]}},
                    separators=(",", ":"),
                ).encode("utf-8")
                cfg_name = hashlib.sha256(cfg_bytes).hexdigest() + ".json"
                mf_bytes = json.dumps(
                    [{"Config": cfg_name, "RepoTags": ["desktop-live:v1"], "Layers": ["layer.tar"]}],
                    separators=(",", ":"),
                ).encode("utf-8")
                img_buf = io.BytesIO()
                with tarfile.open(fileobj=img_buf, mode="w") as tf:
                    for name, data in (("layer.tar", layer_bytes), (cfg_name, cfg_bytes), ("manifest.json", mf_bytes)):
                        ti = tarfile.TarInfo(name=name)
                        ti.size = len(data)
                        ti.mode = 0o600
                        tf.addfile(ti, io.BytesIO(data))
                img_tar = img_buf.getvalue()
                img_file = root / "desktop-live.tar"
                img_file.write_bytes(img_tar)

                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    s.settimeout(5.0)
                    s.connect(str(sock_path))
                    req = (
                        f"POST /images/load?quiet=1 HTTP/1.1\r\n"
                        f"Host: localhost\r\n"
                        f"Content-Type: application/x-tar\r\n"
                        f"Content-Length: {len(img_tar)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("utf-8") + img_tar
                    s.sendall(req)
                    load_resp = b""
                    while True:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        load_resp += chunk
                finally:
                    s.close()
                # Verify /images/load returned HTTP 200 (or skip image assertion if unsupported)
                load_status = load_resp.split(b"\r\n", 1)[0].decode("utf-8", "replace")
                loaded_ok = " 200 " in load_status

                # Start desktop/app.py as a real subprocess on ephemeral 127.0.0.1 port.
                desktop_env = dict(daemon_env, BLOODAINER_DESKTOP_QUIET="1")
                desktop_proc = subprocess.Popen(
                    [sys.executable, str(DESKTOP_DIR / "app.py"), "--socket", str(sock_path), "--port", "0"],
                    env=desktop_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                )
                assert desktop_proc.stdout is not None
                listen_line = desktop_proc.stdout.readline().strip()
                m = re.search(r"http://(127\.0\.0\.1):(\d+)/", listen_line)
                self.assertIsNotNone(m, f"unexpected desktop listen output: {listen_line!r}")
                assert m is not None
                host, port = m.group(1), int(m.group(2))

                # Meta & CSRF token
                st, meta = _http_req(host, port, "GET", "/api/meta")
                self.assertEqual(st, 200)
                self.assertEqual(meta["bind"], "127.0.0.1")
                self.assertTrue(len(str(meta["csrf_token"])) >= 16)

                # Core live endpoints
                st, ping = _http_req(host, port, "GET", "/api/ping")
                self.assertEqual(st, 200)
                self.assertEqual(ping.get("text"), "OK")

                st, ver = _http_req(host, port, "GET", "/api/version")
                self.assertEqual(st, 200)
                self.assertIsInstance(ver, dict)

                st, containers = _http_req(host, port, "GET", "/api/containers")
                self.assertEqual(st, 200)
                self.assertIsInstance(containers, list)

                st, images = _http_req(host, port, "GET", "/api/images")
                self.assertEqual(st, 200)
                self.assertIsInstance(images, list)
                if loaded_ok:
                    all_tags = [
                        t
                        for img in images
                        if isinstance(img, dict)
                        for t in (img.get("RepoTags") or [])
                    ]
                    self.assertIn("desktop-live:v1", all_tags)

                st, vols = _http_req(host, port, "GET", "/api/volumes")
                self.assertEqual(st, 200)
                self.assertIsInstance(vols, (dict, list))

                st, nets = _http_req(host, port, "GET", "/api/networks")
                self.assertEqual(st, 200)
                self.assertIsInstance(nets, list)

                # Create a real Libpod pod on the live daemon to verify /api/pods proxy.
                pod_payload = json.dumps({"name": "desktop-demo-pod", "labels": {"env": "desktop"}}).encode("utf-8")
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    s.settimeout(5.0)
                    s.connect(str(sock_path))
                    req = (
                        "POST /v5.0.0/libpod/pods/create HTTP/1.1\r\n"
                        "Host: localhost\r\n"
                        "Content-Type: application/json\r\n"
                        f"Content-Length: {len(pod_payload)}\r\n"
                        "Connection: close\r\n\r\n"
                    ).encode("utf-8") + pod_payload
                    s.sendall(req)
                    pod_resp = b""
                    while True:
                        chunk = s.recv(4096)
                        if not chunk:
                            break
                        pod_resp += chunk
                finally:
                    s.close()
                pod_create_status = pod_resp.split(b"\r\n", 1)[0].decode("utf-8", "replace")
                self.assertIn(" 201 ", pod_create_status, f"unexpected pod create response: {pod_create_status}")

                st, pods = _http_req(host, port, "GET", "/api/pods")
                self.assertEqual(st, 200)
                self.assertIsInstance(pods, list)
                self.assertTrue(any(p.get("Name") == "desktop-demo-pod" for p in pods if isinstance(p, dict)))

                st, pod_insp = _http_req(host, port, "GET", "/api/pods/desktop-demo-pod/json")
                self.assertEqual(st, 200)
                self.assertEqual(pod_insp.get("Name"), "desktop-demo-pod")
                self.assertEqual(pod_insp.get("ExecutionMode"), "host-metadata")
                self.assertEqual(pod_insp.get("SharedNamespaces"), [])

                st, res = _http_req(host, port, "GET", "/api/resources")
                self.assertEqual(st, 200)
                self.assertIsInstance(res, dict)

                # CSRF 403 rejection
                st, err = _http_req(host, port, "POST", "/api/containers/nonexistent/stop")
                self.assertEqual(st, 403)
                self.assertEqual(err.get("error"), "forbidden")

                # Stop the real daemon -> verify explicit 503 unreachable error
                daemon.terminate()
                daemon.wait(timeout=5.0)
                st, stale = _http_req(host, port, "GET", "/api/ping")
                self.assertEqual(st, 503)
                self.assertEqual(stale.get("error"), "unreachable")
                self.assertTrue(stale.get("stale"))
            finally:
                if desktop_proc is not None:
                    if desktop_proc.poll() is None:
                        desktop_proc.terminate()
                        desktop_proc.wait(timeout=5.0)
                    if desktop_proc.stdout is not None:
                        desktop_proc.stdout.close()
                    if desktop_proc.stderr is not None:
                        desktop_proc.stderr.close()
                if daemon.poll() is None:
                    daemon.terminate()
                    daemon.wait(timeout=5.0)


if __name__ == "__main__":
    unittest.main()
