#!/usr/bin/env python3
"""Production contract test for Compose project listing and container filter conjunction."""
from contextlib import ExitStack
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path: str, timeout: float = 5.0):
        super().__init__("localhost", timeout=timeout)
        self.sock_path = sock_path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.sock_path)


def api_req(sock: Path, method: str, path: str, body=None):
    conn = UnixHTTPConnection(str(sock), timeout=5.0)
    try:
        headers = {}
        payload = None
        if body is not None:
            payload = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        text = raw.decode("utf-8", "replace")
        try:
            parsed = json.loads(text) if text.strip() else None
        except json.JSONDecodeError:
            parsed = text
        return resp.status, parsed
    finally:
        conn.close()


def qf(obj) -> str:
    return urllib.parse.quote(json.dumps(obj, separators=(",", ":")), safe="")


def resolve_engine() -> Path:
    env_bin = os.environ.get("BLOODAINER_BIN")
    if env_bin:
        p = Path(env_bin).resolve()
        if p.is_file():
            return p
        raise RuntimeError(f"BLOODAINER_BIN does not exist: {p}")
    repo_bin = Path(__file__).resolve().parent.parent.parent / "bloodainer"
    if repo_bin.is_file():
        return repo_bin
    raise RuntimeError("Set BLOODAINER_BIN to a built signed bloodainer binary")


def start_daemon(stack: ExitStack, engine: Path, sock: Path, state: Path, env: dict, log_path: Path):
    logf = stack.enter_context(log_path.open("a+b"))
    p = subprocess.Popen([str(engine), "docker-api", str(sock), str(state)], stdout=logf, stderr=logf, env=env)

    def cleanup():
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=3)

    stack.callback(cleanup)
    for _ in range(100):
        if sock.is_socket():
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(0.2)
                    s.connect(str(sock))
                break
            except OSError:
                pass
        time.sleep(0.03)
    if not sock.is_socket():
        raise RuntimeError(f"daemon socket {sock} did not appear")
    return p


class Contract(unittest.TestCase):
    def test_project_listing(self):
        engine = resolve_engine()
        with tempfile.TemporaryDirectory(prefix="ba-compose-prod-") as td, ExitStack() as stack:
            root = Path(td)
            os.chmod(root, 0o700)
            for d in ("home", "config", "docker"):
                (root / d).mkdir()
            compose_plugin = Path(os.environ.get(
                "DOCKER_COMPOSE_PLUGIN",
                "/Applications/OrbStack.app/Contents/MacOS/xbin/docker-compose",
            ))
            if not compose_plugin.exists():
                self.fail(f"compose plugin not found: {compose_plugin}")
            (root / "docker" / "cli-plugins").mkdir()
            (root / "docker" / "cli-plugins" / "docker-compose").symlink_to(compose_plugin)

            sock = root / "engine.sock"
            proxy_sock = root / "proxy.sock"
            state = root / "state"
            env = {
                "HOME": str(root / "home"),
                "XDG_CONFIG_HOME": str(root / "config"),
                "DOCKER_CONFIG": str(root / "docker"),
                "DOCKER_HOST": f"unix://{proxy_sock}",
                "PATH": os.environ["PATH"],
                "DOCKER_BUILDKIT": "0",
            }
            dlog = root / "daemon.log"
            start_daemon(stack, engine, sock, state, env, dlog)

            # Seed: running project, stopped project, unrelated container, mislabeled container.
            st, run_ctr = api_req(sock, "POST", "/v1.45/containers/create?name=prod-run-web-1", {
                "Image": "alpine:latest",
                "Labels": {
                    "com.docker.compose.project": "ba-prod-run",
                    "com.docker.compose.service": "web",
                    "com.docker.compose.oneoff": "False",
                    "com.docker.compose.config-hash": "hash-prod-run",
                },
            })
            self.assertEqual(st, 201, run_ctr)
            st, _ = api_req(sock, "POST", f"/v1.45/containers/{run_ctr['Id']}/start")
            self.assertEqual(st, 204)

            st, stop_ctr = api_req(sock, "POST", "/v1.45/containers/create?name=prod-stop-web-1", {
                "Image": "alpine:latest",
                "Labels": {
                    "com.docker.compose.project": "ba-prod-stop",
                    "com.docker.compose.service": "web",
                    "com.docker.compose.oneoff": "False",
                    "com.docker.compose.config-hash": "hash-prod-stop",
                },
            })
            self.assertEqual(st, 201, stop_ctr)

            st, unrelated_ctr = api_req(sock, "POST", "/v1.45/containers/create?name=prod-unrelated-1", {
                "Image": "alpine:latest",
                "Labels": {},
            })
            self.assertEqual(st, 201, unrelated_ctr)

            st, mislabeled_ctr = api_req(sock, "POST", "/v1.45/containers/create?name=prod-mislabeled-1", {
                "Image": "alpine:latest",
                "Labels": {
                    "com.docker.compose.project": "ba-prod-bad",
                },
            })
            self.assertEqual(st, 201, mislabeled_ctr)

            # Snapshot before listing to prove listing causes zero mutation.
            st, before_ctrs = api_req(sock, "GET", "/v1.45/containers/json?all=1")
            self.assertEqual(st, 200)

            # Verify direct GET /containers/json filter conjunction (status + label).
            st, only_running = api_req(sock, "GET", "/v1.45/containers/json?all=1&filters=" + qf({
                "status": ["running"],
            }))
            self.assertEqual(st, 200)
            self.assertEqual([c["Id"] for c in only_running], [run_ctr["Id"]])

            st, only_created = api_req(sock, "GET", "/v1.45/containers/json?filters=" + qf({
                "status": ["created"],
                "label": {"com.docker.compose.project": True, "com.docker.compose.config-hash": True},
            }))
            self.assertEqual(st, 200)
            self.assertEqual([c["Id"] for c in only_created], [stop_ctr["Id"]])

            # Start lightweight wire-capture proxy for stock docker compose ls.
            captured_requests = []
            stop_ev = threading.Event()
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(proxy_sock))
            srv.listen(16)
            srv.settimeout(0.2)
            stack.callback(lambda: (stop_ev.set(), srv.close()))

            def handle(cli):
                up = None
                try:
                    up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    up.connect(str(sock))
                    req_b = []

                    def fwd(src, dst, cap=None):
                        while True:
                            data = src.recv(65536)
                            if not data:
                                break
                            if cap is not None:
                                cap.append(data)
                            dst.sendall(data)

                    t1 = threading.Thread(target=fwd, args=(cli, up, req_b))
                    t2 = threading.Thread(target=fwd, args=(up, cli, None))
                    t1.start()
                    t2.start()
                    t1.join(timeout=2.0)
                    try:
                        up.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    t2.join(timeout=2.0)
                    if req_b:
                        first = b"".join(req_b).decode("utf-8", "replace").split("\r\n", 1)[0]
                        captured_requests.append(first)
                finally:
                    if up is not None:
                        try:
                            up.close()
                        except OSError:
                            pass
                    try:
                        cli.close()
                    except OSError:
                        pass

            def serve():
                while not stop_ev.is_set():
                    try:
                        cli, _ = srv.accept()
                    except socket.timeout:
                        continue
                    threading.Thread(target=handle, args=(cli,), daemon=True).start()

            threading.Thread(target=serve, daemon=True).start()

            # 1. docker compose ls --format json (running only)
            res_run = subprocess.run(
                ["docker", "-H", f"unix://{proxy_sock}", "compose", "ls", "--format", "json"],
                env=env, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(res_run.returncode, 0, res_run.stderr)
            active_projects = json.loads(res_run.stdout) if res_run.stdout.strip() else []
            self.assertEqual([p["Name"] for p in active_projects], ["ba-prod-run"], active_projects)
            self.assertTrue(active_projects[0]["Status"].startswith("running"), active_projects)

            # 2. docker compose ls --all --format json (running + stopped; excludes unrelated & mislabeled)
            res_all = subprocess.run(
                ["docker", "-H", f"unix://{proxy_sock}", "compose", "ls", "--all", "--format", "json"],
                env=env, capture_output=True, text=True, timeout=10,
            )
            self.assertEqual(res_all.returncode, 0, res_all.stderr)
            all_projects = json.loads(res_all.stdout) if res_all.stdout.strip() else []
            by_name = {p["Name"]: p for p in all_projects}
            self.assertEqual(set(by_name.keys()), {"ba-prod-run", "ba-prod-stop"}, all_projects)
            self.assertNotIn("ba-prod-bad", by_name)
            self.assertTrue(by_name["ba-prod-run"]["Status"].startswith("running"), by_name["ba-prod-run"])
            self.assertTrue(by_name["ba-prod-stop"]["Status"].startswith("created"), by_name["ba-prod-stop"])

            # Verify no mutation occurred during listing.
            st, after_ctrs = api_req(sock, "GET", "/v1.45/containers/json?all=1")
            self.assertEqual(st, 200)
            self.assertEqual(after_ctrs, before_ctrs)
            self.assertTrue(any("/containers/json" in req for req in captured_requests), captured_requests)


if __name__ == "__main__":
    unittest.main()
