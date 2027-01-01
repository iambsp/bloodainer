#!/usr/bin/env python3
"""Verify durable labels, key and key=value filtering, built-in protection, and two-project Compose down isolation."""
from contextlib import ExitStack
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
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
    headers = {}
    payload = None
    if body is not None:
        payload = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=payload, headers=headers)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    text = raw.decode("utf-8", "replace")
    try:
        parsed = json.loads(text) if text.strip() else None
    except json.JSONDecodeError:
        parsed = text
    return resp.status, parsed


def start_daemon(stack, engine: Path, sock: Path, state: Path, env: dict, log_path: Path):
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
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(0.2)
                s.connect(str(sock))
                s.close()
                break
            except OSError:
                pass
        time.sleep(0.03)
    assert sock.is_socket(), f"daemon socket {sock} did not appear"
    return p


def qf(obj) -> str:
    return urllib.parse.quote(json.dumps(obj, separators=(",", ":")), safe="")


def main():
    engine = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "bloodainer"
    with tempfile.TemporaryDirectory(prefix="ba-compose-lbl-", dir="/tmp") as td, ExitStack() as stack:
        root = Path(td)
        for d in ("home", "config", "docker", "proj"):
            (root / d).mkdir()
        compose_plugin = Path("/Applications/OrbStack.app/Contents/MacOS/xbin/docker-compose")
        if compose_plugin.exists():
            (root / "docker" / "cli-plugins").mkdir()
            (root / "docker" / "cli-plugins" / "docker-compose").symlink_to(compose_plugin)
        sock = root / "engine.sock"
        state = root / "state"
        env = {
            "HOME": str(root / "home"),
            "XDG_CONFIG_HOME": str(root / "config"),
            "DOCKER_CONFIG": str(root / "docker"),
            "DOCKER_HOST": f"unix://{sock}",
            "PATH": os.environ["PATH"],
            "DOCKER_BUILDKIT": "0",
        }
        dlog = root / "daemon.log"
        p = start_daemon(stack, engine, sock, state, env, dlog)

        # 1. Seed two labeled Compose projects with overlapping service names + an unrelated network/volume.
        ids = {}
        for proj, val in (("alpha", "val-a"), ("beta", "val-b")):
            st, net = api_req(sock, "POST", "/v1.45/networks/create", {
                "Name": f"{proj}_default",
                "Labels": {
                    "com.docker.compose.project": proj,
                    "com.docker.compose.network": "default",
                },
            })
            assert st == 201, (proj, st, net)
            ids[f"{proj}_net"] = net["Id"]

            st, vol = api_req(sock, "POST", "/v1.45/volumes/create", {
                "Name": f"{proj}_data",
                "Labels": {
                    "com.docker.compose.project": proj,
                    "com.docker.compose.volume": "data",
                },
            })
            assert st == 201, (proj, st, vol)
            ids[f"{proj}_vol"] = vol["Name"]

            st, ctr = api_req(sock, "POST", f"/v1.45/containers/create?name={proj}-web-1", {
                "Image": "alpine:latest",
                "Labels": {
                    "com.docker.compose.project": proj,
                    "com.docker.compose.service": "web",
                    "com.docker.compose.oneoff": "False",
                    "com.docker.compose.config-hash": f"hash-{val}",
                },
            })
            assert st == 201, (proj, st, ctr)
            ids[f"{proj}_ctr"] = ctr["Id"]

        st, unet = api_req(sock, "POST", "/v1.45/networks/create", {"Name": "unrelated-net"})
        assert st == 201, (st, unet)
        ids["unrelated_net"] = unet["Id"]

        # 2. Verify key and key=value filters return exact non-empty lists (map AND array formats).
        def assert_filters():
            # Containers: project=alpha + config-hash key existence (map format)
            st, res = api_req(sock, "GET", "/v1.45/containers/json?all=1&filters=" + qf({
                "label": {
                    "com.docker.compose.project=alpha": True,
                    "com.docker.compose.config-hash": True,
                }
            }))
            assert st == 200 and [c["Id"] for c in res] == [ids["alpha_ctr"]], (st, res)

            # Containers: array format for beta
            st, res = api_req(sock, "GET", "/v1.45/containers/json?all=1&filters=" + qf({
                "label": ["com.docker.compose.project=beta", "com.docker.compose.service=web"]
            }))
            assert st == 200 and [c["Id"] for c in res] == [ids["beta_ctr"]], (st, res)

            # Containers: overlapping service=web returns both
            st, res = api_req(sock, "GET", "/v1.45/containers/json?all=1&filters=" + qf({
                "label": ["com.docker.compose.service=web"]
            }))
            assert st == 200 and {c["Id"] for c in res} == {ids["alpha_ctr"], ids["beta_ctr"]}, (st, res)

            # Networks: project=alpha returns ONLY alpha_default (no beta, no unrelated, no builtins)
            st, res = api_req(sock, "GET", "/v1.45/networks?filters=" + qf({
                "label": {"com.docker.compose.project=alpha": True, "com.docker.compose.network=default": True}
            }))
            assert st == 200 and [n["Id"] for n in res] == [ids["alpha_net"]], (st, res)

            # Volumes: project=alpha returns ONLY alpha_data
            st, res = api_req(sock, "GET", "/v1.45/volumes?filters=" + qf({
                "label": {"com.docker.compose.project=alpha": True}
            }))
            assert st == 200 and [v["Name"] for v in res["Volumes"]] == [ids["alpha_vol"]], (st, res)

        assert_filters()
        print("PASS: key and key=value filters (map + array) match exact non-empty IDs")

        # 3. Built-in networks must reject DELETE by both name and ID.
        for target in ("bridge", "host", "none", "ba-net-bridge", "ba-net-host", "ba-net-none"):
            st, res = api_req(sock, "DELETE", f"/v1.45/networks/{target}")
            assert st == 409, f"expected 409 deleting built-in {target}, got {st}: {res}"
        print("PASS: built-in networks reject DELETE by both name and ID (409 Conflict)")

        # 4. Restart daemon and confirm durable labels survive restart.
        p.terminate()
        p.wait(timeout=3)
        p = start_daemon(stack, engine, sock, state, env, dlog)
        assert_filters()
        print("PASS: labels and exact filtering persist across daemon restart")

        # 5. Run real stock `docker compose -p alpha down -v` and verify isolation.
        compose_file = root / "proj" / "compose.yaml"
        compose_file.write_text(
            """services:
  web:
    image: alpine:latest
    volumes:
      - data:/data
volumes:
  data:
"""
        )
        r = subprocess.run(
            ["docker", "-H", f"unix://{sock}", "compose", "-p", "alpha", "-f", str(compose_file), "down", "-v"],
            env=env, capture_output=True, text=True, timeout=15,
        )
        assert r.returncode == 0, (r.returncode, r.stdout, r.stderr)

        # Alpha container, network, and volume must be gone; beta, unrelated-net, and built-ins intact.
        st, ctrs = api_req(sock, "GET", "/v1.45/containers/json?all=1")
        assert st == 200 and [c["Id"] for c in ctrs] == [ids["beta_ctr"]], ctrs
        st, nets = api_req(sock, "GET", "/v1.45/networks")
        net_names = {n["Name"] for n in nets}
        assert "alpha_default" not in net_names, net_names
        assert {"beta_default", "unrelated-net", "bridge", "host", "none"}.issubset(net_names), net_names
        st, vols = api_req(sock, "GET", "/v1.45/volumes")
        vol_names = {v["Name"] for v in vols["Volumes"]}
        assert vol_names == {"beta_data"}, vol_names
        print(f"PASS: compose -p alpha down -v removed only alpha; beta + unrelated-net + built-ins intact")


if __name__ == "__main__":
    main()
