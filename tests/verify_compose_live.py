#!/usr/bin/env python3
"""Repeatable live two-service stock Docker Compose v5.8.1 test against bloodainer."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid


def start_proc(stack, args, **opts):
    p = subprocess.Popen(args, **opts)
    def cleanup():
        if p.poll() is None:
            p.kill()
        p.wait(timeout=5)
        for s in (p.stdout, p.stderr):
            if s:
                s.close()
    stack.callback(cleanup)
    return p


def forward_proxy(listen_path: Path, target_path: Path, log_list: list, stop_event: threading.Event):
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(listen_path))
    os.chmod(listen_path, 0o600)
    srv.listen(32)
    srv.settimeout(0.2)

    def handle(cli):
        try:
            up = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            up.connect(str(target_path))
            up.settimeout(5.0)
            cli.settimeout(5.0)
            req_buf = b""
            while b"\r\n\r\n" not in req_buf:
                chunk = cli.recv(4096)
                if not chunk:
                    break
                req_buf += chunk
            if not req_buf:
                cli.close()
                up.close()
                return
            header_raw, body_so_far = req_buf.split(b"\r\n\r\n", 1)
            header_part = header_raw.decode("latin1", "replace")
            first_line = header_part.split("\r\n", 1)[0]
            cl = 0
            for line in header_part.split("\r\n")[1:]:
                if line.lower().startswith("content-length:"):
                    try:
                        cl = int(line.split(":", 1)[1].strip())
                    except ValueError:
                        pass
            while len(body_so_far) < cl:
                chunk = cli.recv(min(65536, cl - len(body_so_far)))
                if not chunk:
                    break
                body_so_far += chunk
            up.sendall(header_raw + b"\r\n\r\n" + body_so_far)
            resp_buf = b""
            while True:
                chunk = up.recv(65536)
                if not chunk:
                    break
                if not resp_buf:
                    resp_buf = chunk
                cli.sendall(chunk)
                if b"\r\n\r\n" in resp_buf:
                    break
            while True:
                try:
                    chunk = up.recv(65536)
                    if not chunk:
                        break
                    cli.sendall(chunk)
                except OSError:
                    break
            status_line = resp_buf.split(b"\r\n", 1)[0].decode("latin1", "replace") if resp_buf else "<no resp>"
            log_list.append((first_line, status_line))
            up.close()
            cli.close()
        except Exception as e:
            log_list.append((f"<err:{e}>", ""))
            try:
                cli.close()
            except OSError:
                pass

    while not stop_event.is_set():
        try:
            cli, _ = srv.accept()
        except socket.timeout:
            continue
        except OSError:
            break
        threading.Thread(target=handle, args=(cli,), daemon=True).start()
    srv.close()


def main():
    if len(sys.argv) != 6:
        raise SystemExit(
            "usage: verify_compose_live.py BLOODAINER ADAPTER IMAGE BUSYBOX_APK KERNEL_APK"
        )
    engine, adapter, image, busybox, kernel = [Path(x).resolve() for x in sys.argv[1:]]
    repo = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="ba-compose-live-", dir="/tmp") as td, ExitStack() as stack:
        root = Path(td)
        for d in ("home", "config", "docker", "context", "proj"):
            (root / d).mkdir()
        compose_plugin = Path("/Applications/OrbStack.app/Contents/MacOS/xbin/docker-compose")
        (root / "docker" / "cli-plugins").mkdir()
        (root / "docker" / "cli-plugins" / "docker-compose").symlink_to(compose_plugin)

        env = {
            "HOME": str(root / "home"),
            "XDG_CONFIG_HOME": str(root / "config"),
            "DOCKER_CONFIG": str(root / "docker"),
            "PATH": os.environ["PATH"],
            "DOCKER_BUILDKIT": "0",
        }
        entries = subprocess.check_output(["tar", "-tzf", str(kernel)], text=True).splitlines()
        for module in ("virtio_mmio", "failover", "net_failover", "virtio_net"):
            (entry,) = [name for name in entries if name.endswith(f"/{module}.ko.gz")]
            (root / f"{module}.ko.gz").write_bytes(
                subprocess.check_output(["tar", "-xOzf", str(kernel), entry])
            )
        base = root / "base"
        subprocess.run(
            ["bash", str(repo / "scripts/build-workload-initramfs.sh"), "--base", "--modules", str(kernel), str(busybox), str(base)],
            check=True,
            env={**env, "BLOODAINER_NET_MODULES": str(root)},
        )
        context = root / "context"
        bb_bin = subprocess.check_output(["tar", "-xOzf", str(busybox), "bin/busybox.static"])
        bb_path = context / "busybox"
        bb_path.write_bytes(bb_bin)
        os.chmod(bb_path, 0o755)
        (context / "Dockerfile").write_text(
            'FROM scratch\nCOPY busybox /bin/busybox\nENTRYPOINT ["/bin/busybox"]\n'
        )

        sock, proxy_sock, state = root / "engine.sock", root / "proxy.sock", root / "state"
        dlog = stack.enter_context((root / "daemon.log").open("w+b"))
        daemon_env = {**env, "BLOODAINER_NET_ADAPTER": str(adapter)}
        if os.environ.get("BLOODAINER_NET_DEBUG"):
            daemon_env["BLOODAINER_NET_DEBUG"] = os.environ["BLOODAINER_NET_DEBUG"]
        start_proc(
            stack,
            [str(engine), "docker-api", str(sock), str(state), str(image), str(base)],
            stdout=dlog, stderr=dlog, env=daemon_env,
        )
        for _ in range(100):
            if sock.is_socket():
                break
            time.sleep(0.03)
        assert sock.is_socket(), "daemon socket not created"

        logs = []
        stop = threading.Event()
        pt = threading.Thread(target=forward_proxy, args=(proxy_sock, sock, logs, stop), daemon=True)
        pt.start()
        for _ in range(50):
            if proxy_sock.is_socket():
                break
            time.sleep(0.02)
        assert proxy_sock.is_socket()

        url = f"unix://{sock}"
        proxy_url = f"unix://{proxy_sock}"
        ref = "localhost/bloodainer-bb:local"

        built = subprocess.run(["docker", "-H", url, "build", "-t", ref, str(context)], env=env, capture_output=True, text=True, timeout=30)
        assert built.returncode == 0, f"build failed: {built.stdout}\n{built.stderr}"
        insp = subprocess.run(["docker", "-H", url, "image", "inspect", ref], env=env, capture_output=True, text=True, timeout=10)
        assert insp.returncode == 0, f"inspect failed: {insp.stdout}\n{insp.stderr}"
        print(f"PASS: built and inspected real OCI image {ref}")

        nonce = f"ba-nonce-{uuid.uuid4().hex}"
        compose_file = root / "proj" / "compose.yaml"
        compose_file.write_text(
            f"""services:
  backend:
    image: {ref}
    pull_policy: never
    command: ["sh", "-c", "while true; do printf '{nonce}\\n' | /bin/busybox nc -l -p 9090; done"]
  frontend:
    image: {ref}
    pull_policy: never
    depends_on:
      - backend
    ports:
      - "127.0.0.1::8080"
    command: ["sh", "-c", "while true; do /bin/busybox nc backend 9090 | /bin/busybox nc -l -p 8080; done"]
"""
        )
        results = {}
        for cmd in [
            ["compose", "-p", "bacompose", "-f", str(compose_file), "up", "-d"],
            ["compose", "-p", "bacompose", "-f", str(compose_file), "ps"],
            ["compose", "-p", "bacompose", "-f", str(compose_file), "logs"],
        ]:
            print(f"\n=== docker {' '.join(cmd)} ===")
            logs.clear()
            r = subprocess.run(["docker", "-H", proxy_url, *cmd], env={**env, "DOCKER_HOST": proxy_url}, capture_output=True, text=True, timeout=30)
            results[cmd[5]] = r
            print(f"rc={r.returncode}")
            if r.stdout.strip():
                print("STDOUT:", r.stdout.strip()[:800])
            if r.stderr.strip():
                print("STDERR:", r.stderr.strip()[:800])
            print("HTTP REQUESTS:")
            for req, resp in logs:
                print(f"  {req}  ->  {resp}")
            assert r.returncode == 0, f"{cmd} failed with rc={r.returncode}: {r.stderr}"

        # Strict assertions:
        ps_out = results["ps"].stdout
        assert "bacompose-backend-1" in ps_out and "bacompose-frontend-1" in ps_out, (
            f"expected both services in compose ps, got:\n{ps_out}"
        )
        # Backend must NOT publish a host port
        be_port = subprocess.run(
            ["docker", "-H", url, "port", "bacompose-backend-1"],
            env=env, capture_output=True, text=True, timeout=5,
        )
        assert be_port.stdout.strip() == "", f"backend must not publish a host port, got: {be_port.stdout!r}"
        # Frontend must publish a loopback port and serve backend's fresh nonce over service DNS
        fe_port = subprocess.run(
            ["docker", "-H", url, "port", "bacompose-frontend-1", "8080/tcp"],
            env=env, capture_output=True, text=True, timeout=5,
        )
        m = re.fullmatch(r"127\.0\.0\.1:(\d+)\s*", fe_port.stdout)
        assert m, f"frontend 8080/tcp was not published on 127.0.0.1: {fe_port.stdout!r}"
        published = int(m.group(1))
        deadline = time.monotonic() + 10
        got_nonce = b""
        while time.monotonic() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", published), timeout=5) as c:
                    got_nonce = c.recv(4096)
                    if got_nonce:
                        break
                    time.sleep(0.05)
            except OSError:
                time.sleep(0.1)
        if got_nonce.strip() != nonce.encode():
            fail_logs = subprocess.run(
                ["docker", "-H", url, "compose", "-p", "bacompose", "-f", str(compose_file), "logs"],
                env=env, capture_output=True, text=True, timeout=10,
            )
            print("=== LOGS ON NONCE FAILURE ===")
            print(fail_logs.stdout)
            print(fail_logs.stderr)
            raise AssertionError(
                f"expected nonce {nonce!r} via frontend->backend DNS on 127.0.0.1:{published}, got {got_nonce!r}"
            )

        # Down + post-down cleanup check
        r_down = subprocess.run(
            ["docker", "-H", proxy_url, "compose", "-p", "bacompose", "-f", str(compose_file), "down"],
            env={**env, "DOCKER_HOST": proxy_url}, capture_output=True, text=True, timeout=30,
        )
        assert r_down.returncode == 0, f"down failed: {r_down.stderr}"
        ps_after = subprocess.run(
            ["docker", "-H", url, "ps", "-a", "--format", "{{.Names}}"],
            env=env, capture_output=True, text=True, timeout=5,
        )
        assert "bacompose-backend-1" not in ps_after.stdout and "bacompose-frontend-1" not in ps_after.stdout, (
            f"surviving containers after down: {ps_after.stdout!r}"
        )

        stop.set()
        pt.join(timeout=2)


if __name__ == "__main__":
    main()
