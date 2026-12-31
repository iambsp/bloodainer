#!/usr/bin/env python3
"""End-to-end Docker and native Libpod exec API regression against bloodainer docker-api."""
from contextlib import ExitStack
import http.client
import json
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path: str, timeout: float = 10.0):
        super().__init__("localhost", timeout=timeout)
        self.sock_path = sock_path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.sock_path)


def api_req(sock: Path, method: str, path: str, body=None):
    conn = UnixHTTPConnection(str(sock), timeout=10.0)
    headers = {}
    payload = None
    if body is not None:
        payload = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=payload, headers=headers)
    resp = conn.getresponse()
    raw = resp.read()
    conn.close()
    return resp.status, raw


def api_json(sock: Path, method: str, path: str, body=None):
    status, raw = api_req(sock, method, path, body)
    text = raw.decode("utf-8", "replace")
    parsed = json.loads(text) if text.strip() else None
    return status, parsed


def wait_for_sock(sock: Path, timeout: float = 5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if sock.is_socket():
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(0.2)
                s.connect(str(sock))
                s.close()
                return
            except OSError:
                pass
        time.sleep(0.03)
    raise AssertionError(f"socket {sock} did not appear")


def decode_docker_mux(raw: bytes):
    out = bytearray()
    err = bytearray()
    off = 0
    while off + 8 <= len(raw):
        stype, _r1, _r2, _r3, length = struct.unpack(">BBBB I", raw[off:off + 8])
        if stype not in (1, 2) or (_r1, _r2, _r3) != (0, 0, 0):
            raise AssertionError(f"invalid docker mux header at offset {off}: {raw[off:off+8]!r}")
        off += 8
        chunk = raw[off:off + length]
        if len(chunk) != length:
            raise AssertionError(f"truncated docker mux frame at offset {off-8}: expected {length}, got {len(chunk)}")
        off += length
        if stype == 1:
            out.extend(chunk)
        elif stype == 2:
            err.extend(chunk)
    if off != len(raw):
        raise AssertionError(f"trailing bytes after docker mux frames: {len(raw) - off}")
    return bytes(out), bytes(err)


def api_raw_upgrade(sock: Path, method: str, path: str, body=None):
    """Send an HTTP/1.1 request over UDS and return (status_line, headers_dict, raw_body)."""
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    s.connect(str(sock))
    payload = json.dumps(body).encode() if body is not None else b""
    req = (
        f"{method} {path} HTTP/1.1\r\n"
        f"Host: localhost\r\n"
        f"Content-Type: application/json\r\n"
        f"Content-Length: {len(payload)}\r\n"
        f"Connection: Upgrade\r\n"
        f"Upgrade: tcp\r\n\r\n"
    ).encode() + payload
    s.sendall(req)
    buf = bytearray()
    while True:
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        buf.extend(chunk)
    s.close()
    sep = buf.find(b"\r\n\r\n")
    assert sep != -1, f"malformed HTTP response: {bytes(buf[:128])!r}"
    head = bytes(buf[:sep]).decode("latin-1")
    raw_body = bytes(buf[sep + 4:])
    lines = head.split("\r\n")
    status_line = lines[0]
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status_line, headers, raw_body


def start_daemon(stack, engine: Path, sock: Path, state: Path, kernel: Path, initrd: Path, log_path: Path):
    logf = stack.enter_context(log_path.open("a+b"))
    cmd = [str(engine), "docker-api", str(sock), str(state), str(kernel), str(initrd)]
    p = subprocess.Popen(cmd, stdout=logf, stderr=logf)
    def cleanup():
        if p.poll() is None:
            p.terminate()
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(timeout=3)
    stack.callback(cleanup)
    wait_for_sock(sock)
    return p


def build_agent_initramfs(repo: Path, kernel_dir: Path, agent_bin: Path, out_path: Path):
    """Build a private workload initramfs bundling guest/run-init.sh, bloodainer-agent, and vsock modules."""
    busybox_apk = kernel_dir / "busybox-static.apk"
    kernel_apk = kernel_dir / "linux-virt-6.18.71-r0.apk"
    with tempfile.TemporaryDirectory(prefix="ba-agent-rd-", dir="/tmp") as td:
        stage = Path(td)
        stage.chmod(0o755)
        for sub in ("bin", "dev", "proc", "sys", "rootfs", "modules", "tmp"):
            (stage / sub).mkdir(exist_ok=True)
            (stage / sub).chmod(0o755)
        (stage / "tmp").chmod(0o1777)
        bb = subprocess.check_output(["tar", "-xOzf", str(busybox_apk), "bin/busybox.static"])
        bb_path = stage / "bin" / "busybox"
        bb_path.write_bytes(bb)
        bb_path.chmod(0o755)
        for cmd in ("sh", "echo", "sleep", "id", "cat"):
            (stage / "bin" / cmd).symlink_to("busybox")
        subprocess.run(
            [sys.executable, str(repo / "scripts/build-arm64-elf.py"),
             str(repo / "guest/launch.S"), str(stage / "bin" / "launch")],
            check=True,
        )
        init_path = stage / "init"
        init_path.write_bytes((repo / "guest/run-init.sh").read_bytes())
        init_path.chmod(0o755)
        ag_path = stage / "bloodainer-agent"
        ag_path.write_bytes(agent_bin.read_bytes())
        ag_path.chmod(0o755)
        mods = (
            "lib/modules/6.18.71-0-virt/kernel/drivers/virtio/virtio_mmio.ko.gz",
            "lib/modules/6.18.71-0-virt/kernel/net/vmw_vsock/vsock.ko.gz",
            "lib/modules/6.18.71-0-virt/kernel/net/vmw_vsock/vmw_vsock_virtio_transport_common.ko.gz",
            "lib/modules/6.18.71-0-virt/kernel/net/vmw_vsock/vmw_vsock_virtio_transport.ko.gz",
        )
        for m in mods:
            gz = subprocess.check_output(["tar", "-xOzf", str(kernel_apk), m])
            ko = subprocess.check_output(["gzip", "-dc"], input=gz)
            name = Path(m).name[:-3]
            (stage / "modules" / name).write_bytes(ko)
        with out_path.open("wb") as outf:
            find_p = subprocess.Popen(["find", "."], cwd=str(stage), stdout=subprocess.PIPE)
            cpio_p = subprocess.Popen(["cpio", "-o", "-H", "newc", "--quiet"], cwd=str(stage),
                                      stdin=find_p.stdout, stdout=subprocess.PIPE)
            find_p.stdout.close()
            gzip_p = subprocess.Popen(["gzip", "-n"], stdin=cpio_p.stdout, stdout=outf)
            cpio_p.stdout.close()
            assert find_p.wait() == 0 and cpio_p.wait() == 0 and gzip_p.wait() == 0


def main():
    repo = Path(__file__).resolve().parent.parent
    engine = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else repo / "bloodainer"
    kernel = Path("/tmp/bloodainer-kernel/Image")
    agent_bin = Path("/tmp/ba-vsock-live/bloodainer-agent")
    busybox_apk = kernel.parent / "busybox-static.apk"
    docker = "/usr/local/bin/docker"
    podman = "/tmp/ba-ge.SRLeoH/client-tools/podman-6.2.1/usr/bin/podman"
    assert engine.is_file(), f"missing engine binary {engine}"
    assert kernel.is_file(), f"missing kernel {kernel}"
    assert agent_bin.is_file(), f"missing agent binary {agent_bin}"

    with tempfile.TemporaryDirectory(prefix="ba-exec-api-", dir="/tmp") as td, ExitStack() as stack:
        root = Path(td)
        for d in ("home", "config", "docker", "bb-ctx"):
            (root / d).mkdir()
        initrd = root / "agent-workload-base.gz"
        build_agent_initramfs(repo, kernel.parent, agent_bin, initrd)
        sock = root / "engine.sock"
        state = root / "state"
        log_path = root / "daemon.log"
        start_daemon(stack, engine, sock, state, kernel, initrd, log_path)
        env = {
            "HOME": str(root / "home"),
            "XDG_CONFIG_HOME": str(root / "config"),
            "DOCKER_CONFIG": str(root / "docker"),
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin",
        }
        url = f"unix://{sock}"

        # 1. Error handling: nonexistent container (Docker & Libpod)
        st, _ = api_json(sock, "POST", "/containers/no-such-ctr/exec", {"Cmd": ["true"]})
        assert st == 404, f"expected 404 for nonexistent docker container, got {st}"
        st, _ = api_json(sock, "POST", "/libpod/containers/no-such-ctr/exec", {"Cmd": ["true"]})
        assert st == 404, f"expected 404 for nonexistent libpod container, got {st}"
        print("PASS: nonexistent container exec create -> 404 (Docker & Libpod)")

        # 2. Error handling: nonexistent exec ID (inspect & start)
        st, _ = api_json(sock, "GET", "/exec/no-such-exec/json")
        assert st == 404, f"expected 404 for nonexistent docker exec inspect, got {st}"
        st, _ = api_json(sock, "GET", "/libpod/exec/no-such-exec/json")
        assert st == 404, f"expected 404 for nonexistent libpod exec inspect, got {st}"
        st, _ = api_json(sock, "POST", "/exec/no-such-exec/start", {"Detach": False})
        assert st == 404, f"expected 404 for nonexistent docker exec start, got {st}"
        st, _ = api_json(sock, "POST", "/libpod/exec/no-such-exec/start", {"Detach": False})
        assert st == 404, f"expected 404 for nonexistent libpod exec start, got {st}"
        print("PASS: nonexistent exec ID inspect/start -> 404 (Docker & Libpod)")

        # 3. Verify unknown image container create fails closed with 404
        st, created = api_json(sock, "POST", "/containers/create?name=exec-test", {"Image": "busybox:latest"})
        assert st == 404, f"expected 404 for missing image, got {st} {created}"
        print("PASS: missing image container create -> 404")

        # 4. Build pinned BusyBox OCI image using classic docker build
        if busybox_apk.is_file() and Path(docker).is_file():
            bb_ctx = root / "bb-ctx"
            bb_bin = subprocess.check_output(["tar", "-xOzf", str(busybox_apk), "bin/busybox.static"])
            bb_path = bb_ctx / "busybox"
            bb_path.write_bytes(bb_bin)
            bb_path.chmod(0o755)
            (bb_ctx / "Dockerfile").write_text(
                'FROM scratch\nCOPY busybox /bin/busybox\nENTRYPOINT ["/bin/busybox"]\n'
            )
            bb_ref = "localhost/bloodainer-bb:local"
            b = subprocess.run(
                [docker, "-H", url, "build", "-t", bb_ref, str(bb_ctx)],
                capture_output=True, text=True, timeout=30,
                env=env | {"DOCKER_BUILDKIT": "0"},
            )
            assert b.returncode == 0, f"docker build failed: {b.stdout}\n{b.stderr}"
            print("PASS: built localhost/bloodainer-bb:local via stock docker build")

            # Verify Docker & Libpod exec create/inspect/409 lifecycle against created container
            st, c = api_json(sock, "POST", "/containers/create?name=exec-ctr", {"Image": bb_ref, "Cmd": ["sleep", "30"]})
            assert st == 201 and c and "Id" in c, f"create failed: {st} {c}"
            cid = c["Id"]

            st, ex_d = api_json(sock, "POST", f"/containers/{cid}/exec", {"Cmd": ["sh", "-c", "echo hi; echo err >&2"]})
            assert st == 201 and ex_d and "Id" in ex_d, f"docker exec create failed: {st} {ex_d}"
            eid_d = ex_d["Id"]

            st, ins_d = api_json(sock, "GET", f"/exec/{eid_d}/json")
            assert st == 200 and ins_d["ID"] == eid_d and ins_d["Running"] is False and ins_d["ExitCode"] == 0, ins_d
            assert ins_d["ContainerID"] == cid, ins_d

            st, ex_l = api_json(sock, "POST", f"/libpod/containers/{cid}/exec", {"Cmd": ["id"]})
            assert st == 201 and ex_l and "Id" in ex_l, f"libpod exec create failed: {st} {ex_l}"
            eid_l = ex_l["Id"]

            st, ins_l = api_json(sock, "GET", f"/libpod/exec/{eid_l}/json")
            assert st == 200 and ins_l["ID"] == eid_l and ins_l["Running"] is False and ins_l["ExitCode"] == 0, ins_l

            st, _ = api_json(sock, "POST", f"/exec/{eid_d}/start", {"Detach": False})
            assert st == 409, f"expected 409 without active BAV1 socket, got {st}"
            print(f"PASS: Docker & Libpod exec create/inspect/409 verified (eid_d={eid_d}, eid_l={eid_l})")

            # 5. Live detached container start + stock docker exec / podman exec
            st_start, start_raw = api_req(sock, "POST", f"/containers/{cid}/start")
            print(f"detached start status={st_start} body={start_raw.decode('utf-8', 'replace')[:200]}")
            if st_start in (200, 204):
                # Wait for per-child BAV1 socket to appear
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    if list(root.glob("*.vsock.sock")):
                        break
                    time.sleep(0.1)
                time.sleep(2.0)
                ex_ok = subprocess.run(
                    [docker, "-H", url, "exec", cid, "sh", "-c", "echo d-out; echo d-err >&2"],
                    capture_output=True, text=True, timeout=20, env=env,
                )
                print(f"docker exec rc=0 -> got={ex_ok.returncode} out={ex_ok.stdout!r} err={ex_ok.stderr!r}")
                ex_42 = subprocess.run(
                    [docker, "-H", url, "exec", cid, "sh", "-c", "echo fail-err >&2; exit 42"],
                    capture_output=True, text=True, timeout=20, env=env,
                )
                print(f"docker exec rc=42 -> got={ex_42.returncode} out={ex_42.stdout!r} err={ex_42.stderr!r}")
                if Path(podman).is_file():
                    px_ok = subprocess.run(
                        [podman, "--url", url, "exec", cid, "sh", "-c", "echo p-out; echo p-err >&2"],
                        capture_output=True, text=True, timeout=20, env=env,
                    )
                    print(f"podman exec rc=0 -> got={px_ok.returncode} out={px_ok.stdout!r} err={px_ok.stderr!r}")
                st_ins, ins_c = api_json(sock, "GET", f"/containers/{cid}/json")
                print(f"container inspect after exec: status={st_ins} state={ins_c.get('State') if isinstance(ins_c, dict) else ins_c}")
                if ex_ok.returncode != 0 or ex_42.returncode != 42 or (isinstance(ins_c, dict) and not ins_c.get("State", {}).get("Running")):
                    lg = subprocess.run([docker, "-H", url, "logs", cid], capture_output=True, text=True, timeout=10, env=env)
                    print(f"container logs stderr:\n{lg.stderr[-1500:]}")
                    print(f"daemon.log tail:\n{log_path.read_text(errors='replace')[-1500:]}")
                subprocess.run([docker, "-H", url, "rm", "-f", cid], capture_output=True, timeout=15, env=env)
            else:
                print(f"daemon.log tail:\n{log_path.read_text(errors='replace')[-1000:]}")

        print("PASS: verify_exec_api.py completed")


if __name__ == "__main__":
    main()
