#!/usr/bin/env python3
"""Verify simultaneous published localhost port and dual virtio-fs bind mounts."""
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
import uuid


def process(stack, args, **options):
    child = subprocess.Popen(args, **options)

    def clean():
        if child.poll() is None:
            child.kill()
        child.wait(timeout=5)
        for stream in (child.stdout, child.stderr):
            if stream:
                stream.close()

    stack.callback(clean)
    return child


def connect_guest(port, expected):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        client = None
        try:
            client = socket.create_connection(("127.0.0.1", port), timeout=1)
            received = bytearray()
            while len(received) < len(expected):
                block = client.recv(len(expected) - len(received))
                if not block:
                    break
                received.extend(block)
            if received:
                assert bytes(received) == expected, (received, expected)
                return
        except OSError:
            pass
        finally:
            if client:
                client.close()
        time.sleep(0.1)
    raise AssertionError(f"no workload response on 127.0.0.1:{port}")


def main():
    if len(sys.argv) != 8:
        raise SystemExit(
            "usage: verify_port_and_binds.py BLOODAINER ADAPTER IMAGE BUSYBOX KERNEL DOCKER PODMAN"
        )
    engine, adapter, image, busybox, kernel, docker, podman = map(
        lambda x: Path(x).absolute(), sys.argv[1:]
    )
    repo = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="ba-pb-", dir="/tmp") as directory, ExitStack() as stack:
        root = Path(directory)
        for folder in ("home", "config", "docker", "context"):
            (root / folder).mkdir()
        context = root / "context"
        env = {
            "HOME": str(root / "home"),
            "XDG_CONFIG_HOME": str(root / "config"),
            "DOCKER_CONFIG": str(root / "docker"),
            "PATH": os.environ["PATH"],
            "DOCKER_BUILDKIT": "0",
        }
        entries = subprocess.check_output(["tar", "-tzf", kernel], text=True).splitlines()
        for module in ("virtio_mmio", "failover", "net_failover", "virtio_net"):
            (entry,) = [name for name in entries if name.endswith(f"/{module}.ko.gz")]
            (root / f"{module}.ko.gz").write_bytes(
                subprocess.check_output(["tar", "-xOzf", kernel, entry])
            )
        base = root / "base"
        subprocess.run(
            ["bash", repo / "scripts/build-workload-initramfs.sh", "--base", "--modules", kernel, busybox, base],
            check=True,
            env={**env, "BLOODAINER_NET_MODULES": directory},
        )
        bb_bin = subprocess.check_output(["tar", "-xOzf", str(busybox), "bin/busybox.static"])
        bb_path = context / "busybox"
        bb_path.write_bytes(bb_bin)
        os.chmod(bb_path, 0o755)
        (context / "Dockerfile").write_text(
            'FROM scratch\nCOPY busybox /bin/busybox\nENTRYPOINT ["/bin/busybox"]\n'
        )
        sock, state = root / "sock", root / "state"
        ref = "localhost/bloodainer-pb:local"
        daemon_log = stack.enter_context((root / "daemon.log").open("w+b"))
        daemon_env = {**env, "BLOODAINER_NET_ADAPTER": str(adapter)}
        process(
            stack,
            [engine, "docker-api", sock, state, image, base],
            stdout=daemon_log,
            stderr=daemon_log,
            env=daemon_env,
        )
        for _ in range(100):
            if sock.is_socket():
                break
            time.sleep(0.03)
        assert sock.is_socket()
        url = "unix://" + str(sock)
        clients = (("docker", [docker, "-H", url]), ("podman", [podman, "--url", url]))

        def stock(client, *args):
            return subprocess.run([*client, *args], env=env, capture_output=True, timeout=30)

        built = stock(clients[0][1], "build", "-t", ref, context)
        assert built.returncode == 0, built

        for label, client in clients:
            ro_dir = root / f"ro-{label}"
            rw_dir = root / f"rw-{label}"
            ro_dir.mkdir(mode=0o700)
            rw_dir.mkdir(mode=0o700)
            os.chmod(ro_dir, 0o700)
            os.chmod(rw_dir, 0o700)
            nonce = f"{label}-{uuid.uuid4().hex}\n"
            nonce_file = ro_dir / "nonce.txt"
            nonce_file.write_text(nonce)
            os.chmod(nonce_file, 0o600)

            name = f"{label}-pb"
            script = (
                "set -e; "
                'test "$(/bin/busybox id -u)" = 65534; '
                'test "$(/bin/busybox id -g)" = 65534; '
                'for g in $(/bin/busybox id -G); do test "$g" != 0; done; '
                "if printf 'bad\\n' > /ro/denied.txt 2>/dev/null; then exit 2; fi; "
                "/bin/busybox cat /ro/nonce.txt | /bin/busybox nc -l -p 8080; "
                "printf 'receipt:%s' \"$(/bin/busybox cat /ro/nonce.txt)\" > /rw/receipt.txt"
            )
            created = stock(
                client, "create", "--name", name, "--pull=never",
                "-p", "127.0.0.1::8080",
                "--mount", f"type=bind,source={ro_dir},target=/ro,readonly",
                "--mount", f"type=bind,source={rw_dir},target=/rw",
                ref, "sh", "-c", script,
            )
            assert created.returncode == 0, created
            started = process(
                stack, [*client, "start", "--attach", name],
                env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            deadline = time.monotonic() + 15
            published = None
            while time.monotonic() < deadline and started.poll() is None:
                lookup = subprocess.run(
                    [*client, "port", name, "8080/tcp"],
                    env=env, capture_output=True, timeout=3,
                )
                found = re.fullmatch(rb"127\.0\.0\.1:(\d+)\s*", lookup.stdout)
                if found and lookup.returncode == 0:
                    published = int(found[1])
                    break
                time.sleep(0.1)
            assert published, f"{label}: port 8080/tcp was not published"
            connect_guest(published, nonce.encode())
            out, err = started.communicate(timeout=15)
            assert started.returncode == 0, (label, started.returncode, out, err)
            receipt = rw_dir / "receipt.txt"
            assert receipt.exists() and receipt.read_text() == f"receipt:{nonce.strip()}", receipt
            assert not (ro_dir / "denied.txt").exists()
            assert (ro_dir.stat().st_mode & 0o777) == 0o700
            assert (rw_dir.stat().st_mode & 0o777) == 0o700
            assert (nonce_file.stat().st_mode & 0o777) == 0o600
            insp = json.loads(stock(client, "inspect", name).stdout)
            if label == "docker":
                mounts = insp[0].get("Mounts", [])
                assert len(mounts) == 2, mounts
                by_dst = {m["Destination"]: m for m in mounts}
                assert by_dst["/ro"]["RW"] is False and by_dst["/rw"]["RW"] is True
            rm = stock(client, "rm", name)
            assert rm.returncode == 0, rm
            print(f"PASS {label}: published 127.0.0.1:{published} + ro/rw binds + uid/gid 65534 + receipt + cleanup")


if __name__ == "__main__":
    main()
