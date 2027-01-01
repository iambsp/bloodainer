#!/usr/bin/env python3
"""Prepare the OCI image on a private engine, then exercise real publishing."""
from contextlib import ExitStack
import os
from pathlib import Path
import re
import select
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
    deadline = time.monotonic() + 10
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
                assert received == expected, received
                return client
        except OSError:
            pass
        if client:
            client.close()
        time.sleep(0.1)
    raise AssertionError("no workload response on the reported loopback port")


def cpu_seconds(pid):
    minutes, seconds = subprocess.check_output(["ps", "-o", "time=", "-p", str(pid)], text=True).strip().split(":")
    return 60 * int(minutes) + float(seconds)


def main():
    stock_live = sys.argv[1:2] == ["--stock-live"]
    engine, adapter, image, busybox, kernel, docker, podman = map(
        lambda x: Path(x).absolute(), sys.argv[2 if stock_live else 1:]
    )
    repo = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="ba-pub-", dir="/tmp") as directory, ExitStack() as stack:
        root = Path(directory)
        for folder in ("home", "config", "docker", "context"):
            (root / folder).mkdir()
        context = root / "context"
        env = {"HOME": str(root / "home"), "XDG_CONFIG_HOME": str(root / "config"),
               "DOCKER_CONFIG": str(root / "docker"), "PATH": os.environ["PATH"], "DOCKER_BUILDKIT": "0"}
        entries = subprocess.check_output(["tar", "-tzf", kernel], text=True).splitlines()
        for module in ("virtio_mmio", "failover", "net_failover", "virtio_net"):
            entry, = [name for name in entries if name.endswith(f"/{module}.ko.gz")]
            (root / f"{module}.ko.gz").write_bytes(subprocess.check_output(["tar", "-xOzf", kernel, entry]))
        base = root / "base"
        subprocess.run(["bash", repo / "scripts/build-workload-initramfs.sh", "--base", busybox, base],
                       check=True, env={**env, "BLOODAINER_NET_MODULES": directory})
        subprocess.run([sys.executable, repo / "scripts/build-arm64-elf.py",
                        repo / "tests/fixtures/publish-probe.S", context / "probe"], check=True)
        (context / "Dockerfile").write_text('FROM scratch\nCOPY probe /probe\nENTRYPOINT ["/probe"]\n')
        sock, state = root / "sock", root / "state"
        ref = "localhost/bloodainer-publish:local"
        daemon_log = stack.enter_context((root / "daemon.log").open("w+b"))
        daemon_env = {**env, "BLOODAINER_NET_ADAPTER": str(adapter)}
        process(stack, [engine, "docker-api", sock, state, image, base],
                stdout=daemon_log, stderr=daemon_log, env=daemon_env)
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
            inspected = stock(client, "image", "inspect", ref)
            assert inspected.returncode == 0, inspected
            name = f"{label}-publish"
            marker = f"{label}-" + uuid.uuid4().hex
            request = stock(client, "create", "--name", name, "--pull=never",
                            "-p", "127.0.0.1::8080", ref, marker)
            if stock_live:
                assert request.returncode == 0, request
                started = process(stack, [*client, "start", "--attach", name],
                                  env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                deadline = time.monotonic() + 10
                published = None
                while time.monotonic() < deadline and started.poll() is None:
                    lookup = subprocess.run([*client, "port", name, "8080/tcp"], env=env,
                                            capture_output=True, timeout=3)
                    found = re.fullmatch(rb"127\.0\.0\.1:(\d+)\s*", lookup.stdout)
                    if found and lookup.returncode == 0:
                        published = int(found[1])
                        break
                    time.sleep(0.1)
                assert published, f"{label} did not expose the live dynamic binding"
                with connect_guest(published, marker.encode()) as endpoint:
                    inspected = stock(client, "inspect", name)
                    assert inspected.returncode == 0 and str(published).encode() in inspected.stdout, inspected
                    endpoint.sendall(b"!")
                _, error = started.communicate(timeout=10)
                assert started.returncode == 0, error
                removed = stock(client, "rm", name)
                assert removed.returncode == 0, removed
                with socket.socket() as rebound:
                    rebound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    rebound.bind(("127.0.0.1", published))
                print(f"{label}: verified payload, inspect and cleanup on {published}")
            elif request.returncode == 0:
                details = stock(client, "inspect", f"{label}-publish")
                assert details.returncode == 0, details
                # A successful metadata create must not count as a listener.
                lookup = stock(client, "port", f"{label}-publish")
                print(f"{label} create accepted; port result {lookup.returncode} {lookup.stdout.strip()!r}")
                removed = stock(client, "rm", f"{label}-publish")
                assert removed.returncode == 0, removed
            else:
                print(f"{label} stock publication unavailable: {request.stderr.decode().strip()}")

        args = [engine, "run-stored-net", image, base, state, ref, adapter, "8080"]

        def start(marker):
            vm = process(stack, [*args, "0", marker], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
            assert select.select([vm.stderr], [], [], 10)[0], "no bound-port notification"
            line = vm.stderr.readline()
            parsed = re.fullmatch(rb"GUEST_NET_LISTEN address=127\.0\.0\.1 port=(\d+)\n", line)
            assert parsed, (line, vm.communicate(timeout=10))
            port = int(parsed[1])
            assert 0 < port < 65536
            print(line.decode().strip())
            return vm, port, stack.enter_context(connect_guest(port, marker.encode()))

        first, first_port, first_client = start("first-" + uuid.uuid4().hex)
        second, second_port, second_client = start("second-" + uuid.uuid4().hex)
        assert first_port != second_port
        conflict = subprocess.run([*args, str(first_port), "conflict"], env=env, capture_output=True, timeout=10)
        assert conflict.returncode == 125 and b"bind failed" in conflict.stderr, conflict
        before = [cpu_seconds(vm.pid) for vm in (first, second)]
        start_idle = time.monotonic()
        time.sleep(1)
        usage = [(cpu_seconds(vm.pid) - cpu) / (time.monotonic() - start_idle)
                 for vm, cpu in zip((first, second), before)]
        for vm, port, client in ((first, first_port, first_client), (second, second_port, second_client)):
            client.sendall(b"!")
            client.close()
            output, err = vm.communicate(timeout=10)
            assert vm.returncode == 0 and b"GUEST_NET_BACKEND" in err, (output, err)
            print(err.decode().strip())
            with socket.socket() as rebound:
                rebound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                rebound.bind(("127.0.0.1", port))
                rebound.listen(1)
        print("Two concurrent stored OCI workloads served unique responses and released both listeners.")
        print("Idle guest CPU (one-second sample): " + ", ".join(f"{cpu:.1%}" for cpu in usage))


if __name__ == "__main__":
    main()
