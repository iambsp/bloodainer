#!/usr/bin/env python3
"""Live IPv4 TCP, loopback publishing, and system DNS on a disposable guest."""
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import re
import select
import socket
import subprocess
import sys
import tempfile
import time
import time


def read_all(conn):
    data = bytearray()
    while True:
        block = conn.recv(4096)
        if not block:
            return bytes(data)
        data.extend(block)


def cpu_seconds(pid):
    elapsed = subprocess.check_output(["ps", "-o", "time=", "-p", str(pid)], text=True).strip()
    minutes, seconds = elapsed.split(":")
    return int(minutes) * 60 + float(seconds)


def main():
    binary, adapter, image, busybox, kernel = map(lambda x: Path(x).resolve(), sys.argv[1:])
    repo = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="ba-tcp-") as tmp, ThreadPoolExecutor(3) as workers:
        stage = Path(tmp)
        root = stage / "root"
        (root / "bin").mkdir(parents=True)
        bb = root / "bin/busybox"
        bb.write_bytes(subprocess.check_output(["tar", "-xOzf", busybox, "bin/busybox.static"]))
        bb.chmod(0o755)
        (root / "dev").mkdir()
        (root / "dev/null").touch()
        for name in ("a", "b", "dns", "udp"):
            (root / name).touch()
            (root / name).chmod(0o666)
        service = root / "bin/service"
        service.write_text(
            "#!/bin/busybox sh\n"
            'request=$(/bin/busybox cat)\n'
            'printf "guest-service:%s" "$request"\n'
        )
        service.chmod(0o755)
        names = subprocess.check_output(["tar", "-tzf", kernel], text=True).splitlines()
        for module in ("virtio_mmio", "failover", "net_failover", "virtio_net"):
            entry, = [name for name in names if name.endswith(f"/{module}.ko.gz")]
            (stage / f"{module}.ko.gz").write_bytes(
                subprocess.check_output(["tar", "-xOzf", kernel, entry])
            )
        with socket.socket() as server, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
            server.bind(("127.0.0.1", 0))
            server.listen(2)
            server.settimeout(15)
            port = server.getsockname()[1]
            udp.bind(("127.0.0.1", 0))
            udp.settimeout(15)
            udp_port = udp.getsockname()[1]

            def echo_udp():
                data, peer = udp.recvfrom(1024)
                assert data == b"combined-udp", data
                udp.sendto(b"combined-udp-reply", peer)

            archive = stage / "workload.gz"
            command = f"""
                B=/bin/busybox
                $B nc -l -p 8080 -e /bin/service &
                service=$!
                ( {{ printf 'alpha\n'; $B sleep 5; }} | $B nc -w 12 10.0.2.2 {port} >/a ) &
                first=$!
                ( {{ printf 'beta\n'; $B sleep 5; }} | $B nc -w 12 10.0.2.2 {port} >/b ) &
                second=$!
                ( {{ printf combined-udp; $B sleep 2; }} | $B nc -u -w 3 10.0.2.2 {udp_port} >/udp ) &
                datagram=$!
                $B nslookup -type=A localhost. 10.0.2.2 >/dns || exit 41
                wait "$first" && wait "$second" && wait "$datagram" && wait "$service" || exit 42
                $B cat /a /b /dns /udp
            """
            subprocess.run([
                "bash", repo / "scripts/build-workload-initramfs.sh", busybox, root,
                archive, "/bin/busybox", "sh", "-c", command,
            ], env={**os.environ, "BLOODAINER_NET_MODULES": tmp}, check=True)

            def exchange(conn):
                with conn:
                    conn.settimeout(12)
                    with conn.makefile("rb") as stream:
                        request = stream.readline()
                    assert request in (b"alpha\n", b"beta\n"), request
                    conn.sendall(b"reply:" + request)
                    conn.shutdown(socket.SHUT_WR)
                    return request

            args = [binary, "guest-run-net", image, archive, adapter, str(port), "8080"]
            datagram = workers.submit(echo_udp)
            with subprocess.Popen([*args, "0", str(udp_port)], stdout=subprocess.PIPE, stderr=subprocess.PIPE) as guest:
                try:
                    assert select.select([guest.stderr], [], [], 10)[0], "no listener announcement"
                    announce = guest.stderr.readline()
                    found = re.fullmatch(rb"GUEST_NET_LISTEN address=127\.0\.0\.1 port=(\d+)\n", announce)
                    assert found, announce
                    published = int(found[1])
                    streams = [server.accept()[0] for _ in range(2)]
                    futures = [workers.submit(exchange, conn) for conn in streams]
                    assert {job.result() for job in futures} == {b"alpha\n", b"beta\n"}
                    before = cpu_seconds(guest.pid)
                    start = time.monotonic()
                    time.sleep(1)
                    idle_cpu = (cpu_seconds(guest.pid) - before) / (time.monotonic() - start)
                    with socket.create_connection(("127.0.0.1", published), timeout=12) as client:
                        client.sendall(b"host-half-close")
                        client.shutdown(socket.SHUT_WR)
                        assert read_all(client) == b"guest-service:host-half-close"
                    out, err = guest.communicate(timeout=15)
                    assert guest.returncode == 0 and b"reply:alpha\nreply:beta\n" in out, (out, err)
                    datagram.result()
                    assert b"combined-udp-reply" in out, (out, err)
                    assert b"127.0.0.1" in out and b"dns_answers=1" in err, (out, err)
                    if os.environ.get("BA_NET_TEST_DROP_SYN_ACK") == "1":
                        assert b"fixture_drops=1" in err, err
                finally:
                    if guest.poll() is None:
                        guest.kill()
                    if guest.returncode != 0:
                        print(guest.communicate())
            with socket.socket() as occupied:
                occupied.bind(("127.0.0.1", 0))
                occupied.listen(1)
                conflict = subprocess.run(
                    [*args, str(occupied.getsockname()[1]), "0"], capture_output=True, timeout=10,
                )
                assert conflict.returncode == 125 and b"bind failed" in conflict.stderr, conflict
            with socket.socket() as rebound:
                rebound.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                rebound.bind(("127.0.0.1", published))
                rebound.listen(1)
            print(announce.decode() + err.decode(), end="")
            print(f"Guest process CPU during one-second idle interval: {idle_cpu:.1%} of one core")
            print("TCP streams, inbound half-close, DNS, bind conflict and release passed")


if __name__ == "__main__":
    main()
