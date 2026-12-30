#!/usr/bin/env python3
"""Exercise two disposable Linux workloads against private host UDP sockets."""
import errno
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import tempfile
from threading import Thread
import time


def main():
    binary, image, busybox, kernel_apk = map(lambda arg: Path(arg).resolve(), sys.argv[1:])
    repo = Path(__file__).resolve().parent.parent
    with tempfile.TemporaryDirectory(prefix="ba-net-") as tmp:
        scratch = Path(tmp)
        root = scratch / "root"
        (root / "bin").mkdir(parents=True)
        bb = root / "bin/busybox"
        bb.write_bytes(subprocess.check_output(["tar", "-xOzf", busybox, "bin/busybox.static"]))
        bb.chmod(0o755)
        names = subprocess.check_output(["tar", "-tzf", kernel_apk], text=True).splitlines()
        for module in ("virtio_mmio", "failover", "net_failover", "virtio_net"):
            entry, = [name for name in names if name.endswith(f"/{module}.ko.gz")]
            (scratch / f"{module}.ko.gz").write_bytes(
                subprocess.check_output(["tar", "-xOzf", kernel_apk, entry])
            )
        for index in range(2):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as endpoint:
                endpoint.bind(("127.0.0.1", 0))
                endpoint.settimeout(15)
                port = endpoint.getsockname()[1]
                request = f"guest-{index}".encode()
                response = f"host-{index}".encode()
                received = []

                def echo():
                    try:
                        data, peer = endpoint.recvfrom(1024)
                        received.append(data)
                        if index == 0:
                            endpoint.sendto(response, peer)
                            return
                        guest.send_signal(signal.SIGSTOP)
                        try:
                            time.sleep(0.2)
                            endpoint.sendto(response, peer)
                        finally:
                            guest.send_signal(signal.SIGCONT)
                    except TimeoutError:
                        pass

                archive = scratch / "workload.gz"
                command = (
                    f"{{ printf guest-{index}; /bin/busybox sleep 3; }} | "
                    f"/bin/busybox nc -u -w 4 10.0.2.2 {port}"
                )
                subprocess.run([
                    "bash", repo / "scripts/build-workload-initramfs.sh",
                    busybox, root, archive, "/bin/busybox", "sh", "-c", command,
                ], check=True, env={**os.environ, "BLOODAINER_NET_MODULES": tmp})
                args = [binary, "guest-run", image, archive, str(port)]
                with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as guest:
                    service = Thread(target=echo, daemon=True)
                    service.start()
                    try:
                        stdout, stderr = guest.communicate(timeout=35)
                    except subprocess.TimeoutExpired:
                        guest.kill()
                        raise
                    run = subprocess.CompletedProcess(args, guest.returncode, stdout, stderr)
                service.join()
                print(run.stderr.decode(errors="replace"), end="")
                assert received == [request], (received, run)
                assert run.returncode == 0 and run.stdout == response, run
                counters = re.search(rb"GUEST_NET tx=(\d+) rx=(\d+) drops=(\d+)", run.stderr)
                assert counters and int(counters[1]) >= 2 and int(counters[2]) >= 2, run

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as endpoint:
            endpoint.bind(("127.0.0.1", 0))
            endpoint.settimeout(15)
            port = endpoint.getsockname()[1]
            subprocess.run([
                "bash", repo / "scripts/build-workload-initramfs.sh",
                busybox, root, archive, "/bin/busybox", "sh", "-c",
                f"{{ printf cancel; /bin/busybox sleep 20; }} | "
                f"/bin/busybox nc -u -w 20 10.0.2.2 {port}",
            ], check=True, env={**os.environ, "BLOODAINER_NET_MODULES": tmp})
            with subprocess.Popen([binary, "guest-run", image, archive, str(port)]) as guest:
                try:
                    data, peer = endpoint.recvfrom(1024)
                    assert data == b"cancel", data
                    assert peer[0] == "127.0.0.1"
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as conflict:
                        try:
                            conflict.bind(peer)
                        except OSError as error:
                            assert error.errno == errno.EADDRINUSE, error
                        else:
                            raise AssertionError("live guest UDP socket address was available")
                    guest.terminate()
                    assert guest.wait(timeout=5) == -signal.SIGTERM
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as rebound:
                        rebound.bind(peer)
                finally:
                    if guest.poll() is None:
                        guest.kill()
        print("Verified two UDP payload round trips, process stop/resume and socket release after SIGTERM")


if __name__ == "__main__":
    main()
