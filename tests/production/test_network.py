#!/usr/bin/env python3
"""Production contract tests for Bloodainer generic user-defined networking."""
import os
from pathlib import Path
import shutil
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time
import unittest
import uuid


REPO_ROOT = Path(__file__).resolve().parents[2]
RELAY_SRC = REPO_ROOT / "native" / "ba_net_relay.c"


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"closed after {len(buf)}/{n} bytes")
        buf.extend(chunk)
    return bytes(buf)


def _send_frame(sock: socket.socket, payload: bytes) -> None:
    sock.sendall(struct.pack(">H", len(payload)) + payload)


def _recv_frame(sock: socket.socket) -> bytes:
    (length,) = struct.unpack(">H", _recv_exact(sock, 2))
    return _recv_exact(sock, length)


def _wait_for_socket(path: Path, timeout: float = 3.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists() and stat.S_ISSOCK(path.stat().st_mode):
            return
        time.sleep(0.02)
    raise AssertionError(f"relay socket did not appear at {path}")


class Contract(unittest.TestCase):
    """Generic user-defined network relay, isolation, and live nonce contract."""

    def _compile_relay(self, tmpdir: Path) -> Path:
        cc = shutil.which("cc") or shutil.which("clang")
        self.assertIsNotNone(cc, "C compiler required to build ba_net_relay")
        binary = tmpdir / "ba_net_relay"
        subprocess.run(
            [cc, "-O2", "-Wall", "-Wextra", "-DBA_NET_RELAY_MAIN", str(RELAY_SRC), "-o", str(binary)],
            check=True,
            capture_output=True,
            text=True,
        )
        return binary

    def _start_relay(self, binary: Path, sock_path: Path) -> subprocess.Popen:
        proc = subprocess.Popen(
            [str(binary), str(sock_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.addCleanup(self._stop_relay, proc)
        _wait_for_socket(sock_path)
        return proc

    @staticmethod
    def _stop_relay(proc: subprocess.Popen) -> None:
        if proc.poll() is None:
            proc.send_signal(signal.SIGTERM)
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=3)
        for s in (proc.stdout, proc.stderr):
            if s:
                s.close()

    def test_relay_socket_mode_and_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="ba-net-relay-") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            binary = self._compile_relay(root)
            sock1 = root / "net1.sock"
            sock2 = root / "net2.sock"
            p1 = self._start_relay(binary, sock1)
            p2 = self._start_relay(binary, sock2)

            self.assertEqual(stat.S_IMODE(sock1.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(sock2.stat().st_mode), 0o600)

            n1_a = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            n1_b = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            n2_a = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            for s in (n1_a, n1_b, n2_a):
                s.settimeout(0.5)
                self.addCleanup(s.close)

            n1_a.connect(str(sock1))
            n1_b.connect(str(sock1))
            n2_a.connect(str(sock2))

            nonce = f"ba-relay-nonce-{uuid.uuid4().hex}".encode("ascii")
            # Minimal Ethernet-sized frame carrying nonce payload
            frame = b"\x02\x42\xba\x00\x00\x02\x02\x42\xba\x00\x00\x01\x08\x00" + nonce
            _send_frame(n1_a, frame)

            # Same-network peer receives the exact frame
            got = _recv_frame(n1_b)
            self.assertEqual(got, frame)

            # Sender must not receive its own echo
            with self.assertRaises(socket.timeout):
                _recv_frame(n1_a)

            # Second network must stay completely isolated
            with self.assertRaises(socket.timeout):
                _recv_frame(n2_a)

            # SIGTERM cleanly unlinks socket
            self._stop_relay(p1)
            self._stop_relay(p2)
            self.assertFalse(sock1.exists())
            self.assertFalse(sock2.exists())

    def test_generic_network_nonce(self) -> None:
        """Live generic docker network create + peer DNS/nonce contract.

        Requires BLOODAINER_BIN, BLOODAINER_KERNEL_IMAGE,
        BLOODAINER_BUSYBOX_APK, and BLOODAINER_KERNEL_APK in the environment.
        BLOODAINER_NET_ADAPTER is optional for relay-only peer networking.
        """
        required = (
            "BLOODAINER_BIN",
            "BLOODAINER_KERNEL_IMAGE",
            "BLOODAINER_BUSYBOX_APK",
            "BLOODAINER_KERNEL_APK",
        )
        missing = [k for k in required if not os.environ.get(k)]
        if missing:
            self.skipTest(f"live guest artifacts not provided: {', '.join(missing)}")

        engine = Path(os.environ["BLOODAINER_BIN"]).resolve()
        adapter_raw = os.environ.get("BLOODAINER_NET_ADAPTER", "")
        adapter = Path(adapter_raw).resolve() if adapter_raw else None
        image = Path(os.environ["BLOODAINER_KERNEL_IMAGE"]).resolve()
        busybox = Path(os.environ["BLOODAINER_BUSYBOX_APK"]).resolve()
        kernel = Path(os.environ["BLOODAINER_KERNEL_APK"]).resolve()

        with tempfile.TemporaryDirectory(prefix="ba-n-", dir="/tmp") as td:
            root = Path(td)
            os.chmod(root, 0o700)
            for d in ("home", "config", "docker", "context"):
                (root / d).mkdir()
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
                [
                    "bash",
                    str(REPO_ROOT / "scripts" / "build-workload-initramfs.sh"),
                    "--base",
                    "--modules",
                    str(kernel),
                    str(busybox),
                    str(base),
                ],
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

            sock, state = root / "engine.sock", root / "state"
            dlog = (root / "daemon.log").open("w+b")
            daemon_env = dict(env)
            if adapter is not None:
                daemon_env["BLOODAINER_NET_ADAPTER"] = str(adapter)
            daemon = subprocess.Popen(
                [str(engine), "docker-api", str(sock), str(state), str(image), str(base)],
                stdout=dlog,
                stderr=dlog,
                env=daemon_env,
            )
            self.addCleanup(dlog.close)
            self.addCleanup(self._stop_relay, daemon)
            _wait_for_socket(sock, timeout=5.0)

            url = f"unix://{sock}"
            ref = "localhost/bloodainer-bb:net"
            subprocess.run(
                ["docker", "-H", url, "build", "-t", ref, str(context)],
                env=env,
                check=True,
                capture_output=True,
                text=True,
                timeout=30,
            )

            nonce = f"ba-generic-nonce-{uuid.uuid4().hex}"
            subprocess.run(["docker", "-H", url, "network", "create", "ba-net-a"], env=env, check=True)
            subprocess.run(["docker", "-H", url, "network", "create", "ba-net-b"], env=env, check=True)
            subprocess.run(
                [
                    "docker", "-H", url, "run", "-d", "--name", "peer-srv",
                    "--network", "ba-net-a", "--network-alias", "svc",
                    ref, "sh", "-c", f"while true; do printf '{nonce}\\n' | /bin/busybox nc -l -p 9090; done",
                ],
                env=env,
                check=True,
            )
            # In-use network removal must be refused
            rm_busy = subprocess.run(
                ["docker", "-H", url, "network", "rm", "ba-net-a"],
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(rm_busy.returncode, 0)

            # Backend without -p must not publish any host port
            port_out = subprocess.check_output(
                ["docker", "-H", url, "port", "peer-srv"], env=env, text=True
            )
            self.assertEqual(port_out.strip(), "")

            # Same-network peer resolves alias and receives nonce
            cli_out = subprocess.check_output(
                [
                    "docker", "-H", url, "run", "--rm", "--name", "peer-cli",
                    "--network", "ba-net-a", ref, "sh", "-c", "/bin/busybox nc svc 9090",
                ],
                env=env,
                text=True,
                timeout=20,
            )
            self.assertIn(nonce, cli_out)

            # Second network must not reach ba-net-a's svc alias
            iso = subprocess.run(
                [
                    "docker", "-H", url, "run", "--rm", "--name", "peer-iso",
                    "--network", "ba-net-b", ref, "sh", "-c", "/bin/busybox nc -w 2 svc 9090",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotIn(nonce, iso.stdout)


if __name__ == "__main__":
    unittest.main()
