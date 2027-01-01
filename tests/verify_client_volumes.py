#!/usr/bin/env python3
"""End-to-end verification of Bloodainer named volume lifecycle with real guest disk persistence."""

import http.client
import json
import os
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BLOODAINER = ROOT / "bloodainer"
KERNEL_DIR = Path("/tmp/bloodainer-kernel")
PODMAN = Path("/tmp/ba-ge.SRLeoH/client-tools/podman-6.2.1/usr/bin/podman")


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, sock_path: str, timeout: float = 10.0):
        super().__init__("localhost", timeout=timeout)
        self.sock_path = sock_path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self.sock_path)
        self.sock = s


def api_req(sock_path: str, method: str, path: str, body: dict | None = None):
    conn = UnixHTTPConnection(sock_path)
    headers = {}
    payload = None
    if body is not None:
        payload = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    conn.request(method, path, body=payload, headers=headers)
    resp = conn.getresponse()
    data = resp.read().decode("utf-8", errors="replace")
    conn.close()
    return resp.status, data


def wait_for_sock(sock_path: str, timeout: float = 5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if os.path.exists(sock_path):
            try:
                status, _ = api_req(sock_path, "GET", "/_ping")
                if status == 200:
                    return
            except OSError:
                pass
        time.sleep(0.05)
    raise TimeoutError(f"daemon did not become ready on {sock_path}")


def start_daemon(sock_path: str, state_path: str):
    proc = subprocess.Popen(
        [str(BLOODAINER), "docker-api", sock_path, state_path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    wait_for_sock(sock_path)
    return proc


def stop_daemon(proc: subprocess.Popen):
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def run_guest_plan(kernel: Path, kapk: Path, bbapk: Path, disk: Path, plan_text: str, mode: str, tmp: Path, name: str):
    plan = tmp / f"{name}.plan"
    initrd = tmp / f"{name}.gz"
    plan.write_text(plan_text)
    subprocess.run(
        [str(ROOT / "scripts" / "build-storage-initramfs.sh"), str(kapk), str(bbapk), str(plan), str(initrd)],
        check=True,
    )
    res = subprocess.run(
        [str(BLOODAINER), "guest-disk", str(kernel), str(initrd), str(disk), mode],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if res.returncode != 0 or "BA-STORAGE-OK" not in (res.stdout + res.stderr):
        print(f"--- guest {name} stdout ---\n{res.stdout}")
        print(f"--- guest {name} stderr ---\n{res.stderr}")
        raise RuntimeError(f"guest plan {name} failed (rc={res.returncode})")
    return res.stdout + res.stderr


def main():
    os.umask(0o077)
    assert BLOODAINER.exists(), f"missing signed binary: {BLOODAINER}"
    kernel_src = KERNEL_DIR / "Image"
    kapk_src = KERNEL_DIR / "linux-virt-6.18.71-r0.apk"
    bbapk_src = KERNEL_DIR / "busybox-static.apk"
    assert kernel_src.exists() and kapk_src.exists() and bbapk_src.exists(), "missing pinned kernel inputs"

    nonce = secrets.token_hex(16)
    print(f"nonce={nonce}")

    with tempfile.TemporaryDirectory(prefix="ba-cvol-") as td:
        tmp = Path(td)
        os.chmod(tmp, 0o700)

        # Private copies of pinned Linux inputs
        kernel = tmp / "Image"
        kapk = tmp / "linux-virt.apk"
        bbapk = tmp / "busybox.apk"
        shutil.copy2(kernel_src, kernel)
        shutil.copy2(kapk_src, kapk)
        shutil.copy2(bbapk_src, bbapk)

        sock = str(tmp / "docker.sock")
        state = str(tmp / "state.tsv")
        disk = Path(
            subprocess.check_output(
                [str(ROOT / "scripts" / "create-storage-disk.sh"), str(tmp / "vol.disk")],
                text=True,
            ).strip()
        )
        disk_mode = stat.S_IMODE(os.stat(disk).st_mode)
        assert disk_mode == 0o600, f"expected 0600 disk, got {oct(disk_mode)}"

        # 1. Start disposable daemon & exercise Docker + Libpod volume API
        daemon = start_daemon(sock, state)
        try:
            sock_mode = stat.S_IMODE(os.stat(sock).st_mode)
            assert sock_mode == 0o600, f"expected 0600 socket, got {oct(sock_mode)}"

            st_code, body = api_req(sock, "POST", "/volumes/create", {"Name": "noncevol"})
            assert st_code == 201 and '"Name":"noncevol"' in body, f"create failed: {st_code} {body}"

            st_code, body = api_req(sock, "GET", "/volumes/noncevol")
            assert st_code == 200 and '"Name":"noncevol"' in body, f"inspect failed: {st_code} {body}"

            st_code, body = api_req(sock, "GET", "/libpod/volumes/noncevol/exists")
            assert st_code == 204, f"libpod exists failed: {st_code} {body}"

            st_code, body = api_req(sock, "GET", "/libpod/volumes/noncevol/json")
            assert st_code == 200 and '"Name":"noncevol"' in body, f"libpod inspect failed: {st_code} {body}"

            st_code, body = api_req(sock, "GET", "/libpod/volumes/json")
            assert st_code == 200 and '"Name":"noncevol"' in body, f"libpod list failed: {st_code} {body}"

            if PODMAN.exists():
                res = subprocess.run(
                    [str(PODMAN), "--url", f"unix://{sock}", "volume", "ls"],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                print(f"podman volume ls rc={res.returncode} out={res.stdout.strip()} err={res.stderr.strip()}")
            print("PASS: Docker & Libpod volume create/list/inspect/exists")
        finally:
            stop_daemon(daemon)

        # 2. Write nonce in unprivileged guest BusyBox workload to disk-backed named volume
        write_plan = f"""
dir=$(storage_volume noncevol) || exit 1
umask 077
printf '%s' '{nonce}' > "$dir/nonce" || exit 1
"$bb" chown 65534:65534 "$dir/nonce" || exit 1
[ -f "$dir/nonce" ] || exit 1
"""
        run_guest_plan(kernel, kapk, bbapk, disk, write_plan, "open", tmp, "write")
        print("PASS: Guest wrote fresh nonce to disk-backed named volume noncevol")

        # 3. Cold restart disposable daemon and verify state persistence + read via fresh guest VM
        daemon = start_daemon(sock, state)
        try:
            st_code, body = api_req(sock, "GET", "/libpod/volumes/noncevol/json")
            assert st_code == 200 and '"Name":"noncevol"' in body, f"post-restart inspect failed: {st_code} {body}"
        finally:
            stop_daemon(daemon)

        read_plan = f"""
dir=$(storage_volume noncevol) || exit 1
got=$("$bb" cat "$dir/nonce") || exit 1
echo "READ_NONCE=$got"
[ "$got" = "{nonce}" ] || exit 1
# Verify read-only bind mount rejects writes
"$bb" mkdir -p /tmp/ro_mnt || exit 1
"$bb" mount --bind "$dir" /tmp/ro_mnt || exit 1
"$bb" mount -o remount,ro,bind /tmp/ro_mnt || exit 1
if printf 'bad' > /tmp/ro_mnt/fail 2>/dev/null; then
    echo "RO_WRITE_ALLOWED"
    exit 1
fi
"$bb" umount /tmp/ro_mnt || exit 1
echo "RO_ENFORCED=1"
"""
        out = run_guest_plan(kernel, kapk, bbapk, disk, read_plan, "open", tmp, "read")
        assert f"READ_NONCE={nonce}" in out and "RO_ENFORCED=1" in out
        print("PASS: Cold-restarted guest read exact nonce and enforced read-only mount")

        # 4. Remove volume in guest and verify recreated volume is empty
        recreate_plan = """
storage_volume_remove noncevol || exit 1
dir=$(storage_volume noncevol) || exit 1
[ ! -e "$dir/nonce" ] || exit 1
echo "RECREATED_EMPTY=1"
"""
        out = run_guest_plan(kernel, kapk, bbapk, disk, recreate_plan, "open", tmp, "recreate")
        assert "RECREATED_EMPTY=1" in out
        print("PASS: Removed and recreated volume is empty")

        # 5. API delete and verify 404
        daemon = start_daemon(sock, state)
        try:
            st_code, _ = api_req(sock, "DELETE", "/volumes/noncevol")
            assert st_code == 204, f"delete failed: {st_code}"
            st_code, _ = api_req(sock, "GET", "/volumes/noncevol")
            assert st_code == 404, f"expected 404 after delete, got {st_code}"
            print("PASS: API volume delete & 404 check")
        finally:
            stop_daemon(daemon)

    print("ALL CLIENT-VOLUMES E2E CHECKS PASSED")


if __name__ == "__main__":
    main()
