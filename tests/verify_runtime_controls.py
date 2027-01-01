#!/usr/bin/env python3
"""Automated regression test for bloodainer runtime controls on Apple Silicon."""
from __future__ import annotations

import http.client
import json
import os
import pathlib
import socket
import stat
import subprocess
import sys
import tempfile
import time


class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: int = 10) -> None:
        super().__init__("localhost", timeout=timeout)
        self.sock_path = path

    def connect(self) -> None:
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.sock_path)


def http_req(sock_path: str, method: str, path: str, body: dict | None = None) -> tuple[int, str]:
    conn = UnixHTTPConnection(sock_path)
    hdrs = {"Host": "localhost"}
    raw = None
    if body is not None:
        raw = json.dumps(body).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(raw))
    conn.request(method, path, body=raw, headers=hdrs)
    resp = conn.getresponse()
    data = resp.read().decode("utf-8", "replace")
    conn.close()
    return resp.status, data


def main() -> int:
    repo = pathlib.Path(__file__).resolve().parent.parent
    exe = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else repo / "bloodainer"
    assert exe.exists(), f"missing binary: {exe}"

    # 1. Signing & hypervisor entitlement check
    ent = subprocess.run(
        ["codesign", "-d", "--entitlements", "-", str(exe)],
        capture_output=True, text=True, check=True,
    )
    assert "com.apple.security.hypervisor" in ent.stdout, ent.stdout
    print("PASS signing: com.apple.security.hypervisor entitlement present")

    # 2. OCI spec model defaults
    spec_res = subprocess.run(
        [str(exe), "oci-spec", "ctrl-probe", "localhost/probe:latest", "64"],
        capture_output=True, text=True, check=True,
    )
    spec = json.loads(spec_res.stdout)
    assert spec["ociVersion"] == "1.2.0"
    assert spec["process"]["noNewPrivileges"] is True
    assert spec["root"]["readonly"] is True
    assert "SCMP_ARCH_AARCH64" in spec["linux"]["seccomp"]["architectures"]
    assert "CAP_SYS_ADMIN" not in spec_res.stdout
    assert "io_uring_setup" in spec_res.stdout
    print("PASS oci-spec: v1.2.0, noNewPrivileges=true, readonly=true, SCMP_ARCH_AARCH64, no CAP_SYS_ADMIN")

    # 3. Guest supervisor vs OCI workload launcher source observations
    run_init = (repo / "guest" / "run-init.sh").read_text(encoding="utf-8")
    launch_s = (repo / "guest" / "launch.S").read_text(encoding="utf-8")
    assert "+cpu +memory +pids" in run_init and "cpu.max" in run_init and "100000 100000" in run_init
    assert "67108864" in run_init and "memory.max" in run_init
    assert "16" in run_init and "pids.max" in run_init
    assert "isolation=-mpnuf" in run_init
    assert "cgroup.kill" in run_init and 'rmdir "$cg"' in run_init
    assert "poweroff -f" in run_init
    assert "setgroups(0, NULL)" in launch_s
    assert "setresgid" in launch_s and "setresuid" in launch_s and "#65534" in launch_s
    assert "PR_SET_NO_NEW_PRIVS" in launch_s
    assert "PR_SET_SECCOMP" in launch_s and "SECCOMP_MODE_FILTER" in launch_s
    assert "chroot" in launch_s and "chdir" in launch_s
    print("PASS guest-config: cpu.max, memory.max, pids.max, unshare, UID/GID 65534, NNP, SECCOMP_MODE_FILTER")

    # 4. Log redaction source check
    json_util = (repo / "json_util.blood").read_text(encoding="utf-8")
    assert "pub fn redact_log_line" in json_util
    print("PASS log-redaction: redact_log_line present (unit-tested in log_redaction_tests.blood)")

    # 5. Two concurrent private docker-api daemons: 0600 sockets + loopback-only enforcement before state mutation
    with tempfile.TemporaryDirectory(prefix="ba-ctrl-reg-") as td:
        tdir = pathlib.Path(td)
        s1, st1 = tdir / "w1.sock", tdir / "w1.tsv"
        s2, st2 = tdir / "w2.sock", tdir / "w2.tsv"
        p1 = subprocess.Popen([str(exe), "docker-api", str(s1), str(st1)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p2 = subprocess.Popen([str(exe), "docker-api", str(s2), str(st2)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            for s in (s1, s2):
                for _ in range(50):
                    if s.exists():
                        break
                    time.sleep(0.05)
                assert s.exists(), f"socket missing: {s}"
                st = os.stat(s)
                assert stat.S_IMODE(st.st_mode) == 0o600, oct(st.st_mode)
                assert st.st_uid == os.getuid(), st.st_uid
                code, body = http_req(str(s), "GET", "/_bloodainer/health")
                assert code == 200 and '"rootless":true' in body, (code, body)
                # Exercise diagnostic sink log redaction with a synthetic marker in the path.
                http_req(str(s), "GET", "/_bloodainer/diag/token=SYNTH_DIAG_SECRET_99")
                # Non-loopback HostIp must be rejected BEFORE creating a container record.
                bad_code, bad_body = http_req(str(s), "POST", "/containers/create?name=bad-ip", {
                    "Image": "localhost/probe:latest",
                    "HostConfig": {"PortBindings": {"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]}},
                })
                assert bad_code == 501, (bad_code, bad_body)
                list_code, list_body = http_req(str(s), "GET", "/containers/json?all=true")
                assert list_code == 200 and json.loads(list_body) == [], (list_code, list_body)
                # Loopback HostIp must succeed.
                ok_code, ok_body = http_req(str(s), "POST", "/containers/create?name=ok-ip", {
                    "Image": "localhost/probe:latest",
                    "HostConfig": {"PortBindings": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": ""}]}},
                })
                assert ok_code == 201, (ok_code, ok_body)
            print("PASS concurrent-daemons: 2 private 0600 sockets, non-loopback rejected (501) before state mutation")
        finally:
            stderr_logs = []
            for p in (p1, p2):
                p.terminate()
                try:
                    _, err = p.communicate(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    _, err = p.communicate(timeout=3)
                stderr_logs.append(err.decode("utf-8", "replace"))
            for log in stderr_logs:
                assert "SYNTH_DIAG_SECRET_99" not in log, f"secret leaked in daemon log: {log}"
                assert "token=[REDACTED]" in log, f"redaction marker missing in daemon log: {log}"
            print("PASS diag-redaction: synthetic token masked as token=[REDACTED] in daemon stderr")

    # 6. Two concurrent HVF vm-smoke workloads
    v1 = subprocess.Popen([str(exe), "vm-smoke"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    v2 = subprocess.Popen([str(exe), "vm-smoke"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out1, err1 = v1.communicate(timeout=20)
    out2, err2 = v2.communicate(timeout=20)
    assert v1.returncode == 0 and "PASS vm-smoke" in out1, (v1.returncode, out1, err1)
    assert v2.returncode == 0 and "PASS vm-smoke" in out2, (v2.returncode, out2, err2)
    print("PASS concurrent-hvf: 2 concurrent vm-smoke HVF workloads exited 0")

    print("ALL RUNTIME CONTROL REGRESSION CHECKS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
