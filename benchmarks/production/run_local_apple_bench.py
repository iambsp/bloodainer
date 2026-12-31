#!/usr/bin/env python3
"""Reproducible local Apple Silicon M1 benchmark suite for Bloodainer.

Measures real, single-host metrics using disposable mode-0700 scratch directories:
1. Daemon cold-start to /_ping ready (10 reset trials)
2. Control-plane API latency (/v1.45/info, /v1.45/version, /v1.45/containers/json)
3. Physical RSS footprint (idle daemon vs post image-load + container lifecycle)
4. Image interop round-trip (POST /images/load + GET /images/{name}/get + SHA-256 check)
5. reclaim-bench 64 (RemapZero vs per-16 KiB MADV_FREE; capped at 64 MiB)
6. Ops backup/restore RTO (ops/backup_restore.py round-trip timing if present)

Python stdlib only. Never touches ~/.bloodainer or active Docker/Podman contexts.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import http.client
import io
import json
import math
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path
from typing import Any


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 client over a Unix domain socket."""

    def __init__(self, socket_path: str, timeout: float = 10.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self._socket_path)
        self.sock = sock


def unix_request(
    sock_path: str,
    method: str,
    path: str,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 15.0,
) -> tuple[int, bytes, dict[str, str]]:
    conn = UnixHTTPConnection(sock_path, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, data, resp_headers
    finally:
        conn.close()


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = (p / 100.0) * (len(s) - 1)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return s[lo]
    frac = idx - lo
    return s[lo] * (1.0 - frac) + s[hi] * frac


def summarize_ms(samples_ms: list[float]) -> dict[str, float]:
    return {
        "count": len(samples_ms),
        "min_ms": round(min(samples_ms), 3),
        "p50_ms": round(percentile(samples_ms, 50), 3),
        "p95_ms": round(percentile(samples_ms, 95), 3),
        "p99_ms": round(percentile(samples_ms, 99), 3),
        "max_ms": round(max(samples_ms), 3),
        "mean_ms": round(sum(samples_ms) / len(samples_ms), 3),
    }


def run_cmd(cmd: list[str], cwd: str | None = None, timeout: int = 60) -> str:
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        check=True,
    )
    return proc.stdout.strip()


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_host_metadata(repo_root: Path, binary_path: str) -> dict[str, Any]:
    def safe_cmd(cmd: list[str]) -> str:
        try:
            return run_cmd(cmd, cwd=str(repo_root), timeout=15)
        except Exception as exc:
            return f"unavailable: {exc}"

    blood_bin = shutil.which("blood")
    blood_sha256 = sha256_file(blood_bin) if blood_bin and os.path.isfile(blood_bin) else None
    blood_version = safe_cmd([blood_bin, "--version"]) if blood_bin else "unavailable"

    mem_bytes_raw = safe_cmd(["sysctl", "-n", "hw.memsize"])
    ncpu_raw = safe_cmd(["sysctl", "-n", "hw.ncpu"])

    return {
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "git_commit": safe_cmd(["git", "rev-parse", "HEAD"]),
        "git_branch": safe_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"]),
        "binary_sha256": sha256_file(binary_path),
        "compiler_path": blood_bin,
        "compiler_sha256": blood_sha256,
        "compiler_version": blood_version,
        "hw_model": safe_cmd(["sysctl", "-n", "hw.model"]),
        "cpu_brand": safe_cmd(["sysctl", "-n", "machdep.cpu.brand_string"]),
        "ncpu": int(ncpu_raw) if ncpu_raw.isdigit() else ncpu_raw,
        "mem_bytes": int(mem_bytes_raw) if mem_bytes_raw.isdigit() else mem_bytes_raw,
        "os_product": safe_cmd(["sw_vers", "-productName"]),
        "os_version": safe_cmd(["sw_vers", "-productVersion"]),
        "os_build": safe_cmd(["sw_vers", "-buildVersion"]),
        "uname": safe_cmd(["uname", "-a"]),
    }


def get_rss_kib(pid: int) -> int:
    out = run_cmd(["ps", "-o", "rss=", "-p", str(pid)], timeout=5)
    return int(out.strip())


def wait_for_ping(sock_path: str, timeout_s: float = 10.0) -> float:
    t0 = time.monotonic()
    deadline = t0 + timeout_s
    while time.monotonic() < deadline:
        if os.path.exists(sock_path):
            try:
                status, body, _ = unix_request(sock_path, "GET", "/_ping", timeout=1.0)
                if status == 200 and b"OK" in body:
                    return (time.monotonic() - t0) * 1000.0
            except OSError:
                pass
        time.sleep(0.002)
    raise TimeoutError(f"Timed out waiting for /_ping on {sock_path}")


def start_daemon(binary_path: str, sock_path: str, state_path: str) -> tuple[subprocess.Popen[bytes], float]:
    proc = subprocess.Popen(
        [binary_path, "docker-api", sock_path, state_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        elapsed_ms = wait_for_ping(sock_path, timeout_s=10.0)
        return proc, elapsed_ms
    except Exception:
        stop_daemon(proc)
        raise


def stop_daemon(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3.0)


def bench_cold_start(binary_path: str, scratch_dir: str, trials: int = 10) -> dict[str, Any]:
    samples_ms: list[float] = []
    for i in range(trials):
        trial_dir = os.path.join(scratch_dir, f"cold-{i}")
        os.makedirs(trial_dir, mode=0o700, exist_ok=True)
        sock_path = os.path.join(trial_dir, "docker.sock")
        state_path = os.path.join(trial_dir, "state.tsv")
        proc, elapsed_ms = start_daemon(binary_path, sock_path, state_path)
        stop_daemon(proc)
        samples_ms.append(elapsed_ms)
    return {
        "trials": trials,
        "samples_ms": [round(x, 3) for x in samples_ms],
        "summary": summarize_ms(samples_ms),
    }


def bench_control_plane(sock_path: str, requests_per_endpoint: int = 100) -> dict[str, Any]:
    endpoints = ["/v1.45/info", "/v1.45/version", "/v1.45/containers/json"]
    results: dict[str, Any] = {}
    for ep in endpoints:
        # One warmup request
        status, _, _ = unix_request(sock_path, "GET", ep, timeout=5.0)
        if status != 200:
            raise RuntimeError(f"Warmup {ep} returned HTTP {status}")
        latencies_ms: list[float] = []
        t_start = time.monotonic()
        for _ in range(requests_per_endpoint):
            t0 = time.monotonic()
            status, _, _ = unix_request(sock_path, "GET", ep, timeout=5.0)
            elapsed_ms = (time.monotonic() - t0) * 1000.0
            if status != 200:
                raise RuntimeError(f"{ep} returned HTTP {status}")
            latencies_ms.append(elapsed_ms)
        total_s = time.monotonic() - t_start
        summary = summarize_ms(latencies_ms)
        summary["req_per_sec"] = round(requests_per_endpoint / total_s, 2) if total_s > 0 else 0.0
        results[ep] = summary
    return results


def build_minimal_docker_save_tar(repo_tag: str = "bench-interop:local") -> tuple[bytes, str, str]:
    """Build a deterministic minimal Docker-save tarball with one layer and config."""
    # Layer tar containing a single deterministic file
    layer_buf = io.BytesIO()
    with tarfile.open(fileobj=layer_buf, mode="w") as ltar:
        payload = b"bloodainer-wave9-interop-test\n"
        info = tarfile.TarInfo(name="hello.txt")
        info.size = len(payload)
        info.mode = 0o644
        info.mtime = 0
        ltar.addfile(info, io.BytesIO(payload))
    layer_bytes = layer_buf.getvalue()
    layer_sha256 = hashlib.sha256(layer_bytes).hexdigest()

    config_obj = {
        "architecture": "arm64",
        "os": "linux",
        "config": {"Cmd": ["/bin/sh"]},
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{layer_sha256}"]},
    }
    config_bytes = json.dumps(config_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    config_sha256 = hashlib.sha256(config_bytes).hexdigest()
    config_name = f"{config_sha256}.json"
    layer_name = f"{layer_sha256}/layer.tar"

    manifest_obj = [
        {
            "Config": config_name,
            "RepoTags": [repo_tag],
            "Layers": [layer_name],
        }
    ]
    manifest_bytes = json.dumps(manifest_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")

    out_buf = io.BytesIO()
    with tarfile.open(fileobj=out_buf, mode="w") as dtar:
        for name, data in (
            (config_name, config_bytes),
            (layer_name, layer_bytes),
            ("manifest.json", manifest_bytes),
        ):
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o644
            info.mtime = 0
            dtar.addfile(info, io.BytesIO(data))
    tar_bytes = out_buf.getvalue()
    tar_sha256 = hashlib.sha256(tar_bytes).hexdigest()
    return tar_bytes, tar_sha256, layer_sha256


def bench_image_interop_and_lifecycle(sock_path: str, pid: int) -> dict[str, Any]:
    rss_idle_kib = get_rss_kib(pid)
    repo_tag = "bench-interop:local"
    tar_bytes, input_tar_sha256, input_layer_sha256 = build_minimal_docker_save_tar(repo_tag)

    t0 = time.monotonic()
    load_status, load_body, _ = unix_request(
        sock_path,
        "POST",
        "/v1.45/images/load?quiet=1",
        body=tar_bytes,
        headers={"Content-Type": "application/x-tar", "Content-Length": str(len(tar_bytes))},
        timeout=30.0,
    )
    load_ms = (time.monotonic() - t0) * 1000.0

    get_ms = None
    get_status = None
    exported_bytes_len = None
    exported_tar_sha256 = None
    layer_digest_matched = False
    if load_status == 200:
        t1 = time.monotonic()
        get_status, get_body, _ = unix_request(
            sock_path,
            "GET",
            f"/v1.45/images/{repo_tag}/get",
            timeout=30.0,
        )
        get_ms = (time.monotonic() - t1) * 1000.0
        if get_status == 200:
            exported_bytes_len = len(get_body)
            exported_tar_sha256 = hashlib.sha256(get_body).hexdigest()
            try:
                with tarfile.open(fileobj=io.BytesIO(get_body), mode="r:*") as etar:
                    for member in etar.getmembers():
                        if member.name.endswith("layer.tar") or member.name.endswith(".tar"):
                            fh = etar.extractfile(member)
                            if fh is not None:
                                ldata = fh.read()
                                if hashlib.sha256(ldata).hexdigest() == input_layer_sha256:
                                    layer_digest_matched = True
                                    break
            except Exception:
                layer_digest_matched = False

    # Container create -> inspect -> remove
    create_payload = json.dumps({"Image": repo_tag, "Cmd": ["/bin/sh"]}).encode("utf-8")
    create_status, create_body, _ = unix_request(
        sock_path,
        "POST",
        "/v1.45/containers/create?name=bench-ctr",
        body=create_payload,
        headers={"Content-Type": "application/json", "Content-Length": str(len(create_payload))},
        timeout=15.0,
    )
    inspect_status = None
    remove_status = None
    ctr_id = None
    if create_status in (200, 201):
        try:
            ctr_id = json.loads(create_body.decode("utf-8")).get("Id")
        except Exception:
            ctr_id = "bench-ctr"
        if ctr_id:
            inspect_status, _, _ = unix_request(sock_path, "GET", f"/v1.45/containers/{ctr_id}/json", timeout=10.0)
            remove_status, _, _ = unix_request(sock_path, "DELETE", f"/v1.45/containers/{ctr_id}?force=1", timeout=10.0)

    rss_after_kib = get_rss_kib(pid)

    return {
        "rss": {
            "idle_kib": rss_idle_kib,
            "idle_mib": round(rss_idle_kib / 1024.0, 2),
            "after_interop_and_lifecycle_kib": rss_after_kib,
            "after_interop_and_lifecycle_mib": round(rss_after_kib / 1024.0, 2),
            "delta_kib": rss_after_kib - rss_idle_kib,
        },
        "image_interop": {
            "repo_tag": repo_tag,
            "input_tar_bytes": len(tar_bytes),
            "input_tar_sha256": input_tar_sha256,
            "input_layer_sha256": input_layer_sha256,
            "load_http_status": load_status,
            "load_ms": round(load_ms, 3),
            "load_body_preview": load_body.decode("utf-8", errors="replace")[:200],
            "get_http_status": get_status,
            "get_ms": round(get_ms, 3) if get_ms is not None else None,
            "exported_tar_bytes": exported_bytes_len,
            "exported_tar_sha256": exported_tar_sha256,
            "layer_digest_matched": layer_digest_matched,
        },
        "container_lifecycle": {
            "create_http_status": create_status,
            "inspect_http_status": inspect_status,
            "remove_http_status": remove_status,
        },
    }


def bench_reclaim(binary_path: str, mib: int = 64) -> dict[str, Any]:
    if mib > 64:
        raise ValueError("reclaim-bench capped at 64 MiB on 8 GiB M1 host")
    t0 = time.monotonic()
    out = run_cmd([binary_path, "reclaim-bench", str(mib)], timeout=60)
    wall_ms = (time.monotonic() - t0) * 1000.0
    parsed: dict[str, Any] = {}
    for line in out.splitlines():
        m = re.match(r"^\s*([A-Za-z0-9_]+)\s*[:=]\s*(.+?)\s*$", line)
        if m:
            parsed[m.group(1)] = m.group(2)
    return {
        "size_mib": mib,
        "wall_ms": round(wall_ms, 3),
        "raw_output": out,
        "parsed_lines": parsed,
    }


def bench_ops_backup_restore(repo_root: Path, state_dir: str, scratch_dir: str) -> dict[str, Any]:
    ops_path = repo_root / "ops" / "backup_restore.py"
    if not ops_path.is_file():
        return {"skipped": True, "reason": "ops/backup_restore.py not present"}

    sys.path.insert(0, str(repo_root))
    from ops import backup_restore

    backup_dir = os.path.join(scratch_dir, "ops-backup")
    restore_dir = os.path.join(scratch_dir, "ops-restore")
    os.makedirs(backup_dir, mode=0o700, exist_ok=True)
    os.makedirs(restore_dir, mode=0o700, exist_ok=True)

    t0 = time.monotonic()
    create_res = backup_restore.create_backup(state_dir, backup_dir)
    t1 = time.monotonic()
    verify_res = backup_restore.verify_backup(backup_dir)
    t2 = time.monotonic()
    restore_res = backup_restore.restore_to_empty(backup_dir, restore_dir)
    t3 = time.monotonic()

    return {
        "skipped": False,
        "create_ms": round((t1 - t0) * 1000.0, 3),
        "verify_ms": round((t2 - t1) * 1000.0, 3),
        "restore_ms": round((t3 - t2) * 1000.0, 3),
        "total_rto_ms": round((t3 - t0) * 1000.0, 3),
        "backup_result": {k: v for k, v in create_res.items() if k != "files"},
        "verify_result": verify_res,
        "restore_result": {k: v for k, v in restore_res.items() if k != "files"},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run local Apple Silicon M1 Bloodainer benchmarks.")
    parser.add_argument("--binary", required=True, help="Path to built & ad-hoc signed bloodainer binary")
    parser.add_argument("--out-json", required=True, help="Output path for raw benchmark JSON")
    parser.add_argument("--cold-trials", type=int, default=10, help="Number of daemon cold-start trials")
    parser.add_argument("--api-requests", type=int, default=100, help="Requests per control-plane endpoint")
    parser.add_argument("--reclaim-mib", type=int, default=64, help="reclaim-bench MiB size (max 64)")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parents[2]
    binary_path = os.path.abspath(args.binary)
    if not os.path.isfile(binary_path):
        raise FileNotFoundError(f"Binary not found: {binary_path}")

    scratch_dir = tempfile.mkdtemp(prefix="bloodainer-bench-")
    os.chmod(scratch_dir, 0o700)
    try:
        metadata = collect_host_metadata(repo_root, binary_path)
        cold_start = bench_cold_start(binary_path, scratch_dir, trials=args.cold_trials)

        live_dir = os.path.join(scratch_dir, "live")
        os.makedirs(live_dir, mode=0o700, exist_ok=True)
        sock_path = os.path.join(live_dir, "docker.sock")
        state_path = os.path.join(live_dir, "state.tsv")
        proc, _ = start_daemon(binary_path, sock_path, state_path)
        try:
            control_plane = bench_control_plane(sock_path, requests_per_endpoint=args.api_requests)
            interop_and_rss = bench_image_interop_and_lifecycle(sock_path, proc.pid)
        finally:
            stop_daemon(proc)

        reclaim = bench_reclaim(binary_path, mib=args.reclaim_mib)
        ops_rto = bench_ops_backup_restore(repo_root, live_dir, scratch_dir)

        report = {
            "schema_version": 1,
            "suite": "wave9-bench-local",
            "metadata": metadata,
            "limitations": [
                "Single 8 GiB Apple Silicon M1 Mac host.",
                "N=1 workload; no N=10/20/50 multi-VM extrapolation performed.",
                "Docker Desktop / Podman machine head-to-head comparison requires a separate dedicated higher-RAM host.",
                "reclaim-bench capped at 64 MiB to avoid memory pressure on 8 GiB host.",
            ],
            "results": {
                "cold_start_to_ping": cold_start,
                "control_plane_api": control_plane,
                "rss_footprint": interop_and_rss["rss"],
                "image_interop_round_trip": interop_and_rss["image_interop"],
                "container_lifecycle": interop_and_rss["container_lifecycle"],
                "reclaim_bench": reclaim,
                "ops_backup_restore_rto": ops_rto,
            },
        }

        out_path = Path(args.out_json)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {out_path}")
        return 0
    finally:
        shutil.rmtree(scratch_dir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
