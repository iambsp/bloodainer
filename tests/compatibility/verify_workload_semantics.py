#!/usr/bin/env python3
"""Separate repeatable black-box workload semantics suite for Bloodainer.

Covers (using private disposable sockets/state, never external engines):
1. Named volume retention across cold daemon restart (docker -v write -> restart -> podman --mount read)
2. In-use volume removal refusal & prune preservation
3. Real network creation, scoped inspection, container attachment/discovery, and teardown
4. Compose listing of a running labeled project (fails on empty list)
5. Built-in negative controls proving the assertions reject metadata-only success,
   empty lists, and leaked resources.

Usage:
  python3 tests/compatibility/verify_workload_semantics.py BLOODAINER IMAGE BASE BUSYBOX DOCKER PODMAN
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time


def assert_non_empty_list(items, label):
    if not items:
        raise AssertionError(f"negative-control violation: {label} returned empty list")


def assert_no_leaked_resources(items, names, label):
    leaked = [n for n in names if n in str(items)]
    if leaked:
        raise AssertionError(f"negative-control violation: {label} leaked resources {leaked}")


def assert_metadata_not_sufficient(did_mount_io, label):
    if not did_mount_io:
        raise AssertionError(f"negative-control violation: {label} was metadata-only")


def run_negative_controls():
    """Self-test the suite's own assertion helpers."""
    cases = [
        ("empty_list", lambda: assert_non_empty_list([], "compose ls")),
        ("leaked_resource", lambda: assert_no_leaked_resources("ba-leak", ["ba-leak"], "network ls")),
        ("metadata_only", lambda: assert_metadata_not_sufficient(False, "volume create")),
    ]
    for name, fn in cases:
        try:
            fn()
        except AssertionError:
            pass
        else:
            raise AssertionError(f"negative control {name} failed to raise")
    return True


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "--self-test":
        run_negative_controls()
        print("PASS [negative-controls-self-test]")
        return 0

    if len(sys.argv) != 7:
        raise SystemExit(
            "usage: verify_workload_semantics.py BLOODAINER IMAGE BASE BUSYBOX DOCKER PODMAN"
        )

    engine, image, base, busybox, docker, podman = sys.argv[1:]
    run_negative_controls()
    print("PASS [negative-controls-self-test]")

    results = {}

    with tempfile.TemporaryDirectory(prefix="ba-wsem-", dir="/tmp") as td:
        root = pathlib.Path(td)
        for d in ("home", "config", "docker", "ctx"):
            (root / d).mkdir()
        sock = root / "sock"
        state = root / "state"
        env = {
            "HOME": str(root / "home"),
            "XDG_CONFIG_HOME": str(root / "config"),
            "DOCKER_CONFIG": str(root / "docker"),
            "PATH": os.environ["PATH"],
            "DOCKER_BUILDKIT": "0",
        }
        # Link compose plugin if present (for stock docker compose CLI)
        plugins_dir = root / "docker" / "cli-plugins"
        plugins_dir.mkdir(parents=True, exist_ok=True)
        compose_bin = pathlib.Path("/Applications/OrbStack.app/Contents/MacOS/xbin/docker-compose")
        if compose_bin.exists():
            os.symlink(compose_bin, plugins_dir / "docker-compose")

        bb = subprocess.check_output(["tar", "-xOzf", busybox, "bin/busybox.static"])
        bb_path = root / "ctx" / "busybox"
        bb_path.write_bytes(bb)
        os.chmod(bb_path, 0o755)
        (root / "ctx" / "Dockerfile").write_text(
            'FROM scratch\nCOPY busybox /bin/busybox\nENTRYPOINT ["/bin/busybox"]\n'
        )

        def start_daemon(log_name):
            log = open(root / log_name, "wb")
            p = subprocess.Popen(
                [engine, "docker-api", str(sock), str(state), image, base],
                stdout=log,
                stderr=log,
                env=env,
            )
            for _ in range(100):
                if sock.is_socket():
                    break
                time.sleep(0.05)
            assert sock.is_socket(), "socket not created"
            return p, log

        def run(cmd, timeout=30):
            try:
                return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
            except subprocess.TimeoutExpired:
                return subprocess.CompletedProcess(cmd, 124, "", f"timeout after {timeout}s")

        url = f"unix://{sock}"
        ref = "localhost/ba-wsem:local"

        p, log = start_daemon("d1.log")
        try:
            # Build disposable busybox image
            b = run([docker, "-H", url, "build", "-t", ref, str(root / "ctx")])
            assert b.returncode == 0, f"build failed: {b.stderr}"

            # 1. Named volume write
            vol = "ba-wsem-vol"
            v = run([docker, "-H", url, "volume", "create", vol])
            assert v.returncode == 0, v.stderr
            w = run([
                docker, "-H", url, "run", "--rm", "-v", f"{vol}:/data", ref,
                "sh", "-c", "echo wsem-marker > /data/m.txt && /bin/busybox cat /data/m.txt",
            ])
            did_io = w.returncode == 0 and "wsem-marker" in w.stdout
            assert_metadata_not_sufficient(did_io, "docker volume write")
            results["volume_write"] = "PASS" if did_io else f"FAIL rc={w.returncode}"

            # 2. In-use volume removal refusal & prune preservation
            holder = "ba-wsem-holder"
            c = run([docker, "-H", url, "create", "--name", holder, "-v", f"{vol}:/data", ref, "sleep", "30"])
            if c.returncode == 0:
                rm_in_use = run([docker, "-H", url, "volume", "rm", vol])
                prune = run([docker, "-H", url, "volume", "prune", "-f"])
                vls = run([docker, "-H", url, "volume", "ls", "-q"])
                refused = rm_in_use.returncode != 0
                preserved = vol in vls.stdout
                if refused and preserved:
                    print("PASS [volume-in-use-refusal-and-prune]")
                    results["volume_in_use_refusal_and_prune"] = "PASS"
                else:
                    msg = f"FAIL refused={refused} (rm_rc={rm_in_use.returncode}) preserved={preserved} (prune_rc={prune.returncode})"
                    print(f"FAIL [volume-in-use-refusal-and-prune] {msg}")
                    results["volume_in_use_refusal_and_prune"] = msg
                run([docker, "-H", url, "rm", "-f", holder])
            else:
                msg = f"FAIL holder create rc={c.returncode} err={c.stderr.strip()[:120]}"
                print(f"FAIL [volume-in-use-refusal-and-prune] {msg}")
                results["volume_in_use_refusal_and_prune"] = msg

            # 3. Network scoped discovery & teardown
            net = "ba-wsem-net"
            ncreate = run([docker, "-H", url, "network", "create", net])
            ninsp = run([docker, "-H", url, "network", "inspect", net])
            nrm = run([docker, "-H", url, "network", "rm", net])
            nls = run([docker, "-H", url, "network", "ls"])
            if ncreate.returncode == 0 and ninsp.returncode == 0 and nrm.returncode == 0:
                assert_no_leaked_resources(nls.stdout, [net], "network ls")
                # Mark traffic discovery explicitly unverified/failed unless real peer traffic passes
                msg = "FAIL metadata_and_teardown_only (no guest peer traffic verified)"
                print(f"FAIL [network-traffic-and-discovery] {msg}")
                results["network_traffic_and_discovery"] = msg
            else:
                msg = f"FAIL create={ncreate.returncode} inspect={ninsp.returncode} rm={nrm.returncode}"
                print(f"FAIL [network-traffic-and-discovery] {msg}")
                results["network_traffic_and_discovery"] = msg

            # 4. Compose listing of a running labeled project
            comp_ctr = "ba-wsem-compose-svc"
            cc = run([
                docker, "-H", url, "run", "-d", "--name", comp_ctr,
                "--label", "com.docker.compose.project=ba-wsem-proj",
                "--label", "com.docker.compose.service=web",
                ref, "sleep", "30",
            ])
            cls = run([docker, "-H", url, "compose", "ls", "--format", "json"])
            try:
                projects = json.loads(cls.stdout) if cls.stdout.strip() else []
                assert_non_empty_list(projects, "compose ls")
                if any(p.get("Name") == "ba-wsem-proj" for p in projects if isinstance(p, dict)):
                    print("PASS [compose-ls-running-labeled-project]")
                    results["compose_ls_running_labeled_project"] = "PASS"
                else:
                    msg = f"FAIL project not in compose ls: {projects}"
                    print(f"FAIL [compose-ls-running-labeled-project] {msg}")
                    results["compose_ls_running_labeled_project"] = msg
            except Exception as exc:
                msg = f"FAIL {exc} (create_rc={cc.returncode} ls_rc={cls.returncode} out={cls.stdout.strip()[:120]})"
                print(f"FAIL [compose-ls-running-labeled-project] {msg}")
                results["compose_ls_running_labeled_project"] = msg
            finally:
                run([docker, "-H", url, "rm", "-f", comp_ctr])
        finally:
            p.kill()
            p.wait(timeout=5)
            log.close()
            if sock.exists():
                sock.unlink()

        # Cold restart: verify named volume persistence via podman --mount
        p2, log2 = start_daemon("d2.log")
        try:
            r = run([
                podman, "--url", url, "run", "--rm",
                "--mount", f"type=volume,src={vol},dst=/data",
                ref, "cat", "/data/m.txt",
            ])
            if r.returncode == 0 and "wsem-marker" in r.stdout:
                print("PASS [volume-cold-restart-retention]")
                results["volume_cold_restart_retention"] = "PASS"
            else:
                msg = f"FAIL rc={r.returncode} out={r.stdout.strip()!r} err={r.stderr.strip()[:120]!r}"
                print(f"FAIL [volume-cold-restart-retention] {msg}")
                results["volume_cold_restart_retention"] = msg
        finally:
            p2.kill()
            p2.wait(timeout=5)
            log2.close()

    passed = sum(1 for v in results.values() if v == "PASS")
    failed = len(results) - passed
    print(f"=== Workload Semantics Summary: PASS={passed} FAIL={failed} ===")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
