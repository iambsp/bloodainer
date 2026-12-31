#!/usr/bin/env python3
"""Run both stock clients against one disposable, local-only Bloodainer socket."""
import os
import pathlib
import subprocess
import sys
import tempfile
import time

if len(sys.argv) != 6:
    raise SystemExit("usage: verify_stock_guest.py BLOODAINER IMAGE SUPERVISOR DOCKER PODMAN")
engine, image, supervisor, docker, podman = map(lambda s: os.path.abspath(s), sys.argv[1:])
repo = pathlib.Path(__file__).resolve().parent.parent
with tempfile.TemporaryDirectory(prefix="ba-stock-", dir="/tmp") as directory:
    root = pathlib.Path(directory)
    for folder in ("home", "config", "docker", "context"):
        (root / folder).mkdir()
    sock = root / "sock"
    env = {"HOME": str(root / "home"), "XDG_CONFIG_HOME": str(root / "config"),
           "DOCKER_CONFIG": str(root / "docker"), "PATH": os.defpath}
    url = "unix://" + str(sock)
    docker_cmd = [docker, "-H", url]
    podman_cmd = [podman, "--url", url]
    ref = "localhost/bloodainer-probe:local"
    marker = b"stock client guest marker\n"
    error = b"guest probe stderr\n"
    context = root / "context"
    subprocess.run([sys.executable, repo / "scripts/build-arm64-elf.py",
                    repo / "tests/fixtures/probe.S", context / "probe"], check=True)
    (context / "marker").write_bytes(marker)
    (context / "Dockerfile").write_text(
        'FROM scratch\nCOPY probe /probe\nCOPY marker /marker\nENTRYPOINT ["/probe"]\nCMD ["37"]\n'
    )
    with (root / "daemon.log").open("wb") as log:
        daemon = subprocess.Popen([engine, "docker-api", sock, root / "state", image, supervisor],
                                  stdout=log, stderr=log, env=env)
        def run(client, *arguments, status=0, extra_env=None):
            result = subprocess.run([*client, *arguments], capture_output=True, timeout=40,
                                    env=env | (extra_env or {}))
            assert result.returncode == status, result
            return result
        try:
            for _ in range(100):
                if sock.is_socket():
                    break
                time.sleep(0.03)
            assert sock.is_socket()
            run(docker_cmd, "build", "-t", ref, context, extra_env={"DOCKER_BUILDKIT": "0"})
            for label, client in (("docker", docker_cmd), ("podman", podman_cmd)):
                default = run(client, "run", "--rm", "--pull=never", ref, status=37)
                assert (default.stdout, default.stderr) == (marker, error), default
                override = run(client, "run", "--name", label, ref, "19", status=19)
                assert (override.stdout, override.stderr) == (marker, error), override
                listing = run(client, "ps", "-a")
                assert label.encode() in listing.stdout, listing
                assert run(client, "inspect", "--format", "{{.State.ExitCode}}", label).stdout.strip() == b"19"
                logs = run(client, "logs", label)
                assert (logs.stdout, logs.stderr) == (marker, error), logs
                run(client, "rm", label)
                listing = run(client, "ps", "-a")
                assert ref.encode() not in listing.stdout, listing
                print(f"PASS {label}: stock run exit 37 and 19, stdout/stderr, ps, inspect, logs, rm")
        except Exception:
            print((root / "daemon.log").read_text(), file=sys.stderr)
            raise
        finally:
            daemon.terminate()
            daemon.wait(timeout=5)
