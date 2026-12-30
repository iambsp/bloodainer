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

            # Bind-mount workload regression using real BusyBox inside the guest.
            busybox_apk = pathlib.Path(image).parent / "busybox-static.apk"
            if busybox_apk.exists():
                bb_ctx = root / "bb-context"
                bb_ctx.mkdir()
                bb_bin = subprocess.check_output(
                    ["tar", "-xOzf", str(busybox_apk), "bin/busybox.static"]
                )
                bb_path = bb_ctx / "busybox"
                bb_path.write_bytes(bb_bin)
                os.chmod(bb_path, 0o755)
                (bb_ctx / "Dockerfile").write_text(
                    'FROM scratch\nCOPY busybox /bin/busybox\nENTRYPOINT ["/bin/busybox"]\n'
                )
                bb_ref = "localhost/bloodainer-bb:local"
                run(docker_cmd, "build", "-t", bb_ref, bb_ctx, extra_env={"DOCKER_BUILDKIT": "0"})

                project = root / "project"
                project.mkdir(mode=0o700)
                os.chmod(project, 0o700)
                marker_file = project / "marker.txt"
                unique_marker = f"bind-marker-{os.getpid()}\n"
                marker_file.write_text(unique_marker)
                os.chmod(marker_file, 0o600)

                rw_script = (
                    "set -e; "
                    'test "$(/bin/busybox id -u)" = 65534; '
                    'test "$(/bin/busybox id -g)" = 65534; '
                    'for g in $(/bin/busybox id -G); do test "$g" != 0; done; '
                    "/bin/busybox cat /mnt/marker.txt; "
                    "printf 'written\\n' > /mnt/tmp.txt; "
                    "/bin/busybox mv /mnt/tmp.txt /mnt/renamed.txt"
                )
                rw_res = run(
                    docker_cmd, "run", "--rm", "--pull=never",
                    "-v", f"{project}:/mnt:rw",
                    bb_ref, "sh", "-c", rw_script,
                )
                assert rw_res.stdout.decode() == unique_marker, rw_res
                assert (project / "renamed.txt").read_text() == "written\n"
                assert not (project / "tmp.txt").exists()
                assert (project.stat().st_mode & 0o777) == 0o700
                assert (marker_file.stat().st_mode & 0o777) == 0o600
                assert marker_file.stat().st_uid == os.getuid()

                ro_res = run(
                    docker_cmd, "run", "--rm", "--pull=never",
                    "-v", f"{project}:/mnt:ro",
                    bb_ref, "sh", "-c", "printf 'bad\\n' > /mnt/denied.txt",
                    status=1,
                )
                assert not (project / "denied.txt").exists()
                print("PASS docker -v: uid/gid 65534, no root group, read/write/rename, ro denial, host perms")

                # Structured bind mounts for both Docker --mount and native Podman --mount
                for label, client in (("docker", docker_cmd), ("podman", podman_cmd)):
                    rw_name = f"mnt-{label}-rw"
                    ro_name = f"mnt-{label}-ro"
                    out_file = project / f"renamed-{label}.txt"
                    tmp_file = project / f"tmp-{label}.txt"
                    denied_file = project / f"denied-{label}.txt"
                    m_script = (
                        "set -e; "
                        'test "$(/bin/busybox id -u)" = 65534; '
                        'test "$(/bin/busybox id -g)" = 65534; '
                        'for g in $(/bin/busybox id -G); do test "$g" != 0; done; '
                        "/bin/busybox cat /mnt/marker.txt; "
                        f"printf 'ok-{label}\\n' > /mnt/tmp-{label}.txt; "
                        f"/bin/busybox mv /mnt/tmp-{label}.txt /mnt/renamed-{label}.txt"
                    )
                    m_rw = run(
                        client, "run", "--name", rw_name, "--pull=never",
                        "--mount", f"type=bind,source={project},target=/mnt",
                        bb_ref, "sh", "-c", m_script,
                    )
                    assert m_rw.stdout.decode() == unique_marker, m_rw
                    assert out_file.read_text() == f"ok-{label}\n"
                    assert not tmp_file.exists()
                    assert (project.stat().st_mode & 0o777) == 0o700
                    assert (marker_file.stat().st_mode & 0o777) == 0o600
                    assert marker_file.stat().st_uid == os.getuid()
                    assert run(client, "inspect", "--format", "{{.State.ExitCode}}", rw_name).stdout.strip() == b"0"
                    run(client, "rm", rw_name)

                    run(
                        client, "run", "--name", ro_name, "--pull=never",
                        "--mount", f"type=bind,source={project},target=/mnt,readonly",
                        bb_ref, "sh", "-c", f"printf 'bad\\n' > /mnt/denied-{label}.txt",
                        status=1,
                    )
                    assert not denied_file.exists()
                    assert run(client, "inspect", "--format", "{{.State.ExitCode}}", ro_name).stdout.strip() == b"1"
                    run(client, "rm", ro_name)
                    print(f"PASS {label} --mount: uid/gid 65534, no root group, read/write/rename, ro denial, inspect, rm")
        except Exception:
            print((root / "daemon.log").read_text(), file=sys.stderr)
            raise
        finally:
            daemon.terminate()
            daemon.wait(timeout=5)
