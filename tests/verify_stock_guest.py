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

                # Multi-bind tests: two distinct private 0700 host dirs (one ro, one rw),
                # normal and reversed order, duplicate destination rejection, >4 mount rejection,
                # exact inspect output, cleanup, and no cross-container state.
                import json
                ro_dir = root / "ro_proj"
                rw_dir = root / "rw_proj"
                ro_dir.mkdir(mode=0o700)
                rw_dir.mkdir(mode=0o700)
                os.chmod(ro_dir, 0o700)
                os.chmod(rw_dir, 0o700)
                ro_marker = f"ro-only-{os.getpid()}\n"
                rw_marker = f"rw-data-{os.getpid()}\n"
                (ro_dir / "ro.txt").write_text(ro_marker)
                (rw_dir / "rw.txt").write_text(rw_marker)
                os.chmod(ro_dir / "ro.txt", 0o600)
                os.chmod(rw_dir / "rw.txt", 0o600)

                for label, client in (("docker", docker_cmd), ("podman", podman_cmd)):
                    for order, mounts in (
                        ("ro-rw", [
                            f"type=bind,source={ro_dir},target=/ro,readonly",
                            f"type=bind,source={rw_dir},target=/rw",
                        ]),
                        ("rw-ro", [
                            f"type=bind,source={rw_dir},target=/rw",
                            f"type=bind,source={ro_dir},target=/ro,readonly",
                        ]),
                    ):
                        cname = f"multi-{label}-{order}"
                        expected_out = f"{ro_marker}{rw_marker}ro-denied\n"
                        multi_script = (
                            "set -e; "
                            'test "$(/bin/busybox id -u)" = 65534; '
                            'test "$(/bin/busybox id -g)" = 65534; '
                            'for g in $(/bin/busybox id -G); do test "$g" != 0; done; '
                            "/bin/busybox cat /ro/ro.txt; "
                            "/bin/busybox cat /rw/rw.txt; "
                            f"printf 'w-{label}-{order}\\n' > /rw/tmp-{label}-{order}.txt; "
                            f"/bin/busybox mv /rw/tmp-{label}-{order}.txt /rw/out-{label}-{order}.txt; "
                            "if printf 'bad\\n' > /ro/denied.txt 2>/dev/null; then exit 2; fi; "
                            "printf 'ro-denied\\n'"
                        )
                        args = ["run", "--name", cname, "--pull=never"]
                        for m in mounts:
                            args.extend(["--mount", m])
                        args.extend([bb_ref, "sh", "-c", multi_script])
                        res = run(client, *args)
                        assert res.stdout.decode() == expected_out, res
                        assert (rw_dir / f"out-{label}-{order}.txt").read_text() == f"w-{label}-{order}\n"
                        assert not (rw_dir / f"tmp-{label}-{order}.txt").exists()
                        assert not (ro_dir / "denied.txt").exists()
                        assert (ro_dir.stat().st_mode & 0o777) == 0o700
                        assert (rw_dir.stat().st_mode & 0o777) == 0o700
                        assert ((ro_dir / "ro.txt").stat().st_mode & 0o777) == 0o600
                        assert ((rw_dir / "rw.txt").stat().st_mode & 0o777) == 0o600
                        insp = json.loads(run(client, "inspect", cname).stdout)
                        assert insp[0]["State"]["ExitCode"] == 0, insp
                        if label == "docker":
                            got_mounts = insp[0].get("Mounts", [])
                            assert len(got_mounts) == 2, got_mounts
                            got_by_dst = {m["Destination"]: m for m in got_mounts}
                            assert got_by_dst["/ro"]["Source"] == str(ro_dir) and got_by_dst["/ro"]["RW"] is False
                            assert got_by_dst["/rw"]["Source"] == str(rw_dir) and got_by_dst["/rw"]["RW"] is True
                        run(client, "rm", cname)

                    # No cross-container state leak
                    iso = run(
                        client, "run", "--rm", "--pull=never",
                        bb_ref, "sh", "-c", "test ! -e /ro/ro.txt && test ! -e /rw/rw.txt",
                    )
                    assert iso.returncode == 0, iso

                    # Duplicate destination must be rejected
                    dup = run(
                        client, "run", "--rm", "--pull=never",
                        "--mount", f"type=bind,source={ro_dir},target=/dup,readonly",
                        "--mount", f"type=bind,source={rw_dir},target=/dup",
                        bb_ref, "sh", "-c", "true",
                        status=125,
                    )
                    assert b"invalid or disallowed" in dup.stderr or dup.returncode == 125, dup

                    # >4 mounts must be rejected, not silently dropped
                    too_many = ["run", "--rm", "--pull=never"]
                    for k in range(5):
                        too_many.extend(["--mount", f"type=bind,source={ro_dir},target=/m{k},readonly"])
                    too_many.extend([bb_ref, "sh", "-c", "true"])
                    run(client, *too_many, status=125)
                    print(f"PASS {label} multi-bind: ro/rw & reversed, inspect, no leak, dup & >4 rejected")
        except Exception:
            print((root / "daemon.log").read_text(), file=sys.stderr)
            raise
        finally:
            daemon.terminate()
            daemon.wait(timeout=5)
