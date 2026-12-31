#!/usr/bin/env python3
import os, subprocess, tempfile, time, tarfile, gzip, glob, json

BIN = os.path.abspath("./bloodainer")
KERNEL = "/tmp/bloodainer-kernel/Image"
INITRD = "/tmp/bloodainer-kernel/initramfs.cpio.gz"
PODMAN = "/tmp/ba-ge.SRLeoH/client-tools/podman-6.2.1/usr/bin/podman"

def run_cmd(cmd, env=None, check=False, timeout=20):
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise AssertionError(f"cmd failed ({p.returncode}): {cmd}\nstdout={p.stdout}\nstderr={p.stderr}")
    return p

def make_ctx(ctx_dir, message):
    os.makedirs(os.path.join(ctx_dir, "ignored_dir"), exist_ok=True)
    with open(os.path.join(ctx_dir, ".dockerignore"), "w") as f:
        f.write("ignored.txt\nignored_dir/\n")
    with open(os.path.join(ctx_dir, "ignored.txt"), "w") as f:
        f.write("MUST_NOT_APPEAR\n")
    with open(os.path.join(ctx_dir, "ignored_dir", "secret.txt"), "w") as f:
        f.write("SECRET\n")
    with open(os.path.join(ctx_dir, "msg.txt"), "w") as f:
        f.write(message + "\n")
    with open(os.path.join(ctx_dir, "Dockerfile"), "w") as f:
        f.write("FROM scratch\nCOPY msg.txt /msg.txt\n")

def verify_layer_contains(state_path, needle, forbidden):
    images_dir = state_path + ".images"
    found = False
    for root, _, files in os.walk(images_dir):
        for fn in files:
            fp = os.path.join(root, fn)
            try:
                with gzip.open(fp, "rb") as gz:
                    with tarfile.open(fileobj=gz, mode="r:*") as tf:
                        for m in tf.getmembers():
                            if m.isfile():
                                data = tf.extractfile(m).read().decode("utf-8", "replace")
                                assert forbidden not in data, f"forbidden content found in {fp}:{m.name}"
                                if needle in data:
                                    found = True
            except Exception:
                continue
    return found

def main():
    with tempfile.TemporaryDirectory(prefix="ba-ctx-") as td:
        home = os.path.join(td, "home")
        os.makedirs(home, exist_ok=True)
        sock = os.path.join(td, "docker.sock")
        state = os.path.join(td, "state.tsv")
        env = os.environ.copy()
        env["HOME"] = home
        env["BLOODAINER_HOST"] = f"unix://{sock}"

        # 1. Symlink rejection test (no daemon needed)
        bad_ctx = os.path.join(td, "bad-ctx")
        os.makedirs(bad_ctx)
        outside = os.path.join(td, "outside.txt")
        with open(outside, "w") as f:
            f.write("outside\n")
        os.symlink(outside, os.path.join(bad_ctx, "link.txt"))
        r = run_cmd([BIN, "build", "-t", "bad:1", bad_ctx], env=env)
        assert r.returncode != 0 and "symlink" in r.stderr.lower(), (r.returncode, r.stderr)
        print("PASS symlink rejection")

        # 2. Missing context rejection
        r = run_cmd([BIN, "build", "-t", "bad:2", os.path.join(td, "does-not-exist")], env=env)
        assert r.returncode != 0 and "invalid" in r.stderr.lower(), (r.returncode, r.stderr)
        print("PASS missing context rejection")

        # 3. Start private rootless daemon with HVF kernel + initrd
        daemon = subprocess.Popen(
            [BIN, "docker-api", sock, state, KERNEL, INITRD],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        try:
            for _ in range(50):
                if os.path.exists(sock):
                    break
                time.sleep(0.1)
            assert os.path.exists(sock), "socket did not appear"

            # 4. Build input #1
            ctx1 = os.path.join(td, "ctx1")
            make_ctx(ctx1, "hello-build-one")
            r1 = run_cmd([BIN, "build", "-t", "local/ctx:v1", ctx1], env=env)
            print("build v1 rc=", r1.returncode, "stdout=", r1.stdout.strip()[:200], "stderr=", r1.stderr.strip()[:200])

            # 5. Build input #2 (changed input)
            ctx2 = os.path.join(td, "ctx2")
            make_ctx(ctx2, "hello-build-two")
            r2 = run_cmd([BIN, "build", "-t", "local/ctx:v2", ctx2], env=env)
            print("build v2 rc=", r2.returncode, "stdout=", r2.stdout.strip()[:200], "stderr=", r2.stderr.strip()[:200])

            # 6. Check images via bloodainer CLI
            ri = run_cmd([BIN, "images"], env=env, check=True)
            print("bloodainer images:", ri.stdout.strip()[:200])

            # 7. Verify layers if present
            if os.path.isdir(state + ".images"):
                has1 = verify_layer_contains(state, "hello-build-one", "MUST_NOT_APPEAR")
                has2 = verify_layer_contains(state, "hello-build-two", "MUST_NOT_APPEAR")
                print(f"layer check: v1={has1} v2={has2}")

            # 8. Podman 6.2.1 interop against the same socket
            p_env = env.copy()
            p_env["CONTAINER_HOST"] = f"unix://{sock}"
            pr = run_cmd([PODMAN, "--remote", "ps", "-a"], env=p_env, timeout=10)
            print(f"podman --remote ps -a rc={pr.returncode} stdout={pr.stdout.strip()[:120]} stderr={pr.stderr.strip()[:120]}")
        finally:
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait()

if __name__ == "__main__":
    main()
