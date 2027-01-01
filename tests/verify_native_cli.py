#!/usr/bin/env python3
import os, subprocess, tempfile, time, sys, json

BIN = os.path.abspath("./bloodainer")

def run_cmd(cmd, env=None, check=False):
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=15)
    if check and p.returncode != 0:
        raise AssertionError(f"cmd failed ({p.returncode}): {cmd}\nstdout={p.stdout}\nstderr={p.stderr}")
    return p

def main():
    with tempfile.TemporaryDirectory(prefix="ba-cli-") as td:
        home = os.path.join(td, "home")
        os.makedirs(home, exist_ok=True)
        sock = os.path.join(td, "docker.sock")
        state = os.path.join(td, "state.tsv")
        env = os.environ.copy()
        env["HOME"] = home
        env["BLOODAINER_HOST"] = f"unix://{sock}"

        # 1. Existing diagnostic verb
        r = run_cmd([BIN, "doctor"], env=env, check=True)
        assert "hvf_max_vcpus" in r.stdout, r.stdout

        # 2. Clear error when daemon is not running
        r = run_cmd([BIN, "ps"], env=env)
        assert r.returncode != 0 and "cannot connect" in r.stderr, (r.returncode, r.stderr)

        # 3. Start single private rootless daemon
        daemon = subprocess.Popen(
            [BIN, "docker-api", sock, state],
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        try:
            for _ in range(50):
                if os.path.exists(sock):
                    break
                time.sleep(0.1)
            assert os.path.exists(sock), "socket did not appear"

            # Native CLI: images, ps -a
            run_cmd([BIN, "images"], env=env, check=True)
            r = run_cmd([BIN, "ps", "-a"], env=env, check=True)
            assert r.stdout.strip().startswith("["), r.stdout

            # Native CLI: run -d, inspect, logs, stop, wait, exec (clear error), rm
            r = run_cmd([BIN, "run", "-d", "--name", "cli-one", "alpine:latest"], env=env, check=True)
            cid = r.stdout.strip()
            assert len(cid) > 0, f"empty cid: {r.stdout}"

            # Round-trip: docker sees container created by bloodainer
            d_env = env.copy()
            d_env["DOCKER_HOST"] = f"unix://{sock}"
            dr = run_cmd(["docker", "ps", "-a", "--format", "{{.ID}}"], env=d_env)
            if dr.returncode == 0:
                assert cid[:12] in dr.stdout, f"docker did not see {cid}: {dr.stdout}"
                print("PASS round-trip: docker ps sees bloodainer container")

            r = run_cmd([BIN, "inspect", "cli-one"], env=env, check=True)
            assert cid in r.stdout, r.stdout

            run_cmd([BIN, "logs", "cli-one"], env=env, check=True)
            run_cmd([BIN, "stop", "cli-one"], env=env, check=True)
            run_cmd([BIN, "wait", "cli-one"], env=env, check=True)

            # Exec returns clear error (one-shot VM daemon has no /exec)
            er = run_cmd([BIN, "exec", "cli-one", "/bin/true"], env=env)
            assert er.returncode != 0 and "not supported" in er.stderr, (er.returncode, er.stderr)

            run_cmd([BIN, "rm", "-f", "cli-one"], env=env, check=True)
            print("PASS native CLI regression suite")
        finally:
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait()

if __name__ == "__main__":
    main()
