#!/usr/bin/env python3
import os
import io
import sys
import json
import time
import gzip
import hashlib
import secrets
import tarfile
import tempfile
import subprocess

BIN = os.path.abspath(
    sys.argv[1] if len(sys.argv) > 1 else os.environ.get("BLOODAINER_BIN", "./bloodainer")
)
KERNEL = "/tmp/bloodainer-kernel/Image"
INITRD = "/tmp/ba-workload-base.gz"
BUSYBOX_APK = "/tmp/bloodainer-kernel/busybox-static.apk"
PODMAN = "/tmp/ba-ge.SRLeoH/client-tools/podman-6.2.1/usr/bin/podman"


def run_cmd(cmd, env=None, check=False, timeout=30):
    p = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise AssertionError(
            f"cmd failed ({p.returncode}): {cmd}\nstdout={p.stdout}\nstderr={p.stderr}"
        )
    return p


def extract_busybox():
    assert os.path.isfile(BUSYBOX_APK), f"missing {BUSYBOX_APK}"
    return subprocess.check_output(
        ["tar", "-xOzf", BUSYBOX_APK, "bin/busybox.static"]
    )


def make_ctx(ctx_dir, bb_bin, message):
    os.makedirs(os.path.join(ctx_dir, "ignored_dir"), exist_ok=True)
    with open(os.path.join(ctx_dir, ".dockerignore"), "w") as f:
        f.write("ignored.txt\nignored_dir/\n")
    with open(os.path.join(ctx_dir, "ignored.txt"), "w") as f:
        f.write("MUST_NOT_APPEAR\n")
    with open(os.path.join(ctx_dir, "ignored_dir", "secret.txt"), "w") as f:
        f.write("SECRET\n")
    bb_path = os.path.join(ctx_dir, "busybox")
    with open(bb_path, "wb") as f:
        f.write(bb_bin)
    os.chmod(bb_path, 0o755)
    with open(os.path.join(ctx_dir, "msg.txt"), "w") as f:
        f.write(message + "\n")
    with open(os.path.join(ctx_dir, "Dockerfile"), "w") as f:
        f.write('FROM scratch\nCOPY busybox /busybox\nCOPY msg.txt /msg.txt\nCMD ["/busybox","cat","/msg.txt"]\n')


def read_and_verify_blob(layout_dir, desc):
    digest = desc["digest"]
    algo, expected_hex = digest.split(":", 1)
    assert algo == "sha256", f"unsupported digest algo: {algo}"
    blob_path = os.path.join(layout_dir, "blobs", "sha256", expected_hex)
    assert os.path.isfile(blob_path), f"missing blob: {blob_path}"
    with open(blob_path, "rb") as f:
        data = f.read()
    expected_size = desc.get("size")
    if expected_size is not None:
        assert len(data) == expected_size, (
            f"blob size mismatch for {digest}: got {len(data)}, expected {expected_size}"
        )
    actual_hex = hashlib.sha256(data).hexdigest()
    assert actual_hex == expected_hex, (
        f"blob digest mismatch: got {actual_hex}, expected {expected_hex}"
    )
    return data


def find_layout_for_tag(state_path, tag):
    with open(state_path, "r") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if len(parts) >= 5 and parts[0] == "I" and parts[2] == tag:
                manifest_digest = parts[1]
                _, mhex = manifest_digest.split(":", 1)
                layout_dir = os.path.join(state_path + ".images", mhex)
                assert os.path.isdir(layout_dir), f"missing OCI layout dir: {layout_dir}"
                return layout_dir, manifest_digest
    raise AssertionError(f"tag not found in state.tsv: {tag}")


def verify_oci_image_layers(state_path, tag, expected_marker, forbidden_markers):
    layout_dir, manifest_digest = find_layout_for_tag(state_path, tag)
    index_path = os.path.join(layout_dir, "index.json")
    assert os.path.isfile(index_path), f"missing index.json for {tag}"
    with open(index_path, "r") as f:
        index = json.load(f)
    manifests = index.get("manifests", [])
    assert manifests, f"empty manifests in index.json for {tag}"

    manifest_desc = None
    for m in manifests:
        if m.get("digest") == manifest_digest:
            manifest_desc = m
            break
    if manifest_desc is None:
        manifest_desc = manifests[0]

    manifest_bytes = read_and_verify_blob(layout_dir, manifest_desc)
    manifest = json.loads(manifest_bytes.decode("utf-8"))

    # Verify config blob digest & size
    config_desc = manifest.get("config")
    assert config_desc, f"missing config descriptor in manifest for {tag}"
    read_and_verify_blob(layout_dir, config_desc)

    layers = manifest.get("layers", [])
    assert layers, f"no layers in manifest for {tag}"

    found_marker = False
    found_busybox = False
    seen_files = []
    for layer_desc in layers:
        layer_bytes = read_and_verify_blob(layout_dir, layer_desc)
        mt = layer_desc.get("mediaType", "")
        if "gzip" in mt or mt.endswith("+gzip"):
            tar_bytes = gzip.decompress(layer_bytes)
        elif "tar" in mt or mt == "":
            tar_bytes = layer_bytes
        else:
            raise AssertionError(f"unsupported layer mediaType: {mt}")

        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
            for member in tf.getmembers():
                seen_files.append(member.name)
                norm = member.name.lstrip("./")
                assert norm != "ignored.txt", f"ignored file present in {tag}: {member.name}"
                assert "ignored_dir" not in norm, f"ignored dir present in {tag}: {member.name}"
                if member.isfile():
                    raw = tf.extractfile(member).read()
                    if norm == "busybox":
                        found_busybox = True
                        assert (member.mode & 0o111) != 0, f"busybox not executable: {oct(member.mode)}"
                        continue
                    content = raw.decode("utf-8", "replace")
                    for fb in forbidden_markers:
                        assert fb not in content, f"forbidden content '{fb}' in {tag}:{member.name}"
                    if norm == "msg.txt":
                        assert content.strip() == expected_marker, (
                            f"msg.txt mismatch in {tag}: got {content.strip()!r}, expected {expected_marker!r}"
                        )
                        found_marker = True

    if not found_busybox:
        raise AssertionError(f"executable /busybox not found in {tag} (files={seen_files})")
    if not found_marker:
        raise AssertionError(
            f"expected marker {expected_marker!r} in msg.txt not found for {tag} (files={seen_files})"
        )
    print(f"PASS OCI layer verify {tag}: digest={manifest_digest[:19]}... files={seen_files}")


def main():
    bb_bin = extract_busybox()
    marker1 = f"ba-one-{secrets.token_hex(8)}"
    marker2 = f"ba-two-{secrets.token_hex(8)}"
    out_mark = f"stdout-{secrets.token_hex(6)}"
    err_mark = f"stderr-{secrets.token_hex(6)}"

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
            env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            for _ in range(50):
                if os.path.exists(sock):
                    break
                time.sleep(0.1)
            assert os.path.exists(sock), "socket did not appear"

            # 4. Build input #1 and input #2 (changed inputs)
            ctx1 = os.path.join(td, "ctx1")
            ctx2 = os.path.join(td, "ctx2")
            make_ctx(ctx1, bb_bin, marker1)
            make_ctx(ctx2, bb_bin, marker2)

            r1 = run_cmd([BIN, "build", "-t", "local/ctx:v1", ctx1], env=env, check=True)
            r2 = run_cmd([BIN, "build", "-t", "local/ctx:v2", ctx2], env=env, check=True)
            assert r1.stdout.strip() != r2.stdout.strip(), "expected distinct build outputs"
            print("PASS build local/ctx:v1 and local/ctx:v2 produced distinct digests")

            # 5. Strict OCI index/manifest/blob digest+size+layer content verification
            forbidden = ["MUST_NOT_APPEAR", "SECRET"]
            verify_oci_image_layers(state, "local/ctx:v1", marker1, forbidden)
            verify_oci_image_layers(state, "local/ctx:v2", marker2, forbidden)

            # 6. Execute each built image with native bloodainer run (default CMD)
            run1 = run_cmd([BIN, "run", "--rm", "local/ctx:v1"], env=env, timeout=30)
            assert run1.returncode == 0, f"run v1 failed ({run1.returncode}): stdout={run1.stdout!r} stderr={run1.stderr!r}"
            assert run1.stdout == marker1 + "\n", f"run v1 stdout mismatch: {run1.stdout!r} != {(marker1 + chr(10))!r}"
            assert run1.stderr == "", f"run v1 unexpected stderr: {run1.stderr!r}"
            print(f"PASS bloodainer run local/ctx:v1 rc=0 marker={marker1}")

            run2 = run_cmd([BIN, "run", "--rm", "local/ctx:v2"], env=env, timeout=30)
            assert run2.returncode == 0, f"run v2 failed ({run2.returncode}): stdout={run2.stdout!r} stderr={run2.stderr!r}"
            assert run2.stdout == marker2 + "\n", f"run v2 stdout mismatch: {run2.stdout!r} != {(marker2 + chr(10))!r}"
            assert run2.stderr == "", f"run v2 unexpected stderr: {run2.stderr!r}"
            print(f"PASS bloodainer run local/ctx:v2 rc=0 marker={marker2}")

            # 7. Command override verifying separate stdout, stderr, and exit 37
            run3 = run_cmd(
                [BIN, "run", "--rm", "local/ctx:v1", "/busybox", "sh", "-c",
                 f"echo {out_mark}; echo {err_mark} >&2; exit 37"],
                env=env, timeout=30,
            )
            assert run3.returncode == 37, f"expected rc=37, got {run3.returncode}: stdout={run3.stdout!r} stderr={run3.stderr!r}"
            assert run3.stdout == out_mark + "\n", f"stdout mismatch: {run3.stdout!r}"
            assert run3.stderr == err_mark + "\n", f"stderr mismatch: {run3.stderr!r}"
            print(f"PASS bloodainer run command override rc=37 stdout={out_mark} stderr={err_mark}")

            # 8. Podman 6.2.1 interop against the same socket
            p_env = env.copy()
            p_env["CONTAINER_HOST"] = f"unix://{sock}"
            pr = run_cmd([PODMAN, "--remote", "ps", "-a"], env=p_env, timeout=10, check=True)
            print(f"PASS podman --remote ps -a rc={pr.returncode}")
        finally:
            daemon.terminate()
            try:
                daemon.wait(timeout=5)
            except subprocess.TimeoutExpired:
                daemon.kill()
                daemon.wait()


if __name__ == "__main__":
    main()
