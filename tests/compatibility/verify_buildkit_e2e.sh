#!/usr/bin/env bash
set -euo pipefail

# End-to-end stock macOS Docker Buildx test against a real Bloodainer HVF
# ARM64 Linux guest running buildkitd + buildkit-vsock-fwd (AF_VSOCK port 1025)
# on a bounded private ext4 virtio-blk disk, bridged through vsock-pump
# (BA_VSOCK_UDS_PATH) and Bloodainer's /grpc relay (BLOODAINER_BUILDKIT_STRIP_HEAD=1).

BIN="$(realpath "${1:?usage: $0 /path/to/signed/bloodainer [work_dir]}")"
WORK="${2:-/tmp/ba-bk-work}"
BK_DIR="$WORK/buildkit"
K_DIR="$WORK/kernel"
FWD_BIN="$WORK/buildkit-vsock-fwd"
DOCKER="${DOCKER_BIN:-/usr/local/bin/docker}"
PLUGIN="${BUILDX_PLUGIN:-$HOME/.docker/cli-plugins/docker-buildx}"
DISK_MB="${GUEST_BUILDKIT_DISK_MB:-512}"
MKE2FS="${MKE2FS_BIN:-$(command -v mke2fs || echo /opt/homebrew/opt/e2fsprogs/sbin/mke2fs)}"
MARKER="e2e-$(date +%s)-$$"

for req in "$K_DIR/Image" "$K_DIR/busybox-static.apk" "$BK_DIR/bin/buildkitd" "$BK_DIR/bin/buildctl" "$BK_DIR/bin/buildkit-runc" "$FWD_BIN"; do
  if [[ ! -f "$req" ]]; then
    echo "error: missing required artifact: $req" >&2
    exit 2
  fi
done

R="$(mktemp -d /tmp/ba-bk-e2e.XXXXXX)"
VM_PID=""
DP=""
cleanup() {
  local status=$?
  if [[ -n "$DP" ]]; then
    kill "$DP" 2>/dev/null || true
    wait "$DP" 2>/dev/null || true
  fi
  if [[ -n "$VM_PID" ]]; then
    kill "$VM_PID" 2>/dev/null || true
    wait "$VM_PID" 2>/dev/null || true
  fi
  if ((status != 0)); then
    echo "=== DAEMON LOG ===" >&2
    [[ -f "$R/daemon.log" ]] && tail -n 40 "$R/daemon.log" >&2 || true
    echo "=== VM LOG ===" >&2
    [[ -f "$R/vm.log" ]] && tail -n 40 "$R/vm.log" >&2 || true
  fi
  rm -rf -- "$R"
}
trap cleanup EXIT

# 1. Provision bounded private ext4 virtio-blk disk with buildkitd + buildkit-vsock-fwd.
DISK_STAGE="$R/disk-stage"
DISK_IMG="$R/buildkit-disk.ext4"
mkdir -p "$DISK_STAGE"/{bin,bk-root}
cp "$BK_DIR/bin/buildkitd" "$BK_DIR/bin/buildctl" "$BK_DIR/bin/buildkit-runc" "$FWD_BIN" "$DISK_STAGE/bin/"
chmod 0755 "$DISK_STAGE/bin/"*
cat > "$DISK_STAGE/stage2.sh" <<'STAGE2'
#!/busybox-bin/sh
export PATH=/bin:/busybox-bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
mount -t tmpfs -o size=128m tmpfs /tmp
mount -t tmpfs -o size=16m tmpfs /run
mkdir -p /run/buildkit /sys/fs/cgroup
mount -t cgroup2 cgroup2 /sys/fs/cgroup 2>/dev/null || true
/bin/buildkitd \
  --addr unix:///run/buildkit/buildkitd.sock \
  --root /bk-root \
  --oci-worker=true \
  --oci-worker-snapshotter=native \
  --containerd-worker=false \
  > /tmp/buildkitd.log 2>&1 &
BK_PID=$!
i=0
while [ ! -S /run/buildkit/buildkitd.sock ] && [ $i -lt 100 ]; do
  sleep 0.1
  i=$((i + 1))
done
/bin/buildkit-vsock-fwd /run/buildkit/buildkitd.sock 1025 > /tmp/fwd.log 2>&1 &
FWD_PID=$!
echo "[guest-e2e] READY buildkitd=$BK_PID fwd=$FWD_PID"
# Supervise both processes; dump logs on exit.
wait $BK_PID
BK_RC=$?
echo "[guest-e2e] buildkitd exited rc=$BK_RC"
tail -n 30 /tmp/buildkitd.log 2>/dev/null || true
tail -n 20 /tmp/fwd.log 2>/dev/null || true
kill $FWD_PID 2>/dev/null || true
wait $FWD_PID 2>/dev/null || true
poweroff -f
STAGE2
chmod 0755 "$DISK_STAGE/stage2.sh"
"$MKE2FS" -q -t ext4 -d "$DISK_STAGE" "$DISK_IMG" "${DISK_MB}M"
chmod 0600 "$DISK_IMG"

# 2. Build minimal initramfs with virtio_blk + ext4 + vsock modules.
ROOT="$R/initramfs-root"
INITRD="$R/initramfs.cpio.gz"
mkdir -p "$ROOT"/{bin,dev,lib/modules,mnt,proc,sys}
tar -xOzf "$K_DIR/busybox-static.apk" bin/busybox.static > "$ROOT/bin/busybox.static"
chmod 0755 "$ROOT/bin/busybox.static"
for cmd in sh mount mkdir cp ls insmod gunzip poweroff switch_root sleep sync kill cat echo printf; do
  ln -sf busybox.static "$ROOT/bin/$cmd"
done
for m in drivers/virtio/virtio_mmio.ko.gz drivers/block/virtio_blk.ko.gz lib/crc/crc16.ko.gz fs/mbcache.ko.gz fs/jbd2/jbd2.ko.gz fs/ext4/ext4.ko.gz net/vmw_vsock/vsock.ko.gz net/vmw_vsock/vmw_vsock_virtio_transport_common.ko.gz net/vmw_vsock/vmw_vsock_virtio_transport.ko.gz; do
  b="$(basename "$m" .gz)"
  tar -xOzf "$K_DIR/linux-virt-6.18.71-r0.apk" "lib/modules/6.18.71-0-virt/kernel/$m" | gunzip -c > "$ROOT/lib/modules/$b"
done
cat > "$ROOT/init" <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
for m in virtio_mmio.ko virtio_blk.ko crc16.ko mbcache.ko jbd2.ko ext4.ko vsock.ko vmw_vsock_virtio_transport_common.ko vmw_vsock_virtio_transport.ko; do
  insmod "/lib/modules/$m" 2>/dev/null || true
done
mount -t ext4 -o rw,nosuid,nodev /dev/vda /mnt
mkdir -p /mnt/proc /mnt/sys /mnt/dev /mnt/tmp /mnt/run/buildkit /mnt/sys/fs/cgroup
cp -a /bin /mnt/busybox-bin
exec switch_root /mnt /stage2.sh
INIT
chmod 0755 "$ROOT/init"
(cd "$ROOT" && find . | cpio -o -H newc --quiet | gzip -1 > "$INITRD")

# 3. Start guest VM with vsock-pump bridge on $R/vsock.sock (port 1025).
VSOCK_SOCK="$R/vsock.sock"
BA_VSOCK_UDS_PATH="$VSOCK_SOCK" BA_VSOCK_GUEST_PORT=1025 BA_BOOT_TIMEOUT_SEC=30 \
  "$BIN" guest-disk "$K_DIR/Image" "$INITRD" "$DISK_IMG" open > "$R/vm.log" 2>&1 &
VM_PID=$!
python3 - "$VSOCK_SOCK" "$VM_PID" <<'READY'
import os, socket, sys, time
path, pid = sys.argv[1], int(sys.argv[2])
t0 = time.monotonic()
deadline = t0 + 15.0
while time.monotonic() < deadline:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        print(f"t={time.monotonic()-t0:.3f}s VM exited early", file=sys.stderr)
        sys.exit(1)
    if os.path.exists(path):
        st_before = os.stat(path)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(0.5)
        try:
            s.connect(path)
            s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            data = s.recv(9)
            if len(data) >= 9 and data[3] == 0x04:
                s.close()
                try:
                    st_after = os.stat(path)
                    print(f"t={time.monotonic()-t0:.3f}s PROBE_OK ino_before={st_before.st_ino} ino_after={st_after.st_ino} path={path}")
                except FileNotFoundError:
                    print(f"t={time.monotonic()-t0:.3f}s PROBE_OK_THEN_GONE ino_before={st_before.st_ino} path={path}")
                sys.exit(0)
        except Exception as e:
            print(f"t={time.monotonic()-t0:.3f}s PROBE_ERR {e!r}", file=sys.stderr, flush=True)
        finally:
            s.close()
    time.sleep(0.1)
print(f"t={time.monotonic()-t0:.3f}s PROBE_TIMEOUT", file=sys.stderr)
sys.exit(1)
READY
echo "VM READY (vsock_sock=$VSOCK_SOCK, h2 SETTINGS verified)"
# Verify 3 sequential SETTINGS exchanges survive client disconnect
for n in 1 2 3; do
  if ! kill -0 "$VM_PID" 2>/dev/null; then
    wait "$VM_PID" || vm_rc=$?
    echo "VM EXITED BEFORE SETTINGS #$n rc=${vm_rc:-0}" >&2
    cat "$R/vm.log" >&2 || true
    exit 1
  fi
  if ! python3 - "$VSOCK_SOCK" "$n" <<'PROBE3'
import os, socket, sys, time
path, n = sys.argv[1], sys.argv[2]
t0 = time.monotonic()
print(f"SETTINGS #{n} pre-stat exists={os.path.exists(path)} path={path}", flush=True)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(2.0)
s.connect(path)
s.sendall(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
data = s.recv(9)
assert len(data) >= 9 and data[3] == 0x04, f"SETTINGS #{n} bad frame: {data!r}"
s.close()
print(f"SETTINGS_SEQ_{n}=OK dt={time.monotonic()-t0:.3f}s", flush=True)
PROBE3
  then
    kill -0 "$VM_PID" 2>/dev/null && echo "VM STILL ALIVE ON SETTINGS #$n FAIL" >&2 || echo "VM DEAD ON SETTINGS #$n FAIL" >&2
    wait "$VM_PID" || echo "VM EXIT CODE=$?" >&2
    echo "=== VM LOG AFTER SETTINGS #$n FAIL ===" >&2
    tail -n 30 "$R/vm.log" >&2 || true
    exit 1
  fi
  sleep 0.2
done

# 4. Start Bloodainer docker-api with BuildKit relay wired to $VSOCK_SOCK.
API_SOCK="$R/engine.sock"
BLOODAINER_BUILDKIT_GUEST_SOCK="$VSOCK_SOCK" BLOODAINER_BUILDKIT_STRIP_HEAD=1 \
  "$BIN" docker-api "$API_SOCK" "$R/engine.state" > "$R/daemon.log" 2>&1 &
DP=$!
for _ in {1..50}; do
  [[ -S "$API_SOCK" ]] && break
  kill -0 "$DP"
  sleep 0.1
done
[[ -S "$API_SOCK" ]]
echo "DAEMON READY (api_sock=$API_SOCK)"

# 5. Prepare isolated Docker config with stock Buildx plugin and offline context.
export HOME="$R/home" DOCKER_CONFIG="$R/docker" BUILDX_CONFIG="$R/buildx"
export XDG_CONFIG_HOME="$R/config" XDG_RUNTIME_DIR="$R/run" XDG_DATA_HOME="$R/data"
export DOCKER_HOST="unix://$API_SOCK"
unset DOCKER_CONTEXT DOCKER_API_VERSION DOCKER_BUILDKIT BUILDX_BUILDER BUILDKIT_HOST
unset DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH BUILDX_NO_DEFAULT_LOAD
mkdir -m 700 "$HOME" "$DOCKER_CONFIG" "$DOCKER_CONFIG/cli-plugins" "$BUILDX_CONFIG" \
  "$XDG_CONFIG_HOME" "$XDG_RUNTIME_DIR" "$XDG_DATA_HOME" "$R/context"
ln -s "$PLUGIN" "$DOCKER_CONFIG/cli-plugins/docker-buildx"
tar -xOzf "$K_DIR/busybox-static.apk" bin/busybox.static > "$R/context/busybox"
chmod 0755 "$R/context/busybox"
printf '%s\n' "$MARKER" > "$R/context/input.txt"
cat > "$R/context/Dockerfile" <<'DOCKERFILE'
FROM scratch
COPY busybox /busybox
COPY input.txt /input.txt
RUN ["/busybox", "sh", "-ec", "/busybox cat /input.txt > /marker"]
DOCKERFILE

# 6. Run unmodified stock docker buildx build exporting OCI tarball.
buildx_rc=0
timeout 60 "$DOCKER" buildx build --progress=plain \
  --output "type=oci,dest=$R/out1.tar" "$R/context" > "$R/buildx.log" 2>&1 || buildx_rc=$?
echo "docker buildx build (oci) exit=$buildx_rc"
cat "$R/buildx.log"

# 7. Run unmodified stock default docker build -t.
default_rc=0
timeout 60 "$DOCKER" build --progress=plain -t ba-e2e:default "$R/context" > "$R/default.log" 2>&1 || default_rc=$?
echo "docker build -t exit=$default_rc"
cat "$R/default.log"

# 8. Show bridge/daemon evidence.
echo "=== VM LOG TAIL ==="
tail -n 20 "$R/vm.log"
echo "=== DAEMON LOG TAIL ==="
tail -n 20 "$R/daemon.log"

# 9. Verify OCI tarball marker if buildx succeeded.
if ((buildx_rc == 0)) && [[ -f "$R/out1.tar" ]]; then
  python3 - "$R/out1.tar" "$MARKER" <<'PY'
import io, sys, tarfile
out_tar, expected = sys.argv[1], sys.argv[2] + "\n"
with tarfile.open(out_tar, "r:*") as outer:
    for m in outer.getmembers():
        if m.name.startswith("blobs/sha256/"):
            data = outer.extractfile(m).read()
            try:
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as layer:
                    for lm in layer.getmembers():
                        if lm.name.lstrip("./") == "marker":
                            got = layer.extractfile(lm).read().decode()
                            assert got == expected, f"marker mismatch: {got!r} != {expected!r}"
                            print(f"OCI_MARKER_VERIFIED={got.strip()}")
                            sys.exit(0)
            except tarfile.TarError:
                pass
raise SystemExit("marker not found in exported OCI layers")
PY
fi

((buildx_rc == 0))
