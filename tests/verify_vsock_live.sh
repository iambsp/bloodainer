#!/usr/bin/env bash
set -euo pipefail

# Reproducible live AF_VSOCK round-trip regression on signed Bloodainer HVF boot.
# Requires pinned artifacts in /tmp/bloodainer-kernel (Image, linux-virt-6.18.71-r0.apk, busybox-static.apk).

MODE="marker"
if [[ "${1:-}" == "--two-stream" ]]; then
  MODE="two-stream"
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BA="$REPO_ROOT/bloodainer"
SRC_DIR="${BA_KERNEL_DIR:-/tmp/bloodainer-kernel}"
AGENT_BIN="${BA_AGENT_BIN:-/tmp/ba-vsock-live/bloodainer-agent}"
ECHO_BIN="${BA_ECHO_BIN:-/tmp/ba-vsock-live/vsock-echo}"
WORK="$(mktemp -d /tmp/ba-vsock-test.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

cp "$SRC_DIR/Image" "$SRC_DIR/linux-virt-6.18.71-r0.apk" "$SRC_DIR/busybox-static.apk" "$WORK/"

if [[ "$MODE" == "marker" && ! -x "$AGENT_BIN" ]]; then
  echo "FAIL: missing executable guest agent at $AGENT_BIN" >&2
  exit 1
fi
if [[ "$MODE" == "two-stream" && ! -x "$ECHO_BIN" ]]; then
  echo "FAIL: missing executable guest echo service at $ECHO_BIN" >&2
  exit 1
fi

ROOT="$WORK/initramfs-root"
INITRD="$WORK/initramfs.cpio.gz"
mkdir -p "$ROOT"/{bin,dev,etc,lib/modules,proc,sys,tmp}

tar -xzf "$WORK/busybox-static.apk" -C "$ROOT" bin/busybox.static
for cmd in sh mount ls cat poweroff echo uname tr insmod gunzip grep sleep; do
  ln -sf busybox.static "$ROOT/bin/$cmd"
done

MODS=(
  "lib/modules/6.18.71-0-virt/kernel/drivers/virtio/virtio_mmio.ko.gz"
  "lib/modules/6.18.71-0-virt/kernel/net/vmw_vsock/vsock.ko.gz"
  "lib/modules/6.18.71-0-virt/kernel/net/vmw_vsock/vmw_vsock_virtio_transport_common.ko.gz"
  "lib/modules/6.18.71-0-virt/kernel/net/vmw_vsock/vmw_vsock_virtio_transport.ko.gz"
)
tar -xzf "$WORK/linux-virt-6.18.71-r0.apk" -C "$ROOT" "${MODS[@]}"
for m in "${MODS[@]}"; do
  base=$(basename "$m" .gz)
  gunzip -c "$ROOT/$m" > "$ROOT/lib/modules/$base"
  rm -f "$ROOT/$m"
done
rm -rf "$ROOT/lib/modules/6.18.71-0-virt"

if [[ "$MODE" == "two-stream" ]]; then
  cp "$ECHO_BIN" "$ROOT/bin/vsock-echo"
  chmod 755 "$ROOT/bin/vsock-echo"
  cat > "$ROOT/init" <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
echo "[vsock-init] PID 1 started: $(uname -r)"
for mod in virtio_mmio.ko vsock.ko vmw_vsock_virtio_transport_common.ko vmw_vsock_virtio_transport.ko; do
  if [ -f "/lib/modules/$mod" ]; then
    insmod "/lib/modules/$mod" && echo "[vsock-init] loaded $mod" || echo "[vsock-init] FAILED $mod"
  fi
done
echo "[vsock-init] starting vsock-echo on 1025"
/bin/vsock-echo 1025 2
echo "[vsock-init] vsock-echo finished, powering off"
poweroff -f
INIT
  chmod +x "$ROOT/init"
else
  cp "$AGENT_BIN" "$ROOT/bin/bloodainer-agent"
  chmod 755 "$ROOT/bin/bloodainer-agent"
  cat > "$ROOT/init" <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
echo "[vsock-init] PID 1 started: $(uname -r)"
for mod in virtio_mmio.ko vsock.ko vmw_vsock_virtio_transport_common.ko vmw_vsock_virtio_transport.ko; do
  if [ -f "/lib/modules/$mod" ]; then
    insmod "/lib/modules/$mod" && echo "[vsock-init] loaded $mod" || echo "[vsock-init] FAILED $mod"
  fi
done
if [ -d /sys/bus/virtio/devices ]; then
  echo "[vsock-init] virtio devices: $(ls /sys/bus/virtio/devices 2>/dev/null | tr '\n' ' ')"
fi
echo "[vsock-init] starting bloodainer-agent"
exec /bin/bloodainer-agent
INIT
  chmod +x "$ROOT/init"
fi

(cd "$ROOT" && find . | cpio -o -H newc --quiet | gzip -9 > "$INITRD")

if [[ "$MODE" == "two-stream" ]]; then
  UDS="$WORK/vsock.sock"
  LOG="$WORK/boot.log"
  echo "=== Running signed live two-stream AF_VSOCK bridge test (uds=$UDS port=1025) ==="
  BA_VSOCK_UDS_PATH="$UDS" BA_VSOCK_GUEST_PORT=1025 "$BA" boot "$WORK/Image" 256 "$INITRD" > "$LOG" 2>&1 &
  VM_PID=$!

  PY_RC=0
  python3 - "$UDS" "$VM_PID" "$LOG" <<'PY' || PY_RC=$?
import hashlib, os, socket, stat, sys, threading, time

uds_path = sys.argv[1]
vm_pid = int(sys.argv[2])
log_path = sys.argv[3]
stream_bytes = 196608  # 192 KiB > 128 KiB per stream

deadline = time.monotonic() + 15.0
while True:
    if os.path.exists(uds_path) and os.path.exists(log_path):
        with open(log_path, "r", errors="replace") as f:
            if "[vsock-echo] listening on port 1025" in f.read():
                break
    if time.monotonic() > deadline:
        print(f"FAIL: UDS socket {uds_path} or guest echo service not ready within 15s", file=sys.stderr)
        sys.exit(1)
    try:
        os.kill(vm_pid, 0)
    except ProcessLookupError:
        print("FAIL: VM exited before guest echo service was ready", file=sys.stderr)
        sys.exit(1)
    time.sleep(0.05)

mode = stat.S_IMODE(os.stat(uds_path).st_mode)
if mode != 0o600:
    print(f"FAIL: expected UDS mode 0600, got {oct(mode)}", file=sys.stderr)
    sys.exit(1)

results = {}
errors = []

def run_stream(name):
    payload = os.urandom(stream_bytes)
    expected = hashlib.sha256(payload).hexdigest()
    rx = bytearray()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(15.0)
    try:
        s.connect(uds_path)
        def writer():
            off = 0
            while off < len(payload):
                chunk = payload[off:off+4096]
                s.sendall(chunk)
                off += len(chunk)
            s.shutdown(socket.SHUT_WR)  # half-close
        wt = threading.Thread(target=writer)
        wt.start()
        while True:
            data = s.recv(4096)
            if not data:
                break
            rx.extend(data)
        wt.join(timeout=10.0)
        got = hashlib.sha256(rx).hexdigest()
        results[name] = (len(payload), len(rx), expected, got)
        if len(rx) != len(payload) or got != expected:
            errors.append(f"{name}: mismatch tx={len(payload)} rx={len(rx)} exp={expected[:16]} got={got[:16]}")
    except Exception as e:
        errors.append(f"{name}: exception {e!r} rx_so_far={len(rx)}")
    finally:
        s.close()

t1 = threading.Thread(target=run_stream, args=("s1",))
t2 = threading.Thread(target=run_stream, args=("s2",))
t1.start()
t2.start()
t1.join(timeout=20.0)
t2.join(timeout=20.0)

for k in sorted(results):
    tx, rx, exp, got = results[k]
    print(f"stream {k}: tx={tx} rx={rx} sha256_match={exp == got} ({exp[:16]})")

if errors:
    for e in errors:
        print(f"FAIL: {e}", file=sys.stderr)
    sys.exit(1)
if len(results) != 2:
    print(f"FAIL: expected 2 completed streams, got {len(results)}", file=sys.stderr)
    sys.exit(1)
PY
  if [[ "$PY_RC" -ne 0 ]]; then
    kill "$VM_PID" 2>/dev/null || true
  fi
  wait "$VM_PID" || true
  RC=$?
  echo "boot_exit=$RC py_exit=$PY_RC"
  grep -E "\[vsock-init\]|\[vsock-echo\]|VSOCK_BRIDGE|VSOCK_STATS" "$LOG" || true
  if [[ "$PY_RC" -ne 0 ]]; then
    echo "=== boot.log tail on failure ==="
    tail -n 30 "$LOG" || true
  fi
  [[ "$PY_RC" -eq 0 ]] || { echo "FAIL: two-stream python driver failed ($PY_RC)"; exit 1; }
  [[ "$RC" -eq 0 ]] || { echo "FAIL: non-zero boot exit $RC"; exit 1; }
  grep -q "VSOCK_BRIDGE_STATS" "$LOG" || { echo "FAIL: missing VSOCK_BRIDGE_STATS"; exit 1; }
  grep -q "bytes_h2g=393216 bytes_g2h=393216" "$LOG" || { echo "FAIL: unexpected bridge byte counts"; exit 1; }
  echo "PASS: live two-stream AF_VSOCK bridge verified (2x192 KiB random binary + half-close)"
  exit 0
fi

MARKER="BA-VSOCK-LIVE-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
LOG="$WORK/boot.log"

echo "=== Running signed live AF_VSOCK boot test (marker=$MARKER) ==="
BA_VSOCK_MARKER="$MARKER" "$BA" boot "$WORK/Image" 256 "$INITRD" > "$LOG" 2>&1
RC=$?
echo "boot_exit=$RC"

grep -E "\[vsock-init\]|vmw_vsock|VSOCK_HOST|VSOCK_STATS|bloodainer-agent" "$LOG" || true

[[ "$RC" -eq 0 ]] || { echo "FAIL: non-zero boot exit $RC"; exit 1; }
grep -q "VSOCK_HOST connected" "$LOG" || { echo "FAIL: vsock stream did not connect"; exit 1; }
grep -q "VSOCK_HOST marker_verified=$MARKER" "$LOG" || { echo "FAIL: marker not echoed back over vsock"; exit 1; }
grep -q "VSOCK_HOST poweroff_ack=1" "$LOG" || { echo "FAIL: missing poweroff ack"; exit 1; }
grep -q "marker_verified=1 state=6" "$LOG" || { echo "FAIL: final VSOCK_STATS did not confirm completion"; exit 1; }

echo "PASS: live AF_VSOCK round trip verified with marker=$MARKER"
