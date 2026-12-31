#!/usr/bin/env bash
set -euo pipefail

# Reproducible live port 1026 guest PSI telemetry test on signed Bloodainer HVF boot.
# Asserts:
#   1. Real guest PSI samples reach ba_telemetry_ingest_line over virtio-vsock port 1026
#      while an unprivileged workload runs.
#   2. DMA safety gate remains enforced (rc=5, allowance=0) with active vsock transport.
#   3. After sender stops and >6s elapses, stale refusal reports stale_allowance=0.

# Never inherit ambient Docker/Podman endpoint configuration.
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG CONTAINER_HOST

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BA="${BA_BLOODAINER_BIN:-$REPO_ROOT/bloodainer}"
SRC_DIR="${BA_KERNEL_DIR:-}"
AGENT_BIN="${BA_AGENT_BIN:-}"
INST_ID="0xba0123456789abcd"
INST_DEC="13403032747028097997"

for tool in python3 cpio tar gunzip; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "FAIL: missing required host tool: $tool" >&2
    exit 1
  fi
done

if [[ ! -x "$BA" ]]; then
  echo "FAIL: missing signed bloodainer binary at $BA" >&2
  exit 1
fi
if [[ -z "$SRC_DIR" || ! -d "$SRC_DIR" ]]; then
  echo "FAIL: BA_KERNEL_DIR must point to an existing directory (got: ${SRC_DIR:-<unset>})" >&2
  exit 1
fi
for art in Image linux-virt-6.18.71-r0.apk busybox-static.apk; do
  if [[ ! -f "$SRC_DIR/$art" ]]; then
    echo "FAIL: missing required kernel artifact $SRC_DIR/$art" >&2
    exit 1
  fi
done
if [[ -z "$AGENT_BIN" || ! -x "$AGENT_BIN" ]]; then
  echo "FAIL: missing guest agent binary at ${AGENT_BIN:-<unset>} (set BA_AGENT_BIN)" >&2
  exit 1
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ba-psi-tel-test.XXXXXX")"
chmod 0700 "$WORK"
VM_PID=""
cleanup() {
  local exit_code=$?
  if [[ -n "$VM_PID" ]]; then
    if kill -0 "$VM_PID" 2>/dev/null; then
      kill -TERM -- "-$VM_PID" 2>/dev/null || kill -TERM "$VM_PID" 2>/dev/null || true
      for _ in 1 2 3 4 5 6 7 8 9 10; do
        kill -0 "$VM_PID" 2>/dev/null || break
        sleep 0.1
      done
      kill -KILL -- "-$VM_PID" 2>/dev/null || kill -KILL "$VM_PID" 2>/dev/null || true
    fi
    wait "$VM_PID" 2>/dev/null || true
    VM_PID=""
  fi
  if [[ "$exit_code" -ne 0 && -f "$WORK/boot.log" ]]; then
    echo "=== boot.log tail on failure (exit=$exit_code) ===" >&2
    tail -n 40 "$WORK/boot.log" >&2 || true
  fi
  rm -rf "$WORK"
  return "$exit_code"
}
trap cleanup EXIT

cp "$SRC_DIR/Image" "$SRC_DIR/linux-virt-6.18.71-r0.apk" "$SRC_DIR/busybox-static.apk" "$WORK/"
ROOT="$WORK/initramfs-root"
INITRD="$WORK/initramfs.cpio.gz"
mkdir -p "$ROOT"/{bin,dev,etc,lib/modules,proc,sys,tmp}

tar -xzf "$WORK/busybox-static.apk" -C "$ROOT" bin/busybox.static
for cmd in sh mount ls cat poweroff echo uname tr insmod gunzip grep sleep id; do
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

cp "$AGENT_BIN" "$ROOT/bin/bloodainer-agent"
chmod 755 "$ROOT/bin/bloodainer-agent"
cat > "$ROOT/init" <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || true
for mod in virtio_mmio.ko vsock.ko vmw_vsock_virtio_transport_common.ko vmw_vsock_virtio_transport.ko; do
  [ -f "/lib/modules/$mod" ] && insmod "/lib/modules/$mod"
done
exec /bin/bloodainer-agent
INIT
chmod +x "$ROOT/init"
(cd "$ROOT" && find . | cpio -o -H newc --quiet | gzip -9 > "$INITRD")

UDS="$WORK/vsock-bav1.sock"
LOG="$WORK/boot.log"
echo "=== Running signed live port 1026 PSI telemetry test (uds=$UDS inst=$INST_ID) ==="
BA_VSOCK_DEBUG=1 BA_VSOCK_UDS_PATH="$UDS" BA_VSOCK_GUEST_PORT=1024 BA_TELEMETRY_INSTANCE_ID="$INST_ID" \
  "$BA" boot "$WORK/Image" 256 "$INITRD" report-psi > "$LOG" 2>&1 &
VM_PID=$!

PY_RC=0
python3 - "$UDS" "$VM_PID" "$LOG" "$INST_DEC" <<'PY' || PY_RC=$?
import os, socket, struct, sys, time

uds_path, vm_pid, log_path, inst_dec = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
MAGIC = 0x42415631
KIND_CONTROL = 1

def send_frame(sock, stream_id, kind, payload=b""):
    hdr = struct.pack("<IIBBHI", MAGIC, stream_id, kind, 0, 0, len(payload))
    sock.sendall(hdr + payload)

def recv_exact(sock, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("socket closed")
        buf.extend(chunk)
    return bytes(buf)

def recv_ctrl(sock):
    while True:
        magic, sid, kind, flags, _, length = struct.unpack("<IIBBHI", recv_exact(sock, 16))
        assert magic == MAGIC
        pay = recv_exact(sock, length) if length else b""
        if sid == 0 and kind == KIND_CONTROL:
            return pay.decode("utf-8", "replace").strip()

deadline = time.monotonic() + 20.0
while time.monotonic() < deadline:
    if os.path.exists(uds_path) and os.path.exists(log_path):
        with open(log_path, "r", errors="replace") as f:
            if "starting bloodainer-agent" in f.read() or "VSOCK_BRIDGE listening" in f.read():
                break
    time.sleep(0.1)

time.sleep(1.5)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(10.0)
s.connect(uds_path)

# Start unprivileged workload
send_frame(s, 0, KIND_CONTROL, b"START 1 65534 65534 id -u; sleep 8; echo workload-done")
print("START_RESP:", recv_ctrl(s))

# Send 3 live PSI samples over dedicated port 1026 while workload is running
send_frame(s, 0, KIND_CONTROL, f"PSI_SEND {inst_dec} 3 200".encode())
psi_resp = recv_ctrl(s)
print("PSI_SEND_RESP:", psi_resp)
assert psi_resp.startswith("OK psi_sent=3 port=1026"), f"unexpected PSI_SEND resp: {psi_resp}"

# Wait >6s after sender stops so sample becomes stale before shutdown
time.sleep(6.5)

send_frame(s, 0, KIND_CONTROL, b"WAIT 1")
print("WAIT_RESP:", recv_ctrl(s))
send_frame(s, 0, KIND_CONTROL, b"POWEROFF")
print("POWEROFF_RESP:", recv_ctrl(s))
s.close()
PY

if [[ "$PY_RC" -ne 0 ]]; then
  kill -TERM "$VM_PID" 2>/dev/null || true
fi
RC=0
wait "$VM_PID" || RC=$?
VM_PID=""
cat "$LOG"

if [[ "$PY_RC" -ne 0 ]]; then
  echo "FAIL: python telemetry driver exited $PY_RC" >&2
  exit 1
fi
if [[ "$RC" -ne 0 ]]; then
  echo "FAIL: non-zero boot exit $RC" >&2
  exit 1
fi

grep -q "TELEMETRY_RX connected " "$LOG" || { echo "FAIL: missing TELEMETRY_RX connected" >&2; exit 1; }
grep -q "TELEMETRY_RX sample=1 .* rc=5 allowance=0" "$LOG" || { echo "FAIL: missing sample=1 with DMA safety gate rc=5 allowance=0" >&2; exit 1; }
grep -q "TELEMETRY_STATS enabled=1 rx=3 accepted=0 rejected=3 last_rc=5 .* stale_allowance=0" "$LOG" || { echo "FAIL: missing stale refusal stats" >&2; exit 1; }

echo "PASS: live port 1026 guest PSI telemetry receipt, DMA gate, and stale refusal verified"
