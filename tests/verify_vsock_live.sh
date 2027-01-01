#!/usr/bin/env bash
set -euo pipefail

# Reproducible live AF_VSOCK round-trip regression on signed Bloodainer HVF boot.
# Requires explicit BA_KERNEL_DIR (Image, linux-virt-6.18.71-r0.apk, busybox-static.apk)
# and BA_AGENT_BIN (or BA_ECHO_BIN for --two-stream). Optional: BA_BLOODAINER_BIN.

# Never inherit ambient Docker/Podman endpoint configuration.
unset DOCKER_HOST DOCKER_CONTEXT DOCKER_CONFIG CONTAINER_HOST

MODE="marker"
if [[ "${1:-}" == "--two-stream" ]]; then
  MODE="two-stream"
elif [[ "${1:-}" == "--supervise" ]]; then
  MODE="supervise"
elif [[ "${1:-}" == "--exec" ]]; then
  MODE="exec"
fi

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BA="${BA_BLOODAINER_BIN:-$REPO_ROOT/bloodainer}"
SRC_DIR="${BA_KERNEL_DIR:-}"
AGENT_BIN="${BA_AGENT_BIN:-}"
ECHO_BIN="${BA_ECHO_BIN:-}"

for tool in python3 cpio tar gunzip; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    echo "FAIL: missing required host tool: $tool" >&2
    exit 1
  fi
done

if [[ ! -x "$BA" ]]; then
  echo "FAIL: missing executable bloodainer binary at $BA" >&2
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
if [[ "$MODE" == "two-stream" ]]; then
  if [[ -z "$ECHO_BIN" || ! -x "$ECHO_BIN" ]]; then
    echo "FAIL: missing executable guest echo service at ${ECHO_BIN:-<unset>} (set BA_ECHO_BIN)" >&2
    exit 1
  fi
else
  if [[ -z "$AGENT_BIN" || ! -x "$AGENT_BIN" ]]; then
    echo "FAIL: missing executable guest agent at ${AGENT_BIN:-<unset>} (set BA_AGENT_BIN)" >&2
    exit 1
  fi
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ba-vsock-test.XXXXXX")"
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
chmod 1777 "$ROOT/tmp"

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
  BA_VSOCK_DEBUG=1 BA_VSOCK_UDS_PATH="$UDS" BA_VSOCK_GUEST_PORT=1025 "$BA" boot "$WORK/Image" 256 "$INITRD" > "$LOG" 2>&1 &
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
    kill -TERM "$VM_PID" 2>/dev/null || true
  fi
  RC=0
  wait "$VM_PID" || RC=$?
  VM_PID=""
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

if [[ "$MODE" == "exec" ]]; then
  UDS="$WORK/vsock-exec.sock"
  LOG="$WORK/boot.log"
  echo "=== Running signed live BAV1 EXEC regression (uds=$UDS port=1024) ==="
  BA_VSOCK_DEBUG=1 BA_VSOCK_UDS_PATH="$UDS" BA_VSOCK_GUEST_PORT=1024 "$BA" boot "$WORK/Image" 256 "$INITRD" > "$LOG" 2>&1 &
  VM_PID=$!

  PY_RC=0
  python3 - "$UDS" "$VM_PID" "$LOG" <<'PY' || PY_RC=$?
import os, socket, struct, sys, time

MAGIC = 0x42415631
HDR_FMT = "<IIBBHI"
HDR_LEN = 16
KIND_CONTROL = 1
KIND_STDOUT = 3
KIND_STDERR = 4
KIND_EOF = 5
KIND_RESET = 7

uds_path = sys.argv[1]
vm_pid = int(sys.argv[2])
log_path = sys.argv[3]

deadline = time.monotonic() + 15.0
while True:
    if os.path.exists(uds_path) and os.path.exists(log_path):
        with open(log_path, "r", errors="replace") as f:
            if "[vsock-init] starting bloodainer-agent" in f.read():
                break
    if time.monotonic() > deadline:
        print("FAIL: UDS socket or agent not ready within 15s", file=sys.stderr)
        sys.exit(1)
    try:
        os.kill(vm_pid, 0)
    except ProcessLookupError:
        print("FAIL: VM exited before agent was ready", file=sys.stderr)
        sys.exit(1)
    time.sleep(0.05)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(15.0)
s.connect(uds_path)

buf = bytearray()
ctrl_lines = []
exits = {}
stdout_buf = {}
stderr_buf = {}
eofs = set()
resets = set()

def send_ctrl(text):
    data = text.encode("utf-8")
    s.sendall(struct.pack(HDR_FMT, MAGIC, 0, KIND_CONTROL, 0, 0, len(data)) + data)

def recv_frame():
    while True:
        if len(buf) >= HDR_LEN:
            magic, sid, kind, flags, _res, length = struct.unpack(HDR_FMT, buf[:HDR_LEN])
            if magic != MAGIC:
                raise RuntimeError(f"bad BAV1 magic: {hex(magic)}")
            if len(buf) >= HDR_LEN + length:
                payload = bytes(buf[HDR_LEN:HDR_LEN + length])
                del buf[:HDR_LEN + length]
                return sid, kind, payload
        chunk = s.recv(4096)
        if not chunk:
            raise RuntimeError("unexpected EOF on BAV1 stream")
        buf.extend(chunk)

def wait_for(predicate, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        sid, kind, payload = recv_frame()
        if kind == KIND_CONTROL:
            text = payload.decode("utf-8", errors="replace")
            ctrl_lines.append(text.strip())
            if text.startswith("EVENT EXIT "):
                parts = dict(tok.split("=", 1) for tok in text.strip().split()[2:] if "=" in tok)
                exits[int(parts["stream"])] = int(parts["code"])
        elif kind == KIND_STDOUT:
            stdout_buf[sid] = stdout_buf.get(sid, b"") + payload
        elif kind == KIND_STDERR:
            stderr_buf[sid] = stderr_buf.get(sid, b"") + payload
        elif kind == KIND_EOF:
            eofs.add(sid)
        elif kind == KIND_RESET:
            resets.add(sid)
        if predicate():
            return
    raise TimeoutError(f"timed out waiting for predicate: ctrl={ctrl_lines} exits={exits} out={stdout_buf} err={stderr_buf} eofs={eofs}")

# 1. Start long-running unprivileged workload (stream 1, uid=65534, gid=65534)
send_ctrl("START 1 65534 65534 echo wl-marker > /tmp/wl.marker; echo wl-ready; sleep 10")
wait_for(lambda: b"wl-ready" in stdout_buf.get(1, b""))
print("workload_started=ok s1_exited=%s" % (1 in exits))

# 2. Exec into stream 1 inheriting unprivileged credentials (0 0 -> inherits target uid/gid)
send_ctrl("EXEC 2 1 0 0 id -u; cat /tmp/wl.marker; echo ex2-err >&2")
wait_for(lambda: 2 in exits and 2 in eofs)
ex2_out = stdout_buf.get(2, b"").decode("utf-8", errors="replace").strip()
ex2_err = stderr_buf.get(2, b"").decode("utf-8", errors="replace").strip()
print(f"exec2 code={exits[2]} out={ex2_out!r} err={ex2_err!r}")
assert exits[2] == 0 and "65534" in ex2_out and "wl-marker" in ex2_out and "ex2-err" in ex2_err

# 3. Nonzero exit code
send_ctrl("EXEC 3 1 65534 65534 echo ex3-fail >&2; exit 42")
wait_for(lambda: 3 in exits and 3 in eofs)
ex3_err = stderr_buf.get(3, b"").decode("utf-8", errors="replace").strip()
print(f"exec3 code={exits[3]} err={ex3_err!r}")
assert exits[3] == 42 and "ex3-fail" in ex3_err

# 4. Cancellation & cleanup while workload stays alive
send_ctrl("EXEC 4 1 65534 65534 echo ex4-live; sleep 10")
wait_for(lambda: b"ex4-live" in stdout_buf.get(4, b""))
send_ctrl("CANCEL 4")
wait_for(lambda: 4 in resets and any("OK cancelled stream=4" in ln for ln in ctrl_lines))
assert 1 not in exits, "workload 1 should still be running after cancelling exec 4"
print("exec4_cancelled=ok s1_still_running=True")

# 5. Concurrent responsiveness check (exec 5 while workload 1 still running)
send_ctrl("EXEC 5 1 65534 65534 echo ex5-ok")
wait_for(lambda: 5 in exits and 5 in eofs)
assert exits[5] == 0 and b"ex5-ok" in stdout_buf.get(5, b"")
print(f"exec5 code={exits[5]}")

# 6. Signal workload 1 and poweroff cleanly
send_ctrl("SIGNAL 1 15")
wait_for(lambda: 1 in exits and 1 in eofs)
assert exits[1] == 143
send_ctrl("POWEROFF")
wait_for(lambda: any("OK poweroff" in ln for ln in ctrl_lines))
s.close()
PY
  if [[ "$PY_RC" -ne 0 ]]; then
    kill -TERM "$VM_PID" 2>/dev/null || true
  fi
  RC=0
  wait "$VM_PID" || RC=$?
  VM_PID=""
  echo "boot_exit=$RC py_exit=$PY_RC"
  grep -E "\[vsock-init\]|VSOCK_BRIDGE|VSOCK_STATS" "$LOG" || true
  [[ "$PY_RC" -eq 0 ]] || { echo "FAIL: exec python driver failed ($PY_RC)"; exit 1; }
  [[ "$RC" -eq 0 ]] || { echo "FAIL: non-zero boot exit $RC"; exit 1; }
  echo "PASS: live BAV1 EXEC verified (shared creds/fs/ns + separate streams + nonzero exit + cancel + concurrent + poweroff)"
  exit 0
fi

if [[ "$MODE" == "supervise" ]]; then
  UDS="$WORK/vsock-bav1.sock"
  LOG="$WORK/boot.log"
  echo "=== Running signed live BAV1 persistent supervision test (uds=$UDS port=1024) ==="
  BA_VSOCK_DEBUG=1 BA_VSOCK_UDS_PATH="$UDS" BA_VSOCK_GUEST_PORT=1024 "$BA" boot "$WORK/Image" 256 "$INITRD" > "$LOG" 2>&1 &
  VM_PID=$!

  PY_RC=0
  python3 - "$UDS" "$VM_PID" "$LOG" <<'PY' || PY_RC=$?
import os, socket, struct, sys, time

MAGIC = 0x42415631
HDR_FMT = "<IIBBHI"
HDR_LEN = 16
KIND_CONTROL = 1
KIND_STDOUT = 3
KIND_STDERR = 4
KIND_EOF = 5

uds_path = sys.argv[1]
vm_pid = int(sys.argv[2])
log_path = sys.argv[3]

deadline = time.monotonic() + 15.0
while True:
    if os.path.exists(uds_path) and os.path.exists(log_path):
        with open(log_path, "r", errors="replace") as f:
            if "[vsock-init] starting bloodainer-agent" in f.read():
                break
    if time.monotonic() > deadline:
        print("FAIL: UDS socket or agent not ready within 15s", file=sys.stderr)
        sys.exit(1)
    try:
        os.kill(vm_pid, 0)
    except ProcessLookupError:
        print("FAIL: VM exited before agent was ready", file=sys.stderr)
        sys.exit(1)
    time.sleep(0.05)

# Brief idle check before connecting
time.sleep(0.5)

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(15.0)
s.connect(uds_path)

buf = bytearray()
def send_ctrl(text):
    data = text.encode("utf-8")
    s.sendall(struct.pack(HDR_FMT, MAGIC, 0, KIND_CONTROL, 0, 0, len(data)) + data)

def recv_frame():
    while True:
        if len(buf) >= HDR_LEN:
            magic, sid, kind, flags, _res, length = struct.unpack(HDR_FMT, buf[:HDR_LEN])
            if magic != MAGIC:
                raise RuntimeError(f"bad BAV1 magic: {hex(magic)}")
            if len(buf) >= HDR_LEN + length:
                payload = bytes(buf[HDR_LEN:HDR_LEN + length])
                del buf[:HDR_LEN + length]
                return sid, kind, payload
        chunk = s.recv(4096)
        if not chunk:
            raise RuntimeError("unexpected EOF on BAV1 stream")
        buf.extend(chunk)

def wait_for(predicate, timeout=10.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        sid, kind, payload = recv_frame()
        if kind == KIND_CONTROL:
            text = payload.decode("utf-8", errors="replace")
            ctrl_lines.append(text.strip())
            if text.startswith("EVENT EXIT "):
                parts = dict(tok.split("=", 1) for tok in text.strip().split()[2:] if "=" in tok)
                exits[int(parts["stream"])] = int(parts["code"])
        elif kind == KIND_STDOUT:
            stdout_buf[sid] = stdout_buf.get(sid, b"") + payload
        elif kind == KIND_STDERR:
            stderr_buf[sid] = stderr_buf.get(sid, b"") + payload
        elif kind == KIND_EOF:
            eofs.add(sid)
        if predicate():
            return
    raise TimeoutError(f"timed out waiting for predicate: ctrl={ctrl_lines} exits={exits} out={stdout_buf} err={stderr_buf} eofs={eofs}")

ctrl_lines = []
exits = {}
stdout_buf = {}
stderr_buf = {}
eofs = set()

# 1. STATS
send_ctrl("STATS")
wait_for(lambda: any("OK agent=bloodainer-pid1" in ln for ln in ctrl_lines))

# 2. Start two overlapping unprivileged processes (uid=65534, gid=65534)
send_ctrl("START 1 65534 65534 echo p1-out; echo p1-err >&2; sleep 5")
wait_for(lambda: any("OK started stream=1" in ln for ln in ctrl_lines))

send_ctrl("START 2 65534 65534 echo p2-out; echo p2-err >&2; sleep 0.3; exit 7")
wait_for(lambda: any("OK started stream=2" in ln for ln in ctrl_lines))

# 3. Verify live stdout & stderr for BOTH arrive BEFORE exit
wait_for(lambda: (
    b"p1-out" in stdout_buf.get(1, b"") and
    b"p1-err" in stderr_buf.get(1, b"") and
    b"p2-out" in stdout_buf.get(2, b"") and
    b"p2-err" in stderr_buf.get(2, b"")
))
if 1 in exits:
    print("FAIL: stream 1 exited before live output check", file=sys.stderr)
    sys.exit(1)
print("live_io_before_exit=ok s1_exited=False s2_exited=%s" % (2 in exits))

# 4. Signal stream 1 with SIGTERM (15) and reap both with expected statuses
send_ctrl("SIGNAL 1 15")
wait_for(lambda: 1 in exits and 2 in exits and 1 in eofs and 2 in eofs)
print(f"reaped s1_code={exits[1]} s2_code={exits[2]}")
if exits[1] != 143 or exits[2] != 7:
    print(f"FAIL: unexpected exit codes: s1={exits[1]} (exp 143) s2={exits[2]} (exp 7)", file=sys.stderr)
    sys.exit(1)

# 5. Launch a third unprivileged process without reboot
send_ctrl("START 3 65534 65534 id -u; echo p3-done")
wait_for(lambda: 3 in exits and 3 in eofs)
s3_out = stdout_buf.get(3, b"").decode("utf-8", errors="replace").strip()
print(f"s3_code={exits[3]} s3_out={s3_out!r}")
if exits[3] != 0 or "65534" not in s3_out or "p3-done" not in s3_out:
    print(f"FAIL: stream 3 unexpected result: code={exits[3]} out={s3_out!r}", file=sys.stderr)
    sys.exit(1)

# 6. Clean POWEROFF
send_ctrl("POWEROFF")
wait_for(lambda: any("OK poweroff" in ln for ln in ctrl_lines))
s.close()
PY
  if [[ "$PY_RC" -ne 0 ]]; then
    kill -TERM "$VM_PID" 2>/dev/null || true
  fi
  RC=0
  wait "$VM_PID" || RC=$?
  VM_PID=""
  echo "boot_exit=$RC py_exit=$PY_RC"
  grep -E "\[vsock-init\]|VSOCK_BRIDGE|VSOCK_STATS" "$LOG" || true
  [[ "$PY_RC" -eq 0 ]] || { echo "FAIL: supervision python driver failed ($PY_RC)"; exit 1; }
  [[ "$RC" -eq 0 ]] || { echo "FAIL: non-zero boot exit $RC"; exit 1; }
  echo "PASS: live BAV1 persistent supervision verified (overlapping unprivileged procs + live IO + signal + reap + 3rd proc + poweroff)"
  exit 0
fi

MARKER="BA-VSOCK-LIVE-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
LOG="$WORK/boot.log"

echo "=== Running signed live AF_VSOCK boot test (marker=$MARKER) ==="
RC=0
BA_VSOCK_DEBUG=1 BA_VSOCK_MARKER="$MARKER" "$BA" boot "$WORK/Image" 256 "$INITRD" > "$LOG" 2>&1 || RC=$?
echo "boot_exit=$RC"

grep -E "\[vsock-init\]|vmw_vsock|VSOCK_HOST|VSOCK_STATS|bloodainer-agent" "$LOG" || true

[[ "$RC" -eq 0 ]] || { echo "FAIL: non-zero boot exit $RC"; exit 1; }
grep -q "VSOCK_HOST connected" "$LOG" || { echo "FAIL: vsock stream did not connect"; exit 1; }
grep -q "VSOCK_HOST marker_verified=$MARKER" "$LOG" || { echo "FAIL: marker not echoed back over vsock"; exit 1; }
grep -q "VSOCK_HOST poweroff_ack=1" "$LOG" || { echo "FAIL: missing poweroff ack"; exit 1; }
grep -q "marker_verified=1 state=6" "$LOG" || { echo "FAIL: final VSOCK_STATS did not confirm completion"; exit 1; }

echo "PASS: live AF_VSOCK round trip verified with marker=$MARKER"
