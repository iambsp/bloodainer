#!/usr/bin/env bash
set -euo pipefail

# Reproducible, private, user-local setup and lifecycle manager for bloodainer.
# All state lives under ${BLOODAINER_HOME:-$HOME/.bloodainer} (mode 0700).
# No fixed /tmp paths, no global Docker/Podman context changes.

REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"
BA_HOME="${BLOODAINER_HOME:-$HOME/.bloodainer}"
CACHE_DIR="$BA_HOME/cache"
BIN_DIR="$BA_HOME/bin"
RUN_DIR="$BA_HOME/run"

KERNEL_URL="https://dl-cdn.alpinelinux.org/alpine/v3.23/main/aarch64/linux-virt-6.18.71-r0.apk"
KERNEL_SHA256="e17336fb4cae37b378595d0853c700af8a2336707f219b94308439c8a10e73a0"
KERNEL_APK="$CACHE_DIR/linux-virt-6.18.71-r0.apk"
KERNEL_IMAGE="$CACHE_DIR/Image"

BUSYBOX_URL="https://dl-cdn.alpinelinux.org/alpine/v3.23/main/aarch64/busybox-static-1.37.0-r34.apk"
BUSYBOX_SHA256="7da9066dac6d32fd2f308b6f43940efa04c2b96efb139a9900fa322cb65b9363"
BUSYBOX_APK="$CACHE_DIR/busybox-static-1.37.0-r34.apk"
WORKLOAD_INITRD="$CACHE_DIR/workload-base.gz"

BIN_PATH="$BIN_DIR/bloodainer"
SOCK_PATH="$BA_HOME/docker.sock"
STATE_PATH="$BA_HOME/state.tsv"
PID_FILE="$RUN_DIR/daemon.pid"
LOG_FILE="$RUN_DIR/daemon.log"

verify_sha256() {
  local file="$1" expected="$2"
  local actual
  actual="$(shasum -a 256 < "$file")"
  actual="${actual%% *}"
  if [[ "$actual" != "$expected" ]]; then
    echo "SHA-256 mismatch for $file: got $actual, expected $expected" >&2
    return 1
  fi
}

ensure_dirs() {
  umask 077
  mkdir -p "$CACHE_DIR" "$BIN_DIR" "$RUN_DIR"
  chmod 0700 "$BA_HOME" "$CACHE_DIR" "$BIN_DIR" "$RUN_DIR"
}

fetch_or_seed() {
  local dst="$1" expected="$2" url="$3" seed_name="$4"
  if [[ -f "$dst" ]]; then
    verify_sha256 "$dst" "$expected"
    return 0
  fi
  if [[ -n "${BLOODAINER_CACHE_SRC:-}" && -f "$BLOODAINER_CACHE_SRC/$seed_name" ]]; then
    cp "$BLOODAINER_CACHE_SRC/$seed_name" "$dst"
    verify_sha256 "$dst" "$expected"
    return 0
  fi
  if [[ "${BLOODAINER_OFFLINE:-0}" == "1" ]]; then
    echo "Offline mode: missing cached artifact $dst" >&2
    return 1
  fi
  curl -fsSL --proto '=https' --tlsv1.2 -o "$dst" "$url"
  verify_sha256 "$dst" "$expected"
}

cmd_setup() {
  ensure_dirs
  fetch_or_seed "$KERNEL_APK" "$KERNEL_SHA256" "$KERNEL_URL" "linux-virt-6.18.71-r0.apk"
  fetch_or_seed "$BUSYBOX_APK" "$BUSYBOX_SHA256" "$BUSYBOX_URL" "busybox-static.apk"

  if [[ ! -f "$KERNEL_IMAGE" ]]; then
    "$REPO_DIR/scripts/fetch-kernel.sh" "$CACHE_DIR"
  fi
  if [[ ! -f "$WORKLOAD_INITRD" ]]; then
    "$REPO_DIR/scripts/build-workload-initramfs.sh" --base --modules "$KERNEL_APK" "$BUSYBOX_APK" "$WORKLOAD_INITRD"
  fi

  if [[ ! -x "$BIN_PATH" || "${BLOODAINER_REBUILD:-0}" == "1" ]]; then
    (
      cd "$REPO_DIR"
      export PATH="$HOME/.blood/bin:$PATH"
      blood build -o "$BIN_PATH"
      codesign --sign - --entitlements entitlements.plist --force "$BIN_PATH"
    )
  fi
  chmod 0700 "$BIN_PATH"
  echo "OK setup complete in $BA_HOME"
  echo "  binary : $BIN_PATH"
  echo "  kernel : $KERNEL_IMAGE"
  echo "  initrd : $WORKLOAD_INITRD"
  echo "  socket : $SOCK_PATH"
}

cmd_start() {
  ensure_dirs
  if [[ -f "$PID_FILE" ]]; then
    local pid
    pid="$(cat "$PID_FILE")"
    if kill -0 "$pid" 2>/dev/null; then
      echo "bloodainer daemon already running (pid=$pid)"
      return 0
    fi
    rm -f "$PID_FILE"
  fi
  if [[ ! -x "$BIN_PATH" || ! -f "$KERNEL_IMAGE" || ! -f "$WORKLOAD_INITRD" ]]; then
    echo "Run '$0 setup' first" >&2
    return 1
  fi
  nohup "$BIN_PATH" docker-api "$SOCK_PATH" "$STATE_PATH" "$KERNEL_IMAGE" "$WORKLOAD_INITRD" >"$LOG_FILE" 2>&1 &
  local pid=$!
  echo "$pid" > "$PID_FILE"
  for _ in $(seq 1 50); do
    if [[ -S "$SOCK_PATH" ]]; then
      echo "OK daemon started (pid=$pid, socket=$SOCK_PATH)"
      return 0
    fi
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "daemon exited early; see $LOG_FILE" >&2
      rm -f "$PID_FILE"
      return 1
    fi
    sleep 0.1
  done
  echo "timed out waiting for socket $SOCK_PATH" >&2
  return 1
}

cmd_stop() {
  if [[ ! -f "$PID_FILE" ]]; then
    echo "bloodainer daemon is not running"
    return 0
  fi
  local pid
  pid="$(cat "$PID_FILE")"
  if kill -0 "$pid" 2>/dev/null; then
    kill "$pid"
    for _ in $(seq 1 30); do
      if ! kill -0 "$pid" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if kill -0 "$pid" 2>/dev/null; then
      kill -9 "$pid" 2>/dev/null || true
    fi
  fi
  rm -f "$PID_FILE"
  echo "OK daemon stopped"
}

cmd_status() {
  if [[ -f "$PID_FILE" ]]; then
    local pid
    pid="$(cat "$PID_FILE")"
    if kill -0 "$pid" 2>/dev/null; then
      echo "running (pid=$pid, socket=$SOCK_PATH)"
      return 0
    fi
  fi
  echo "stopped"
  return 1
}

cmd_env() {
  echo "export BLOODAINER_HOME=\"$BA_HOME\""
  echo "export BLOODAINER_HOST=\"unix://$SOCK_PATH\""
  echo "export PATH=\"$BIN_DIR:\$PATH\""
}

action="${1:-help}"
case "$action" in
  setup)  cmd_setup ;;
  start)  cmd_start ;;
  stop)   cmd_stop ;;
  status) cmd_status ;;
  env)    cmd_env ;;
  *)
    echo "usage: $0 setup | start | stop | status | env" >&2
    exit 2
    ;;
esac
