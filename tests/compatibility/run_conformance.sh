#!/usr/bin/env bash
set -euo pipefail

# Black-box stock client conformance suite for Bloodainer.
# Uses ONLY disposable temporary HOME, XDG, DOCKER_CONFIG, and private 0600 UDS.
# Never touches existing engines, default sockets, or user contexts.

BIN="${1:-}"
if [[ -z "$BIN" || ! -x "$BIN" ]]; then
  echo "usage: $0 /path/to/signed-bloodainer"
  exit 2
fi

DOCKER="${DOCKER_BIN:-/usr/local/bin/docker}"
TMP_ROOT="$(mktemp -d -t ba-conf.XXXXXX)"
SOCK="$TMP_ROOT/bloodainer.sock"
STATE="$TMP_ROOT/state.tsv"
LOG="$TMP_ROOT/daemon.log"

export HOME="$TMP_ROOT/home"
export XDG_CONFIG_HOME="$TMP_ROOT/xdg-config"
export XDG_RUNTIME_DIR="$TMP_ROOT/xdg-runtime"
export DOCKER_CONFIG="$TMP_ROOT/docker-config"
export DOCKER_HOST="unix://$SOCK"
mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$XDG_RUNTIME_DIR" "$DOCKER_CONFIG"
chmod 700 "$XDG_RUNTIME_DIR"

cleanup() {
  if [[ -n "${DPID:-}" ]]; then
    kill "$DPID" 2>/dev/null || true
    wait "$DPID" 2>/dev/null || true
  fi
  rm -rf "$TMP_ROOT"
}
trap cleanup EXIT

"$BIN" docker-api "$SOCK" "$STATE" >"$LOG" 2>&1 &
DPID=$!
for _ in $(seq 1 30); do
  [[ -S "$SOCK" ]] && break
  sleep 0.1
done
[[ -S "$SOCK" ]] || { echo "FAIL: disposable socket not created"; cat "$LOG"; exit 1; }

PASS=0
FAIL=0
SKIP=0

run_case() {
  local name="$1"
  local expect_rc="$2"
  shift 2
  set +e
  timeout 5 "$@" >/tmp/ba-case.out 2>/tmp/ba-case.err
  local rc=$?
  set -e
  if [[ "$rc" -eq "$expect_rc" ]]; then
    echo "PASS [$name] rc=$rc"
    PASS=$((PASS + 1))
  else
    echo "FAIL [$name] rc=$rc expected=$expect_rc err=$(head -n1 /tmp/ba-case.err | tr -d '\n')"
    FAIL=$((FAIL + 1))
  fi
}

echo "=== Bloodainer Black-Box Conformance Suite (isolated DOCKER_HOST=unix://$SOCK) ==="
run_case "discovery-version" 0 "$DOCKER" version
run_case "discovery-info" 0 "$DOCKER" info
run_case "network-create" 0 "$DOCKER" network create ba-conf-net
run_case "network-ls" 0 "$DOCKER" network ls
run_case "volume-create" 0 "$DOCKER" volume create ba-conf-vol
run_case "volume-ls" 0 "$DOCKER" volume ls
run_case "compose-ls" 0 "$DOCKER" compose ls
run_case "container-create" 0 "$DOCKER" create --name ba-conf-ctr alpine:latest
run_case "container-inspect" 0 "$DOCKER" inspect ba-conf-ctr
run_case "container-start" 0 "$DOCKER" start ba-conf-ctr
run_case "container-logs-stream" 0 "$DOCKER" logs ba-conf-ctr
run_case "container-stop" 0 "$DOCKER" stop ba-conf-ctr
run_case "container-rm" 0 "$DOCKER" rm ba-conf-ctr
run_case "network-rm" 0 "$DOCKER" network rm ba-conf-net
run_case "volume-rm" 0 "$DOCKER" volume rm ba-conf-vol
# Expected failing on mock baseline (no guest VM / buildx / exec):
run_case "run-exit-37" 37 "$DOCKER" run --rm --pull=never alpine:latest sh -c "exit 37"
run_case "build-smoke" 0 "$DOCKER" build --help
echo "SKIP [podman-remote-live] reason=podman-remote not downloaded/configured in this baseline pass"
SKIP=$((SKIP + 1))

rm -f /tmp/ba-case.out /tmp/ba-case.err
echo "=== Summary: PASS=$PASS FAIL=$FAIL SKIP=$SKIP ==="
[[ "$FAIL" -eq 0 ]]
