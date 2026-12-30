#!/usr/bin/env bash
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BA="$DIR/bloodainer"
scratch="$(mktemp -d /tmp/ba-e2e.XXXXXX)"
SOCK="$scratch/engine.sock"
STATE="$scratch/state.tsv"
LOG="$scratch/daemon.log"
DOCKER="/usr/local/bin/docker"
export DOCKER_CONFIG="$scratch/docker"
export HOME="$scratch/home"
export XDG_CONFIG_HOME="$scratch/xdg"
mkdir -p "$DOCKER_CONFIG" "$HOME" "$XDG_CONFIG_HOME"
unset DOCKER_HOST DOCKER_CONTEXT

cleanup() {
  if [[ -n "${DPID:-}" ]]; then
    kill "$DPID" 2>/dev/null || true
    wait "$DPID" 2>/dev/null || true
  fi
  rm -rf "$scratch"
}
trap cleanup EXIT

rm -f "$SOCK" "$STATE" "$LOG"

echo "=== 1. doctor ==="
"$BA" doctor

echo "=== 2. vm-smoke (ARM64 guest + live RemapZero) ==="
"$BA" vm-smoke

echo "=== 2b. vm-boot-pl011 (real ARM64 MMIO trap console) ==="
"$BA" vm-boot-pl011

echo "=== 2b1. vm-gic-test (Apple Silicon hardware GICv3) ==="
"$BA" vm-gic-test

echo "=== 2b2. vm-virtio-test (real ARM64 virtio-mmio v2 balloon negotiation) ==="
"$BA" vm-virtio-test

echo "=== 2b3. vm-balloon-reclaim-test (live virtqueue QUEUE_NOTIFY -> RemapZero + SPI 48) ==="
"$BA" vm-balloon-reclaim-test

echo "=== 2b4. vm-blk-test (live virtio-blk v2 WRITE/READ/DISCARD -> F_PUNCHHOLE) ==="
"$BA" vm-blk-test

echo "=== 2b5. vm-vsock-test (live virtio-vsock v2 OP_REQUEST -> OP_RESPONSE + SPI 50) ==="
"$BA" vm-vsock-test

echo "=== 2b6. vm-net-test (live virtio-net v2 probe/MAC/VERSION_1 + SPI 51) ==="
"$BA" vm-net-test

echo "=== 2b7. vm-vsock-mux-test (multiplexed bidirectional virtio-vsock streams) ==="
"$BA" vm-vsock-mux-test

echo "=== 2b8. vm-net-io-test (rootless ARP + port-forward + DNS resolver) ==="
"$BA" vm-net-io-test

echo "=== 2c. dtb (pure Blood ARM64 Linux DTB v17) ==="
"$BA" dtb "$scratch/boot.dtb"
rm -f "$scratch/boot.dtb"

echo "=== 2d. sha256 (audited Apple CommonCrypto vs shasum -a 256) ==="
BA_SUM=$("$BA" sha256 "$DIR/LICENSE" | awk '{print $1}')
SYS_SUM=$(shasum -a 256 "$DIR/LICENSE" | awk '{print $1}')
[[ "$BA_SUM" == "$SYS_SUM" ]] || { echo "FAIL sha256 mismatch: $BA_SUM != $SYS_SUM"; exit 1; }
echo "PASS sha256: $BA_SUM"

echo "=== 2e. oci-parse + oci-fetch fail-closed guards + APFS sparse disk ==="
"$BA" oci-parse "alpine:3.20" | grep -q "https://registry-1.docker.io/v2/library/alpine/manifests/3.20"
if "$BA" oci-fetch "http://example.com/layer.tar" ""$scratch/bad.tar"" "sha256:0000000000000000000000000000000000000000000000000000000000000000" >/dev/null 2>&1; then
  echo "FAIL: oci-fetch accepted insecure http:// URL"
  exit 1
fi
if "$BA" oci-fetch "https://example.com/layer.tar" ""$scratch/bad.tar"" "sha256:bad" >/dev/null 2>&1; then
  echo "FAIL: oci-fetch accepted invalid digest"
  exit 1
fi
DISK="$scratch/disk.raw"
rm -f "$DISK"
"$BA" disk-init "$DISK" 64
DISK_MODE=$(stat -f "%Lp" "$DISK")
[[ "$DISK_MODE" == "600" ]] || { echo "FAIL expected disk mode 600, got $DISK_MODE"; exit 1; }
"$BA" disk-trim "$DISK" 0 1048576
rm -f "$DISK"
echo "PASS oci-parse + sparse disk 0600 + F_PUNCHHOLE trim"

echo "=== 2f. oci-spec (rootless OCI v1.2 config.json validation) ==="
SPEC_JSON=$("$BA" oci-spec "web-1" "ghcr.io/iambsp/app:v1" 512)
echo "$SPEC_JSON" | python3 -m json.tool >/dev/null
echo "$SPEC_JSON" | grep -q '"noNewPrivileges":true'
echo "$SPEC_JSON" | grep -q '"io_uring_setup"'
echo "PASS oci-spec: valid OCI v1.2 JSON with seccomp + noNewPrivileges"

echo "=== 3. reclaim-bench 256 ==="
"$BA" reclaim-bench 256

echo "=== 4. Start hardened docker-api (stale-socket recovery + 0600 + persistence) ==="
python3 - "$SOCK" <<'PYTEST'
import socket
import sys

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
    listener.bind(sys.argv[1])
PYTEST
"$BA" docker-api "$SOCK" "$STATE" >"$LOG" 2>&1 &
DPID=$!
for _ in $(seq 1 30); do
  [[ -S "$SOCK" && "$(stat -f "%Lp" "$SOCK" 2>/dev/null)" == 600 ]] && break
  sleep 0.1
done
[[ -S "$SOCK" ]] || { echo "FAIL: socket not created"; cat "$LOG"; exit 1; }

PERM=$(stat -f "%Lp" "$SOCK")
echo "Socket mode: $PERM"
[[ "$PERM" == "600" ]] || { echo "FAIL: expected mode 600, got $PERM"; exit 1; }

echo "=== 5. Real docker CLI checks ==="
OUT=$("$DOCKER" -H "unix://$SOCK" version)
echo "$OUT" | grep -q "Bloodainer"
INFO=$("$DOCKER" -H "unix://$SOCK" info)
echo "$INFO" | grep -q "rootless"
echo "PASS: docker version & docker info (rootless)"

echo "=== 6. Security & conflict edge cases ==="
code() { curl -sS -o /dev/null -w "%{http_code}" --unix-socket "$SOCK" "$@"; }

[[ "$(code --path-as-is "http://localhost/containers/../etc/passwd")" == "400" ]]
[[ "$(code -X POST -d '{"Image":"alpine"}' "http://localhost/v1.45/containers/create?name=../evil")" == "400" ]]
[[ "$(code -X POST -d '{"Image":"alpine"}' "http://localhost/v1.45/containers/create?name=-flag")" == "400" ]]
[[ "$(code -X DELETE "http://localhost/v1.45/networks/bridge")" == "409" ]]
[[ "$(code "http://localhost/v1.45/containers/does-not-exist/json")" == "404" ]]
echo "PASS: 400 traversal/bad-name, 409 built-in network, 404 missing"

echo "=== 7. Create + lifecycle + conflict checks ==="
[[ "$(code -X POST -H 'Content-Type: application/json' -d '{"Name":"app-net"}' "http://localhost/v1.45/networks/create")" == "201" ]]
[[ "$(code -X POST -H 'Content-Type: application/json' -d '{"Name":"app-net"}' "http://localhost/v1.45/networks/create")" == "409" ]]
[[ "$(code -X POST -H 'Content-Type: application/json' -d '{"Name":"pgdata"}' "http://localhost/v1.45/volumes/create")" == "201" ]]
[[ "$(code -X POST -H 'Content-Type: application/json' -d '{ "Image" : "nginx:alpine", "HostConfig": { "Memory" : 268435456, "ReadonlyRootfs" : true } }' "http://localhost/v1.45/containers/create?name=web")" == "201" ]]
WEB_JSON=$(curl -sf --unix-socket "$SOCK" "http://localhost/v1.45/containers/web/json")
echo "$WEB_JSON" | grep -q '"Memory":268435456'
[[ "$(code -X POST -H 'Content-Type: application/json' -d '{"Image":"nginx:alpine"}' "http://localhost/v1.45/containers/create?name=web")" == "409" ]]
[[ "$(code -X POST "http://localhost/v1.45/containers/web/start")" == "204" ]]
[[ "$(code -X DELETE "http://localhost/v1.45/containers/web")" == "409" ]]
PS_OUT=$("$DOCKER" -H "unix://$SOCK" ps)
echo "$PS_OUT" | grep -q "web"
NET_OUT=$("$DOCKER" -H "unix://$SOCK" network ls)
echo "$NET_OUT" | grep -q "app-net"
VOL_OUT=$("$DOCKER" -H "unix://$SOCK" volume ls)
echo "$VOL_OUT" | grep -q "pgdata"
echo "PASS: create, duplicate 409, running delete 409, docker ps/network/volume"

echo "=== 8. Telemetry endpoints ==="
curl -sf --unix-socket "$SOCK" "http://localhost/_bloodainer/health" | grep -q '"rootless":true'
curl -sf --unix-socket "$SOCK" "http://localhost/_bloodainer/memory" | grep -q '"total_mib":8192'
curl -sf --unix-socket "$SOCK" -X POST "http://localhost/_bloodainer/reclaim" | grep -q '"cgroup_reclaim_mib":'
echo "PASS: /_bloodainer/health, /memory, /reclaim"

echo "=== 9. Restart persistence test ==="
kill "$DPID" 2>/dev/null || true
wait "$DPID" 2>/dev/null || true
rm -f "$SOCK"
"$BA" docker-api "$SOCK" "$STATE" >"$LOG" 2>&1 &
DPID=$!
for _ in $(seq 1 30); do
  [[ -S "$SOCK" && "$(stat -f "%Lp" "$SOCK" 2>/dev/null)" == 600 ]] && break
  sleep 0.1
done
PS_A=$("$DOCKER" -H "unix://$SOCK" ps -a)
echo "$PS_A" | grep -q "web"
NET_LS=$("$DOCKER" -H "unix://$SOCK" network ls)
echo "$NET_LS" | grep -q "app-net"
VOL_LS=$("$DOCKER" -H "unix://$SOCK" volume ls)
echo "$VOL_LS" | grep -q "pgdata"
echo "PASS: state survived daemon restart"

echo "=== 10. Force stop/prune cleanup ==="
[[ "$(code -X POST "http://localhost/v1.45/containers/web/stop")" == "204" ]]
[[ "$(code -X POST "http://localhost/v1.45/containers/prune")" == "200" ]]
[[ "$(code -X POST "http://localhost/v1.45/networks/prune")" == "200" ]]
[[ "$(code -X POST "http://localhost/v1.45/volumes/prune")" == "200" ]]
echo "PASS: prune cleanup"

echo ""
echo "ALL E2E CHECKS PASSED!"
