#!/usr/bin/env bash
set -euo pipefail

# Run with the signed daemon and an upstream Podman Remote executable.
B="${1:?pass the signed bloodainer binary}"
PODMAN="${PODMAN_BIN:?set PODMAN_BIN to Podman Remote}"
DOCKER="${DOCKER_BIN:-/usr/local/bin/docker}"
R=$(mktemp -d /tmp/ba-image-api.XXXXXX)
export HOME="$R/home" XDG_CONFIG_HOME="$R/config" XDG_RUNTIME_DIR="$R/run"
export XDG_DATA_HOME="$R/data" DOCKER_CONFIG="$R/docker" BUILDX_CONFIG="$R/buildx"
export DOCKER_HOST="unix://$R/d.sock"
unset DOCKER_CONTEXT DOCKER_API_VERSION DOCKER_BUILDKIT BUILDX_BUILDER BUILDKIT_HOST
unset CONTAINER_HOST CONTAINER_CONNECTION
mkdir -m 700 "$HOME" "$XDG_CONFIG_HOME" "$XDG_RUNTIME_DIR" "$XDG_DATA_HOME" "$DOCKER_CONFIG" "$R/context"
cleanup() {
  for pid in "${DP:-}" "${PP:-}"; do
    [[ -z "$pid" ]] || { kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true; }
  done
  python3 -c 'import shutil, sys; shutil.rmtree(sys.argv[1])' "$R"
}
trap cleanup EXIT
printf 'marker\n' > "$R/context/marker"
printf 'FROM scratch\nCOPY marker /marker\nCMD ["/marker"]\n' > "$R/context/Dockerfile"

start_daemons() {
  "$B" docker-api "$R/d.sock" "$R/docker.state" >> "$R/docker.log" 2>&1 &
  DP=$!
  "$B" docker-api "$R/p.sock" "$R/podman.state" >> "$R/podman.log" 2>&1 &
  PP=$!
  for _ in {1..40}; do
    if grep -q 'DOCKER_API READY' "$R/docker.log" && grep -q 'DOCKER_API READY' "$R/podman.log"; then
      return
    fi
    sleep .1
  done
  cat "$R/docker.log" "$R/podman.log" >&2
  return 1
}
start_daemons
"$DOCKER" version
"$DOCKER" info >/dev/null
"$PODMAN" --url "unix://$R/p.sock" version
"$PODMAN" --url "unix://$R/p.sock" info >/dev/null
echo "tempdir=$R"
assert_builds() {
  local state="$1"
  shift
  "$@" build -t fresh:v1 "$R/context"
  "$@" image inspect fresh:v1 > "$state.first"
  "$@" build -t fresh:v1 "$R/context"
  "$@" image inspect fresh:v1 > "$state.repeat"
  cmp "$state.first" "$state.repeat"
  printf 'changed marker\n' > "$R/context/marker"
  "$@" build -t fresh:v1 "$R/context"
  "$@" image inspect fresh:v1 > "$state.changed"
  "$@" images
  printf 'marker\n' > "$R/context/marker"
}
assert_builds "$R/docker.state" "$DOCKER"
assert_builds "$R/podman.state" "$PODMAN" --url "unix://$R/p.sock"
printf 'FROM scratch\nRUN touch /marker\n' > "$R/context/Dockerfile"
if "$DOCKER" build -t rejected:v1 "$R/context" > "$R/rejected.log" 2>&1; then
  echo "unsupported RUN unexpectedly built" >&2
  exit 1
fi
grep -q 'RUN' "$R/rejected.log"
if "$DOCKER" image inspect rejected:v1 >/dev/null 2>&1; then
  echo "failed build published a tag" >&2
  exit 1
fi
if timeout 5 "$B" docker-api "$R/duplicate.sock" "$R/docker.state" > "$R/duplicate.log" 2>&1; then
  echo "duplicate state owner unexpectedly acquired the lock" >&2
  exit 1
fi
grep -q 'state lock unavailable' "$R/duplicate.log"
kill "$DP" "$PP"
wait "$DP" "$PP" || true
: > "$R/docker.log"
: > "$R/podman.log"
start_daemons
"$DOCKER" image inspect fresh:v1 > "$R/docker.state.restart"
"$PODMAN" --url "unix://$R/p.sock" image inspect fresh:v1 > "$R/podman.state.restart"
cmp "$R/docker.state.changed" "$R/docker.state.restart"
cmp "$R/podman.state.changed" "$R/podman.state.restart"
python3 - "$R" <<'VERIFY'
from pathlib import Path
import hashlib, io, json, sys, tarfile
root = Path(sys.argv[1])
for engine in ("docker", "podman"):
    state = root / (engine + ".state")
    def digest(data):
        return "sha256:" + hashlib.sha256(data).hexdigest()
    ids = []
    for outcome, marker in [("first", b"marker\n"), ("changed", b"changed marker\n")]:
        view = json.loads(state.with_suffix(".state." + outcome).read_text())[0]
        paths = list(Path(str(state) + ".images").glob("[a-f0-9]*"))
        for layout in paths:
            blobs = layout / "blobs/sha256"
            i = json.loads((layout / "index.json").read_text())["manifests"][0]
            def blob(desc):
                data = (blobs / desc["digest"].split(":")[1]).read_bytes()
                assert len(data) == desc["size"] and digest(data) == desc["digest"]
                return data
            m = json.loads(blob(i))
            if view["Id"].removeprefix("sha256:") != m["config"]["digest"].split(":")[1]:
                continue
            cfg = json.loads(blob(m["config"]))
            assert cfg["architecture"] == "arm64" and cfg["os"] == "linux"
            assert cfg["config"]["Cmd"] == ["/marker"]
            layer = blob(m["layers"][0])
            assert cfg["rootfs"]["diff_ids"] == [digest(layer)]
            assert i["annotations"]["org.opencontainers.image.ref.name"] == "image"
            assert layout.name == i["digest"].split(":")[1]
            with tarfile.open(fileobj=io.BytesIO(layer)) as tar:
                assert tar.extractfile("marker").read() == marker
            ids.append(view["Id"])
            break
        else:
            raise AssertionError((engine, outcome, view))
    assert ids[0] != ids[1]
    assert not list(Path(str(state) + ".images").glob(".upload-*"))
    print(engine, "verified original/changed marker, OCI descriptors, repeat identity, restart", *ids)
VERIFY
if [[ "${VERIFY_DOCKER_HUB:-0}" != 1 ]]; then
  exit 0
fi
"$DOCKER" pull busybox:1.37.0
"$DOCKER" image inspect busybox:1.37.0 > "$R/docker.pull.json"
"$PODMAN" --url "unix://$R/p.sock" pull docker.io/library/busybox:1.37.0
"$PODMAN" --url "unix://$R/p.sock" image inspect docker.io/library/busybox:1.37.0 > "$R/podman.pull.json"
python3 - "$R" <<'VERIFY'
import json, sys
from pathlib import Path
r = Path(sys.argv[1])
for engine in ('docker','podman'):
    o = json.loads((r / (engine + '.pull.json')).read_text())[0]
    print(engine, o['Id'], o['Digest'], o['RepoDigests'])
    assert o['Id'].removeprefix('sha256:') != o['Digest'].removeprefix('sha256:')
    assert o['RepoDigests'][0].split('@')[1] != o['Digest']
VERIFY
