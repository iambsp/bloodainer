#!/usr/bin/env bash
set -euo pipefail

B="$(realpath "${1:?pass the signed bloodainer binary}")"
DOCKER="${DOCKER_BIN:-/usr/local/bin/docker}"
PLUGIN="${BUILDX_PLUGIN:-$HOME/.docker/cli-plugins/docker-buildx}"
R=$(mktemp -d /tmp/ba-buildkit.XXXXXX)
cleanup() {
  local status=$?
  if [[ -n "${DP:-}" ]]; then
    kill "$DP" 2>/dev/null || true
    wait "$DP" 2>/dev/null || true
  fi
  if ((status != 0)) && [[ -f "$R/daemon.log" ]]; then
    cat "$R/daemon.log" >&2
  fi
  rm -rf -- "$R"
}
trap cleanup EXIT

export HOME="$R/home" DOCKER_CONFIG="$R/docker" BUILDX_CONFIG="$R/buildx"
export XDG_CONFIG_HOME="$R/config" XDG_RUNTIME_DIR="$R/run" XDG_DATA_HOME="$R/data"
export DOCKER_HOST="unix://$R/engine.sock"
unset DOCKER_CONTEXT DOCKER_API_VERSION DOCKER_BUILDKIT BUILDX_BUILDER BUILDKIT_HOST
unset DOCKER_TLS DOCKER_TLS_VERIFY DOCKER_CERT_PATH BUILDX_NO_DEFAULT_LOAD
mkdir -m 700 "$HOME" "$DOCKER_CONFIG" "$DOCKER_CONFIG/cli-plugins" "$BUILDX_CONFIG" \
  "$XDG_CONFIG_HOME" "$XDG_RUNTIME_DIR" "$XDG_DATA_HOME" "$R/context"
ln -s "$PLUGIN" "$DOCKER_CONFIG/cli-plugins/docker-buildx"
"$DOCKER" buildx version
"$B" docker-api "$R/engine.sock" "$R/engine.state" > "$R/daemon.log" 2>&1 &
DP=$!
for _ in {1..50}; do
  [[ -S "$R/engine.sock" ]] && break
  kill -0 "$DP"
  sleep .1
done
[[ -S "$R/engine.sock" ]]

printf 'original marker\n' > "$R/context/marker"
printf 'FROM scratch\nCOPY marker /marker\nCMD ["/marker"]\n' > "$R/context/Dockerfile"
run() {
  timeout 90 "$DOCKER" "$@"
}

# Exercise both entry points with the installed plugin before checking their results.
docker_status=0
buildx_status=0
run build --progress=plain -t ba-test-scratch:docker "$R/context" || docker_status=$?
run buildx build --progress=plain -t ba-test-scratch:buildx "$R/context" || buildx_status=$?
printf 'docker build exit=%s, docker buildx build exit=%s\n' "$docker_status" "$buildx_status"
((docker_status == 0 && buildx_status == 0))
run buildx inspect default | awk '$1 == "Driver:" && $2 == "docker" { found=1 } END { exit !found }'
for tag in docker buildx; do
  run image inspect --format '{{json .Config.Cmd}}' "ba-test-scratch:$tag" | grep -Fx '["/marker"]'
  id=$(run image inspect --format '{{.Id}}' "ba-test-scratch:$tag")
  python3 - "$R/engine.state.images" "$id" <<'VERIFY'
import hashlib
import io
import json
import sys
import tarfile
from pathlib import Path

root = Path(sys.argv[1])
image_id = sys.argv[2]

def read_blob(layout, descriptor):
    digest = descriptor["digest"].removeprefix("sha256:")
    data = (layout / "blobs/sha256" / digest).read_bytes()
    assert len(data) == descriptor["size"]
    assert hashlib.sha256(data).hexdigest() == digest
    return data

for index_file in root.glob("*/index.json"):
    layout = index_file.parent
    index = json.loads(index_file.read_bytes())
    descriptor, = index["manifests"]
    manifest = json.loads(read_blob(layout, descriptor))
    if manifest["config"]["digest"] != image_id:
        continue
    assert layout.name == descriptor["digest"].removeprefix("sha256:")
    config = json.loads(read_blob(layout, manifest["config"]))
    assert config["architecture"] == "arm64" and config["os"] == "linux"
    assert config["config"]["Cmd"] == ["/marker"]
    layer, = manifest["layers"]
    with tarfile.open(fileobj=io.BytesIO(read_blob(layout, layer)), mode="r:*") as archive:
        marker, = [member for member in archive if member.name.lstrip("./") == "marker"]
        assert archive.extractfile(marker).read() == b"original marker\n"
    break
else:
    raise AssertionError(f"Image {image_id} is missing from the daemon's immutable store")
VERIFY
done

BUSYBOX="${BUILD_TEST_BUSYBOX:?set BUILD_TEST_BUSYBOX to a static Linux arm64 BusyBox executable}"
cp "$BUSYBOX" "$R/context/busybox"
chmod 755 "$R/context/busybox"
printf 'FROM scratch\nCOPY busybox /busybox\n' > "$R/context/Dockerfile"
run buildx build --progress=plain -t ba-test-base:local "$R/context"
printf 'ignore fixture\n' > "$R/context/ignored"
printf 'ignored\nbusybox\n' > "$R/context/.dockerignore"
printf 'build secret fixture\n' > "$R/secret"
chmod 600 "$R/secret"
cat > "$R/context/Dockerfile" <<'DOCKERFILE'
FROM ba-test-base:local AS compile
COPY . /context/
RUN ["/busybox", "sh", "-ec", "test ! -e /context/ignored; test ! -e /context/busybox; printf 'guest: ' >/output; /busybox cat /context/marker >>/output"]
RUN --mount=type=secret,id=fixture,required=true ["/busybox", "sh", "-ec", "test \"$(/busybox cat /run/secrets/fixture)\" = 'build secret fixture'"]
FROM ba-test-base:local
COPY --from=compile /output /output
CMD ["/busybox", "cat", "/output"]
DOCKERFILE

build() {
  run buildx build --progress=plain --network=none --secret "id=fixture,src=$R/secret" \
    -t ba-test-result:local "$R/context"
}
build > "$R/first.log" 2>&1 || { cat "$R/first.log" >&2; exit 1; }
first_id=$(run image inspect --format '{{.Id}}' ba-test-result:local)
[[ "$(run run --rm --network=none ba-test-result:local)" == 'guest: original marker' ]]
build > "$R/repeat.log" 2>&1 || { cat "$R/repeat.log" >&2; exit 1; }
grep -q ' CACHED' "$R/repeat.log"
[[ "$first_id" == "$(run image inspect --format '{{.Id}}' ba-test-result:local)" ]]
printf 'changed marker\n' > "$R/context/marker"
build
[[ "$first_id" != "$(run image inspect --format '{{.Id}}' ba-test-result:local)" ]]
run image inspect --format '{{json .Config.Cmd}}' ba-test-result:local | grep -Fx '["/busybox","cat","/output"]'
[[ "$(run run --rm --network=none ba-test-result:local)" == 'guest: changed marker' ]]
run run --rm --network=none ba-test-result:local /busybox sh -ec \
  'test ! -e /run/secrets/fixture; test ! -e /context; test ! -e /ignored'

cat > "$R/context/Dockerfile" <<'DOCKERFILE'
FROM ba-test-base:local
RUN --mount=type=secret,id=fixture,required=true ["/busybox", "true"]
DOCKERFILE
if run buildx build --progress=plain --network=none -t ba-test-rejected:local "$R/context" > "$R/rejected.log" 2>&1; then
  echo "Build succeeded without its required secret" >&2
  exit 1
fi
grep -i 'secret.*fixture' "$R/rejected.log"
if run image inspect ba-test-rejected:local >/dev/null 2>&1; then
  echo "Failed build published its tag" >&2
  exit 1
fi

cat > "$R/context/Dockerfile" <<'DOCKERFILE'
FROM ba-test-base:local
RUN ["/busybox", "sh", "-ec", "printf 'guest sleep started\\n'; /busybox sleep 120"]
DOCKERFILE
python3 - "$DOCKER" "$R" <<'CANCEL'
import pathlib
import re
import signal
import subprocess
import sys
import time

docker, root = sys.argv[1:]
log = pathlib.Path(root, "cancel.log")
args = [docker, "buildx", "build", "--progress=plain", "--network=none",
        "-t", "ba-test-canceled:local", str(pathlib.Path(root, "context"))]
with log.open("wb") as output, subprocess.Popen(args, stdout=output, stderr=output) as build:
    try:
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline:
            trace = log.read_text(errors="replace")
            if re.search(r"(?m)^#\d+ \d+(?:\.\d+)? guest sleep started$", trace):
                build.send_signal(signal.SIGINT)
                assert build.wait(timeout=10) != 0
                break
            if build.poll() is not None:
                raise AssertionError(trace)
            time.sleep(0.1)
        else:
            raise AssertionError(log.read_text(errors="replace"))
    finally:
        if build.poll() is None:
            build.kill()
CANCEL
if run image inspect ba-test-canceled:local >/dev/null 2>&1; then
  echo "Canceled build published its tag" >&2
  exit 1
fi

[[ -z "$(run ps -aq)" ]]
[[ -z "$(find "$R/engine.state.images" -name '.upload-*' -print)" ]]
