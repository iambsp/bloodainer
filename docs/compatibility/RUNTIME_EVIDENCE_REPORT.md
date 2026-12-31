# Runtime Evidence Audit Report (Integrated Binary `f50a436`)

- **Branch**: `runtime-evidence`
- **Baseline commit**: `8335945` (`parity-review`)
- **Integrated binary commit**: `f50a436` (tested via verified private copy, original untouched)
- **SHA256**: `2287b06bdd1dbbbc6e14fe143393b4bd61d3b6f27f1e15af1a9798ad3e5f02c6` (`codesign -v` OK)
- **Platform**: `darwin-arm64` (Apple Silicon HVF)
- **Prerequisites reused**:
  - `/tmp/bloodainer-kernel` (`Image`, `busybox-static.apk`, `linux-virt-6.18.71-r0.apk`)
  - `/tmp/ba-client-ports-build/adapter.dylib`
  - `/tmp/ba-ge.SRLeoH/client-tools/podman-6.2.1/usr/bin/podman`

## Live Isolated Stock Suite Results

### 1. `tests/compatibility/run_conformance.sh` (disposable HOME/XDG/DOCKER_CONFIG/UDS)
Result: **PASS=18 FAIL=4 SKIP=0**
- **Discovery (live_verified)**: `docker version`, `docker info`, `podman version`, `podman info` (all `rc=0`)
- **Metadata-only control plane (NOT promoted to live_verified)**: `network-create/ls/rm`, `volume-create/ls/rm` (volume metadata checks only, **not** workload mounts), `container-create/inspect/start/logs-stream/stop/rm`
- **Empty list (NOT promoted to live_verified)**: `compose-ls` (`rc=0`, empty project list)
- **Build**: `podman-build-scratch` (`PASS rc=0`); `docker-build-scratch` (`FAIL rc=124` — default BuildKit `docker-container` driver timeout)
- **Failures**:
  - `docker-run-exit-37`: `rc=1` (`unable to upgrade to tcp, received 404`)
  - `docker-build-scratch`: `rc=124` (buildx `docker-container` driver timeout)
  - `podman-ps`: `rc=125` (`Error: page not found: /libpod/containers/json`)
  - `podman-run-exit-37`: `rc=125` (`Error: No such local image`)

### 2. `engine-integration/tests/verify_port_and_binds.py` (sequential, real 7 args)
- Legacy `DOCKER_BUILDKIT=0 docker build -t localhost/bloodainer-pb:local` (`FROM scratch` + `busybox`): **succeeded**
- Assertion failure at line 166: `AssertionError: docker: port 8080/tcp was not published`
- Workload bind-mount and published-port roundtrip did **not** pass on `f50a436`.

## Ledger Validation

`docs/compatibility/evidence_ledger.json` was populated ONLY with the 12 tested semantics above:
- 5 `live_verified`: `docker version`, `docker info`, `podman version`, `podman info`, `podman build` (`FROM scratch`)
- 3 `mock_control_plane` (not promoted): `docker network create` (`metadata_only`), `docker volume create` (`metadata_only`), `docker compose ls` (`empty_list`)
- 4 `failed`: `docker run`, `docker build`, `podman ps`, `podman run`
- 6,731 remaining pinned upstream rows default to `unverified`.

## Gap Summary

1. **Docker Engine API (`v1.47`) & CLI (`27.x`)**: TCP upgrade / attach 404 in `run_conformance.sh` mode; port `8080/tcp` publication missing in `verify_port_and_binds.py`; BuildKit `docker-container` build timeout.
2. **Podman (`v5.x` API / `v6.2.1` CLI)**: Native libpod `/libpod/containers/json` returns 404; `podman run` fails with `No such local image`.
3. **Docker Compose (`v2.x`)**: Only empty `compose ls` observed; no live multi-service workload verified.
4. **Docker Buildx (`v0.x`) / BuildKit**: Legacy `DOCKER_BUILDKIT=0` `FROM scratch` works, but default buildx driver times out.
5. **OrbStack-class host integration**: Desktop/GUI, macOS DNS/networking, and full multi-service VM lifecycle parity remain unimplemented.
