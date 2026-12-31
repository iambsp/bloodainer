# Runtime Evidence Audit Report (Integrated Binary `e20db5e`)

- **Branch**: `runtime-evidence`
- **Baseline commit**: `8335945` (`parity-review`)
- **Integrated binary commit**: `e20db5e` (private copy, original untouched)
- **Binary SHA256**: `8ac9caa6a5e3c28e774e2cebac7c89793d8f04871f038dd4ea17ab8b2fe9342b` (`codesign -v` OK)
- **Workload base SHA256**: `d63b9df0e535c30a3fbf9473f4be0d6e208bec6c7e94fd54044d3667bf275e05`
- **Script SHA256 digests**:
  - `run_conformance.sh`: `ae239ea9823a643e97a35d22fb81c6fba79cfeb6189b76206dfec6b16f19d1d8`
  - `verify_port_and_binds.py`: `a9e3c3c2ed0bdec34971fd1af38860743ed5197e39fe474c3122c8756fa35c7f`
  - `verify_stock_guest.py`: `44a5a62af2713aba479dfd4f81b837f265f90246ee856269ba031c3b2676dbfd`

## Suite Results on `e20db5e`

### 1. `tests/compatibility/run_conformance.sh` (disposable state)
Result: **PASS=13 FAIL=9 SKIP=0**
- Passing: `discovery-version`, `discovery-info`, `network-create/ls/rm`, `volume-create/ls/rm`, `compose-ls` (empty list), `podman-version`, `podman-info`, `podman-ps` (fixed since `f50a436`), `podman-build-scratch`.
- Failing: `container-create/inspect/start/logs-stream/stop/rm` (`alpine:latest` not found locally / rc=124), `docker-run-exit-37` (`unsupported OCI process config field`), `docker-build-scratch` (`rc=1` buildx `docker-container` driver), `podman-run-exit-37` (`unsupported OCI process config field`).

### 2. `tests/verify_stock_guest.py` (disposable state)
Result: **7/7 PASS**
- `docker` & `podman`: stock run exit 37 and 19, stdout/stderr, ps, inspect, logs, rm
- `docker -v`, `docker --mount`, `podman --mount`: uid/gid 65534, no root group, read/write/rename, ro denial, host perms
- `docker` & `podman` multi-bind: ro/rw & reversed, inspect, no leak, dup & >4 rejected

### 3. `tests/verify_port_and_binds.py` (disposable state)
Result: **2/2 PASS** (fixed since `f50a436` where port 8080/tcp was not published)
- `PASS docker: published 127.0.0.1:62063 + ro/rw binds + uid/gid 65534 + receipt + cleanup`
- `PASS podman: published 127.0.0.1:62090 + ro/rw binds + uid/gid 65534 + receipt + cleanup`

### 4. Cold Daemon Restart Named Volume Persistence (independent test)
- `docker volume create ba-persist-vol` -> `docker run --rm -v ba-persist-vol:/data ...` wrote `cold-restart-marker` (`rc=0`).
- Killed daemon, removed socket, started second daemon instance with the same state file.
- `podman run --rm --mount type=volume,src=ba-persist-vol,dst=/data ... cat /data/m.txt` read `cold-restart-marker` (`rc=0`).

## Historical Regression Tracking
- `f50a436` (`2287b06bdd1dbbbc6e14fe143393b4bd61d3b6f27f1e15af1a9798ad3e5f02c6`) is preserved in `evidence_ledger.json` under `historical_runs`.

## Ledger Status
- 12 entries: 9 `live_verified`, 2 `mock_control_plane` (`docker network create` as `metadata_only`, `docker compose ls` as `empty_list`), 1 `failed` (`docker build` default buildx driver), 6,731 remaining upstream rows defaulted to `unverified`.
