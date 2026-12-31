# Runtime Evidence Audit Report (`29fc5b1` Alpine Pull/Run + Historical Runs)

- **Branch**: `runtime-evidence`
- **Latest binary commit**: `29fc5b1` (private copy, original untouched)
- **Latest binary SHA256**: `4ac41ee023668f64f061694abe13160a7c987d92727f869267d350d5c05455ec` (`codesign -v` OK)
- **Workload base SHA256**: `d63b9df0e535c30a3fbf9473f4be0d6e208bec6c7e94fd54044d3667bf275e05`
- **Pinned Alpine image**: `docker.io/library/alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e`

## `29fc5b1` Stock Client Alpine Results (Disposable Private State)

| Client | Case | rc | Observed Output |
|---|---|---|---|
| Docker | `pull` | `0` | Digest `sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e` |
| Docker | `run --name ba-d-alp ... sh -c 'echo d-out; echo d-err >&2; exit 37'` | `37` | stdout `d-out`, stderr `d-err` |
| Docker | `inspect ba-d-alp` | `0` | `Status: exited`, `ExitCode: 37` |
| Docker | `logs ba-d-alp` | `0` | stdout `d-out`, stderr `d-err` |
| Podman | `pull` | `0` | Image ID `d465dffe275a416c4cf6fbd2dc0470791424c2b58d101f4b18df22d125314521` |
| Podman | `run --name ba-p-alp ... sh -c 'echo p-out; echo p-err >&2; exit 37'` | `37` | stdout `p-out`, stderr `p-err` |
| Podman | `inspect ba-p-alp` | `0` | `Status: exited` |
| Podman | `logs ba-p-alp` | `0` | stdout `p-out`, stderr `p-err` |

## `eab9fdf` Configured `run_conformance.sh` Replay on `29fc5b1`

- **Script SHA256**: `063ff3ae95b9a3de26ae5eb6abc4d2a92933b904f09e57e78fe0f1f742e74a6c`
- **Result**: **PASS=21 FAIL=1 SKIP=0**
- **Only failure**: `docker-build-scratch` (`rc=1`, default Buildx `docker-container` driver)
- **Passing highlights**: `docker-run-exit-37` (`rc=37`), `podman-run-exit-37` (`rc=37`), `podman-ps` (`rc=0`), `podman-build-scratch` (`rc=0`), `container-create/inspect/start/logs-stream/stop/rm` (`rc=0`).
- **False-positive note**: `network-create/ls/rm`, `volume-create/ls/rm` inside `run_conformance.sh` remain metadata-only checks and `compose-ls` returns an empty project list; they are NOT promoted to whole-command parity.

## Retained Historical Runs

- **`e20db5e`** (`8ac9caa6a5e3c28e774e2cebac7c89793d8f04871f038dd4ea17ab8b2fe9342b`):
  - `run_conformance.sh`: **PASS=13 FAIL=9 SKIP=0** (setup cascade: `alpine:latest` absent caused `container-create/inspect/start/logs/stop/rm` failures; `docker-run-exit-37` and `podman-run-exit-37` failed `unsupported OCI process config field`; `docker-build-scratch` failed `rc=1` buildx driver)
  - `verify_stock_guest.py`: **7/7 PASS**
  - `verify_port_and_binds.py`: **2/2 PASS** (`docker 127.0.0.1:62063`, `podman 127.0.0.1:62090`)
  - Cold daemon restart named volume persistence: **PASS** (`docker -v` write -> cold restart -> `podman --mount` read)
- **`f50a436`** (`2287b06bdd1dbbbc6e14fe143393b4bd61d3b6f27f1e15af1a9798ad3e5f02c6`):
  - `run_conformance.sh`: **PASS=18 FAIL=4 SKIP=0**
  - `verify_port_and_binds.py`: **FAIL** (`AssertionError: docker: port 8080/tcp was not published`)

## Scope Caveat

Passing cases above represent **partial case-level coverage** for the pinned Alpine digest and disposable private UDS fixtures—they do **not** claim whole-command parity for `docker`/`podman` `pull`, `run`, `inspect`, or `logs`.

## `97d42cc` Integrated Replay (Latest)

- **Binary commit**: `97d42ccb97995bc488216aacb8fbb8baecff7283` (private copy, original untouched)
- **Binary SHA256**: `b906002d9c72d9db36169d76fb97169faba635a92b9bc0252ceed21891094c37` (`codesign -v` OK)
- **`run_conformance.sh` (`063ff3ae...`)**: **PASS=21 FAIL=1 SKIP=0** (only failure: `docker-build-scratch` `rc=1`, default Buildx `docker-container` driver)
- **`verify_compose_live.py`**: **PASS** (two-service `up -d`, `ps`, `logs`, fresh nonce over frontend->backend DNS on `127.0.0.1:63323`, `down` clean)
- **`verify_exec_api.py`**: **PASS** (404s, 409, detached start `204`, `docker exec` `rc=0`/`42` clean, `podman exec` `rc=0` with multiplexed frame headers leaked into stdout)
- **`verify_workload_semantics.py`**: **PASS=3 FAIL=2** (`negative-controls-self-test`, `volume-in-use-refusal-and-prune`, `volume-cold-restart-retention` PASS; `network-traffic-and-discovery` FAIL metadata-only; `compose-ls-running-labeled-project` FAIL empty list `[]`)
- Strict `evidence_ledger.json` was **not** altered.
