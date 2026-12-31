# Workload Semantics Suite Report (`97d42cc` + `0ec3ffe` History)

- **Branch**: `runtime-evidence`
- **Integrated binary commit**: `97d42ccb97995bc488216aacb8fbb8baecff7283` (private copy, original untouched)
- **Binary SHA256**: `b906002d9c72d9db36169d76fb97169faba635a92b9bc0252ceed21891094c37` (`codesign -v` OK)
- **Workload base SHA256**: `d63b9df0e535c30a3fbf9473f4be0d6e208bec6c7e94fd54044d3667bf275e05`
- **Suite script**: `tests/compatibility/verify_workload_semantics.py`
- **Suite script SHA256**: `da3980d85c09720909838a8f9af370aec7e3002eeb86c45e7a70990f86a9ff1e`

## `97d42cc` Results (Separate from 22-Case `run_conformance.sh`)

Summary: **PASS=3 FAIL=2** (plus `negative-controls-self-test` PASS)

| Case | Result | Details |
|---|---|---|
| `negative-controls-self-test` | **PASS** | Rejects `empty_list`, `leaked_resource`, and `metadata_only` |
| `volume-write` | **PASS** | `docker run --rm -v ba-wsem-vol:/data ...` wrote & read `wsem-marker` |
| `volume-in-use-refusal-and-prune` | **PASS** | Refused `volume rm` while held by created container and preserved volume during `volume prune -f` |
| `volume-cold-restart-retention` | **PASS** | `podman run --rm --mount type=volume,src=ba-wsem-vol,dst=/data ...` read `wsem-marker` after cold daemon restart |
| `network-traffic-and-discovery` | **FAIL** | `metadata_and_teardown_only` (no guest peer traffic verified) |
| `compose-ls-running-labeled-project` | **FAIL** | `negative-control violation: compose ls returned empty list (create_rc=0 ls_rc=0 out=[])` — detached container started cleanly, unlike `0ec3ffe` timeout, but `docker compose ls` did not report the running labeled project |

## Additional Replays on `97d42cc`

- **`verify_exec_api.py`**: **PASS** (Docker & Libpod 404 checks, missing image 404, exec create/inspect/409, detached start `204`, `docker exec` `rc=0` & `rc=42` with clean stdout/stderr, `podman exec` `rc=0`).
  - **Real gap observed**: `podman exec` stdout contained raw multiplexed framing headers (`'\x01\x00\x00\x00\x00\x00\x00\x06p-out\n\x02\x00\x00\x00\x00\x00\x00\x06p-err\n'`, `err=''`).
- **`verify_compose_live.py`**: **PASS** (two-service `up -d`, `ps`, `logs`, fresh nonce over frontend->backend DNS on `127.0.0.1:63323`, and `down` with no surviving containers).

## Retained `0ec3ffe` History

- Binary SHA256: `b42a85904b27c53743f17177a71cda94e6f8c4048297cfb23950c486fdf15cc7`
- `volume-write`: PASS, `volume-in-use-refusal-and-prune`: PASS, `network-traffic-and-discovery`: FAIL (`metadata_and_teardown_only`), `compose-ls-running-labeled-project`: FAIL (30s timeout on `docker run -d`), `volume-cold-restart-retention`: unrun due to unhandled `TimeoutExpired`.

## Ledger Integrity

- `docs/compatibility/evidence_ledger.json` remains strict and unaltered (`6,743` upstream rows, `0` errors).
