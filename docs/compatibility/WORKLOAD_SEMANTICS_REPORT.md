# Workload Semantics Suite Report (`0ec3ffe`)

- **Branch**: `runtime-evidence`
- **Integrated binary commit**: `0ec3ffe` (private copy, original untouched)
- **Binary SHA256**: `b42a85904b27c53743f17177a71cda94e6f8c4048297cfb23950c486fdf15cc7` (`codesign -v` OK)
- **Workload base SHA256**: `d63b9df0e535c30a3fbf9473f4be0d6e208bec6c7e94fd54044d3667bf275e05`
- **Suite script**: `tests/compatibility/verify_workload_semantics.py`
- **Suite script SHA256**: `da3980d85c09720909838a8f9af370aec7e3002eeb86c45e7a70990f86a9ff1e`

## Results (Separate from 22-Case `run_conformance.sh`)

| Case | Result | Details |
|---|---|---|
| `negative-controls-self-test` | **PASS** | Rejects `empty_list`, `leaked_resource`, and `metadata_only` |
| `volume-write` | **PASS** | `docker run --rm -v ba-wsem-vol:/data ...` wrote & read `wsem-marker` |
| `volume-in-use-refusal-and-prune` | **PASS** | Refused `volume rm` while held by created container and preserved volume during `volume prune -f` |
| `network-traffic-and-discovery` | **FAIL** | `metadata_and_teardown_only` (no guest peer traffic verified) |
| `compose-ls-running-labeled-project` | **FAIL** | `docker run -d ... --label com.docker.compose.project=ba-wsem-proj ... sleep 30` timed out after 30s |
| `volume-cold-restart-retention` | **PENDING/UNRUN** | Did not execute in the first run due to the unhandled `TimeoutExpired` above; script now catches `TimeoutExpired` cleanly (`rc=124`) |

## Ledger Integrity

- `docs/compatibility/evidence_ledger.json` remains strict (`6,743` upstream rows, `0` errors) and does **not** promote metadata-only network checks or empty Compose listings to `live_verified`.
- Previous `f50a436`, `e20db5e`, and `29fc5b1` evidence in `RUNTIME_EVIDENCE_REPORT.md` is untouched.
