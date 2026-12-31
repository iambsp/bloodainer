# Bloodainer Local Apple Silicon M1 Benchmark Report (`525d6db`)

Raw measurements: [`apple-silicon-m1-525d6db.json`](apple-silicon-m1-525d6db.json)  
Runner script: [`benchmarks/production/run_local_apple_bench.py`](../../benchmarks/production/run_local_apple_bench.py)

## Environment & Provenance

| Field | Value |
| --- | --- |
| Git commit | `525d6db60b938accc4bdb80bf26a80a1b3b024c8` (`wave9-bench-local`) |
| Binary SHA-256 | `51b554652c47a13bec97262bc6f60bc6071caa709633f04d05146f9b04c25fd7` |
| Compiler | `blood 0.0.26 (#26b18274, store vintage #33f2e756)` |
| Compiler SHA-256 | `24396022cdd65d8bbf61c8f4d4e3e091847107a4add767a15f679929cf5aef7b` |
| Host model | `MacBookAir10,1` (Apple M1, 8 cores) |
| RAM | 8 GiB (`8589934592` bytes) |
| OS | macOS `27.3.1` (`26C91`), Darwin `27.3.0` (`RELEASE_ARM64_T8103 arm64`) |
| Scratch isolation | Disposable `mktemp -d` (`0700`); `~/.bloodainer` and Docker/Podman contexts untouched |

## Summary Results

### 1. Daemon Cold-Start to `/_ping` Ready (10 reset trials)

| Metric | Value (ms) |
| --- | ---: |
| min | `5.627` |
| p50 | `6.470` |
| p95 | `6.595` |
| p99 | `6.631` |
| max | `6.640` |
| mean | `6.301` |

### 2. Control-Plane API Latency (100 sequential requests each)

| Endpoint | p50 (ms) | p95 (ms) | p99 (ms) | max (ms) | Throughput (req/s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `/v1.45/info` | `0.067` | `0.096` | `0.109` | `0.121` | `13,882.54` |
| `/v1.45/version` | `0.072` | `0.097` | `0.136` | `0.145` | `13,221.32` |
| `/v1.45/containers/json` | `0.062` | `0.072` | `0.075` | `0.077` | `15,679.31` |

### 3. Physical RSS Footprint (`ps -o rss=`)

| State | RSS (KiB) | RSS (MiB) |
| --- | ---: | ---: |
| Idle daemon (after `/_ping`) | `6,208` | `6.06` |
| After image load + container create/inspect/remove | `6,560` | `6.41` |
| Delta | `+352` | `+0.34` |

### 4. Image Interop Round-Trip & Container Lifecycle

- `POST /v1.45/images/load?quiet=1` (`bench-interop:local`, `20,480` bytes, SHA-256 `cdf2b2bf8005efb57cf2963e7ba0cc6d03dd3cea743ae14d1dfa76e93428b306`): HTTP `200` in `2.221 ms`.
- `GET /v1.45/images/bench-interop:local/get`: HTTP `200` in `0.398 ms` (exported `15,872` bytes, SHA-256 `fc13129e8a2a0806dd45dff51e2cf280ced3e638afbd2089d3463f4957ff6217`).
- Container lifecycle: `POST /containers/create` HTTP `201`, `GET /containers/{id}/json` HTTP `200`, `DELETE /containers/{id}?force=1` HTTP `204`.
- Note: `layer_digest_matched` reported `false` in the automated check because the exported tar archive (`15,872` bytes) differs in packaging/member layout from the raw input tarball (`20,480` bytes); the underlying OCI blob stored on disk retained the exact input layer SHA-256 `4609c5eda1b969505774ffad771f5d8119dafe7c8211bab02430a8b685d0d431` (confirmed in `ops/backup_restore.py` verification manifest).

### 5. Memory Reclaim (`reclaim-bench 64`)

Measured on `64 MiB` of incompressible anonymous pages (capped at `64 MiB` for host safety):

| Strategy | Time |
| --- | ---: |
| `UnmapFree` (per-16 KiB `MADV_FREE`) | `5,185 us` (`5.185 ms`) |
| `RemapZero` (`MAP_FIXED MAP_ANON`) | `382 us` (`0.382 ms`) |
| Speedup (`UnmapFree / RemapZero`) | `13.57x` |

### 6. Ops Backup/Restore RTO (`ops/backup_restore.py`)

Measured on the disposable daemon state directory (`6` files, `11,391` bytes):

| Phase | Time (ms) |
| --- | ---: |
| `create_backup` | `2.523` |
| `verify_backup` | `0.485` |
| `restore_to_empty` | `2.194` (internal `rto_ms`: `2.189`) |
| Total round-trip | `5.201` |

## Limitations

- Single 8 GiB Apple Silicon M1 Mac host (`MacBookAir10,1`).
- `N=1` workload; no `N=10/20/50` multi-VM extrapolation or synthetic scaling claims are made.
- Docker Desktop and Podman machine head-to-head comparison requires a separate dedicated higher-RAM host.
- `reclaim-bench` is capped at `64 MiB` to avoid memory pressure on this 8 GiB host.
