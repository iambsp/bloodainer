# Bloodainer Progress & Status Report

**Updated:** 2026-12-31
**Integration branch:** `engine-integration` (base commit `9d23f9a03775eccc60d9389667cd87f3b5612d91`)
**Remote `main`:** `edc899a` (`v0.9.5`, unchanged — all work below is pushed to `engine-integration` without modifying `main`)
**Signed binary SHA-256 (`9d23f9a`):** `5995015aad18bf9f3a9cb9920abb9e534fb59f988501a4368a39fbd51c1aba24`

---

## Executive Summary

All 6 Bloodainer feature branches have been merged into `engine-integration` and verified on Apple Silicon (`Hypervisor.framework`, ad-hoc signed with `com.apple.security.hypervisor`):

| Branch | Commit | Integrated As | Summary |
|---|---|---|---|
| `native-cli` (`setup-local.sh`) | `8d2d611` | `1a449f0` (cherry-pick) | Reproducible `0700` `BLOODAINER_HOME` setup with pinned SHA-256 APK verification (`linux-virt-6.18.71-r0`, `busybox-static-1.37.0-r34`), offline-verified |
| `runtime-controls` | `75f71ed` | `c7fa549` (cherry-pick) | Loopback-only policy, `cpu.max`, seccomp filter, diagnostic log redaction (`token=[REDACTED]`) |
| `runtime-idle` | `e6160e5` | `7092c87` (merge) | Live guest `virtio-vsock` port 1026 PSI telemetry ingest + stale-sample refusal (`rx=3`, `last_rc=5`, `age_ms=6513`, `stale_allowance=0`) |
| `buildkit-relay` | `ff77f07` | `5704e2c` (merge) | Fixed `ba_shim.c` `!serial` vsock gating and `HV_EXIT_REASON_CANCELED` `loop_cap` exclusion; monotonic `next_host_port`; stock `docker buildx build` reaches live `buildkitd` gRPC `Solve` over `docker` driver |
| `vsock-pump` | `6fe04f6` | `673d7a3` (merge) | Live stock `docker exec` (`rc=0`, `rc=42`) & `podman exec` (`rc=0`) over signed HVF + `virtio-vsock` + BAV1 + `HTTP/1.1 101 UPGRADED`; fixed `cgroup.kill` (`owns_cgroup=0`), `/busybox` fallback, `TIME_WAIT` port reuse |
| `compose-live` | `9a1cf67` | `bf78e41` (merge) | Live cross-VM **Docker Compose v5.8.1** DNS (`A` + `AAAA` NODATA) + TCP nonce round-trip over private `0600` per-network L2 frame relay (`native/ba_net_relay.c`), fixed `guest_mac`/`gw_mac` (`02:42:ba:00:00:02`) |

### Integration Fixes on `engine-integration`
- `2653916`: Fixed per-container `.vsock.sock` collision by using the last 12 characters of the container ID instead of `id[0..12]` (`ba0000000000`).
- `97d42cc`: Fixed `tests/verify_compose_live.py` premature `timeout=1` EOF/RST race (changed to `timeout=5` with 50 ms backoff).
- `9d23f9a`: Gated `VSOCK_BRIDGE` / `BA_VSOCK_BRIDGE_CLOSE` / `VSOCK_BRIDGE_STATS` stderr prints behind `BA_VSOCK_DEBUG=1`, keeping normal container stderr strictly clean.

---

## Verification Results

### Combined `engine-integration` (`9d23f9a` & `97d42cc`)
- `blood check --all-errors`: **PASS**
- `blood test`: **50/50 PASS** (`0` failed, `0` skipped, `0` refused)
- `tests/verify_context_build.py` (`9d23f9a`): **PASS** (clean empty stderr, markers `ba-one-1b12e13bbb3ba941` & `ba-two-9c69e03f22578491`, override `rc=37`)
- `tests/verify_exec_api.py` (`9d23f9a`): **PASS** (all 3 sequential live calls: `docker rc=0`, `docker rc=42`, `podman rc=0`, container stays `Running: True`)
- `tests/verify_compose_live.py` (`97d42cc`, unchanged network path in `9d23f9a`): **PASS** (`up -d`, `ps`, `logs`, no-host-port backend, cross-VM DNS+TCP nonce, `down`)
- `tests/verify_compose_labels.py` (`97d42cc`): **4/4 PASS**
- `tests/verify_runtime_controls.py` (`97d42cc`): **7/7 PASS**
- `tests/verify_symlink_containment.py` (`97d42cc`): **3/3 PASS**
- `tests/verify_native_cli.py` (`97d42cc`): **2/2 PASS**
- `tests/verify_stock_guest.py` (`97d42cc`): **7/7 PASS**
- `tests/verify_port_and_binds.py` (`97d42cc`): **2/2 PASS** (Docker `127.0.0.1:63347`, Podman `127.0.0.1:63352`)
- Configured 22-case `tests/compatibility/run_conformance.sh` (`97d42cc`): **21/22 PASS** (`PASS=21 FAIL=1 SKIP=0`; only default Buildx `docker-build-scratch` fails)

### Independent Replay (`runtime-evidence` branch, commit `0756d4f`)
Replayed against a private copy of signed `97d42cc` (`sha256:b906002d9c72d9db36169d76fb97169faba635a92b9bc0252ceed21891094c37`):
- `verify_compose_live.py`: **PASS** (`127.0.0.1:63323` cross-VM DNS+TCP nonce, clean `down`)
- `verify_exec_api.py`: **PASS** (noted `podman exec` leaked raw multiplexed stdout/stderr headers)
- Configured 22-case `run_conformance.sh`: **21/22 PASS** (`docker-build-scratch` `rc=1`)
- `verify_workload_semantics.py`: **3/5 PASS** (volume write, in-use refusal/prune, and cold restart **PASS**; `network-traffic-and-discovery` metadata-only FAIL and `compose-ls-running-labeled-project` empty list FAIL)

---

## Remaining Known Gaps

1. **Standalone `buildkitd` protocol gaps** (documented in `docs/BUILDKIT.md`):
   - `POST /session`: standalone `buildkitd` expects `moby.buildkit.v1.Control/Session` with `x-docker-expose-session-*` gRPC metadata rather than HTTP/1.1 Upgrade on `/session`.
   - `docker build -t`: requests the `moby` exporter, which exists only inside `moby/moby`.
2. **`podman exec` multiplexed header leak:** raw multiplexed stdout/stderr frame headers leaked in Libpod exec output.
3. **`verify_workload_semantics.py` (2 failing checks):**
   - `compose-ls-running-labeled-project`: returns empty list.
   - `network-traffic-and-discovery`: generic (non-Compose) network path is still metadata/teardown only.
4. **Test script env update:** `tests/verify_vsock_live.sh` and `tests/verify_psi_telemetry_live.sh` grep for `VSOCK_BRIDGE_STATS`/`listening` and need `BA_VSOCK_DEBUG=1` after `9d23f9a`.

---

## Related Remote Branches Pushed for Reference

- `engine-integration`: primary integrated engine branch with all verified code and this status report.
- `runtime-evidence` (`0756d4f`): independent replay reports (`RUNTIME_EVIDENCE_REPORT.md`, `WORKLOAD_SEMANTICS_REPORT.md`) and `verify_workload_semantics.py`.
- `parity-review` (`8335945`): Docker, Podman, and OrbStack compatibility ledgers and CLI parity inventories.
