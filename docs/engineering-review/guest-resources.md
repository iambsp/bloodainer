# Guest Resource Management & Trusted Telemetry

This document records the trusted telemetry validation contract, idle lifecycle checks, live M1 measurements, and gaps for enabling safe dynamic memory and CPU management on ordinary Linux guest workloads.

## Changes Integrated

- **Trusted telemetry gate (`reclaim.blood`, `package.blood`)**:
  - Added `GuestTelemetrySample`, `validate_guest_telemetry`, and exported `ba_validate_telemetry_sample` backed by `validate_guest_telemetry_core`.
  - Rejects untrusted or unsafe samples before free-page reclaim with explicit status codes:
    - `1`: missing or mismatched guest instance ID
    - `2`: missing, future, or stale (`> 6 s`) sample timestamp
    - `3`: non-monotonic sequence number (replay protection)
    - `4`: vCPUs not quiesced
    - `5`: pending device DMA not idle
    - `6`: guest negotiated page poison
- **Lifecycle and telemetry tests (`reclaim_telemetry_tests.blood`)**:
  - Verifies rejection codes 1–6, active-but-quiet workloads staying awake at 120 s idle, idle sleep at 60 s with zero running containers resetting transient state (`warn_streak`, `backoff_ticks`, `total_balloon_mib`, `mode`), and single-flight wake on container start.
- **Persistent supervisor integration (`guest/bloodainer-agent.c`, `tests/verify_vsock_live.sh`)**:
  - Cherry-picked `7071565` from `vsock-pump` cleanly without conflicts.

## Verification & Live M1 Measurements

- `blood check --all-errors`: `ok: check`
- `blood test`: `35/35 passed` (including 2 new telemetry/lifecycle tests)
- `blood build -o /tmp/ba-guest-resources-bin && codesign --sign - --entitlements entitlements.plist --force /tmp/ba-guest-resources-bin`: succeeded
- Live Linux free-page reporting benchmark (`benchmarks/engine/linux_balloon.sh` on Apple M1, Alpine `6.18.71-0-virt`, 256 MiB guest, `BLOODAINER_REPORT_FIXTURE=1`):

| VMM physical footprint phase | Bytes (this run) | Bytes (`027623a` baseline) |
| --- | ---: | ---: |
| `HOST_BASELINE` | 2,490,800 | 2,507,208 |
| `BASELINE` | 97,092,304 | 95,552,280 |
| `ACTIVE` (24 MiB live allocation) | 120,718,032 | 119,194,392 |
| `RELEASED` | 121,291,472 | 105,153,304 |
| `SHUTDOWN` | 3,244,560 | 2,867,776 |

- Guest negotiated `features=0x100000020 queue=2 size=256`, emitted `BA_REPORT_PSI 0 0` markers, preserved `/tmp/sentinel` (`BA_REPORT_SENTINEL_OK`), completed 4 reports, and exited cleanly via PSCI after 31,954 VM exits (~12 s wall time).
- **Gap observed**: `BALLOON_TOTAL reports=4 remapped=0` on the `d407dc7` branch baseline (vs. 14 MiB returned while running in `027623a`). Reclaim remains disabled by default for ordinary workloads.

## Remaining Gaps Before Default Enablement

- Wire an independent host-side vsock telemetry channel (separate from workload stream port `1024` and raw bridge port `1025`) feeding `ba_validate_telemetry_sample` and `ba_report_psi_allowance` with real guest PSI and cgroup v2 OOM/memory events.
- Establish explicit cross-device DMA quiescence and multi-vCPU stop/resume ownership before allowing remap on guests with active block/net/vsock devices.
- Investigate why `BALLOON_TOTAL reports=4 remapped=0` occurred on this run compared to `027623a` and re-run with full live supervisor + concurrent workload pressure tests.
