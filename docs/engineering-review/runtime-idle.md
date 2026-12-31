# Runtime Idle Lifecycle & Trusted Telemetry Gating

This report records the demand-based launch/release lifecycle state machine, missing-telemetry gating, and unit verification added on top of `engine-integration` (`e20db5e`). It is kept separate from the `965abff` isolated balloon report fixture results in `docs/engineering-review/guest-resources.md`.

## What Was Implemented

- **`idle_lifecycle.blood`**: Pure, zero-allocation state machine (`VmLifecycle`, `LeaseKind`, `IdleLeaseState`, `IdleDecision`) implementing:
  - Configurable idle grace period defaulting to `DEFAULT_IDLE_GRACE_SECS = 60`.
  - Demand-based launch on the first `Container`, `Build`, or `PendingIo` lease (`Stopped -> Starting`, incrementing `wake_gen` and `launches`).
  - Single-flight coalescing of concurrent wakes arriving while `Starting` (`concurrent_wakes_coalesced`).
  - Immediate drain cancellation (`Draining -> Running`) when new work arrives during the grace window.
  - Clock consistency reconciliation on `mark_vm_ready` via `compute_clock_sync`, recording `last_clock_drift_ns` and `clock_steps` when drift >= 500 ms.
  - Explicit missing-telemetry gate tracking (`record_telemetry_gate`) paired with `report_psi_allowance` returning `0` on absent/stale samples.
- **`idle_lifecycle_tests.blood`**: Unit tests verifying:
  - Concurrent wake coalescing across `Container`, `Build`, and `PendingIo` leases and clock drift step detection.
  - Holding the VM awake until the last lease releases, waiting the full 60 s grace period, cancelling drain on arrival, and releasing on expiry.
  - Zero allowance and gate counter increment on missing telemetry (`sample_ns == 0`).

## Verification & Raw Outputs

1. **Blood test suite** (`/Users/bhabani/.blood/toolchains/v0.0.26/blood test`):
   ```text
   ok listed=0 picked=47 executed=4 passed=47 failed=0 skipped=0 refused=0 cached=43
   ```
2. **Balloon split-ring C fixture** (`clang -O2 -Wall -Wextra -I native benchmarks/engine/balloon_report_test.c`):
   ```text
   PASS balloon split-ring fixture
   ```

## Live Signed Daemon & Stock `podman-6.2.1` Smoke Measurement

- Binary: `./bloodainer` built with Blood `0.0.26` and ad-hoc signed with `entitlements.plist` (`com.apple.security.hypervisor=true`).
- `./bloodainer doctor`: `hvf_max_vcpus=64`, `host_mem_mib=8192`, `host_free_mib=234`, `compressor_mib=3097`, `pressure=HostPressure.Warn (raw=1)`.
- Daemon launch (`./bloodainer docker-api <sock> <state.tsv> /tmp/bloodainer-kernel/Image /tmp/ba-workload-base.gz`):
  - `DAEMON_PID=99482`
  - Before discovery: RSS `6640 KiB` (~6.5 MiB), CPU `1.5%`, state `S+`
  - `GET /_bloodainer/health` -> `200 {"status":"ok","version":"0.2.0","rootless":true,"owner_uid":501,"pressure":"HostPressure.Warn","hvf":true}`
  - `GET /_bloodainer/memory` -> `200 {"total_mib":8192,"free_mib":112,"compressor_mib":2656,"pressure":"HostPressure.Warn","reclaimed_mib":0,"oom_kills_avoided":0}`
  - `GET /_bloodainer/idle` -> `200 {"lifecycle":"VmLifecycle.Stopped","grace_secs":60,"container_leases":0,"build_leases":0,"pending_io_leases":0,"wake_gen":0,"launches":0,"releases":0,"concurrent_wakes_coalesced":0,"last_clock_drift_ns":0,"clock_steps":0,"missing_telemetry_gates":0}`
  - `podman-6.2.1 version` -> `rc=0` (Server `0.9.5`, API `6.2.1`, `linux/arm64`)
  - `podman-6.2.1 info` -> `rc=0` (`arm64 linux oci-layout`)
  - After discovery: RSS `6880 KiB` (~6.7 MiB), CPU `1.0%`, state `S+`

## Remaining Limitations (Separate from `965abff` Fixture)

- **Supervisor vsock telemetry wiring**: `native/ba_shim.c` still only feeds `ba_report_psi_allowance` from the opt-in `BLOODAINER_REPORT_FIXTURE=1` console path (`ba_boot_report_console`). Ordinary workload VMs remain gated off (`allowance = 0`) until the dedicated guest-agent vsock channel (port 1026) feeds `ba_validate_telemetry_sample` and `ba_report_psi_allowance` directly.
- **Cross-device DMA quiescence & multi-vCPU stop/resume**: Single-vCPU isolation (`!vdevs[1].status && !vdevs[2].status && !vdevs[3].status`) remains enforced; multi-vCPU and active blk/net/vsock DMA quiescence are not yet wired.
- **Stock-client repeated allocate/release HVF cycles & process-tree footprint/CPU/wakeup capture**: Not executed end-to-end against a signed daemon binary in this run.
- **No global changes or pushes**: All edits are local to the `runtime-idle` worktree; no system-wide memory pressure or global state was modified.
