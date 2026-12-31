# Guest Resource Management & Trusted Telemetry

This document records the trusted telemetry validation contract, matched 3-run M1 comparison between `027623a`, `d6d77a0` (unfixed), and the fixed single-vCPU path, and remaining gates for ordinary workloads.

## Root Cause of `remapped=0` Regression

In `d407dc7` / `d6d77a0`, `native/ba_shim.c` routed `virtio-mmio` slot 2 reads and writes directly to `vsock_dev` (`slot == 2 && !serial`) without checking `!report_fixture`, even though `report_fixture` cleared `vdevs[1..3].device_id = 0` to isolate the balloon device. Because `vdevs[2].status = vsock_dev.status` mirrored the live vsock device status back into `vdevs[2]`, the safety check:

```c
const bool isolated = !vdevs[1].status && !vdevs[2].status && !vdevs[3].status;
```

evaluated to `false` on every run and intentionally gated `allowance = 0`, producing `BALLOON_TOTAL reports=4 remapped=0`.

## Fix Applied

In `native/ba_shim.c`, guarded both slot 2 `vsock_dev` MMIO dispatch sites with `!report_fixture`:

- Write path: `} else if (slot == 2 && !serial && !report_fixture) {`
- Read path: `: slot == 2 && !serial && !report_fixture ? ba_vsock_mmio_read(&vsock_dev, off)`

No safety check, PSI gate, page-ownership rule, or DMA quiescence gate was weakened. Reclaim remains disabled by default for ordinary workloads.

## Matched 3-Run M1 Comparison (`benchmarks/engine/linux_balloon.sh`)

All 9 runs used identical Apple M1 hardware, Alpine Linux `6.18.71-0-virt` (`/tmp/bloodainer-kernel/Image` and `initramfs-root`), `BLOODAINER_REPORT_FIXTURE=1`, 256 MiB guest RAM, and `report-psi`. Every run preserved `/tmp/sentinel` (`BA_REPORT_SENTINEL_OK`) and negotiated `features=0x100000020 queue=2 size=256`.

| Build | Run | Reports | Remapped (B) | Active (B) | Released (B) | Live Drop (MiB) | Shutdown (B) | Wall / User / Sys (s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `027623a` | 1 | 4 | 75,497,472 | 120,292,072 | 112,493,288 | 8 | 2,753,064 | 11.83 / 1.35 / 0.13 |
| `027623a` | 2 | 4 | 81,788,928 | 119,030,504 | 109,118,184 | 10 | 2,753,064 | 11.42 / 1.33 / 0.12 |
| `027623a` | 3 | 4 | 77,594,624 | 120,046,312 | 110,150,376 | 10 | 2,753,064 | 11.43 / 1.35 / 0.11 |
| `d6d77a0` | 1 | 4 | 0 | 120,767,184 | 121,340,624 | 0 (gated) | 3,244,560 | 11.39 / 1.32 / 0.10 |
| `d6d77a0` | 2 | 4 | 0 | 120,996,560 | 121,586,384 | 0 (gated) | 3,244,560 | 11.52 / 1.37 / 0.15 |
| `d6d77a0` | 3 | 4 | 0 | 120,734,416 | 121,291,472 | 0 (gated) | 3,244,560 | 11.40 / 1.32 / 0.10 |
| Fixed | 1 | 5 | 81,788,928 | 120,947,408 | 108,987,088 | 12 | 3,244,560 | 11.85 / 1.38 / 0.14 |
| Fixed | 2 | 4 | 77,594,624 | 120,734,416 | 110,838,480 | 10 | 3,228,176 | 11.43 / 1.35 / 0.12 |
| Fixed | 3 | 4 | 77,594,624 | 120,537,808 | 110,625,488 | 10 | 3,228,176 | 11.43 / 1.35 / 0.12 |

All 3 fixed runs achieved identical or higher live resident memory return (10–12 MiB) compared to `027623a` (8–10 MiB), with clean PSCI shutdown and matching CPU time (`1.35–1.38 s` user, `0.12–0.14 s` sys).

## Remaining Gaps Before Default Enablement

- Wire an independent host-side vsock telemetry channel feeding `ba_validate_telemetry_sample` and `ba_report_psi_allowance` with real guest PSI and cgroup v2 events.
- Establish explicit cross-device DMA quiescence and multi-vCPU stop/resume ownership before enabling remap on guests with active block/net/vsock devices.
