# Live Linux free-page reporting

The single-vCPU Linux boot path now services a real Virtio balloon split ring. Linux can reuse each request's pages immediately after the used-ring update. The host therefore builds its coverage only from descriptors in the current still-owned request, coalesces adjacent/overlapping spans, and rounds inward to complete 16 KiB host pages. No partial coverage survives acknowledgment. The VMM completes unmap, zero replacement and remap before publishing completion. A mapping or protocol failure stops the VM. A budget denial or negotiated poison feature acknowledges valid reports with their contents unchanged.

The fixture exposes only the balloon device. The sole vCPU is stopped at its MMIO exit during remap. The handler also excludes every ready balloon queue's descriptor, available and used rings from candidate spans. Other active devices, multi-vCPU execution and arbitrary DMA workers require a stronger quiescence and ownership interface before production enablement. The fixture boots without an attached disk or network.

## Interfaces and reproduction

- `ba_balloon_read`, `ba_balloon_write` and `ba_balloon_notify` in `native/ba_balloon_report.h` manage MMIO configuration and split queues. The notify interface takes an explicit byte allowance and a synchronous remap callback. A callback returning a negative value requires VM termination.
- Blood exports `ba_report_psi_allowance` from `reclaim.blood`. A missing or >6 s old sample provides no allowance. Some ≥3% or full ≥2% closes the gate for at least 20 s. After cooldown, some <1% and full <0.5% reopen it. A report kick can replace at most 32 MiB of backing within a fixed 128 MiB per 10 s window. Authoritative guest agent telemetry must replace the opt-in console markers before enabling return for ordinary workloads.
- The signed boot interface for this benchmark is `BLOODAINER_REPORT_FIXTURE=1 bloodainer boot <arm64-Image> 256 <initramfs> report-psi`. The final argument enables PSI in a Linux kernel built with PSI disabled by default. The environment switch permits disposable fixture instrumentation and isolates its device set. Ordinary boot acknowledges valid reports without remapping, and guest-run keeps its existing device-free configuration.

Run from the checkout with pre-existing verified Alpine artifacts. The harness copies BusyBox and the matching virtio-mmio and balloon modules from the supplied initramfs tree, builds a private temporary initramfs, and times out after 35 seconds. There is no installer or host pressure injector.

```sh
fixture_dir=$(mktemp -d /tmp/ba-balloon-build.XXXXXX)
blood build -o "$fixture_dir/bloodainer"
codesign --sign - --entitlements entitlements.plist --force "$fixture_dir/bloodainer"
bash benchmarks/engine/linux_balloon.sh "$fixture_dir/bloodainer" /tmp/bloodainer-kernel/Image /tmp/bloodainer-kernel/initramfs-root
```

## Evidence

The signed run used an Apple M1, 8 GiB, macOS 27.3.1, and Alpine Linux `6.18.71-0-virt` with 4 KiB guest pages. The pinned APK hash matched `e17336fb4cae37b378595d0853c700af8a2336707f219b94308439c8a10e73a0`; the extracted Image SHA-256 was `688bddc50a8df6972ec29014bfca87393acb38e2a39ceebbc8fdab90873aa3e6`. The kernel configuration has `CONFIG_PAGE_REPORTING=y`, `CONFIG_PSI=y`, `CONFIG_PSI_DEFAULT_DISABLED=y`, and page poisoning disabled. Linux announced free-page reporting, negotiated feature bits `0x100000020` (VERSION_1 and REPORTING), used its compact MMIO reporting queue 2 with 256 entries, and completed five reported requests. The retained tmpfs file still matched after freeing the 24 MiB working allocation. The closure was clean PSCI shutdown. The boot build incorporates the guest-owned timer repair at `3cbbabb97d02cace0a08954313c2d1335aff9c98`.

| VMM physical footprint sample | Bytes |
| --- | ---: |
| Host process before VM creation | 2,507,208 |
| Linux idle baseline before fixture allocation | 95,552,280 |
| Guest with live 24 MiB allocation | 119,194,392 |
| Guest alive after file release and reporting | 105,153,304 |
| After VM teardown | 2,867,776 |

Three post-free remaps reduced measured footprint immediately by 8,388,608, 2,097,152 and 4,194,304 bytes, totaling **14 MiB resident memory returned while Linux was still running**. Total remapped GPA coverage was 84 MiB, including untouched or nonresident memory. The first two 32 MiB replacements returned no measurable resident footprint. Shutdown is a separate observation. This is one 256 MiB guest fixture with healthy reported PSI and no induced host-wide pressure, so it does not establish a sustained-workload or heavy-pressure reclaim rate.

`blood check --all-errors`, all 30 Blood tests, signing verification, `doctor`, `vm-smoke`, `vm-virtio-test`, and `vm-balloon-reclaim-test` passed. The latter exercises the pre-existing hand-authored ARM fixture. The separate ASan/UBSan split-ring fixture checks disjoint and partial ranges, fresh reuse, adjacent coalescing, nearby sentinel bytes, preservation of protected queue metadata, poison and zero-allowance skips, rate limits and failed remap without acknowledgment. Controlled pressure/backoff transitions are Blood test evidence. The real Linux fixture verifies the standard driver/ring path and measured resident memory change.

Remaining integration is a trusted PSI channel, explicit cross-device DMA quiescence for serving workloads, multicore stop/resume ownership, and application-level latency/throughput and recovery verification. No change is made to inflate/deflate allocation policy in this boot path.

[Virtio 1.2 free-page ownership and poisoning](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html), [Linux balloon driver](https://github.com/torvalds/linux/blob/master/drivers/virtio/virtio_balloon.c), [Linux compact MMIO queue selection](https://github.com/torvalds/linux/blob/master/drivers/virtio/virtio_mmio.c)
