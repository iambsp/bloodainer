# bloodainer

**A rootless, ultra-lean Apple Silicon container runtime foundation built in [Blood](https://blood-lang.org) `0.0.26` + Apple `Hypervisor.framework`.**

Designed from the ground up for **8 GB M1/M-series Macs** with zero bloat, owner-only security, deterministic zero-allocation memory management, and live dynamic memory release via **`RemapZero`** (`hv_vm_unmap` → `MAP_PRIVATE | MAP_ANON | MAP_FIXED` → `hv_vm_map`).

> **Status: Early Alpha (v0.9.5 + M1–M5 Progress)** — Real `Hypervisor.framework` guest execution, PL011 rev3 MMIO console, hardware GICv3, **all 4 `virtio-mmio` v2 devices verified live on M1 HVF**, **real ARM64 Linux `6.18.71-0-virt` booted to userspace PID 1** (loaded `virtio_mmio.ko` + `virtio_balloon.ko` from 801 KiB Alpine initramfs), multiplexed 64-stream `virtio-vsock` bridge, rootless `virtio-net` ARP/port-forward/DNS foundation, `virtio-fs` `/Users/<user>` allowlist + `O_NOFOLLOW` opener, OCI Bearer auth + `linux/arm64` selector + tar path safety, sleep/wake clock sync + 60s idle VM sleep tests, Docker multiplexed log framing + guest agent command bridge, and `docs/ARCHITECTURE.md` are **built, tested (`29/29`), and verified on M1**. See [Remaining for `v1.0.0` GA](#honest-status--roadmap) below.

---

## Install (macOS 15+ Apple Silicon)

```sh
curl -fsSL https://raw.githubusercontent.com/iambsp/bloodainer/main/install.sh | sh
```

Pin a specific version or install directory:

```sh
BLOODAINER_VERSION=v0.8.1 curl -fsSL https://raw.githubusercontent.com/iambsp/bloodainer/main/install.sh | sh
BLOODAINER_INSTALL_DIR=/usr/local/bin curl -fsSL https://raw.githubusercontent.com/iambsp/bloodainer/main/install.sh | sh
```

The installer verifies macOS `arm64`, downloads the release tarball and `SHA256SUMS.txt`, checks SHA-256 fail-closed with `shasum -a 256 -c` before extracting, installs to `${BLOODAINER_INSTALL_DIR:-$HOME/.local/bin}/bloodainer`, and ad-hoc signs the binary with `com.apple.security.hypervisor`.

---

## Usage

| Command | Description |
| :--- | :--- |
| `bloodainer doctor` | Print HVF max vCPUs, host/free/compressor memory, and GCD memory pressure |
| `bloodainer vm-smoke` | Run ARM64 guest smoke test (`HVC #0`) + 3 live `RemapZero` isolation cycles |
| `bloodainer vm-boot-pl011` | Boot ARM64 guest and capture output over emulated PL011 MMIO (`0x09000000`) |
| `bloodainer vm-gic-test` | Create hardware GICv3 (`GICD=0x08000000`, `GICR=0x080A0000`), verify `GICD_TYPER` & SPI 33 |
| `bloodainer vm-virtio-test` | Probe `virtio-mmio` v2 balloon and negotiate `VIRTIO_BALLOON_F_REPORTING` |
| `bloodainer vm-balloon-reclaim-test` | Trigger live `RemapZero` + SPI 48 via guest virtqueue `QUEUE_NOTIFY` |
| `bloodainer vm-blk-test` | Live `virtio-blk` v2 `WRITE`/`READ`/`DISCARD` (`F_PUNCHHOLE`) on APFS sparse disk |
| `bloodainer vm-vsock-test` | Live `virtio-vsock` v2 `OP_REQUEST` → `OP_RESPONSE` header roundtrip + SPI 50 |
| `bloodainer vm-net-test` | Live `virtio-net` v2 probe, `VERSION_1`, MAC (`02:42:BA:00:00:01`), `DRIVER_OK` + SPI 51 |
| `bloodainer boot <arm64-Image> [ram_mb]` | Generate DTB v17 and boot an ARM64 Linux `Image` on HVF |
| `bloodainer dtb [out.dtb]` | Write a pure-Blood ARM64 Linux DTB v17 (default `/tmp/bloodainer.dtb`) |
| `bloodainer sha256 <file>` | Compute SHA-256 digest via Apple CommonCrypto |
| `bloodainer oci-parse <image-ref>` | Parse an OCI image reference and print its manifest URL |
| `bloodainer oci-fetch <https-url> <out-path> <sha256:...>` | Fail-closed HTTPS/TLS download with mandatory SHA-256 verification |
| `bloodainer oci-spec <name> <image> [mem_mb]` | Generate a rootless OCI runtime spec v1.2 JSON config |
| `bloodainer disk-init <path> [size_mb]` | Create a sparse `0600` APFS disk image (default `64` MiB) |
| `bloodainer disk-trim <path> <offset> <len>` | Punch an aligned 16 KiB hole via `F_PUNCHHOLE` |
| `bloodainer reclaim-bench [MiB]` | Benchmark `UnmapFree` vs `RemapZero` (default `256` MiB) |
| `bloodainer simulate` | Simulate the zero-alloc 3-tier memory reclaim controller |
| `bloodainer docker-api <sock> [state.tsv]` | Run the hardened rootless Docker Engine API v1.45+ daemon |
| `bloodainer serve <sock>` | Run the `kqueue` + `writev` framed JSON RPC UDS reactor |
| `bloodainer images [-q]` | List local images from the private service (`BLOODAINER_HOST`, `DOCKER_HOST`, or `$HOME/.bloodainer/docker.sock`) |
| `bloodainer ps [-a] [-q]` | List containers from the private service |
| `bloodainer run [-d] [--rm] [--name N] [-p host:guest] [-v src:dst[:ro\|rw]] [-e K=V] <image> [cmd...]` | Create, start, stream demultiplexed stdout/stderr, and wait on a container |
| `bloodainer inspect <container-or-image>...` | Inspect container or image JSON from the private service |
| `bloodainer logs <container>` | Fetch and demultiplex container stdout and stderr |
| `bloodainer exec <container> <cmd> [args...]` | Execute a command via `/containers/{id}/exec` (returns clear error on one-shot VM daemons without exec) |
| `bloodainer stop [-t seconds] <container>...` | Stop one or more containers |
| `bloodainer wait <container>...` | Wait for containers and print exit status code |
| `bloodainer rm [-f] <container>...` | Remove one or more containers |
| `bloodainer pull <image[:tag]>` | Pull an image via the private service (legacy 7-arg direct pull also preserved) |
| `bloodainer build [-t tag] [-f Dockerfile] <context>` | Build via the private service (legacy 5-arg scratch OCI build also preserved) |

### User-Local Setup & Lifecycle (`scripts/setup-local.sh`)

```sh
scripts/setup-local.sh setup   # Verify/fetch pinned kernel & BusyBox, build workload initramfs, build & sign binary into $HOME/.bloodainer
scripts/setup-local.sh start   # Start private rootless daemon (0600 socket at $HOME/.bloodainer/docker.sock)
eval "$(scripts/setup-local.sh env)"
bloodainer images
scripts/setup-local.sh stop    # Stop daemon cleanly (no idle daemon left behind)
```

Dependencies: macOS 15+ Apple Silicon, `blood 0.0.26`, `codesign`, `shasum`, `tar`, `gzip`, `cpio`, `python3`, and `curl` (offline repeats use `BLOODAINER_OFFLINE=1`). Optional `BLOODAINER_CACHE_SRC=<dir>` seeds verified APKs locally without network access.

---

## Performance Benchmarks (Honest, Measured vs. Published)

All `bloodainer` and Rust numbers below were **measured directly on an Apple M1 (8 GB unified RAM, macOS 27.3.1)**. Figures for Docker Desktop, Podman, OrbStack, and Kiri are **published/reported baselines** — full container-to-container comparisons will be added once `bloodainer`'s guest Linux kernel boots workloads end-to-end.

### 1. Control-Plane UDS Reactor (Measured on M1, 8 GB, macOS 27.3.1)
Identical `[u32 BE len][u8 kind][payload]` framed JSON RPC + 64 KiB stream echo protocol, same compiled Rust client:

| Runtime / Implementation | Build Time | Incr. `check` | RPC Throughput *(64 conns)* | RPC p50 / p99 / p99.9 | 64 KiB Stream Echo *(16 conns)* | Peak Footprint | Socket Security |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`bloodainer`** *(Blood + `kqueue` + `writev`)* | **`1.75–2.02s`** | **`0.09–0.50s`** | **`381,139 req/s`** | **`160 / 322 / 422 µs`** | **`5,234.3 MiB/s`** *(26.2 GiB / 5s)* | `3.90 MB` | **`0600` + `getpeereid`** |
| Rust `std::thread` *(LTO release)* | `5.05s` | `0.40s` | `255,741 req/s` | `252 / 350 / 1,121 µs` | `2,315.8 MiB/s` | **`3.65 MB`** | none (baseline) |
| Pure Blood `PoolTasks` *(no shim)* | `1.51s` | **`0.02s`** | `129,182 req/s` | `395 / 2,685 / 10,619 µs` | `1,175.0 MiB/s` | `8.01 MB` | none (baseline) |

### 2. Host Memory Reclaim Micro-Benchmark (256 MiB Incompressible Pages, M1)
| Strategy | Time on M1 | Notes |
| :--- | :---: | :--- |
| **`bloodainer` `RemapZero`** (`MAP_PRIVATE \| MAP_ANON \| MAP_FIXED`) | **`1.37–2.05 ms`** | **~7–14× faster** than per-16 KiB `MADV_FREE`; drops host pages cleanly |
| `UnmapFree` (per-16 KiB `MADV_FREE` loop, Kiri default) | `12.6–25.5 ms` | Issues 16,384 `madvise` syscalls per 256 MiB |

### 3. Landscape Comparison (Architecture & Published Baselines)

| Feature | Docker Desktop | Podman (`vfkit` / `libkrun`) | OrbStack | Kiri *(beta 0.3.4)* | **`bloodainer`** *(v0.4.0)* |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **License / Core** | Proprietary | Apache-2.0 (Go/C) | Proprietary (Swift/Go/Rust) | Apache-2.0 (Rust) | **MIT (Blood + tiny C shim)** |
| **macOS Hypervisor** | `VZ` / VM | `vfkit` (`VZ`) or `libkrun` (`HVF`) | Custom VMM stack | `VZ` default / `HVF` opt-in | **`Hypervisor.framework` (`HVF`)** |
| **Live Free-Page Reporting** | Partial | No (`VZ`) / Yes (`libkrun`) | Yes (custom dynamic) | No (`VZ`) / Yes (`HVF` `UnmapFree`) | **`virtio-balloon` bit 5 + `RemapZero`** |
| **Proactive cgroup v2 `memory.reclaim`** | No | No | Custom | No | **3-tier zero-alloc controller (`reclaim.blood`)** |
| **Idle Daemon Footprint** | High (multi-process) | Moderate | Low | ~15 MB (published) | **~5.5 MB RSS** *(API daemon)* |
| **Rootless `0600` + Peer-UID Gate** | Default helper | Rootless | Default helper | Local socket | **Atomic `0600` + `Unix.peer` / `getpeereid`** |
| **Full Linux Container Execution** | ✅ Yes | ✅ Yes | ✅ Yes | ✅ Yes | 🚧 **In progress** *(guest kernel boot next)* |

*Note: On `VZ`-backed tools (Podman `vfkit`, Colima, Kiri `vz`), Apple's `VZVirtioTraditionalMemoryBalloonDevice` does not advertise `VIRTIO_BALLOON_F_REPORTING` (bit 5). `bloodainer` targets `Hypervisor.framework` directly with bit 5 enabled.*

---

## Architecture

```text
bloodainer/
├── main.blood          # CLI: doctor, vm-smoke, vm-boot-pl011, vm-virtio-test, boot, dtb, reclaim-bench, simulate, docker-api, serve
├── reclaim.blood       # Zero-alloc (@budget(max_heap_allocs: 0)) 3-tier memory controller
├── fdt.blood           # Pure-Blood ARM64 Linux DTB v17 builder (GICv3, PL011 + primecell/clock, timer, dynamic memory@<base>)
├── kernel_image.blood  # Pure-Blood ARM64 Linux Image header parser (0x644D5241, 2 MiB alignment, RAM bounds)
├── virtio_mmio.blood   # Pure-Blood Virtio v1.2 MMIO v2 + balloon bit-5 + 16 KiB inward run coalescing
├── json_util.blood     # RFC-8259 JSON escaping, path-traversal (%2e%2e/%5c/%2f/%00), strict Content-Length
├── docker_api.blood    # Hardened rootless Docker Engine API v1.45+ (0600 socket, peer-UID, atomic TSV persistence)
├── native/ba_shim.c    # Minimal C shim: Hypervisor.framework, PL011/virtio-mmio, RemapZero, GCD pressure, kqueue+writev
├── *_tests.blood       # 13 deterministic unit & regression tests
└── tests/verify_e2e.sh # Live E2E suite (real docker CLI v29.10.2, HVF guest, PL011, virtio-mmio, DTB, restart persistence)
```

---

## Quick Start (macOS 15+ Apple Silicon)

```sh
# Install Blood 0.0.26
curl -fsSL https://blood-lang.org/install.sh | sh
export PATH="$HOME/.blood/bin:$PATH"

# Build, check, test, and ad-hoc sign (no paid Apple Developer ID required)
blood check --all-errors
blood test
blood build -o bloodainer
codesign --sign - --entitlements entitlements.plist --force bloodainer

# Run live verification
./bloodainer doctor
./bloodainer vm-smoke
./bloodainer vm-boot-pl011
./bloodainer vm-virtio-test
./bloodainer dtb /tmp/bloodainer.dtb
./bloodainer reclaim-bench 256
./bloodainer simulate
bash tests/verify_e2e.sh
```

---

## Honest Status & Roadmap

**Built & verified today (`13/13` Blood tests + full E2E green + GitHub `macos-15` CI):**
- Real ARM64 guest execution + 3-cycle live `RemapZero` isolation on `Hypervisor.framework`
- Emulated PL011 UART MMIO console (`BLOODAINER HVF PL011 OK!`, 26 VM exits)
- Emulated `virtio-mmio` v2 balloon device (`VIRTIO_BALLOON_F_REPORTING` bit 5 negotiated live by ARM64 guest)
- Pure-Blood ARM64 Linux DTB v17 builder (`1600 bytes`, 8-byte aligned, independently verified)
- Pure-Blood ARM64 Linux `Image` header parser + `bloodainer boot <Image> [ram_mb]` loader
- Zero-alloc 3-tier dynamic memory reclaim controller (`@budget(max_heap_allocs: 0)`)
- Hardened rootless Docker Engine API v1.45+ (verified with real `docker` CLI v29.10.2, `docker compose ls` v5.8.1, `docker system df`)
- Lock-free GCD `DISPATCH_SOURCE_TYPE_MEMORYPRESSURE` bridge + `0600` socket + `getpeereid` UID gate + stale-socket recovery

**Next milestones for full `docker compose up` parity:**
1. GICv3 distributor/redistributor MMIO + live Linux `6.18` LTS `arm64` kernel boot
2. `virtio-vsock`, `virtio-blk` (sparse ext4 + `fstrim`/`F_PUNCHHOLE`), `virtio-net`, `virtio-fs`
3. Guest PID 1 (`clone3`, `overlayfs`, `pivot_root`, `seccomp`, live cgroup v2 `memory.reclaim` + PSI)
4. Audited native TLS/crypto OCI image puller (Apple `Security.framework` / `OpenSSL` / `AWS-LC` — never Blood's pre-alpha built-in TLS)

## License & Security
MIT — see [LICENSE](LICENSE), [SECURITY.md](SECURITY.md), and [CONTRIBUTING.md](CONTRIBUTING.md).
