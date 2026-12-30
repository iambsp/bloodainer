# Bloodainer Compatibility Review & Versioned Parity Plan

- **Repository:** `iambsp/bloodainer`
- **Worktree / Branch:** `parity-review`
- **Verified Base Commit:** `a3346f9` (`bloodainer-macos-hvf-shim`: `feat(m5): add Docker API vsock bridge, log framing, docs/ARCHITECTURE.md, and honest README status`)
- **Review Date:** 2026-12-30
- **Reviewer:** Local `agy` reviewer (independent read-only source review)
- **Verification Run:** `blood check --all-errors` -> `ok: check` (Blood `0.0.26`)
- **Machine-Readable Inventory:** [INVENTORY.json](file:///Users/bhabani/orca/workspaces/bloodainer/parity-review/docs/compatibility/INVENTORY.json)

---

## 1. Executive Summary & Honest Coverage Counts

Bloodainer `a3346f9` has a solid, minimal **Apple Silicon HVF + Blood 0.0.26 foundation**: pure-Blood DTB v17 generation, ARM64 Linux `Image` header parsing, zero-allocation 3-tier memory reclaim logic, hardened `0600` UDS Docker API framing with peer-UID checks, OCI ref/Bearer/arm64/tar safety helpers, and Apple `CommonCrypto` + `curl --proto =https --tlsv1.2` downloads (no pre-alpha Blood TLS/crypto).

However, **container execution is not yet wired end-to-end**. The `docker-api` daemon is currently an in-memory + TSV control-plane mock that does not boot the guest VM, pull OCI layers, create volumes/networks, stream logs/stats, or talk to `guest/bloodainer-agent.c`.

| Status | Count (of 38 tracked domains/surfaces) | Share |
| :--- | :---: | :---: |
| `live_verified` | 4 | 10.5% |
| `unit_verified` | 2 | 5.3% |
| `mock_control_plane` | 6 | 15.8% |
| `helper_only` | 5 | 13.2% |
| `stub` | 4 | 10.5% |
| `missing` | 13 | 34.2% |
| `platform_only` | 2 | 5.3% |
| `hosted_or_licensed` | 2 | 5.3% |

---

## 2. Entrypoint-to-Observable-Effect Trace

1. **`bloodainer docker-api <sock> [state.tsv]`** (`main.blood:528-535` -> `docker_api.blood:652-888`)
   - **Real observable effect:** Creates `0600` UDS via `std.sys.Unix.listen_with_mode`, enforces peer UID via `std.sys.Unix.peer`, validates path traversal & `Content-Length`, persists container/network/volume/image metadata atomically to TSV.
   - **Not wired:** Does not call `ba_hvf_boot_kernel_initrd`, `vsock`, `oci.blood`, `virtio_fs.blood`, or `docker_api_bridge.blood`.
2. **`bloodainer boot <Image> [ram_mb] [initramfs]`** (`main.blood:171-225` -> `native/ba_shim.c:1844-2152`)
   - **Real observable effect:** Generates DTB v17 with `initrd` bounds, loads ARM64 Linux kernel on HVF, emulates PL011 MMIO, GICR_PIDR2/TYPER, and exposes 4 `virtio-mmio` slots (`0x0a000000`–`0x0a003fff`).
   - **Gaps:** Creates only 1 vCPU; slot 0 (balloon) reads only 1st descriptor without walking avail ring/chain; slot 2 (vsock) and slot 3 (net) have no `QUEUE_NOTIFY` handlers.
3. **`guest/bloodainer-agent.c`** (`guest/bloodainer-agent.c:103-118`)
   - **Real observable effect:** Mounts `/proc`, `/sys`, `/dev`, sets `PR_SET_NO_NEW_PRIVS`, configures cgroup v2 `memory.max`/`memory.low`, runs one hardcoded `PING` command locally, prints to stdout, and immediately calls `reboot(RB_POWER_OFF)`.
   - **Not wired:** No `AF_VSOCK` listener loop, no OCI bundle launcher, no `overlayfs`/`pivot_root` container spawn.
4. **`bloodainer oci-parse` / `oci-fetch` / `oci-spec`** (`main.blood:246-306` -> `oci.blood:1-287`)
   - **Real observable effect:** Validated standalone CLI helpers using `CommonCrypto` SHA-256 and `posix_spawn("/usr/bin/curl", ["--proto", "=https", "--tlsv1.2", ...])`.
   - **Not wired:** Never invoked by `docker_api.blood`'s `/images/create` endpoint.

---

## 3. Prioritized Findings (File & Line References)

| Priority | Finding | Location | Impact |
| :--- | :--- | :--- | :--- |
| **P0** | `docker_api.blood` is an in-memory/TSV mock with no VM, OCI pull, or guest-agent bridge | `docker_api.blood:399-645` | `docker run`, `pull`, `logs`, `stats`, `exec` cannot run real containers. |
| **P0** | `ba_hvf_boot_kernel_initrd` lacks `QUEUE_NOTIFY` handlers for `virtio-vsock` (slot 2) and `virtio-net` (slot 3) | `native/ba_shim.c:2070-2106` | Guest kernel cannot exchange vsock control traffic or packets with host. |
| **P0** | `guest/bloodainer-agent.c` exits via `reboot(RB_POWER_OFF)` after a single local `PING` | `guest/bloodainer-agent.c:109-117` | No persistent guest daemon loop over vsock. |
| **P1** | Balloon `QUEUE_NOTIFY` (slot 0) reads raw `vdevs[0].desc_addr` instead of walking avail ring/descriptor chain | `native/ba_shim.c:2077-2094` | Unsafe/incomplete for real Linux `virtio_balloon` queue traffic. |
| **P1** | `docker_api_bridge.blood` helpers (`encode_docker_log_frame`, `agent_cmd_*`, `build_container_stats_json`) are completely unused | `docker_api_bridge.blood:1-38` | Dead code until vsock host-guest bridge is wired. |
| **P1** | `virtio_fs` has no MMIO slot in DTB or `ba_hvf_boot_kernel_initrd` | `fdt.blood:259-297`, `native/ba_shim.c:2070` | Host bind mounts cannot be exposed to guest. |
| **P2** | Version drift: `package.blood` says `0.9.5`, `docker_api.blood` emits `bloodainer/0.2.0` / `ApiVersion: 1.45`, `README.md` mixes `v0.4.0` and `v0.9.5` | `package.blood:3`, `docker_api.blood:192,306,345`, `README.md:7,95` | Confusing diagnostics and client version negotiation. |
| **P2** | `GET /containers/{id}/logs`, `/stats`, `/top`, `GET /system/df` return static empty payloads | `docker_api.blood:358-364,498-508` | Clients see misleading `0` / empty output instead of `501 Not Implemented`. |
| **P2** | `README.md` claims `29/29` tests in header and `13/13` in roadmap/status section | `README.md:7,129,140` | Documentation inconsistency. |

---

## 4. Pinned Upstream References (Checked 2026-12-30)

- **Docker Engine API:** `v1.57` (migrated to OpenAPI 3.2.0) — https://docs.docker.com/reference/api/engine/version-history/
- **Docker Compose:** `v5.8.1` — https://github.com/docker/compose/releases
- **Docker Buildx:** `v0.39.1` — https://github.com/docker/buildx/releases
- **Moby BuildKit:** `v0.35.2` — https://github.com/moby/buildkit/releases
- **Podman / Libpod API:** `v6.2.1` (API `v6.0.0`) — https://docs.podman.io/
- **OCI Runtime Spec:** `v1.3.0` — https://github.com/opencontainers/runtime-spec
- **OCI Image Spec:** `v1.1.1` — https://github.com/opencontainers/image-spec
- **OCI Distribution Spec:** `v1.1.1` — https://github.com/opencontainers/distribution-spec

---

## 5. Platform-Only, Licensed, and Hosted Dependencies

- **Platform-only (macOS arm64):** `Hypervisor.framework`, APFS `F_PUNCHHOLE`, GCD `DISPATCH_SOURCE_TYPE_MEMORYPRESSURE`, Apple `CommonCrypto`, `kqueue`. Linux KVM backend is a future design boundary (`docs/ARCHITECTURE.md:16-18`).
- **Platform-only (Linux host):** Podman `systemd` / Quadlet / `crun` / native user namespaces.
- **Licensed / Hosted:** Docker Desktop GUI/Extensions/Scout/Build Cloud; OrbStack proprietary stack (`*.orb.local`, Rosetta x86_64 integration).

---

## 6. Repeatable Upstream Inventory Diff & Differential Test Plan

1. **Upstream Inventory Diff:**
   - Fetch pinned OpenAPI specs (`api/openapi.yaml` for Docker Engine API `v1.57`; Swagger/OpenAPI for Podman `v6.0.0`).
   - Normalize `(method, path, required_params)` tuples and diff against `docs/compatibility/INVENTORY.json`.
   - Fail CI check if newly added upstream endpoints are unclassified (must be explicitly marked `missing`, `stub`, or `out_of_scope`).
2. **Differential Test Plan (once guest PID 1 is live):**
   - Run identical Docker CLI test vectors (`version`, `info`, `pull`, `run --rm`, `logs`, `exec`, `volume`, `network`, `compose up/down`) against both `bloodainer` and a reference engine on the same image digest.
   - Compare HTTP status codes, JSON required keys, exit codes, and stdout/stderr multiplexed frames (`[1|2][0,0,0][u32 BE len]`).

---

## 7. Phased Roadmap

1. **Phase 1 — Live Guest Bridge:** Wire `virtio-vsock` (slot 2) & `virtio-net` (slot 3) `QUEUE_NOTIFY` + proper split-virtqueue avail ring walk in `native/ba_shim.c`; turn `guest/bloodainer-agent.c` into a persistent `AF_VSOCK` RPC loop.
2. **Phase 2 — Real OCI Pull & Container Execution:** Wire `oci.blood` + `CommonCrypto` + `curl` into `/images/create`; add tar layer extraction (using `validate_tar_member_path`) onto APFS sparse ext4 disk + guest `overlayfs`/`pivot_root` launcher.
3. **Phase 3 — Lifecycle, Streams & Bind Mounts:** Wire `docker_api_bridge.blood` for `/logs`, `/stats`, `/exec`, `/attach`; add `virtio-fs` MMIO slot in `fdt.blood` and `ba_hvf_boot_kernel_initrd`.
4. **Phase 4 — Compose & Multi-Container Networking:** Implement Compose v5 label/network/volume orchestration and rootless guest DNS/NAT/port-forwarding.
5. **Phase 5 — Build & Optional UI:** Integrate BuildKit/Containerfile builds (and optional multiarch); build an optional lightweight native macOS or web UI strictly over the hardened `0600` UDS + `/_bloodainer/*` telemetry API.
