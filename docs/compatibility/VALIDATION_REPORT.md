# Bloodainer Compatibility Inventory Validation Report

- **Repository:** `iambsp/bloodainer` (`parity-review`, base `a3346f9`, prior report `5f1a7b0`)
- **Validation Date:** 2026-12-30
- **Preserved Initial Report:** [COMPATIBILITY_PLAN.md](file:///Users/bhabani/orca/workspaces/bloodainer/parity-review/docs/compatibility/COMPATIBILITY_PLAN.md)
- **Offline Snapshot:** [cli_snapshot.json](file:///Users/bhabani/orca/workspaces/bloodainer/parity-review/docs/compatibility/upstream/cli_snapshot.json)
- **Comparison Script:** [compare_inventory.py](file:///Users/bhabani/orca/workspaces/bloodainer/parity-review/docs/compatibility/compare_inventory.py)

---

## 1. Exact Counts by Product (Pinned Offline Snapshot)

| Product | Pinned Version | Leaf/Top Commands (`max_depth=1`) | Total Parsed Options | Unclassified Omissions | Source / URL |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Docker CLI** | `29.10.2` (`57d3ebd`) | **60** | **407** | 0 (grouped in `INVENTORY.json`) | local `/usr/local/bin/docker --help`; https://docs.docker.com/reference/cli/docker/ |
| **Docker Compose** | `v5.8.1` | **35** | **232** | 0 (classified `missing`) | local `docker compose --help`; https://github.com/docker/compose/releases |
| **Docker Buildx** | `v0.39.1` (`334b63fe...`) | **17** | **124** | 0 (classified `missing`) | local `docker buildx --help`; https://github.com/docker/buildx/releases |
| **Podman / Libpod** | `v6.2.1` (API `v6.0.0`) | N/A (not installed locally) | N/A | Classified `missing` / `platform_only` | https://docs.podman.io/ |
| **Docker Engine API** | `v1.57` (OpenAPI 3.2.0) | 18+ bloodainer routes (`docker_api.blood`) | — | Classified in `INVENTORY.json` | https://docs.docker.com/reference/api/engine/version-history/ |
| **OrbStack CLI** | local `/opt/homebrew/bin/orb` | `1` (non-Cobra help format) | `0` | Classified `hosted_or_licensed` | https://docs.orbstack.dev/ |

> Note: `bloodainer` currently implements **38** grouped compatibility items in `INVENTORY.json` with **0 invalid/unclassified statuses**: `live_verified=4`, `unit_verified=2`, `mock_control_plane=6`, `helper_only=5`, `stub=4`, `missing=13`, `platform_only=2`, `hosted_or_licensed=2`.

---

## 2. OrbStack & Kiri Feature Crosswalk

| Feature | OrbStack (Proprietary) | Kiri (Apache-2.0, Rust) | Bloodainer (`a3346f9`) |
| :--- | :--- | :--- | :--- |
| **macOS Hypervisor** | Custom VMM stack | `VZ` default / `HVF` opt-in | `Hypervisor.framework` (`HVF`) only |
| **Dynamic Memory Reclaim** | Custom dynamic | `UnmapFree` (`MADV_FREE` loop) | `virtio-balloon` bit 5 + `RemapZero` (`live_verified` micro-test) |
| **Proactive cgroup v2 reclaim** | Custom | No | 3-tier zero-alloc controller (`unit_verified`) |
| **Linux VM boot & PID 1** | Yes | Yes | Kernel boot verified; guest agent exits after 1 local `PING` |
| **Docker Engine API** | Yes | Yes | `mock_control_plane` (in-memory + TSV) |
| **Docker Compose v5** | Yes | Partial/Yes | `missing` (only read-only `compose ls` works via empty labels) |
| **Buildx / BuildKit** | Yes | Via BuildKit | `missing` |
| **Host Bind Mounts (`virtio-fs`)** | Yes | Yes | `helper_only` (no MMIO slot wired) |
| **Local DNS (`*.orb.local`) / SSH agent** | Yes | No | `missing` (`hosted_or_licensed` UX equivalent) |

---

## 3. What Each Status Proves & Remaining E2E Tests

- **`live_verified`** — Example: `eng-ping` (`GET /_ping`), `vmm-hvf-core`. Proves real HVF/OS/CLI execution via `tests/verify_e2e.sh`.
- **`unit_verified`** — Example: `vmm-reclaim-clock` (`reclaim.blood`, `clock_sync.blood`). Proves pure logic correctness without live guest PSI.
- **`mock_control_plane`** — Example: `ctr-lifecycle`. Proves HTTP routing, validation, and atomic TSV persistence; does **not** run containers.
- **`helper_only`** — Example: `img-oci-helpers`, `vol-virtiofs`. Proves standalone parsers/validators exist; **not** wired into `docker_api.blood` or guest boot.
- **`stub`** — Example: `ctr-logs`, `ctr-stats`, `ctr-top`. Returns static empty/zero payloads.
- **`missing`** — Example: `cmp-compose`, `bld-buildx-buildkit`, `pod-libpod`, `ctr-exec-attach`. No implementation exists.
- **`platform_only`** — Example: `pod-systemd-quadlet` (Linux), `plat-macos-hvf` (macOS arm64).
- **`hosted_or_licensed`** — Example: Docker Desktop GUI/Scout/Build Cloud, OrbStack proprietary features.

**Remaining E2E tests needed for parity:**
1. Persistent guest `AF_VSOCK` RPC roundtrip (`PING`, `PSI_GET`, `MEM_RECLAIM`, `STATS`, `LOGS`, `EXEC_START`).
2. Real `docker pull` -> OCI layer extraction -> APFS sparse ext4 -> `overlayfs`/`pivot_root` container boot.
3. Real `docker run --rm`, `docker logs`, `docker exec`, bind-mount `-v /Users/...:/...`, and `docker compose up/down`.

---

## 4. Reproducible Offline Comparison & Refresh Commands

```sh
# Offline comparison (no network or daemon required):
python3 docs/compatibility/compare_inventory.py

# Refresh local pinned CLI help snapshots:
python3 docs/compatibility/compare_inventory.py --refresh
```
