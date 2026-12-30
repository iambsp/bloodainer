# Bloodainer Compatibility Review — Final Update

- **Branch / Worktree:** `parity-review` (base `a3346f9`, prior compatibility head `1b84987`)
- **Updated:** 2026-12-30
- **Scope:** `docs/compatibility/` and `tests/compatibility/` only (no sibling worktrees modified)
- **Offline Comparator:** `python3 docs/compatibility/compare_inventory.py` (11 row sets + 38-category `INVENTORY.json`, exit 0)

---

## 1. Read-Only Sibling Branch Milestone Mapping (Local Git Objects)

| Branch | HEAD Commit | Milestone Evidence (Commit Subject) | Relation to Stock CLI Coverage |
| :--- | :---: | :--- | :--- |
| `bloodainer-macos-hvf-shim` | `a3346f9` | `feat(m5): add Docker API vsock bridge, log framing, docs/ARCHITECTURE.md, and honest README status` | Common base reviewed in `COMPATIBILITY_PLAN.md`. |
| `guest-execution` | `bbc78df` | `Record reproducible Linux free-page reporting and M1 footprint evidence` (`41c511c`, `9666115`) | Standalone guest Linux free-page reporting & ring safety; not yet wired to `docker-api` stock CLI. |
| `image-build` | `18e5b54` | `Pull and verify anonymous Docker Hub OCI images in Blood` (`f28027b`: deterministic scratch OCI layouts) | Standalone Blood OCI pull/build helpers; not yet wired to `/images/create` or `/build` stock CLI. |
| `resources-review` | `027623a` | `Record reproducible Linux free-page reporting and M1 footprint evidence` (`ffa0cc5`, `32eaecc`) | Standalone resource/reclaim & M1 footprint evidence; not yet exposed over stock CLI lifecycle. |

> **Key distinction:** All three sibling branches add real standalone/boot-level capabilities, while `docker_api.blood` on `a3346f9` remains a mock control plane for stock `docker` / `podman` CLI calls (`PASS=15 FAIL=7 SKIP=0` in `tests/compatibility/run_conformance.sh`).

---

## 2. Nesting-Beyond-Depth-2 & Alias Audit

| Product | Total Commands Seen | Max Depth Seen | Depth-2 Parents With Children | Notes / Aliases |
| :--- | :---: | :---: | :---: | :--- |
| **Docker CLI** (`docker`) | **283** | **4** | **12** | Depth > 2 is concentrated under `docker builder` (alias of `docker buildx`): `dap build`, `history export|import|inspect|logs|ls|open|rm|trace`, `imagetools create|inspect`, `policy eval|test`, `replay build`. |
| **Docker Compose** (`docker compose`) | **37** | **2** | **0** | Fully traversed at `max_depth=2`. |
| **Docker Buildx** (`docker buildx`) | **32** (`depth<=2`) | **4** | See above | Shares subcommand tree with `docker builder`. |
| **Podman CLI** (`v6.2.1` remote) | **204** | To leaves (cycle-guarded) | — | **1,820** `command::--flag` rows captured in `podman_cli_flags_snapshot.json`. |

---

## 3. Unresolved API Versions & Remaining Limitations

- **Podman fallback schema:** `https://storage.googleapis.com/libpod-master-releases/swagger-latest.yaml` pinned by SHA-256 `7d75085e82a2016d5cf88f8e6dd039479c1e35bdecbbd4c8119ea3500eb85d3d`; `info.version` in the parsed block remained **`unknown`** (explicitly left unresolved rather than fabricated).
- **Linux-only Podman manual includes:** Option rows currently come from verified Darwin `podman-remote` v6.2.1 recursive `--help` (204 commands, 1,820 flag rows). Expansion of Linux-only `.1.md.in` manpage `@@option` shared includes remains pending / `unparsed`.
- **Docker/Buildx depth 3–4 flag rows:** Depth 0–2 are tracked and checked by `compare_inventory.py` (`docker_cli_flags=1594`, `docker_compose_flags=237`, `docker_buildx_flags=229`); depth 3–4 `builder`/`buildx` subcommands (`dap`, `history`, `imagetools`, `policy`, `replay`) are recorded here as a known omission for the next sweep.
- **Stock CLI E2E baseline:** Real `FROM scratch` builds failed honestly on `a3346f9`:
  - `docker-build-scratch`: `rc=1` (`#0 building with "default" instance using docker-container driver`)
  - `podman-build-scratch`: `rc=125` (`Cannot connect to Podman...`)

---

## 4. Sourced OrbStack & Kiri Crosswalk

- **OrbStack** (https://docs.orbstack.dev/): Proprietary macOS VMM stack with dynamic memory, Rosetta x86_64, `*.orb.local` local DNS, SSH agent forwarding, and Compose/Buildx integration.
- **Kiri** (Apache-2.0, Rust): `VZ` default / `HVF` opt-in with `UnmapFree` (`MADV_FREE` loop) and ~15 MB published idle footprint (per `README.md:93-105`).
- **Bloodainer (`a3346f9`)**: MIT, Blood `0.0.26` + HVF only, `virtio-balloon` bit 5 + `RemapZero` (`1.37–2.05 ms` / 256 MiB micro-benchmark), zero-alloc 3-tier reclaim controller, `0600` UDS + `getpeereid` gate.
