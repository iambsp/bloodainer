# Bloodainer Compatibility Review — Final Summary

- **Worktree / Branch:** `parity-review` (base `a3346f9`, commits `5f1a7b0` → `a9ec326` → `a76f21d` → `83a2628` → `bd43722` → `ff97c0d` → `1b84987` → `4002b3d` → `dc385e3` → `0405a0a` → `27fc03d` → `0312ff6` → this commit)
- **Sibling Branches Inspected (Read-Only):** `guest-execution` (`bbc78df`), `image-build` (`18e5b54`), `resources-review` (`027623a`)
- **Offline Verification:** `python3 docs/compatibility/compare_inventory.py` (**13 row sets PASS, 5/5 flag-to-command cross-checks PASS, 0 orphan commands**)

---

## 1. Canonical Row-Set Counts (Separate from 38-Category `INVENTORY.json`)

| Row Set | Rows | Cross-Check Target | Orphans | Source / Revision |
| :--- | :---: | :--- | :---: | :--- |
| `docker_engine_api` | **108** | — | — | `moby/moby` `docker-v29.10.2` `api/swagger.yaml` (`live_verified=2`, `mock_control_plane=27`, `stub=8`, `missing=71`) |
| `podman_api_compat` | **62** | — | — | `libpod-master-releases/swagger-latest.yaml` (SHA-256 `7d75085e...`; `info.version=unknown`) |
| `podman_api_libpod` | **131** | — | — | `libpod-master-releases/swagger-latest.yaml` (SHA-256 `7d75085e...`; `info.version=unknown`) |
| `docker_cli` | **281** | — | — | Full visited command tree (`235` with options + `46` zero-option nodes, e.g. `docker config rm`) |
| `docker_cli_flags` | **1,817** | `docker_cli` | `0` | Cycle-guarded full-depth `docker --help` (`max_depth=4`) |
| `docker_compose` | **37** | — | — | Full visited command tree (`37` with options + `0` zero-option nodes, `max_depth=2`) |
| `docker_compose_flags` | **237** | `docker_compose` | `0` | `docker compose --help` (`v5.8.1`, `max_depth=2`) |
| `docker_buildx` | **33** | — | — | Full visited command tree (`33` with options + `0` zero-option nodes, `max_depth=3`) |
| `docker_buildx_flags` | **233** | `docker_buildx` | `0` | `docker buildx --help` (`v0.39.1`, `max_depth=3`) |
| `podman_remote_cli` | **163** | — | — | Verified `podman-remote` `v6.2.1` (`163` flagged + `41` zero-option/parent nodes = `204` visited; `36` remote-only vs 186-path Linux set) |
| `podman_cli_flags` | **1,820** | `podman_remote_cli` | `0` | `podman-remote` `v6.2.1` recursive `--help` (204 commands traversed; 163 with flags) |
| `podman_cli` | **186** | — | — | `containers/podman` `v6.2.1` `docs/source/markdown/` |
| `podman_linux_cli_flags` | **1,594** | `podman_cli` | `0` | All 186 rendered `docs.podman.io/en/v6.2.1/markdown/*.1.html` (`0` errors; `155` ok, `31` no_opts; `1,190` both, `404` linux_only) |

---

## 2. Caveats & Baseline Build Note

- **Black-box conformance baseline (`tests/compatibility/run_conformance.sh` on signed `a3346f9`):** `PASS=15 FAIL=7 SKIP=0`.
- **Docker build default vs classic:** `docker build` invoked the installed `docker-buildx` plugin (`docker-container` driver) and failed honestly (`rc=1`, `#0 building with "default" instance using docker-container driver`). `podman build` failed honestly (`rc=125`, `Cannot connect to Podman...`).
- **Unresolved API version:** `Podman swagger-latest.yaml` `info.version` remained `unknown` in the parsed header block (pinned by SHA-256 `7d75085e82a2016d5cf88f8e6dd039479c1e35bdecbbd4c8119ea3500eb85d3d`).

---

## 3. Ranked Remaining Work

1. **P0 — Wire Guest Execution Bridge:** Integrate `guest-execution` (`bbc78df`), `virtio-vsock`/`virtio-net` `QUEUE_NOTIFY`, and persistent `guest/bloodainer-agent.c` RPC loop into `docker_api.blood`.
2. **P0 — Wire Image Pull & Container Launch:** Integrate `image-build` (`18e5b54`) into `/images/create` and guest `overlayfs`/`pivot_root` container spawn.
3. **P1 — Wire Streams, Exec, Attach & Bind Mounts:** Implement `/containers/{id}/attach`, `/exec`, real `/logs` & `/stats` framing (`docker_api_bridge.blood`), and `virtio-fs` MMIO slot.
4. **P2 — Compose & Build Endpoints:** Add Compose v5 orchestration and real `/build` / BuildKit backend (plus optional Libpod API `/libpod/*` compatibility).
5. **P3 — Optional UI:** Lightweight native macOS or web UI strictly over the hardened `0600` UDS + `/_bloodainer/*` telemetry API.
