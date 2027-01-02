# Libpod REST API Parity Status After `engine-integration-v6` (2027-01-02)

- **Branch:** `feat/wave15-podman-ledger-refresh`
- **Base commit (`engine-integration-v6`):** `f539892c706578f9f4136bec9e0098081fdade37`
- **Ledger updated:** [podman_api_libpod.json](file:///Users/bhabani/orca/workspaces/bloodainer/wave15-podman-ledger-refresh/docs/compatibility/rows/podman_api_libpod.json)
- **Prior audit:** [libpod-parity-audit-2027-01-02.md](file:///Users/bhabani/orca/workspaces/bloodainer/wave15-podman-ledger-refresh/docs/compatibility/libpod-parity-audit-2027-01-02.md) (audited against `d11d78f`)
- **Evidence sources:**
  - `docker_api.blood` at `f539892`
  - [test_libpod.py](file:///Users/bhabani/orca/workspaces/bloodainer/wave15-podman-ledger-refresh/tests/production/test_libpod.py) (`Contract.test_libpod_core_surface`)
  - [test_pods.py](file:///Users/bhabani/orca/workspaces/bloodainer/wave15-podman-ledger-refresh/tests/production/test_pods.py) (`Contract.test_pod_lifecycle_api`)

> **Status taxonomy note:** Status values follow the repository's existing compatibility ledger schema (`docs/compatibility/COMPATIBILITY_PLAN.md` and `docs/compatibility/rows/docker_engine_api.json`): `live_verified`, `mock_control_plane`, `unverified`, and `missing`.

## 1. Before vs. After Counts (131 Tracked Libpod Routes)

| Status | Before (`d11d78f`) | After (`f539892`) | Delta | Meaning |
|---|---:|---:|---:|---|
| `live_verified` | 0 | **26** | +26 | Exercised live in `tests/production/test_libpod.py` (with traversal checks where covered) |
| `mock_control_plane` | 0 | **7** | +7 | Verified live in `tests/production/test_pods.py` as honest `host-metadata` lifecycle (no shared guest namespaces yet) |
| `unverified` | 0 | **14** | +14 | Route handler exists in `docker_api.blood` (runtime-mode-only or not yet exercised in `test_libpod.py`) |
| `missing` | 131 | **84** | -47 | Not implemented in `docker_api.blood` at `f539892` |
| **Total** | **131** | **131** | **0** | |

Note: `POST /libpod/exec/{id}/remove` (`docker_api.blood:3900`) and `HEAD /libpod/_ping` (`docker_api.blood:1422`) are also implemented in `docker_api.blood` (with `HEAD /libpod/_ping` verified in `test_libpod.py:110`), though they are not separate rows in the pinned 131-route `podman_api_libpod.json` snapshot.

## 2. Live-Verified Routes (`live_verified` — 26 routes)

All 26 routes below are exercised directly by `tests/production/test_libpod.py` against `docker_api.blood`:

- **Core / System (5):**
  - `GET /libpod/_ping` (`docker_api.blood:1422`; also verified with `/v6.2.1/` prefix and `HEAD`)
  - `GET /libpod/version` (`docker_api.blood:1472`)
  - `GET /libpod/info` (`docker_api.blood:1480`)
  - `GET /libpod/system/df` (`docker_api.blood:1494`)
  - `GET /libpod/events` (`docker_api.blood:2115`)
- **Images (6):**
  - `GET /libpod/images/json` (`docker_api.blood:1712`)
  - `GET /libpod/images/{name}/exists` (`docker_api.blood:2847`)
  - `GET /libpod/images/{name}/json` (`docker_api.blood:2856`)
  - `GET /libpod/images/{name}/get` (`docker_api.blood:2863`)
  - `POST /libpod/images/load` (`docker_api.blood:2827`)
  - `POST /libpod/images/pull` (`docker_api.blood:2823`)
- **Volumes (6):**
  - `GET /libpod/volumes/json` (`docker_api.blood:1893`)
  - `POST /libpod/volumes/create` (`docker_api.blood:1912`)
  - `GET /libpod/volumes/{name}/exists` (`docker_api.blood:1961`)
  - `GET /libpod/volumes/{name}/json` (`docker_api.blood:1961`; now includes `Labels`, resolving audit finding B2)
  - `DELETE /libpod/volumes/{name}` (`docker_api.blood:1961`)
  - `POST /libpod/volumes/prune` (`docker_api.blood:1932`)
- **Containers (1):**
  - `GET /libpod/containers/{name}/exists` (`docker_api.blood:1594`)
- **Networks (8):**
  - `GET /libpod/networks/json` (`docker_api.blood:1725`)
  - `POST /libpod/networks/create` (`docker_api.blood:1732`)
  - `GET /libpod/networks/{name}/exists` (`docker_api.blood:1810`)
  - `GET /libpod/networks/{name}/json` (`docker_api.blood:1813`)
  - `POST /libpod/networks/{name}/connect` (`docker_api.blood:1816`; returns `404` on unknown container)
  - `POST /libpod/networks/{name}/disconnect` (`docker_api.blood:1816`; returns `404` on unknown container)
  - `DELETE /libpod/networks/{name}` (`docker_api.blood:1831`)
  - `POST /libpod/networks/prune` (`docker_api.blood:1762`)

## 3. Partial / Host-Metadata Routes (`mock_control_plane` — 7 routes)

Verified live in `tests/production/test_pods.py` including persistence across daemon restarts, idempotent `start`/`stop` (`304`), running delete refusal (`409`), and path traversal rejection (`400`), but **not** yet backed by shared guest namespaces (`ExecutionMode: "host-metadata"`, `SharedNamespaces: []`):

- `POST /libpod/pods/create` (`docker_api.blood:2022`)
- `GET /libpod/pods/json` (`docker_api.blood:2056`)
- `GET /libpod/pods/{name}/exists` (`docker_api.blood:2070`)
- `GET /libpod/pods/{name}/json` (`docker_api.blood:2073`)
- `POST /libpod/pods/{name}/start` (`docker_api.blood:2076`)
- `POST /libpod/pods/{name}/stop` (`docker_api.blood:2086`)
- `DELETE /libpod/pods/{name}` (`docker_api.blood:2096`)

## 4. Implemented but Unverified Live Routes (`unverified` — 14 routes)

Handlers exist in `docker_api.blood` (mostly runtime-mode-only under `st.runtime_kernel.len() > 0`), but are not yet exercised end-to-end by `tests/production/test_libpod.py`:

- `POST /libpod/build` (`docker_api.blood:2819`)
- `GET /libpod/containers/json` (`docker_api.blood:3364`; `501` in control-plane mode verified by `test_libpod.py:215`)
- `POST /libpod/containers/create` (`docker_api.blood:3361`)
- `POST /libpod/containers/{name}/attach` (`docker_api.blood:3398`; `501` in control-plane mode at `docker_api.blood:2883`)
- `POST /libpod/containers/{name}/wait` (`docker_api.blood:3418`)
- `POST /libpod/containers/{name}/start` (`docker_api.blood:3439`)
- `POST /libpod/containers/{name}/stop` (`docker_api.blood:3688`)
- `POST /libpod/containers/{name}/kill` (`docker_api.blood:3688`)
- `GET /libpod/containers/{name}/logs` (`docker_api.blood:3700`)
- `GET /libpod/containers/{name}/json` (`docker_api.blood:3707`)
- `DELETE /libpod/containers/{name}` (`docker_api.blood:3727`)
- `POST /libpod/containers/{name}/exec` (`docker_api.blood:3769`)
- `POST /libpod/exec/{id}/start` (`docker_api.blood:3814`; stream-mode helper unit-checked in `tests/production/test_exec.py`)
- `GET /libpod/exec/{id}/json` (`docker_api.blood:3912`)

## 5. Audit Findings Resolved vs. Still Open

- **Resolved since `d11d78f`:**
  - **B1 (early image traversal bypass):** `has_image_path_traversal(path)` now guards `/images/*` and `/libpod/images/*` before early dispatch (`docker_api.blood:2843-2845`), verified in `test_libpod.py:225-228`.
  - **B2 (missing `Labels` on volume inspect):** `GET /libpod/volumes/{name}/json` now returns `Labels`, verified in `test_libpod.py:183-188`.
  - **B4 (stale ledger):** `podman_api_libpod.json` updated from 131/131 `missing` to 26 `live_verified`, 7 `mock_control_plane`, 14 `unverified`, and 84 `missing`.
  - **Previously missing P0/P1 routes added & live-verified:** `/libpod/containers/{name}/exists`, `/libpod/networks/*`, `/libpod/system/df`, `/libpod/events`, and host-metadata `/libpod/pods/*` CRUD/start/stop.
- **Still missing (84 routes):**
  - High-impact groups remaining: `/libpod/play/kube` & `/libpod/generate/kube`, remaining `/libpod/containers/*` lifecycle/stats/top/archive/prune, `/libpod/images/*` tag/untag/delete/prune/history/search, `/libpod/pods/{name}/{kill,pause,unpause,restart,top}` & `prune`/`stats`, `/libpod/secrets/*`, `/libpod/manifests/*`, `/libpod/artifacts/*`, `/libpod/quadlets/*`, and `/libpod/system/{check,prune}`.
  - Real guest namespace sharing for pods remains unimplemented.
