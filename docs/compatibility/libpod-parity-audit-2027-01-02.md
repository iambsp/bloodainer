# Libpod REST API Parity Audit (2027-01-02)

- **Branch:** `feat/libpod-compat-audit`
- **Audited commit (`origin/main`):** `d11d78f8cfc0865b9c1830976efdb26c9a84129c`
- **Daemon binary:** ad-hoc signed `bloodainer` built from `origin/main` with `blood 0.0.26` into a disposable `0700` temp directory
- **External Podman binary check:** `/opt/homebrew/bin/podman`, `/usr/local/bin/podman`, `~/.local/bin/podman` absent; private arm64 Mach-O client found (read-only) at `/tmp/ba-ge.SRLeoH/client-tools/podman-6.2.1/usr/bin/podman`
- **Live contract test:** `tests/production/test_libpod.py` (`Contract.test_libpod_core_surface`)

## Summary

`bloodainer` already speaks enough of the Podman v6.2.1 Libpod wire protocol for `podman --remote version`, `info`, `images`, and `volume ls` to succeed (exit code `0`) against a disposable control-plane daemon. However, the real audit surfaced **one security/validation gap** (percent-encoded path traversal bypassing `has_path_traversal` on image routes dispatched before `handle_docker_http`), **missing `Labels` on volume inspect**, **control-plane vs runtime-mode asymmetry on `/libpod/containers/*`**, and **missing high-impact routes** (`/libpod/networks/*`, `/libpod/containers/{id}/exists`, `/libpod/events`, `/libpod/system/df`, `/libpod/pods/*`, `/libpod/play/kube`).

## 1. Real Podman 6.2.1 CLI Smoke Results (Control-Plane Mode)

Executed with `CONTAINER_HOST=unix://<disposable-0700-dir>/api.sock` and isolated `HOME`, `XDG_CONFIG_HOME`, and `TMPDIR`:

| Command | Exit | Result |
|---|---:|---|
| `podman --remote version --format json` | `0` | Success (server reports `APIVersion: 6.2.1`, `linux/arm64`) |
| `podman --remote info --format json` | `0` | Success (`rootless: true`, `graphDriverName: oci-layout`) |
| `podman --remote images --format json` | `0` | Success (`[]`) |
| `podman --remote volume ls --format json` | `0` | Success (`[]`) |
| `podman --remote network ls --format json` | `125` | `Error: page not found: /libpod/networks/json` |
| `podman --remote pod ls --format json` | `125` | `Error: page not found: /libpod/pods/json` |
| `podman --remote system df` | `125` | `Error: page not found: /libpod/system/df` |
| `podman --remote ps -a --format json` | `125` | `Error: guest kernel and base initramfs are required for live /libpod/containers/json` |

## 2. Verified Working Libpod Routes

All responses include `API-Version: 1.45`, `Libpod-API-Version: 6.2.1`, `OSType: linux`, `X-Bloodainer-Rootless: true`.

| Method & Route | Observed Status | Content-Type | Verified Shape / Behavior |
|---|---:|---|---|
| `GET /libpod/_ping` | `200` | `text/plain` | `"OK"` |
| `HEAD /libpod/_ping` | `200` | `text/plain` | Empty body |
| `GET /v6.2.1/libpod/_ping` | `200` | `text/plain` | `"OK"` (version prefix stripped by `strip_api_version`) |
| `GET /libpod/version` | `200` | `application/json` | `{"Version","APIVersion":"6.2.1","Os":"linux","Arch":"arm64","OsArch":"linux/arm64"}` |
| `GET /v6.2.1/libpod/version` | `200` | `application/json` | Same as unversioned |
| `GET /libpod/info` | `200` | `application/json` | `{"host":{...,"security":{"rootless":true}},"store":{...},"version":{"APIVersion":"6.2.1",...}}` |
| `GET /v6.2.1/libpod/info` | `200` | `application/json` | Same as unversioned |
| `GET /libpod/images/json` | `200` | `application/json` | JSON array (`[]` when empty) |
| `GET /libpod/images/{name}/json` | `404` on missing | `application/json` | `{"message":"no such local image: ..."}` |
| `GET /libpod/images/{name}/exists` | `404` on missing | `application/json` | `{"message":"No such local image"}` (`204` when present) |
| `GET /libpod/images/{name}/get` | `404` on missing | `application/json` | `{"message":"no such local image: ..."}` |
| `POST /libpod/images/load` | `400` on empty | `application/json` | `{"message":"empty image archive"}` |
| `POST /libpod/images/pull?reference=...&policy=never` | `404` on missing | `application/json` | `{"message":"No such local image"}` |
| `GET /libpod/volumes/json` | `200` | `application/json` | JSON array with `Name`, `Driver`, `Mountpoint`, `Scope`, `Labels` |
| `POST /libpod/volumes/create` | `201` | `application/json` | Accepts `Name` and `name`; returns `Name`, `Driver`, `Mountpoint`, `Scope`, `Labels` |
| `GET /libpod/volumes/{name}/exists` | `204` / `404` | `text/plain` / `application/json` | Empty body on `204`; `{"message":"no such volume: ..."}` on `404` |
| `GET /libpod/volumes/{name}/json` | `200` / `404` | `application/json` | Returns `Name`, `Driver`, `Mountpoint`, `Scope` (**missing `Labels`**, see §3) |
| `DELETE /libpod/volumes/{name}` | `204` / `404` | `text/plain` / `application/json` | Removes volume (`409` if in use) |
| `POST /libpod/volumes/prune` | `200` | `application/json` | `[{"Id":"<name>","Size":0}]` |
| `GET /libpod/volumes/%2e%2e/json` | `400` | `application/json` | `{"message":"invalid path traversal sequence"}` |
| `GET /v6.2.1/libpod/volumes/..%2fetc/json` | `400` | `application/json` | `{"message":"invalid path traversal sequence"}` |
| `GET /libpod/containers/%00/json` | `400` | `application/json` | `{"message":"invalid path traversal sequence"}` |

### Runtime-mode-only Libpod routes (code-audited in `docker_api.blood`)

Only reachable when `bloodainer docker-api` is started with `<Image> <base-initramfs>` (`st.runtime_kernel.len() > 0`):
- `GET /libpod/containers/json` (`try_one_shot_http`, line 2893)
- `POST /libpod/containers/create` (line 2890)
- `POST /libpod/containers/{id}/start`, `/stop`, `/kill`, `/wait`, `/attach` (lines 2944–3216)
- `GET /libpod/containers/{id}/logs`, `/json` (lines 3201–3225)
- `DELETE /libpod/containers/{id}` (line 3226; returns `200 [{"Id":"<id>"}]` on success)
- `POST /libpod/containers/{id}/exec` (line 3268; note: reads `"Cmd"`, not lowercase Podman `"Command"`/`"Cmd"` variants)
- `POST /libpod/exec/{id}/start` (line 3313; raw non-muxed stream when `is_libpod`)
- `POST /libpod/exec/{id}/remove` (line 3398)
- `GET /libpod/exec/{id}/json` (line 3411)

## 3. Broken / Mismatched Routes (with Minimal Patch Recommendations)

### B1 (P0 Security/Validation): Early image route dispatch bypasses `has_path_traversal(path)`
- **Where:** `docker_api.blood:2377-2405` (`serve_api_request`)
- **Repro:** `GET /libpod/images/%2e%2e/json`
- **Expected:** `400 Bad Request` — `{"message":"invalid path traversal sequence"}`
- **Observed:** `404 Not Found` — `{"message":"no such local image: .."}`
- **Root cause:** `/libpod/images/{name}/exists`, `/libpod/images/{name}/json`, `/libpod/images/{name}/get` (and Docker `/images/{name}/json`, `/get`) are handled in `serve_api_request()` *before* `handle_docker_http()` runs `if (has_path_traversal(path))` at line 1166.
- **Minimal patch:**
```diff
--- a/docker_api.blood
+++ b/docker_api.blood
@@ -2374,6 +2374,9 @@
     }
     let body = buf.to_str() catch { _ => return json_err("400 Bad Request", "invalid HTTP body encoding") }
+    if (has_path_traversal(path)) {
+        return json_err("400 Bad Request", "invalid path traversal sequence")
+    }
     if (method == "GET" && path.starts_with("/libpod/images/") && path.ends_with("/exists")) {
```

### B2 (P1 Schema Parity): `GET /libpod/volumes/{name}/json` omits `Labels`
- **Where:** `docker_api.blood:1639`
- **Repro:** `POST /libpod/volumes/create {"Name":"auditvol","Labels":{"env":"test"}}` then `GET /libpod/volumes/auditvol/json`
- **Expected:** JSON includes `"Labels":{"env":"test"}` (matching `POST /libpod/volumes/create` and `GET /libpod/volumes/json`).
- **Observed:** `{"Name":"auditvol","Driver":"local","Mountpoint":"/var/lib/bloodainer/volumes/auditvol/_data","Scope":"local"}` (no `Labels` field).
- **Minimal patch:**
```diff
--- a/docker_api.blood
+++ b/docker_api.blood
@@ -1637,7 +1637,7 @@
             let ename = json_escape(st.volumes[i].name)
             let edrv = json_escape(st.volumes[i].driver)
-            return http_resp("200 OK", "application/json", "{\"Name\":\"$ename\",\"Driver\":\"$edrv\",\"Mountpoint\":\"/var/lib/bloodainer/volumes/$ename/_data\",\"Scope\":\"local\"}")
+            return http_resp("200 OK", "application/json", "{\"Name\":\"$ename\",\"Driver\":\"$edrv\",\"Mountpoint\":\"/var/lib/bloodainer/volumes/$ename/_data\",\"Scope\":\"local\",\"Labels\":${labels_or_empty(st.volumes[i].labels)}}")
         }
```

### B3 (P1 Control-Plane Consistency): `/libpod/containers/json` returns `501`, while all other `/libpod/containers/*` return `404` when running without kernel/initramfs
- **Where:** `docker_api.blood:2409-2416`
- **Repro:** Start daemon without `<Image> <base-initramfs>`; call `GET /libpod/containers/json` (`501`) and `POST /libpod/containers/create` (`404`).
- **Expected:** Either consistent `501` runtime-required error across `/libpod/containers/*`, or control-plane container CRUD mirroring Docker `/containers/*`.

### B4 (P2 Stale Inventory): `docs/compatibility/rows/podman_api_libpod.json` marks 131/131 routes `missing`
- **Observed:** All 131 rows in `podman_api_libpod.json` report `"status": "missing"` despite working `_ping`, `version`, `info`, `images/*`, `volumes/*`, `build`, and runtime-mode `containers/*` + `exec/*`.

## 4. Missing Routes Ranked by Real Podman User Impact

| Priority | Route(s) | Impact |
|---|---|---|
| **P0** | `GET /libpod/networks/json`, `POST /libpod/networks/create`, `GET /libpod/networks/{name}/json`, `GET /libpod/networks/{name}/exists`, `DELETE /libpod/networks/{name}`, `POST /libpod/networks/prune`, `POST /libpod/networks/{name}/connect`, `POST /libpod/networks/{name}/disconnect` | `podman network ls/create/inspect/rm` fails immediately with `404`. Docker `/networks/*` already exists in `handle_docker_http`. |
| **P0** | `GET /libpod/containers/{id}/exists` | Heavily used by scripts, CI, and Podman CLI before create/start/rm; missing in both control-plane (`404`) and runtime (`501`) modes. |
| **P0** | `GET /libpod/pods/*`, `POST /libpod/pods/*`, `DELETE /libpod/pods/{name}` | Core Podman differentiator (`podman pod ls/create/start/stop/rm`). Being addressed separately in `podman-pods-api`. |
| **P1** | `GET /libpod/system/df` | `podman system df` fails with `404`. Docker `/system/df` already exists (`docker_api.blood:1246`). |
| **P1** | `GET /libpod/events` | `podman events` fails with `404`. Docker `/events` already exists (`docker_api.blood:1678`). |
| **P1** | `POST /libpod/play/kube`, `DELETE /libpod/play/kube` | Key Podman Kubernetes-YAML workflow (`podman play kube`). |
| **P2** | `GET /libpod/containers/stats`, `GET /libpod/containers/{id}/stats`, `GET /libpod/containers/{id}/top` | Monitoring/inspection parity with Docker routes. |
| **P2** | `POST /libpod/images/{name}/tag`, `DELETE /libpod/images/{name}`, `POST /libpod/images/prune` | Image lifecycle parity. |

## 5. Concrete Next-Wave Patch Plan

1. **Wave 1 (tiny, zero-collision with `podman-pods-api` after it lands):**
   - Add `if (has_path_traversal(path))` before early image routes in `serve_api_request()` (**B1**).
   - Include `Labels` in `GET /libpod/volumes/{name}/json` (**B2**).
   - Add `GET /libpod/containers/{id}/exists` in both `handle_docker_http()` and `try_one_shot_http()`.
2. **Wave 2 (reuse existing Docker handlers):**
   - Alias `/libpod/system/df` -> existing `/system/df` handler (or Libpod schema wrapper).
   - Alias `/libpod/events` -> existing `/events` NDJSON handler.
   - Add `/libpod/networks/*` routes backed by `st.networks` and existing `find_network_idx` / `register_network_endpoint`.
3. **Wave 3 (Podman-native features):**
   - Land `podman-pods-api` (`/libpod/pods/*`).
   - Add minimal `POST /libpod/play/kube` MVP mapping single-Pod YAML onto pod + container creation.
   - Regenerate `docs/compatibility/rows/podman_api_libpod.json` from verified live tests.
