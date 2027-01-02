# Network Adapter & Live Nonce Status (2027-01-02)

- **Branch:** `feat/network-adapter-check`
- **Base `origin/main` SHA:** `d11d78f8cfc0865b9c1830976efdb26c9a84129c`
- **Host:** arm64 Mac, 8 GiB RAM (`hw.memsize=8589934592`)

## 1. Toolchain & Prerequisites

Inspected without installing any global packages:

| Tool / Formula | Status | Details |
| --- | --- | --- |
| `blood` | Installed | `/Users/bhabani/.blood/bin/blood` |
| `cc` / `clang` | Installed | `/usr/bin/cc`, `/usr/bin/clang` |
| `brew` | Installed | `/opt/homebrew/bin/brew` |
| `docker` CLI | Installed | `/usr/local/bin/docker` (`Docker version 29.10.2, build 57d3ebd`) |
| `glib` | Installed | `/opt/homebrew/opt/glib` -> `../Cellar/glib/2.90.2` |
| `libslirp` | Not installed | Homebrew `libslirp` `4.9.10` available (bottled, BSD-3-Clause); `scripts/build-net-adapter.sh` pins upstream `libslirp` `4.9.1` commit `9c744e1e52aa0d9646ed91d789d588696292c21e` |
| `pkg-config` / `pkgconf` | Not installed | Homebrew `pkgconf` `3.0.12` available |
| `zig` | Not installed | Homebrew `zig` `0.17.1` available |

To build the optional `libslirp` macOS adapter (`ba_slirp_backend.c`), `scripts/build-net-adapter.sh` requires:
1. A clean git checkout of upstream `libslirp` at commit `9c744e1e52aa0d9646ed91d789d588696292c21e` (`4.9.1`).
2. Local GLib prefix (`/opt/homebrew/opt/glib` is already present).
3. `clang` (already present). Neither `zig` nor `pkg-config` is required by `scripts/build-net-adapter.sh`.

## 2. Relay-Only (`ba_net_relay.c`) vs `libslirp` Adapter

- `ba_net_relay.c` is a standalone, rootless per-network L2 Ethernet frame relay over a private `0600` Unix domain socket. It never binds TCP/UDP or `0.0.0.0`.
- For non-`-p` detached containers on a generic `docker network create` network (`docker_api.blood:3065-3109`):
  - `docker_api.blood` spawns `run-stored-net` with `guest_port=0`, `host_port=0`, and sets `BLOODAINER_NET_SOCK`, `BLOODAINER_SELF_IP`, and `BLOODAINER_DNS`.
  - When `BLOODAINER_NET_ADAPTER` is unset (`args[5]` empty) and both ports are `0`, `main.blood:862-865` falls through to `run_verified_oci_capture(...)`.
  - In `native/ba_shim.c:2687-2692`, `relay_enabled` is true whenever `BLOODAINER_NET_SOCK` is set, so `network_enabled` is enabled without `net.backend_fd`.
  - In `native/ba_guest_net.h`, in-shim DNS replies (`ba_guest_net_try_dns_reply`), `10.89.x.x` L2 relay forwarding (`ba_guest_net_try_relay_tx`), and local ARP replies when `backend_fd < 0` all operate without `libslirp`.
- `BLOODAINER_NET_ADAPTER` (`ba_slirp_backend.c`) is therefore only required for `-p` published host loopback ports (`docker_api.blood:2969-2970`) and outbound host NAT / external DNS.
- `tests/production/test_network.py` was updated so `BLOODAINER_NET_ADAPTER` is optional for `test_generic_network_nonce` and the skip diagnostic reflects the exact missing guest artifacts.

## 3. Live `test_generic_network_nonce` Result

Built and ad-hoc signed `bloodainer` into a disposable `0700` scratch dir (`blood build -o "$RUN_DIR/bloodainer"` + `codesign --sign - --entitlements entitlements.plist --force "$RUN_DIR/bloodainer"`), then ran with `/tmp/bloodainer-kernel/{Image,busybox-static.apk,linux-virt-6.18.71-r0.apk}` (no `BLOODAINER_NET_ADAPTER`).

### Direct `tests/production/test_network.py` Run
- Command:
  ```sh
  BLOODAINER_BIN="$RUN_DIR/bloodainer" \
  BLOODAINER_KERNEL_IMAGE=/tmp/bloodainer-kernel/Image \
  BLOODAINER_BUSYBOX_APK=/tmp/bloodainer-kernel/busybox-static.apk \
  BLOODAINER_KERNEL_APK=/tmp/bloodainer-kernel/linux-virt-6.18.71-r0.apk \
  python3 -W error::ResourceWarning -m unittest -v tests/production/test_network.py
  ```
- Result: **FAILED (1 failure, 1 pass)** in `7.391s`.
  - `test_relay_socket_mode_and_isolation`: **ok**
  - `test_generic_network_nonce`: **FAIL** at line `248`:
    ```text
    ba-net-1
    ba-net-2
    ba00000000000000000000000000000000000000000000000000000000003
    AssertionError: 0 == 0  # self.assertNotEqual(rm_busy.returncode, 0)
    ```
  - `docker build`, `docker network create ba-net-a`, `docker network create ba-net-b`, and `docker run -d --name peer-srv --network ba-net-a --network-alias svc ...` all succeeded without `BLOODAINER_NET_ADAPTER`.

### Exact Root Causes Identified by Live Probe
1. **In-use `docker network rm` is not refused (`docker_api.blood:1543-1552`):**
   - `DELETE /networks/<id>` checks `st.networks[i].builtin` and immediately removes the network without checking whether any active containers/endpoints remain attached (and `POST /networks/<id>/disconnect` is a no-op returning `200 OK`).
   - Result: `docker network rm ba-net-a` returns exit code `0` (`ba-net-a\n`) while `peer-srv` is running.
2. **macOS `AF_UNIX` `sun_path` 104-byte limit hit by `tempfile.TemporaryDirectory()` under `/var/folders/...`:**
   - First probe under `/var/folders/.../T/ba-net-probe-XXXXXX.UhGIxX7c4v/live/...` logged:
     - `net-relay: invalid socket path` (`native/ba_net_relay.c:44`)
     - `VSOCK_BRIDGE path_too_long`
   - Re-running with a short `/tmp/ba.XXXX` (`0700`) scratch dir eliminated both socket-path errors completely.
3. **Foreground `docker run --rm` (`peer-cli`) bypasses the relay/DNS/self-IP path (`docker_api.blood:3067`):**
   - `BLOODAINER_NET_SOCK`, `BLOODAINER_SELF_IP`, and `BLOODAINER_DNS` are only wired on the detached (`st.runs[i].attach_fd < 0`) branch of `POST /containers/<id>/start`.
   - Foreground `peer-cli` (`--rm`, attached) fell through to `run_verified_oci_capture_binds` (line `3149`) with no relay socket or DNS env, failing with:
     - `CLI_RC=1 CLI_OUT='' CLI_ERR="nc: bad address 'svc'\n"`
   - Same-network `peer-srv` reported `PORT=''` (no host port published).
4. **Detached `peer-cli-det` probe (short path `/tmp/ba.1yqM`):**
   - Launched cleanly via the detached relay branch (`ba00000000000000000000000000000000000000000000000000000000005`) with zero socket-path errors in daemon logs, but produced empty `docker logs` after `3.5s` wait (no nonce string observed in that window).

> Note: `docker_api.blood` is outside this worker's file ownership and was **not** modified. Follow-up fixes belong in `docker_api.blood` (refuse `DELETE /networks/<id>` when endpoints are attached; wire `BLOODAINER_NET_SOCK`/`BLOODAINER_SELF_IP`/`BLOODAINER_DNS` for attached containers on user-defined networks; shorten per-network relay/vsock socket paths to stay under macOS 104-byte `sun_path`).

## 4. `GH013` Secret-Scan Audit (`wave6-plan-owner-decisions`)

Read-only inspection of `/Users/bhabani/orca/workspaces/bloodainer/wave6-plan-owner-decisions/docs/production-1.0/data/moby-contracts.json`:

| Line | Endpoint / Field | Finding |
| --- | --- | --- |
| `3956` | `POST /swarm/join` → `schema.example.JoinToken` | Upstream Docker Engine API example token string matching prefix `SWMTKN-1-…` (matches GitHub push-protection secret pattern for Docker Swarm join tokens). |
| `4039` | `POST /swarm/unlock` → `schema.example.UnlockKey` | Upstream Docker Engine API example unlock key string matching prefix `SWMKEY-1-…` (adjacent example credential string in the same file). |

### Safe Remediation (without bypassing GitHub push protection)

1. **Recommended:** Redact both upstream Swagger example literals in `docs/production-1.0/data/moby-contracts.json` (lines `3956` and `4039`) to non-matching placeholders such as `<REDACTED-SWARM-JOIN-TOKEN>` and `<REDACTED-SWARM-UNLOCK-KEY>`. Because GitHub push protection scans every commit in the pushed range, rewrite the unpushed `wave6-plan-owner-decisions` commit(s) (e.g., interactive rebase or `git filter-repo`) before pushing.
2. **Alternative:** Keep `wave6-plan-owner-decisions` local and exclude raw upstream Swagger example tokens from pushed branches.

## 5. Verification

Commands run on `feat/network-adapter-check`:

- `blood check --all-errors` → `ok: check`
- `blood test` → `ok listed=0 picked=56 executed=56 passed=56 failed=0 skipped=0 refused=0`
- `python3 -W error::ResourceWarning -m unittest -v tests/production/test_network.py` (without guest artifacts) → `Ran 2 tests ... OK (skipped=1)` (`test_relay_socket_mode_and_isolation` ok)
- `python3 -W error::ResourceWarning -m unittest -v tests/production/test_network.py` (with `/tmp/bloodainer-kernel` guest artifacts, ad-hoc signed `bloodainer`, no `BLOODAINER_NET_ADAPTER`) → `Ran 2 tests in 7.391s ... FAILED (failures=1)` (`test_relay_socket_mode_and_isolation` ok; `test_generic_network_nonce` failed at `rm_busy.returncode == 0`, line `248`)
