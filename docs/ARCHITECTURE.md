# bloodainer Architecture

## 1. Hardened Control-Plane UDS Contract (GUI-Ready)
- The daemon (`bloodainer docker-api <sock> [state.tsv]`) listens exclusively on an owner-only Unix domain socket created with mode `0600` and peer-UID verification (`getpeereid`).
- A future native macOS GUI (or any CLI client) attaches directly to this UDS using the Docker Engine API v1.45+ plus `/_bloodainer/*` telemetry endpoints (`/health`, `/memory`, `/reclaim`) without duplicating runtime logic.
- State is persisted atomically in a TSV file and survives daemon restarts.

## 2. Dynamic Resource Allocation Lifecycle
- Zero-allocation 3-tier memory reclaim controller (`reclaim.blood`, `step_reclaim`):
  - **Normal**: Low-overhead monitoring; zero idle CPU/RAM hoarding.
  - **Warn / Critical**: Driven by macOS GCD `DISPATCH_SOURCE_TYPE_MEMORYPRESSURE` + guest PSI (`/proc/pressure/memory`). Issues cgroup v2 `memory.reclaim` first, then `virtio-balloon` bit-5 free-page reporting backed by **`RemapZero`** (`hv_vm_unmap` -> `MAP_PRIVATE|MAP_ANON|MAP_FIXED` -> `hv_vm_map`).
  - **PSI Backoff**: Spikes in `psi_full_bps` / `psi_some_bps` trigger immediate backoff and balloon deflation to prevent thrashing.
  - **60s Idle VM Sleep**: When `running_containers == 0` and `idle_secs >= 60`, the VM sleeps cleanly while the `~4 MB` host daemon stays responsive on the `0600` UDS.
  - **Sleep/Wake Clock Sync**: `clock_sync.blood` computes exact host-vs-guest wall-clock drift (`500 ms` step threshold) after macOS sleep/wake.

## 3. Host Backend Boundary (macOS HVF vs Future Linux KVM)
- Pure-Blood domain logic (`fdt.blood`, `kernel_image.blood`, `reclaim.blood`, `clock_sync.blood`, `oci.blood`, `virtio_fs.blood`, `virtio_mmio.blood`, `vsock.blood`, `docker_api.blood`, `docker_api_bridge.blood`) is platform-independent.
- Platform virtualization, memory mapping, GCD pressure, `kqueue`, and CommonCrypto/curl live behind the minimal C FFI shim (`native/ba_shim.c`) for macOS Apple Silicon (`Hypervisor.framework`), allowing a future Linux KVM backend to implement the same symbol contract cleanly.

## 4. Non-Negotiable Security Boundary
- **No pre-alpha Blood `0.0.x` crypto or TLS**: All SHA-256 verification uses Apple `CommonCrypto`, and all HTTPS downloads use `posix_spawn("/usr/bin/curl", ["--proto", "=https", "--tlsv1.2", ...])` with zero shell invocation.
- **Allowlisted `virtio-fs` bind mounts**: Strictly confined to `/Users/<user>` with path traversal rejection (`..`, `%2e%2e`, `%2f`, `%5c`, NUL) and component-by-component `O_NOFOLLOW`.
- **Fail-closed OCI parsing**: Enforces `https://` Bearer auth realms, `linux/arm64`-only manifest selection, strict `sha256:<64 hex>` digests, and tar/link escape rejection.
