# bloodainer (v0.2.0)

Rootless, lightweight macOS Apple Silicon container runtime foundation written in **Blood 0.0.26** with a minimal C shim linked directly to **`Hypervisor.framework`**, Mach VM stats, GCD `DISPATCH_SOURCE_TYPE_MEMORYPRESSURE`, and a `kqueue` reactor.

## Architecture

- **`main.blood`** — CLI (`doctor`, `vm-smoke`, `reclaim-bench`, `simulate`, `docker-api <sock> [state.tsv]`, `serve <sock>`).
- **`reclaim.blood`** — Zero-allocation (`@budget(max_heap_allocs: 0)`) 3-tier cooperative dynamic memory reclaim controller (`Normal` / `Warn` debounce / `Critical` floor / PSI abort + deflate + backoff / 60s idle VM sleep).
- **`json_util.blood`** — RFC-8259 JSON escaping, safe name validation (path-traversal & flag-injection blocking), escaped JSON string extraction, HTTP `Content-Length` parser.
- **`docker_api.blood`** — Hardened Docker Engine API v1.45+ Unix socket server:
  - Atomic `0600` socket creation (`std.sys.Unix.listen_with_mode`)
  - Kernel-verified peer UID gate (`std.sys.Unix.peer`)
  - Multi-chunk HTTP/1.1 `Content-Length` framing with 256 KiB cap (`413`)
  - Atomic TSV persistence (`std.sys.Fs.write_atomic` + `read_regular_bounded_nofollow`)
  - Conflict/validation codes (`400`, `403`, `404`, `409`, `413`, `507`)
  - Rootless metadata (`SecurityOptions: ["name=rootless", "name=seccomp,profile=default"]`)
  - Telemetry endpoints: `/_bloodainer/health`, `/_bloodainer/memory`, `/_bloodainer/reclaim`
- **`native/ba_shim.c`** — Minimal Apple Silicon C shim (`Hypervisor.framework` guest execution + live `RemapZero`, Mach `HOST_VM_INFO64`, lock-free GCD `MEMORYPRESSURE` `_Atomic`, P-core QoS, `kqueue` UDS reactor).

## Verified Commands

```sh
blood check --all-errors
blood test
blood build -o bloodainer
codesign --sign - --entitlements entitlements.plist --force bloodainer
bash tests/verify_e2e.sh
```

## Production-Readiness Boundary (Honest Status)

**Verified & working today:**
- Real ARM64 guest execution + live `hv_vm_unmap` → `RemapZero` → `hv_vm_map` inside `Hypervisor.framework`
- `RemapZero` benchmark: **7.2× faster** than Kiri's per-16 KiB `MADV_FREE` loop on M1 (5.57 ms vs 39.9 ms for 512 MiB)
- `kqueue` UDS reactor: **397,333 req/s**, **152/337/461 µs** (p50/p99/p99.9), **3,142.4 MiB/s** stream
- Real `/usr/local/bin/docker` CLI v29.10.2 compatibility (`version`, `info`, `ps`, `network ls`, `volume ls`), `0600` socket, peer-UID gate, atomic restart persistence, zero-alloc reclaim controller

**Not yet implemented (required for full `docker compose up` with real Linux workloads):**
- Full Linux arm64 kernel boot (GICv3, PL011, `virtio-blk`, `virtio-net`, `virtio-fs`, `virtio-vsock`, `virtio-balloon`)
- Guest PID 1 (`clone3`, `overlayfs`, `pivot_root`, `seccomp`, cgroup v2 `memory.reclaim`)
- Audited TLS / OCI registry image puller (do **not** use Blood's built-in pre-alpha TLS/crypto in production)
- Hijacked `exec`/`attach` streams, port forwarding, and DNS forwarding
