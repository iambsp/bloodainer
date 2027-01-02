# Docker BuildKit compatibility

The installed Docker CLI delegates both `docker build` and `docker buildx build`
to Buildx when its plugin is discoverable in the client configuration. Buildx
v0.39.1 tries the embedded `docker` driver first. This driver opens an HTTP/1.1
`POST /grpc` connection with `Connection: Upgrade` and `Upgrade: h2c`. Control
RPCs use the raw HTTP/2 connection following HTTP status 101. The session dialer
opens a separate `POST /session` h2c upgrade with session identity and service
metadata. BuildKit uses the session to call services on the client, including
file sync and secret retrieval.
[Buildx Docker driver](https://github.com/docker/buildx/blob/334b63fe2bb0f0e89a8fd067704a0d113f57ec25/driver/docker/driver.go#L58-L69)
[BuildKit session manager](https://github.com/moby/buildkit/blob/master/session/manager.go#L42-L87)

Bloodainer validates the upgrade envelope before socket handoff and provides a
host-side concurrent duplex relay (`native/ba_buildkit_relay.c`) for valid
`/grpc` and `/session` h2c upgrades. When `BLOODAINER_BUILDKIT_GUEST_SOCK` is
explicitly configured to an absolute Unix domain socket path owned by the same
UID as the daemon, Bloodainer responds with `101 Switching Protocols` and
spawns a detached relay thread that forwards the raw HTTP request head followed
by opaque bidirectional bytes using bounded 64 KiB ring buffers per direction,
flow control, half-close propagation (`shutdown(SHUT_WR)`), idle/duration
timeouts, and cancellation on daemon shutdown while keeping ordinary API
requests responsive.

Without `BLOODAINER_BUILDKIT_GUEST_SOCK` set, valid `/grpc` and `/session`
requests fail truthfully with HTTP 501 because no guest BuildKit worker is
configured. Unreachable or invalid backend paths return HTTP 503, and peer UID
mismatches return HTTP 403. The optional
`BLOODAINER_BUILDKIT_IDLE_TIMEOUT_MS` overrides the default 30 s idle timeout
(clamped to 100 ms – 300 s). The stock client then attempts its
`docker-container` driver. In the private checkpoint reproduction, both
commands exited with the bootstrap pull error `OCI layer exceeds declared pull
limits` before a builder container could start. The classic scratch builder
continues to handle Docker API version 1 builds and Podman's native build
route.

## Persistent guest prerequisites

- Keep an ARM64 Linux VM running with a guest agent and authenticated,
  host-only control transport. The smoke-test initramfs powers off after boot.
- Provide a private writable guest backing store for snapshots and cache; load
  the selected snapshotter's kernel support and enable delegated cgroup v2 and
  the namespaces required by a rootless OCI executor.
- Provision a version-pinned Linux ARM64 BuildKit release and its executor
  dependencies from explicitly verified artifacts if using an upstream worker.
  `scripts/fetch-buildkit.sh <disposable-dir>` downloads and verifies
  `buildkit-v0.35.2.linux-arm64.tar.gz`
  (`sha256:57def7822b3159b49843bcce41adde80f5622d0f28352acd5779a082b6ab9eb1`)
  without global installs or increasing image pull limits. Constrain the
  worker's filesystem, network and resources in the guest.
- **Upstream protocol note**: raw `buildkitd` speaks gRPC over HTTP/2 (`h2c`
  prior knowledge) on its Unix socket and does **not** accept HTTP/1.1
  `POST /grpc` or `POST /session` `Upgrade: h2c` headers directly. The host
  relay sends `101 Switching Protocols` to the client and forwards the exact
  raw HTTP/1.1 upgrade request head followed by opaque bytes to the private
  guest backend (`BLOODAINER_BUILDKIT_GUEST_SOCK`). A guest-side adapter must
  strip the HTTP/1.1 head before forwarding `/grpc` to `buildkitd` and must
  parse `X-Docker-Expose-Session-*` headers on `/session` for BuildKit's
  session manager dialer.
- **Sibling branch status**: `guest-transport` (`bc136aa`) provides the bounded
  BAV1 multi-stream vsock transport and persistent guest agent;
  `guest-execution` (`77ee1b9`) provides the signed boot path; `guest-storage`
  (`99419cc`) provides persistent Linux virtio-blk storage. Bridging the host
  relay's `BLOODAINER_BUILDKIT_GUEST_SOCK` to a BAV1 vsock stream into the
  persistent guest running the on-demand `buildkitd` worker and upgrade adapter
  is the remaining integration step for real end-to-end `docker buildx build`.
- Handle control and session connections concurrently. The current engine
  accepts and processes one socket at a time. A valid upgrade needs a bounded,
  cancellation-aware duplex bridge, concurrency with image inspection and
  publication, and cleanup of sessions and executor processes on disconnect.
- Resolve base tags against the engine image store. Validate and stream
  exported OCI data back to that store, then atomically publish tags only
  after successful verification. Verify from a fresh client connection that
  the same exported bytes are available for inspection and execution.

Session establishment, Solve and Status, context transfer, cancellation, guest
RUN, export, and build resource reclamation remain open. The transport
validation does not advertise BuildKit support.

## Verified live integration status (`b194074`)

The full live path is operational and verified on Apple Silicon HVF:

1. `guest-storage` (`99419cc`) `virtio-blk` (slot 1, bounded `512 MiB` ext4 disk)
   + `vsock-pump` (`d407dc7`, slot 2, `AF_VSOCK` port `1025`, monotonic
   `next_host_port`) coexist in `native/ba_shim.c` (`7fc5a83`, `2ba15ba`,
   `f97c3e0`, `b194074`).
2. All 3 sequential HTTP/2 `SETTINGS` probes pass in `0.001s` each.
3. Stock macOS `docker buildx build` connects through the **`docker` driver**
   (zero `docker-container` fallback) to live `buildkitd` v0.35.2 inside the
   Linux `6.18.71-0-virt` guest (`c2g=25145 g2c=25876`) and reaches
   `[internal] load build definition from Dockerfile`.

### Two exact remaining upstream protocol gaps

- **`no active session for <id>: context deadline exceeded` (`POST /session`)**:
  Buildx opens `POST /session` (`Upgrade: h2c`) expecting `moby/moby`'s
  in-process `session.Manager.HandleHTTPRequest` to register the reverse gRPC
  connection keyed by `X-Docker-Expose-Session-Uuid`. Standalone `buildkitd`
  only accepts sessions via the `moby.buildkit.v1.Control/Session` RPC over
  `/grpc` (with `x-docker-expose-session-*` gRPC metadata). Translating
  `POST /session` into a `Control/Session` HTTP/2 stream (or adding a small
  Go-based `Control/Session` shim when a Go toolchain is available) resolves
  this gap.
- **`exporter "moby" could not be found` (`docker build -t`)**:
  Stock `docker build -t` requests the `moby` exporter (only registered inside
  `moby/moby`), whereas standalone `buildkitd` provides `oci`, `docker`, `tar`,
  and `local` exporters.

- **Full-duplex `/session` bridge (`BLOODAINER_BUILDKIT_SESSION_BRIDGE=1`)**:
  `native/ba_buildkit_relay.c` wires the `BytesMessage` protobuf, 5-byte gRPC
  LPM, and HTTP/2 `DATA` frame codecs into `relay_thread`, translating raw
  Buildx HTTP/2 bytes into `DATA(gRPC LPM(BytesMessage))` frames on
  `Control/Session` stream 1, handling `SETTINGS`/`PING` ACKs,
  `WINDOW_UPDATE`s, `HEADERS`/`CONTINUATION`, `GOAWAY`, `RST_STREAM`, split or
  coalesced LPM messages across `DATA` frames, and `END_STREAM` half-close.
  `hpack_write_literal` supports RFC 7541 multi-byte integer lengths up to the
  existing header caps, and `ba_buildkit_exporter_translate_pb` translates
  protobuf `Exporter.type = "moby"` to `"oci"` while keeping all size limits
  intact.

## Regression

Run `tests/compatibility/verify_buildkit.sh /absolute/path/to/signed/bloodainer`
with `BUILD_TEST_BUSYBOX` pointing to a trusted static Linux ARM64 BusyBox
executable. The script uses the stock client, the existing plugin linked into
a fresh Docker config, and a private daemon socket and image store. Both
default build commands must succeed and Buildx must report the `docker`
driver. Follow-up cases cover the stored scratch manifest, config and marker,
a local base, guest RUN, repeat cache, changed input, ignored files, a secret
mount, a failed build, guest RUN cancellation and cleanup of the resulting containers and upload
staging directories. Use `DOCKER_BIN` and `BUILDX_PLUGIN` to select absolute
paths to already available binaries.

Run `bash tests/compatibility/verify_image_api.sh` separately with `PODMAN_BIN` set
for classic Docker and native Podman coverage.
