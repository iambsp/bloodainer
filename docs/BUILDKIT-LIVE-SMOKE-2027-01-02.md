# BuildKit Live Smoke Verification (2027-01-02)

Branch: `feat/buildkit-live-smoke`
Base `origin/main` SHA: `d11d78f8cfc0865b9c1830976efdb26c9a84129c`
Host: Apple Silicon macOS (Darwin arm64, 8 GiB M1), `blood 0.0.26 (#26b18274, store vintage #33f2e756)`
Scratch policy: all builds and live runs executed in disposable `0700` `mktemp -d` directories; live VMs executed sequentially; no global installs, no edits to `~/.bloodainer`, Docker/Podman contexts, or credentials.

## Verified Artifact SHA-256 Checksums

| Artifact | Path / Source | SHA-256 |
| --- | --- | --- |
| `buildkit-v0.35.2.linux-arm64.tar.gz` | `scripts/fetch-buildkit.sh` | `57def7822b3159b49843bcce41adde80f5622d0f28352acd5779a082b6ab9eb1` |
| Linux kernel `Image` | `/tmp/bloodainer-kernel/Image` | `688bddc50a8df6972ec29014bfca87393acb38e2a39ceebbc8fdab90873aa3e6` |
| `linux-virt-6.18.71-r0.apk` | `/tmp/bloodainer-kernel/linux-virt-6.18.71-r0.apk` | `e17336fb4cae37b378595d0853c700af8a2336707f219b94308439c8a10e73a0` |
| `busybox-static.apk` | `/tmp/bloodainer-kernel/busybox-static.apk` | `7da9066dac6d32fd2f308b6f43940efa04c2b96efb139a9900fa322cb65b9363` |
| `bloodainer-agent` (aarch64 static) | `scripts/build-agent.sh` (Zig 0.17.1) | `ab07157140983b5a505e518b89c47628953d95bb0150bba273490ec6db0956b7` |
| `buildkit-vsock-fwd` (aarch64 static) | `scripts/build-buildkit-fwd.sh` (Zig 0.17.1) | `d428e477c8681d30e2e2d3cf76cec141a8cdb6000c8f38e894c0a698c8d17c82` |
| `bloodainer` (baseline, signed) | `origin/main` `blood build --release` | `51b554652c47a13bec97262bc6f60bc6071caa709633f04d05146f9b04c25fd7` |
| `bloodainer` (patched relay, signed) | post-fix `blood build --release` | `cf330b03288010d4238b19979e03b753a79146fdeaee5d3ad5091fca283470bb` |

## Reproducible Commands

```sh
export PATH="$HOME/.blood/bin:$PATH"
SCRATCH="$(mktemp -d /tmp/ba-live-smoke.XXXXXX)"
chmod 0700 "$SCRATCH"

blood build --release -o "$SCRATCH/bloodainer"
codesign --sign - --entitlements entitlements.plist --force "$SCRATCH/bloodainer"

bash scripts/fetch-buildkit.sh "$SCRATCH/buildkit"
bash scripts/build-agent.sh "$SCRATCH/bloodainer-agent"
bash scripts/build-buildkit-fwd.sh "$SCRATCH/buildkit-vsock-fwd"
ln -sfn /tmp/bloodainer-kernel "$SCRATCH/kernel"

# 1. Fixture relay tests (no VM)
python3 tests/compatibility/verify_buildkit_relay.py "$SCRATCH/bloodainer"

# 2. Offline live HVF guest buildkitd + buildctl OCI build
bash tests/compatibility/verify_guest_buildkit.sh "$SCRATCH/bloodainer" "$SCRATCH"

# 3. Baseline live host docker buildx build -> vsock-pump -> buildkitd
bash tests/compatibility/verify_buildkit_e2e.sh "$SCRATCH/bloodainer" "$SCRATCH"

# 4. Live host test with BLOODAINER_BUILDKIT_SESSION_BRIDGE=1
BLOODAINER_BUILDKIT_SESSION_BRIDGE=1 \
  bash tests/compatibility/verify_buildkit_e2e.sh "$SCRATCH/bloodainer" "$SCRATCH"
```

## Live Test Results & Timestamps (UTC)

### 1. Host Relay Fixture (`verify_buildkit_relay.py`)
- Result: **PASS** (unconfigured backend -> 501, unreachable backend -> 503, concurrent `/grpc` + `/session` opaque relay with >128 KiB flow control, half-close, API responsiveness).

### 2. Offline Guest `buildkitd v0.35.2` + `buildctl` (`verify_guest_buildkit.sh`)
- Window: `2027-01-02T09:09:42Z` – `2027-01-02T09:09:45Z` (host `/usr/bin/timeout` exited `125` after guest `reboot: Power down`).
- Furthest verified step inside guest (`6.18.71-0-virt`, 512 MiB virtio-blk ext4):
  - `buildkitd` started and exposed `/run/buildkit/buildkitd.sock`.
  - `buildctl build --frontend dockerfile.v0 --output type=oci,dest=/out.tar` exited `0` (`FROM scratch`, `COPY busybox`, `RUN` marker).
  - Exported manifest: `sha256:714dcaca6c576bcb83a17767e864a7a958c9696228b093c716d93973b3a42673`.
  - Exported config: `sha256:7f57b98c4960cc671a95f797cfddc69b345d016a4481c7929bead2c7278c45a3`.
  - `GUEST_BUILDKIT_MARKER=guest-buildkit-ok-bk-1798880982-78528`
  - `GUEST_BUILDKIT_TEST_EXIT=0`
  - `[    1.352613] reboot: Power down`

### 3. Baseline Live Host E2E (`verify_buildkit_e2e.sh`, `SESSION_BRIDGE` unset)
- Window: `2027-01-02T09:10:27Z` – `2027-01-02T09:10:47Z` (script exit `1`).
- Sequential HTTP/2 `SETTINGS` probes over `vsock-pump`:
  - `t=1.57s PROBE_OK`
  - `SETTINGS_SEQ_1=OK dt=0.001s`
  - `SETTINGS_SEQ_2=OK dt=0.002s`
  - `SETTINGS_SEQ_3=OK dt=0.001s`
- Stock `docker buildx build --output type=oci`: exit `1`, connected using the **`docker` driver** (no `docker-container` fallback), reached `#1 [internal] load build definition from Dockerfile`, failed with:
  ```
  ERROR: failed to build: failed to solve: DeadlineExceeded: failed to read dockerfile: no active session for z6eb2cba8e6ucpemwpw7jluo2: context deadline exceeded
  ```
- Stock `docker build -t ba-e2e:default`: exit `1`, failed with:
  ```
  ERROR: failed to build: failed to solve: exporter "moby" could not be found
  ```
- Daemon relay log showed `POST /session` (`head_len=497`, `head_len=1206`) forwarded with `strip=1` and closed immediately (`c2g=45 g2c=15 client_eof=1 guest_eof=1`).

### 4. Live Host E2E with `BLOODAINER_BUILDKIT_SESSION_BRIDGE=1` (Pre-Fix)
- Window: `2027-01-02T09:10:52Z` – `2027-01-02T09:11:01Z` (script exit `1`).
- Reproduced **two real protocol bugs** in `native/ba_buildkit_relay.c`:
  1. **Bogus `101 Switching Protocols` before `-7` header rejection**: On the first `POST /session` (`head_len=497`), `ba_buildkit_relay_start` sent `HTTP/1.1 101 Switching Protocols` to the client socket *before* calling `ba_buildkit_parse_session_headers` / `ba_buildkit_encode_control_session_h2`. When it returned `-7`, `docker_api.blood` appended `HTTP/1.1 500 Internal Server Error` on the same stream. Buildx logged:
     ```
     http2: server: error reading preface from client ...: bogus greeting "HTTP/1.1 500 Internal Se"
     ```
  2. **Missing `Control/Session` `BytesMessage` framing**: On the second `POST /session` (`meta_count=14 h2_len=1166`), `buildkitd` accepted the synthesized `POST /moby.buildkit.v1.Control/Session` stream (`#1 transferring dockerfile:`), advancing past `no active session`. However, the relay then forwarded raw HTTP/2 bytes in both directions (`c2g=1211` = `1166 + 45` raw client bytes; `g2c=121` = `buildkitd` server `SETTINGS` + `SETTINGS ACK` + `GOAWAY`). Buildx's `http2.Server` rejected `buildkitd`'s server `SETTINGS` frame as a client preface:
     ```
     http2: server: error reading preface from client ...: bogus greeting "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x05\x00\x00@\x00\x00\x00\x00\x04\x01\x00\x00\x00\x00"
     ```
     `docker buildx build` exited `130` (`grpc: the client connection is closing`).

## Fix Applied (`native/ba_buildkit_relay.c`)

- Moved `BLOODAINER_BUILDKIT_SESSION_BRIDGE=1` header parsing and HTTP/2 `Control/Session` encoding in `ba_buildkit_relay_start` **before** guest socket connect, `dup(client_fd)`, and writing `HTTP/1.1 101 Switching Protocols`.
- Added regression test `test_relay_session_reject_before_101` in `tests/production/test_build.py` asserting that an invalid `POST /session` returns `-7` with zero bytes written to `client_fd`.
- Verification after fix:
  - `blood check --all-errors`: `ok: check`
  - `blood test`: `ok listed=0 picked=56 executed=56 passed=56 failed=0 skipped=0 refused=0`
  - `python3 -m unittest -v tests/production/test_build.py`: `OK`
  - `python3 tests/compatibility/verify_buildkit_relay.py "$SCRATCH/bloodainer"`: `ALL FIXTURE RELAY TESTS PASSED`
  - Live re-test (`2027-01-02T09:11:49Z` – `2027-01-02T09:12:01Z`, `BLOODAINER_BUILDKIT_SESSION_BRIDGE=1`): `E2E_FIXED_RC=1`; `SETTINGS_SEQ_1..3=OK` (`0.001s` each); bogus `101` greeting is completely eliminated — Buildx now reports the clean HTTP response:
    ```
    ERROR: failed to build: failed to dial gRPC: unable to upgrade to h2c, received 500
    ```

## Exact Remaining Gaps

1. **`POST /session` initial request (`head_len=497`) rejection & `rc == -7` HTTP mapping**:
   - Inspect why Buildx's first `POST /session` (`head_len=497`) fails `ba_buildkit_parse_session_headers` / `ba_buildkit_encode_control_session_h2` (likely missing `X-Docker-Expose-Session-Uuid` or header length >= 127 bytes hitting `hpack_write_literal`'s 7-bit prefix limit) and map `rc == -7` to `400 Bad Request` in `docker_api.blood` (outside this packet's file ownership).
2. **`Control/Session` `BytesMessage` <-> raw HTTP/2 framing**:
   - `buildkitd` carries the reverse HTTP/2 session connection inside gRPC `DATA` frames on `POST /moby.buildkit.v1.Control/Session` (`message BytesMessage { bytes data = 1; }`), whereas Buildx speaks raw HTTP/2 over the hijacked `POST /session` socket. A framing bridge (wrapping/unwrapping gRPC length-prefixed `BytesMessage` protobuf frames and managing HTTP/2 stream flow control) is required to complete `transferring dockerfile` -> `RUN` -> `export`.
3. **`moby` exporter translation (`docker build -t`)**:
   - Standalone `buildkitd` does not implement the `moby` exporter; `docker_api.blood` must rewrite `moby` requests to `oci` and atomically publish exported image blobs into the Bloodainer store.
