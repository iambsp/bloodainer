# BuildKit Control/Session Framing Bridge (2027-01-02)

Branch: `feat/wave15-buildkit-bytesmsg`
Base: `f539892c706578f9f4136bec9e0098081fdade37` (`engine-integration-v6`)
Companion report: [BUILDKIT-LIVE-SMOKE-2027-01-02.md](BUILDKIT-LIVE-SMOKE-2027-01-02.md)

## Implemented (`native/ba_buildkit_relay.c`)

Pure C, zero-heap-allocation, bounds-checked framing helpers for `moby.buildkit.v1.Control/Session` (`message BytesMessage { bytes data = 1; }`):

1. **Protobuf `BytesMessage` codec**
   - `ba_buildkit_bytesmsg_encode` / `ba_buildkit_bytesmsg_decode`
   - Field 1, wire type 2 (`0x0A`) + unsigned LEB128 varint length + raw bytes.
   - Overflow-safe varint decoding (rejects truncated varints, bit-64 overflow, wrong field tags, truncated payloads, and payloads `> BA_BYTESMSG_MAX_PAYLOAD` = `65536`).
   - Accepts both explicit empty (`0x0A 0x00`) and proto3 omitted empty (`in_len == 0`) on decode; encodes empty payloads as `0x0A 0x00`.

2. **gRPC Length-Prefixed-Message (LPM) codec**
   - `ba_buildkit_grpc_lpm_encode` / `ba_buildkit_grpc_lpm_decode`
   - 5-byte header: `[compressed=0][u32 BE len]`.
   - Rejects `compressed != 0`, lengths `> BA_BYTESMSG_MAX_PAYLOAD` (`65536`), and truncated headers/payloads.

3. **HTTP/2 `DATA` frame codec**
   - `ba_buildkit_h2_data_encode` / `ba_buildkit_h2_data_decode`
   - 9-byte RFC 7540 header: 24-bit payload length, type `0x00` (`DATA`), flags (`0x00` or `END_STREAM` `0x01`), 31-bit stream ID.
   - Rejects stream ID `0`, reserved high bit set on encode, non-`DATA` frame types, unsupported flags (e.g. `PADDED` `0x08`), oversize payloads, and truncated frames.

4. **End-to-end tunnel wrappers**
   - `ba_buildkit_session_frame_encode` / `ba_buildkit_session_frame_decode`
   - Encodes/decodes `HTTP/2 DATA(gRPC LPM(BytesMessage(raw_bytes)))` in place with zero heap allocation and strict 1:1 framing (rejects trailing bytes inside LPM or `BytesMessage`).

## Verified

- `tests/production/test_build.py` covers:
  - Round-trip empty (with/without `END_STREAM`, plus proto3 omitted empty), binary with NUL and `0x80..0xff`, multi-byte varint lengths (`128`, `256`, `16384`), and concatenated multi-chunk frames.
  - Refusal paths: truncated varint, varint overflow, wrong tag, truncated payload, gRPC `compressed != 0`, oversized length prefix, stream ID `0`, reserved bit set, non-`DATA` frame, unsupported flags, trailing junk, and encode capacity overflow.
  - Existing regressions: `POST /session` rejection before `101 Switching Protocols` and secret-header redaction.

## Remaining Work

1. **Full-duplex live `buildkitd` session loop**: wire `ba_buildkit_session_frame_encode` / `decode` into `relay_thread` when `BLOODAINER_BUILDKIT_SESSION_BRIDGE=1`, handling HTTP/2 control frames (`SETTINGS`, `SETTINGS ACK`, `WINDOW_UPDATE`, `PING`, `GOAWAY`) and stream-level flow control between Buildx's raw h2c `POST /session` socket and `buildkitd`'s `Control/Session` gRPC stream.
2. **Initial `POST /session` header compatibility & error mapping**: diagnose why Buildx's initial `POST /session` (`head_len=497`) is rejected (missing UUID or header value `>= 127` bytes vs. 7-bit HPACK literal encoding) and map relay error `-7` to HTTP `400` in `docker_api.blood`.
3. **`moby` exporter translation**: rewrite `exporter=moby` to `oci` in `docker_api.blood` and atomically publish exported image blobs into the Bloodainer store once export completes cleanly (`ba_buildkit_can_publish_export`).
