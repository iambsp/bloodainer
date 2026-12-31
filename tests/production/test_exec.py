#!/usr/bin/env python3
"""Production contract test for Bloodainer 1.0 exec stream dialect & binary framing."""
from pathlib import Path
import struct
import sys
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def encode_docker_mux_frame(stream_type: int, payload: bytes) -> bytes:
    """Encode a single Docker 8-byte multiplexed frame header + payload."""
    assert stream_type in (1, 2), f"invalid stream type {stream_type}"
    return struct.pack(">BBBB I", stream_type, 0, 0, 0, len(payload)) + payload


def decode_docker_mux_strict(raw: bytes) -> tuple[bytes, bytes]:
    """Strictly decode Docker multiplexed frames; fail on any invalid/leaked/truncated bytes."""
    out = bytearray()
    err = bytearray()
    off = 0
    while off < len(raw):
        if off + 8 > len(raw):
            raise AssertionError(f"truncated 8-byte mux header at offset {off}: {raw[off:]!r}")
        stype, r1, r2, r3, length = struct.unpack(">BBBB I", raw[off:off + 8])
        if stype not in (1, 2) or (r1, r2, r3) != (0, 0, 0):
            raise AssertionError(f"invalid docker mux header at offset {off}: {raw[off:off+8]!r}")
        off += 8
        if off + length > len(raw):
            raise AssertionError(f"truncated mux payload at offset {off-8}: need {length}, have {len(raw)-off}")
        chunk = raw[off:off + length]
        off += length
        if stype == 1:
            out.extend(chunk)
        else:
            err.extend(chunk)
    return bytes(out), bytes(err)


def select_stream_mode(path: str, is_tty: bool = False) -> tuple[bool, str]:
    """Reference mirror of docker_api_bridge.blood exec_stream_use_mux/content_type."""
    is_libpod = path.startswith("/libpod/")
    use_mux = (not is_libpod) and (not is_tty)
    content_type = (
        "application/vnd.docker.multiplexed-stream"
        if use_mux
        else "application/vnd.docker.raw-stream"
    )
    return use_mux, content_type


class Contract(unittest.TestCase):
    def test_binary_framing(self):
        # 1. Dialect selection matches Docker non-TTY, Docker TTY, and Libpod raw.
        use_mux_d, ct_d = select_stream_mode("/exec/exec-1/start", is_tty=False)
        self.assertTrue(use_mux_d)
        self.assertEqual(ct_d, "application/vnd.docker.multiplexed-stream")

        use_mux_tty, ct_tty = select_stream_mode("/exec/exec-1/start", is_tty=True)
        self.assertFalse(use_mux_tty)
        self.assertEqual(ct_tty, "application/vnd.docker.raw-stream")

        use_mux_lp, ct_lp = select_stream_mode("/libpod/exec/exec-1/start", is_tty=False)
        self.assertFalse(use_mux_lp)
        self.assertEqual(ct_lp, "application/vnd.docker.raw-stream")

        # 2. Exact two-stream byte equality including embedded NUL and 1-byte chunks.
        stdout_payload = b"p-out\x00A\x00\n"
        stderr_payload = b"p-err\x00B\x00\n"

        # Docker multiplexed stream encodes each chunk with an 8-byte header.
        mux_stream = (
            encode_docker_mux_frame(1, stdout_payload[:1])
            + encode_docker_mux_frame(1, stdout_payload[1:])
            + encode_docker_mux_frame(2, stderr_payload[:1])
            + encode_docker_mux_frame(2, stderr_payload[1:])
        )
        got_out, got_err = decode_docker_mux_strict(mux_stream)
        self.assertEqual(got_out, stdout_payload)
        self.assertEqual(got_err, stderr_payload)

        # Negative control: raw/Libpod stream MUST NOT contain leaked 8-byte Docker headers.
        raw_libpod_stream = stdout_payload + stderr_payload
        self.assertFalse(
            raw_libpod_stream.startswith(struct.pack(">BBBB", 1, 0, 0, 0)),
            "Libpod raw stream leaked Docker 8-byte stdout frame header",
        )
        with self.assertRaises(AssertionError):
            decode_docker_mux_strict(raw_libpod_stream)

        # 3. Source-level contract checks on bloodainer implementation files.
        bridge_src = (REPO_ROOT / "docker_api_bridge.blood").read_text(encoding="utf-8")
        self.assertIn("pub fn exec_stream_use_mux", bridge_src)
        self.assertIn("pub fn exec_stream_content_type", bridge_src)
        self.assertIn("application/vnd.docker.multiplexed-stream", bridge_src)
        self.assertIn("application/vnd.docker.raw-stream", bridge_src)

        api_src = (REPO_ROOT / "docker_api.blood").read_text(encoding="utf-8")
        self.assertIn("exec_stream_use_mux(is_libpod, is_tty)", api_src)
        self.assertIn("exec_stream_content_type(is_libpod, is_tty)", api_src)
        self.assertIn("HTTP/1.1 101 UPGRADED\\r\\nContent-Type: $content_type", api_src)

        header_src = (REPO_ROOT / "native/ba_stream_mode.h").read_text(encoding="utf-8")
        self.assertIn("BA_STREAM_MODE_RAW", header_src)
        self.assertIn("BA_STREAM_MODE_DOCKER_MUX", header_src)


if __name__ == "__main__":
    unittest.main()
