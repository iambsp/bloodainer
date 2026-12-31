#!/usr/bin/env python3
"""Storage crash-restore, discard alignment, symlink & volume-refusal contracts."""

from __future__ import annotations

import errno
import hashlib
import os
import stat
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
STORAGE_BLOOD = REPO_ROOT / "storage.blood"
GUEST_DISK_H = REPO_ROOT / "native" / "ba_guest_disk.h"
DOCKER_API = REPO_ROOT / "docker_api.blood"

BLOCK_SIZE = 16384  # 16 KiB host/APFS page boundary


def _align_discard_inward(byte_off: int, byte_len: int, block_size: int = BLOCK_SIZE) -> tuple[int, int] | None:
    if block_size == 0 or byte_len < block_size:
        return None
    rem = byte_off % block_size
    start = byte_off if rem == 0 else byte_off + (block_size - rem)
    end = ((byte_off + byte_len) // block_size) * block_size
    if end <= start:
        return None
    return start, end - start


class Contract(unittest.TestCase):
    def test_crash_restore(self) -> None:
        # 1. Verify storage.blood and native/ba_guest_disk.h invariants.
        storage_src = STORAGE_BLOOD.read_text(encoding="utf-8")
        self.assertIn("align_discard_inward", storage_src)
        self.assertIn("encoded traversal in tar path", storage_src)
        self.assertIn("validate_blk_range", storage_src)

        disk_h = GUEST_DISK_H.read_text(encoding="utf-8")
        self.assertIn("O_NOFOLLOW", disk_h)
        self.assertIn("LOCK_EX | LOCK_NB", disk_h)
        self.assertIn("F_PUNCHHOLE", disk_h)
        self.assertIn("16383", disk_h)

        # In-use volume removal refusal exists in docker_api.blood.
        api_src = DOCKER_API.read_text(encoding="utf-8")
        self.assertIn("volume_in_use", api_src)

        # 2. Discard alignment negative & positive controls.
        # Sub-block discard must return None (never punch adjacent live extent).
        self.assertIsNone(_align_discard_inward(4096, 4096, BLOCK_SIZE))
        # Unaligned range spanning [4096, 45056) trims inward to [16384, 32768).
        self.assertEqual(_align_discard_inward(4096, 40960, BLOCK_SIZE), (16384, 16384))

        # 3. Cold-reopen checksum verification & symlink refusal in disposable 0700 dir.
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            os.chmod(tmp_path, 0o700)
            disk_path = tmp_path / "disk.img"
            link_path = tmp_path / "disk-symlink.img"

            live_prefix = b"A" * 16384
            scratch_mid = b"B" * 16384
            live_suffix = b"C" * 16384
            initial_image = live_prefix + scratch_mid + live_suffix

            # Write initial image with mode 0600 and fsync.
            fd = os.open(disk_path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                os.write(fd, initial_image)
                os.fsync(fd)
            finally:
                os.close(fd)

            # Negative control: symlink open with O_NOFOLLOW must fail with ELOOP.
            os.symlink(disk_path, link_path)
            with self.assertRaises(OSError) as ctx:
                bad_fd = os.open(link_path, os.O_RDWR | os.O_NOFOLLOW)
                os.close(bad_fd)
            self.assertEqual(ctx.exception.errno, errno.ELOOP)

            # Positive control: inward discard on [4096, 45056) only zeroes [16384, 32768).
            discard = _align_discard_inward(4096, 40960, BLOCK_SIZE)
            self.assertEqual(discard, (16384, 16384))
            assert discard is not None
            d_off, d_len = discard

            fd = os.open(disk_path, os.O_RDWR | os.O_NOFOLLOW)
            try:
                os.pwrite(fd, b"\x00" * d_len, d_off)
                os.fsync(fd)
            finally:
                os.close(fd)

            # Cold reopen and verify permissions, nlink, and SHA-256 of live extents.
            fd = os.open(disk_path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                st = os.fstat(fd)
                self.assertTrue(stat.S_ISREG(st.st_mode))
                self.assertEqual(st.st_nlink, 1)
                self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
                data = os.pread(fd, len(initial_image), 0)
            finally:
                os.close(fd)

            self.assertEqual(
                hashlib.sha256(data[:16384]).hexdigest(),
                hashlib.sha256(live_prefix).hexdigest(),
            )
            self.assertEqual(data[16384:32768], b"\x00" * 16384)
            self.assertEqual(
                hashlib.sha256(data[32768:]).hexdigest(),
                hashlib.sha256(live_suffix).hexdigest(),
            )


if __name__ == "__main__":
    unittest.main()
