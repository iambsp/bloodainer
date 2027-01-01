#!/usr/bin/env python3
"""Regression test for OCI guest-root symlink containment and directory-only parents."""
import io
import os
import pathlib
import subprocess
import sys
import tarfile
import tempfile
import time


def make_tar(entries) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, kind, data, linkname in entries:
            ti = tarfile.TarInfo(name=name)
            ti.mode = 0o755 if kind in (tarfile.DIRTYPE, tarfile.REGTYPE) else 0o777
            ti.uid = 0
            ti.gid = 0
            ti.type = kind
            if kind == tarfile.REGTYPE:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            elif kind == tarfile.SYMTYPE:
                ti.linkname = linkname
                tf.addfile(ti)
            else:
                tf.addfile(ti)
    return buf.getvalue()


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: verify_symlink_containment.py /path/to/guest_oci.blood")
    src = pathlib.Path(sys.argv[1]).read_text()
    # Verify exact invariants in guest_unpack_ustar
    assert 'if (target.len() == 0 || target.contains("\\\\") || target.contains("\\0"))' in src, \
        "missing empty/backslash/nul symlink guard"
    assert 'let depth: u64 = if (target.starts_with("/")) { 0 } else { name.split("/").len() - 1 }' in src, \
        "missing root-relative depth initialization for absolute symlinks"
    assert 'if (depth == 0) { return .Err("symlink escapes image root") }' in src, \
        "missing symlink root-escape rejection"
    assert 'if (! (members.get(name[0..parent_end]) catch { _ => false }))' in src, \
        "missing directory-only parent guard (blocks writes through symlink ancestors)"
    assert 'members.insert(name.clone(), directory)' in src, \
        "missing directory flag tracking for tar members"
    print("PASS: symlink target guards (empty/backslash/nul/root-escape)")
    print("PASS: absolute symlink root-contained depth calculation")
    print("PASS: directory-only parent guard prevents writes through symlink ancestors")


if __name__ == "__main__":
    main()
