"""Ops backup, verify, restore-to-empty, and redacted support bundle utilities.

Python stdlib only. Designed for Bloodainer 1.0.0 Apple Silicon state directories.
"""

from __future__ import annotations

import datetime
import hashlib
import io
import json
import os
import re
import stat
import tarfile
import tempfile
import time
from typing import Any

SCHEMA_VERSION = 1
_CHUNK_SIZE = 65536
_TEMP_SUFFIXES = (".tmp", ".partial", ".swp", ".lock")
_MAX_TEXT_BYTES = 256 * 1024

_PEM_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.DOTALL,
)
_AUTH_HEADER_RE = re.compile(r"(?i)(authorization\s*:\s*)([^\r\n]+)")
_BEARER_RE = re.compile(r"(?i)(bearer\s+)([^\s\"',;]+)")
_KV_SECRET_RE = re.compile(r"(?i)\b(token|password)\s*=\s*([^\s\"'&;,]+)")


def _sha256_file(path: str) -> tuple[str, int]:
    """Return (hex_sha256, byte_size) for a regular file."""
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest(), total


def _is_safe_relpath(relpath: str) -> bool:
    """Reject empty paths, absolute paths, null bytes, and parent traversal."""
    if not relpath or "\x00" in relpath or os.path.isabs(relpath):
        return False
    norm = os.path.normpath(relpath)
    if norm in (".", "..") or norm.startswith(".." + os.sep):
        return False
    parts = relpath.replace("\\", "/").split("/")
    return all(part not in ("", ".", "..") for part in parts)


def _should_skip_name(name: str) -> bool:
    """Skip common temp/lock file names."""
    return name.startswith(".#") or name.endswith(_TEMP_SUFFIXES)


def _atomic_write_bytes(dest_path: str, data: bytes, mode: int = 0o600) -> None:
    """Atomically write bytes to dest_path within the same directory."""
    parent = os.path.dirname(os.path.abspath(dest_path))
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=parent)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, dest_path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise


def _copy_and_hash(src_path: str, dest_path: str) -> tuple[str, int]:
    """Copy src_path atomically to dest_path and return (sha256, size)."""
    parent = os.path.dirname(os.path.abspath(dest_path))
    os.makedirs(parent, mode=0o700, exist_ok=True)
    h = hashlib.sha256()
    total = 0
    fd, tmp_path = tempfile.mkstemp(prefix=".tmp-", dir=parent)
    try:
        with open(src_path, "rb") as src, os.fdopen(fd, "wb") as dst:
            while True:
                chunk = src.read(_CHUNK_SIZE)
                if not chunk:
                    break
                h.update(chunk)
                total += len(chunk)
                dst.write(chunk)
            dst.flush()
            os.fsync(dst.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, dest_path)
    except BaseException:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
        raise
    return h.hexdigest(), total


def create_backup(source_dir: str, backup_dir: str) -> dict[str, Any]:
    """Create a mode-0700 versioned snapshot backup with manifest.json (schema v1).

    Rejects symlinks and path traversal inside source_dir.
    Skips sockets, FIFOs, and temp files.
    """
    src_st = os.lstat(source_dir)
    if stat.S_ISLNK(src_st.st_mode):
        raise ValueError(f"source_dir must not be a symlink: {source_dir}")
    if not stat.S_ISDIR(src_st.st_mode):
        raise ValueError(f"source_dir must be a directory: {source_dir}")

    os.makedirs(backup_dir, mode=0o700, exist_ok=True)
    os.chmod(backup_dir, 0o700)
    files_root = os.path.join(backup_dir, "files")
    os.makedirs(files_root, mode=0o700, exist_ok=True)
    os.chmod(files_root, 0o700)

    entries: list[dict[str, Any]] = []
    total_bytes = 0

    for dirpath, dirnames, filenames in os.walk(source_dir, followlinks=False):
        dirnames.sort()
        filenames.sort()

        for dname in dirnames:
            dpath = os.path.join(dirpath, dname)
            dst_mode = os.lstat(dpath).st_mode
            if stat.S_ISLNK(dst_mode):
                raise ValueError(f"symlink rejected in source_dir: {dpath}")

        for fname in filenames:
            if _should_skip_name(fname):
                continue
            fpath = os.path.join(dirpath, fname)
            st = os.lstat(fpath)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"symlink rejected in source_dir: {fpath}")
            if stat.S_ISSOCK(st.st_mode) or stat.S_ISFIFO(st.st_mode):
                continue
            if not stat.S_ISREG(st.st_mode):
                continue

            relpath = os.path.relpath(fpath, source_dir).replace(os.sep, "/")
            if not _is_safe_relpath(relpath):
                raise ValueError(f"unsafe relative path rejected: {relpath}")

            dest_path = os.path.join(files_root, *relpath.split("/"))
            digest, size = _copy_and_hash(fpath, dest_path)
            entries.append({"path": relpath, "size": size, "sha256": digest})
            total_bytes += size

    entries.sort(key=lambda item: item["path"])
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "source_name": os.path.basename(os.path.abspath(source_dir)),
        "total_files": len(entries),
        "total_bytes": total_bytes,
        "files": entries,
    }
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    _atomic_write_bytes(os.path.join(backup_dir, "manifest.json"), manifest_bytes, mode=0o600)
    return manifest


def verify_backup(backup_dir: str) -> dict[str, Any]:
    """Verify backup manifest integrity and every file under backup_dir/files."""
    manifest_path = os.path.join(backup_dir, "manifest.json")
    if not os.path.isfile(manifest_path):
        raise FileNotFoundError(f"missing manifest.json in {backup_dir}")

    with open(manifest_path, "r", encoding="utf-8") as fh:
        manifest = json.load(fh)

    if not isinstance(manifest, dict):
        raise ValueError("manifest.json must be a JSON object")
    if manifest.get("schema_version") != SCHEMA_VERSION:
        raise ValueError(f"unsupported manifest schema_version: {manifest.get('schema_version')}")

    files = manifest.get("files")
    if not isinstance(files, list):
        raise ValueError("manifest files must be a list")

    files_root = os.path.join(backup_dir, "files")
    if not os.path.isdir(files_root):
        raise FileNotFoundError(f"missing files directory in {backup_dir}")

    expected_paths: set[str] = set()
    for entry in files:
        if not isinstance(entry, dict):
            raise ValueError("manifest entry must be an object")
        relpath = entry.get("path")
        expected_size = entry.get("size")
        expected_sha = entry.get("sha256")
        if not isinstance(relpath, str) or not _is_safe_relpath(relpath):
            raise ValueError(f"unsafe or invalid path in manifest: {relpath!r}")
        if relpath in expected_paths:
            raise ValueError(f"duplicate path in manifest: {relpath}")
        expected_paths.add(relpath)

        full_path = os.path.join(files_root, *relpath.split("/"))
        if not os.path.lexists(full_path):
            raise ValueError(f"missing backup file: {relpath}")
        st = os.lstat(full_path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"backup entry is not a regular file: {relpath}")

        actual_sha, actual_size = _sha256_file(full_path)
        if actual_size != expected_size:
            raise ValueError(f"size mismatch for {relpath}: expected {expected_size}, got {actual_size}")
        if actual_sha != expected_sha:
            raise ValueError(f"sha256 mismatch for {relpath}: expected {expected_sha}, got {actual_sha}")

    actual_paths: set[str] = set()
    for dirpath, dirnames, filenames in os.walk(files_root, followlinks=False):
        for dname in dirnames:
            dpath = os.path.join(dirpath, dname)
            if stat.S_ISLNK(os.lstat(dpath).st_mode):
                raise ValueError(f"unexpected symlink in backup files: {dpath}")
        for fname in filenames:
            fpath = os.path.join(dirpath, fname)
            st = os.lstat(fpath)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise ValueError(f"unexpected non-regular file in backup files: {fpath}")
            rel = os.path.relpath(fpath, files_root).replace(os.sep, "/")
            actual_paths.add(rel)

    extra_paths = actual_paths - expected_paths
    if extra_paths:
        raise ValueError(f"unexpected extra files in backup: {sorted(extra_paths)}")

    return manifest


def restore_to_empty(backup_dir: str, target_dir: str) -> dict[str, Any]:
    """Verify backup_dir and atomically restore into an empty target_dir.

    Strictly refuses non-empty target_dir or corrupt backups.
    Returns dict containing restored_files, total_bytes, rto_ms, and schema_version.
    """
    t0 = time.monotonic()

    if os.path.lexists(target_dir):
        st = os.lstat(target_dir)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise ValueError(f"restore target must be a directory: {target_dir}")
        if os.listdir(target_dir):
            raise ValueError(f"restore target directory is not empty: {target_dir}")
    else:
        os.makedirs(target_dir, mode=0o700, exist_ok=True)
    os.chmod(target_dir, 0o700)

    manifest = verify_backup(backup_dir)
    files_root = os.path.join(backup_dir, "files")
    total_bytes = 0
    restored_files = 0

    for entry in manifest["files"]:
        relpath = entry["path"]
        src_path = os.path.join(files_root, *relpath.split("/"))
        dst_path = os.path.join(target_dir, *relpath.split("/"))
        digest, size = _copy_and_hash(src_path, dst_path)
        if digest != entry["sha256"] or size != entry["size"]:
            raise ValueError(f"restored file verification failed for {relpath}")
        total_bytes += size
        restored_files += 1

    rto_ms = (time.monotonic() - t0) * 1000.0
    return {
        "schema_version": manifest["schema_version"],
        "restored_files": restored_files,
        "total_bytes": total_bytes,
        "rto_ms": round(rto_ms, 3),
    }


def redact_text(text: str) -> str:
    """Scrub secrets (tokens, passwords, auth headers, bearer, PEM keys)."""
    redacted = _PEM_KEY_RE.sub("[REDACTED]", text)
    redacted = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _BEARER_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _KV_SECRET_RE.sub(r"\1=[REDACTED]", redacted)
    return redacted


def create_support_bundle(state_dir: str, out_path: str) -> dict[str, Any]:
    """Create a redacted diagnostic bundle (JSON or tar.gz) from state_dir."""
    files_report: list[dict[str, Any]] = []
    redacted_files: dict[str, bytes] = {}

    for dirpath, dirnames, filenames in os.walk(state_dir, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for fname in filenames:
            if _should_skip_name(fname):
                continue
            fpath = os.path.join(dirpath, fname)
            st = os.lstat(fpath)
            if stat.S_ISLNK(st.st_mode) or stat.S_ISSOCK(st.st_mode) or stat.S_ISFIFO(st.st_mode):
                continue
            if not stat.S_ISREG(st.st_mode):
                continue

            relpath = os.path.relpath(fpath, state_dir).replace(os.sep, "/")
            digest, size = _sha256_file(fpath)
            entry: dict[str, Any] = {
                "path": relpath,
                "size": size,
                "sha256": digest,
            }
            if size <= _MAX_TEXT_BYTES:
                with open(fpath, "rb") as fh:
                    raw = fh.read()
                try:
                    decoded = raw.decode("utf-8")
                except UnicodeDecodeError:
                    entry["kind"] = "binary"
                else:
                    redacted = redact_text(decoded)
                    entry["kind"] = "text"
                    entry["redacted_content"] = redacted
                    redacted_files[relpath] = redacted.encode("utf-8")
            else:
                entry["kind"] = "truncated"
            files_report.append(entry)

    bundle = {
        "schema_version": SCHEMA_VERSION,
        "created_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "state_name": os.path.basename(os.path.abspath(state_dir)),
        "file_count": len(files_report),
        "files": files_report,
    }
    bundle_bytes = json.dumps(bundle, indent=2, sort_keys=True).encode("utf-8")

    out_parent = os.path.dirname(os.path.abspath(out_path))
    os.makedirs(out_parent, mode=0o700, exist_ok=True)

    if out_path.endswith((".tar.gz", ".tgz")):
        with tarfile.open(out_path, "w:gz") as tf:
            info = tarfile.TarInfo(name="bundle.json")
            info.size = len(bundle_bytes)
            info.mode = 0o600
            tf.addfile(info, io.BytesIO(bundle_bytes))
            for relpath, content in sorted(redacted_files.items()):
                tinfo = tarfile.TarInfo(name=f"redacted/{relpath}")
                tinfo.size = len(content)
                tinfo.mode = 0o600
                tf.addfile(tinfo, io.BytesIO(content))
        os.chmod(out_path, 0o600)
    elif out_path.endswith(".tar"):
        with tarfile.open(out_path, "w") as tf:
            info = tarfile.TarInfo(name="bundle.json")
            info.size = len(bundle_bytes)
            info.mode = 0o600
            tf.addfile(info, io.BytesIO(bundle_bytes))
        os.chmod(out_path, 0o600)
    else:
        _atomic_write_bytes(out_path, bundle_bytes, mode=0o600)

    return bundle
