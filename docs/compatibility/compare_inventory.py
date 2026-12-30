#!/usr/bin/env python3
"""Reproducible offline compatibility comparison for Bloodainer.

Compares pinned upstream row sets against tracked row sets and fails (exit 1)
if any upstream row is deleted or omitted.

Usage:
  python3 docs/compatibility/compare_inventory.py
  python3 docs/compatibility/compare_inventory.py --rows-dir /tmp/test-rows
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

BASE = Path(__file__).resolve().parent
UP = BASE / "upstream"
DEFAULT_ROWS = BASE / "rows"
INV_PATH = BASE / "INVENTORY.json"


def check_set(name, upstream_ids, rows_dir):
    rf = Path(rows_dir) / f"{name}.json"
    if not rf.exists():
        print(f"FAIL {name}: missing tracked file {rf}")
        return False, len(upstream_ids), 0, list(upstream_ids)[:5]
    data = json.loads(rf.read_text())
    tracked_ids = {r["id"] for r in data["rows"]}
    missing = sorted(set(upstream_ids) - tracked_ids)
    status_counts = Counter(r["status"] for r in data["rows"])
    ok = len(missing) == 0
    tag = "PASS" if ok else "FAIL"
    print(f"  [{tag}] {name}: upstream={len(upstream_ids)} tracked={len(tracked_ids)} missing={len(missing)} statuses={dict(sorted(status_counts.items()))}")
    if missing:
        print(f"         sample omitted: {missing[:5]}")
    return ok, len(upstream_ids), len(missing), missing


def compare(rows_dir):
    all_ok = True
    print("=== Row-Set Completeness Check (separate from 38-category INVENTORY.json) ===")

    d_api = json.loads((UP / "docker_engine_api_paths.json").read_text())
    ok, _, _, _ = check_set("docker_engine_api", d_api["method_paths"], rows_dir)
    all_ok = all_ok and ok

    p_api = json.loads((UP / "podman_api_paths.json").read_text())
    ok, _, _, _ = check_set("podman_api_compat", p_api["compat_method_paths"], rows_dir)
    all_ok = all_ok and ok
    ok, _, _, _ = check_set("podman_api_libpod", p_api["native_libpod_method_paths"], rows_dir)
    all_ok = all_ok and ok

    p_cli = json.loads((UP / "podman_cli_commands.json").read_text())
    ok, _, _, _ = check_set("podman_cli", p_cli["commands"], rows_dir)
    all_ok = all_ok and ok

    cli_snap = json.loads((UP / "cli_snapshot.json").read_text())
    for prod in ("docker_cli", "docker_compose", "docker_buildx"):
        ok, _, _, _ = check_set(prod, cli_snap["products"][prod]["commands"], rows_dir)
        all_ok = all_ok and ok

    flags_snap_path = UP / "cli_flags_snapshot.json"
    if flags_snap_path.exists():
        flags_snap = json.loads(flags_snap_path.read_text())
        for prod, info in flags_snap["products"].items():
            ok, _, _, _ = check_set(f"{prod}_flags", info["flags"], rows_dir)
            all_ok = all_ok and ok

    pod_flags_path = UP / "podman_cli_flags_snapshot.json"
    if pod_flags_path.exists():
        pod_flags = json.loads(pod_flags_path.read_text())
        ok, _, _, _ = check_set("podman_cli_flags", pod_flags["flags"], rows_dir)
        all_ok = all_ok and ok

    pod_linux_path = UP / "podman_linux_flags_snapshot.json"
    if pod_linux_path.exists():
        pod_linux = json.loads(pod_linux_path.read_text())
        ok, _, _, _ = check_set("podman_linux_cli_flags", pod_linux["flags"], rows_dir)
        all_ok = all_ok and ok

    pod_rem_cmds_path = UP / "podman_remote_cli_commands.json"
    if pod_rem_cmds_path.exists():
        pod_rem_cmds = json.loads(pod_rem_cmds_path.read_text())
        ok, _, _, _ = check_set("podman_remote_cli", pod_rem_cmds["commands"], rows_dir)
        all_ok = all_ok and ok

    # Cross-check: every flag row's command must exist in its canonical command row set (all 5 flag sources)
    print("\n=== Flag-to-Command Cross-Check (5/5 flag sources) ===")
    for cmd_set, flag_set in [
        ("docker_cli", "docker_cli_flags"),
        ("docker_compose", "docker_compose_flags"),
        ("docker_buildx", "docker_buildx_flags"),
        ("podman_remote_cli", "podman_cli_flags"),
        ("podman_cli", "podman_linux_cli_flags"),
    ]:
        cf = Path(rows_dir) / f"{cmd_set}.json"
        ff = Path(rows_dir) / f"{flag_set}.json"
        if not cf.exists() or not ff.exists():
            continue
        cmds = {r["id"] for r in json.loads(cf.read_text())["rows"]}
        flags = [r["id"] for r in json.loads(ff.read_text())["rows"]]
        orphans = sorted({f.split("::", 1)[0] for f in flags if f.split("::", 1)[0] not in cmds})
        ok = len(orphans) == 0
        tag = "PASS" if ok else "FAIL"
        print(f"  [{tag}] {flag_set} -> {cmd_set}: orphan_commands={len(orphans)}")
        if orphans:
            print(f"         sample orphans: {orphans[:5]}")
            all_ok = False

    # Separate 38-category summary check
    inv = json.loads(INV_PATH.read_text())
    counts = Counter(item["status"] for item in inv["items"])
    legend = set(inv.get("status_legend", {}).keys())
    invalid = [i["id"] for i in inv["items"] if i["status"] not in legend]
    print("\n=== Separate 38-Category INVENTORY.json Check ===")
    print(f"  total_categories={len(inv['items'])} invalid={len(invalid)} statuses={dict(sorted(counts.items()))}")
    if invalid:
        all_ok = False

    return 0 if all_ok else 1


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rows-dir", default=str(DEFAULT_ROWS), help="Directory containing tracked row JSON files")
    args = parser.parse_args()
    return compare(args.rows_dir)


if __name__ == "__main__":
    sys.exit(main())
