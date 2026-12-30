#!/usr/bin/env python3
"""Reproducible offline compatibility inventory comparison for Bloodainer.

Usage:
  python3 docs/compatibility/compare_inventory.py
  python3 docs/compatibility/compare_inventory.py --refresh
"""
import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

BASE = Path(__file__).resolve().parent
SNAP_PATH = BASE / "upstream" / "cli_snapshot.json"
INV_PATH = BASE / "INVENTORY.json"


def run_help(cmd):
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=10)
    return p.stdout


def parse_help(text):
    section = None
    cmds, opts = [], []
    for line in text.splitlines():
        s = line.strip()
        if s in ("Management Commands:", "Commands:", "Common Commands:", "Available Commands:"):
            section = "cmd"
            continue
        if s in ("Options:", "Global Options:", "Flags:", "Global Flags:"):
            section = "opt"
            continue
        if s == "":
            continue
        if section == "cmd" and line.startswith("  "):
            m = re.match(r"^\s{2,}([a-zA-Z0-9_-]+)\*?\s{2,}", line)
            if m:
                cmds.append(m.group(1))
        elif section == "opt" and line.startswith("  "):
            m = re.search(r"(--[a-zA-Z0-9_-]+)", line)
            if m:
                opts.append(m.group(1))
    return sorted(set(cmds)), sorted(set(opts))


def walk_cli(base, max_depth=1):
    leaf_cmds = []
    cmd_opts = {}

    def rec(path, depth):
        out = run_help(path + ["--help"])
        cmds, opts = parse_help(out)
        key = " ".join(path)
        cmd_opts[key] = opts
        if not cmds or depth >= max_depth:
            leaf_cmds.append(key)
            return
        for c in cmds:
            rec(path + [c], depth + 1)

    rec(base, 0)
    return {
        "leaf_commands": len(leaf_cmds),
        "total_options": sum(len(v) for v in cmd_opts.values()),
        "commands": leaf_cmds,
        "options_by_command": {k: len(v) for k, v in cmd_opts.items()},
    }


def refresh_snapshot():
    SNAP_PATH.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "captured_at": "2026-12-30T20:44:16+05:30",
        "products": {
            "docker_cli": {
                "version": "29.10.2 (build 57d3ebd)",
                "source": "local /usr/local/bin/docker --help (max_depth=1)",
                **walk_cli(["docker"], max_depth=1),
            },
            "docker_compose": {
                "version": "v5.8.1",
                "source": "local docker compose --help (max_depth=1)",
                **walk_cli(["docker", "compose"], max_depth=1),
            },
            "docker_buildx": {
                "version": "v0.39.1 (334b63fe2bb0f0e89a8fd067704a0d113f57ec25)",
                "source": "local docker buildx --help (max_depth=1)",
                **walk_cli(["docker", "buildx"], max_depth=1),
            },
            "orbstack_cli": {
                "version": "local orb",
                "source": "local /opt/homebrew/bin/orb --help (max_depth=1)",
                **walk_cli(["orb"], max_depth=1),
            },
        },
    }
    SNAP_PATH.write_text(json.dumps(data, indent=2) + "\n")
    print(f"Refreshed {SNAP_PATH}")


def compare():
    snap = json.loads(SNAP_PATH.read_text())
    inv = json.loads(INV_PATH.read_text())

    print("=== Pinned CLI Snapshot Counts ===")
    for name, info in snap["products"].items():
        print(f"  {name}: version={info['version']} leaf_commands={info['leaf_commands']} total_options={info['total_options']}")

    counts = Counter(item["status"] for item in inv["items"])
    print("\n=== INVENTORY.json Status Counts ===")
    print(f"  total_items: {len(inv['items'])}")
    for status, n in sorted(counts.items()):
        print(f"  {status}: {n}")

    # Verify all items have a valid status in status_legend
    legend = set(inv.get("status_legend", {}).keys())
    invalid = [i["id"] for i in inv["items"] if i["status"] not in legend]
    print(f"\n=== Classification Check ===")
    print(f"  unclassified_or_invalid_items: {len(invalid)}")
    if invalid:
        print(f"  invalid_ids: {invalid}")
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--refresh", action="store_true", help="Refresh local CLI help snapshot")
    args = parser.parse_args()
    if args.refresh:
        refresh_snapshot()
    return compare()


if __name__ == "__main__":
    sys.exit(main())
