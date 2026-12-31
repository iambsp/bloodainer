#!/usr/bin/env python3
"""Validate the Bloodainer machine-readable runtime evidence ledger.

Checks:
1. Orphan evidence: every ledger entry (row_set, key) must exist in the pinned
   upstream row sets under docs/compatibility/upstream/.
2. Stale evidence: live_verified entries must specify runtime_commit, platform,
   client_version, test_steps, and observed_semantics; when
   --expected-runtime-commit is given, runtime_commit must match exactly;
   upstream_version must match the ledger's pinned version for that row_set.
3. False promotions: live_verified entries must not carry any disallowed
   promotion flag (help_only, empty_list, missing_layer_content,
   fixture_shortcut, metadata_only, fallback_builder).
4. Default uncovered rows to `unverified` in the summary.
5. Optional --require-no-omissions fails if any upstream row is absent from
   the tracked rows directory (reusing upstream snapshots).

Usage:
  python3 docs/compatibility/validate_evidence_ledger.py
  python3 docs/compatibility/validate_evidence_ledger.py --ledger /path/to/ledger.json --expected-runtime-commit abc1234
"""
import argparse
import json
import sys
from collections import Counter
from pathlib import Path

BASE = Path(__file__).resolve().parent
UP = BASE / "upstream"
DEFAULT_LEDGER = BASE / "evidence_ledger.json"

DISALLOWED_PROMOTION_FLAGS = {
    "help_only",
    "empty_list",
    "missing_layer_content",
    "fixture_shortcut",
    "metadata_only",
    "fallback_builder",
}

PROMOTED_STATUSES = {"live_verified", "pass"}


def load_upstream_universe():
    """Return dict mapping row_set -> set of canonical IDs."""
    universe = {}

    d_api = json.loads((UP / "docker_engine_api_paths.json").read_text())
    universe["docker_engine_api"] = set(d_api["method_paths"])

    p_api = json.loads((UP / "podman_api_paths.json").read_text())
    universe["podman_api_compat"] = set(p_api["compat_method_paths"])
    universe["podman_api_libpod"] = set(p_api["native_libpod_method_paths"])

    p_cli = json.loads((UP / "podman_cli_commands.json").read_text())
    universe["podman_cli"] = set(p_cli["commands"])

    cli_snap = json.loads((UP / "cli_snapshot.json").read_text())
    for prod in ("docker_cli", "docker_compose", "docker_buildx"):
        universe[prod] = set(cli_snap["products"][prod]["commands"])

    flags_snap_path = UP / "cli_flags_snapshot.json"
    if flags_snap_path.exists():
        flags_snap = json.loads(flags_snap_path.read_text())
        for prod, info in flags_snap["products"].items():
            universe[f"{prod}_flags"] = set(info["flags"])

    pod_flags_path = UP / "podman_cli_flags_snapshot.json"
    if pod_flags_path.exists():
        pod_flags = json.loads(pod_flags_path.read_text())
        universe["podman_cli_flags"] = set(pod_flags["flags"])

    pod_linux_path = UP / "podman_linux_flags_snapshot.json"
    if pod_linux_path.exists():
        pod_linux = json.loads(pod_linux_path.read_text())
        universe["podman_linux_cli_flags"] = set(pod_linux["flags"])

    pod_rem_cmds_path = UP / "podman_remote_cli_commands.json"
    if pod_rem_cmds_path.exists():
        pod_rem_cmds = json.loads(pod_rem_cmds_path.read_text())
        universe["podman_remote_cli"] = set(pod_rem_cmds["commands"])

    return universe


def expected_version_for(row_set, upstream_versions):
    if row_set in upstream_versions:
        return upstream_versions[row_set]
    if row_set.endswith("_flags"):
        base = row_set[:-6]
        if base in upstream_versions:
            return upstream_versions[base]
    return None


def validate_ledger(ledger, universe, expected_runtime_commit=None, check_rows_dir=None):
    errors = []
    warnings = []
    entries = ledger.get("entries", [])
    upstream_versions = ledger.get("upstream_versions", {})
    allowed_statuses = set(ledger.get("allowed_statuses", []))
    default_status = ledger.get("default_status", "unverified")

    if default_status != "unverified":
        errors.append(f"default_status must be 'unverified', got {default_status!r}")

    seen_keys = set()
    covered_by_set = Counter()
    status_counts = Counter()

    for idx, entry in enumerate(entries):
        row_set = entry.get("row_set")
        key = entry.get("key")
        status = entry.get("status", default_status)
        label = f"entry[{idx}] ({row_set}::{key})"

        if not row_set or not key:
            errors.append(f"{label}: missing row_set or key")
            continue

        pair = (row_set, key)
        if pair in seen_keys:
            errors.append(f"{label}: duplicate ledger entry")
        seen_keys.add(pair)

        if row_set not in universe:
            errors.append(f"{label}: orphan row_set {row_set!r} not in pinned upstream universe")
            continue

        if key not in universe[row_set]:
            errors.append(f"{label}: orphan key {key!r} not in upstream row_set {row_set!r}")
            continue

        if allowed_statuses and status not in allowed_statuses:
            errors.append(f"{label}: invalid status {status!r}")

        covered_by_set[row_set] += 1
        status_counts[status] += 1

        # Upstream version staleness check
        pinned_ver = expected_version_for(row_set, upstream_versions)
        entry_ver = entry.get("upstream_version")
        if pinned_ver and entry_ver and entry_ver != pinned_ver:
            errors.append(
                f"{label}: stale upstream_version {entry_ver!r} != pinned {pinned_ver!r}"
            )

        # False promotion checks
        promo_flags = set(entry.get("promotion_flags", []))
        bad_flags = sorted(promo_flags & DISALLOWED_PROMOTION_FLAGS)
        if status in PROMOTED_STATUSES and bad_flags:
            errors.append(
                f"{label}: false promotion to {status!r} with disallowed flags {bad_flags}"
            )

        # Stale / incomplete live_verified evidence checks
        if status in PROMOTED_STATUSES:
            for req in ("runtime_commit", "platform", "client_version", "test_steps", "observed_semantics"):
                val = entry.get(req)
                if not val:
                    errors.append(f"{label}: {status!r} entry missing required field {req!r}")
            if expected_runtime_commit and entry.get("runtime_commit") != expected_runtime_commit:
                errors.append(
                    f"{label}: stale runtime_commit {entry.get('runtime_commit')!r} != expected {expected_runtime_commit!r}"
                )

    # Optional row-set omission check
    if check_rows_dir is not None:
        rdir = Path(check_rows_dir)
        for row_set, upstream_ids in sorted(universe.items()):
            rf = rdir / f"{row_set}.json"
            if not rf.exists():
                errors.append(f"omission: missing tracked rows file {rf}")
                continue
            tracked_ids = {r["id"] for r in json.loads(rf.read_text()).get("rows", [])}
            missing = sorted(upstream_ids - tracked_ids)
            if missing:
                errors.append(f"omission: {row_set} missing {len(missing)} upstream rows (sample: {missing[:3]})")

    total_upstream = sum(len(v) for v in universe.values())
    total_covered = sum(covered_by_set.values())
    total_unverified_default = total_upstream - total_covered

    summary = {
        "total_upstream_rows": total_upstream,
        "ledger_entries": len(entries),
        "defaulted_unverified": total_unverified_default,
        "status_counts": dict(sorted(status_counts.items())),
        "error_count": len(errors),
        "warning_count": len(warnings),
    }
    return len(errors) == 0, errors, warnings, summary


def main():
    parser = argparse.ArgumentParser(description="Validate Bloodainer runtime evidence ledger.")
    parser.add_argument("--ledger", default=str(DEFAULT_LEDGER), help="Path to evidence ledger JSON")
    parser.add_argument("--expected-runtime-commit", default=None, help="Fail if live_verified entries do not match this commit")
    parser.add_argument("--check-rows-dir", default=None, help="Fail if any upstream row is omitted from this rows directory")
    parser.add_argument("--json", action="store_true", help="Print JSON summary")
    args = parser.parse_args()

    ledger = json.loads(Path(args.ledger).read_text())
    universe = load_upstream_universe()
    ok, errors, warnings, summary = validate_ledger(
        ledger,
        universe,
        expected_runtime_commit=args.expected_runtime_commit,
        check_rows_dir=args.check_rows_dir,
    )

    if args.json:
        print(json.dumps({"ok": ok, "summary": summary, "errors": errors, "warnings": warnings}, indent=2))
    else:
        tag = "PASS" if ok else "FAIL"
        print(f"[{tag}] evidence ledger validation: upstream={summary['total_upstream_rows']} entries={summary['ledger_entries']} defaulted_unverified={summary['defaulted_unverified']} errors={summary['error_count']}")
        for e in errors:
            print(f"  ERROR: {e}")
        for w in warnings:
            print(f"  WARN: {w}")

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
