#!/usr/bin/env python3
"""Fetch rendered Podman v6.2.1 Linux manual option rows for all 186 command paths.

Caches/deduplicates URLs in memory, records per-command source/status/option_count
even for commands without options, and lists explicit errors for unresolved paths.
"""
import json
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

BASE = Path(__file__).resolve().parent
UP = BASE / "upstream"
ROWS = BASE / "rows"
BASE_URL = "https://docs.podman.io/en/v6.2.1/markdown/"


def fetch_page(url, cache):
    if url in cache:
        return cache[url]
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "bloodainer-parity-review"})
        with urllib.request.urlopen(req, timeout=15) as r:
            body = r.read().decode("utf-8", errors="replace")
        cache[url] = (body, None)
    except Exception as e:
        cache[url] = (None, str(e))
    return cache[url]


def extract_flags(page_html):
    m = re.search(r'id="options"(.*)', page_html, re.S | re.I)
    if not m:
        return []
    # Stop before SEE ALSO / HISTORY to avoid unrelated flags
    chunk = m.group(1)
    stop = re.search(r'id="(?:see-also|history|exit-status|files)"', chunk, re.I)
    if stop:
        chunk = chunk[:stop.start()]
    return sorted({f"--{fl}" for fl in re.findall(r'--([a-z][a-z0-9-]{1,40})', chunk)})


def main():
    cmd_list = json.loads((UP / "podman_cli_commands.json").read_text())["commands"]
    remote_ids = {r["id"] for r in json.loads((ROWS / "podman_cli_flags.json").read_text())["rows"]}

    cache = {}
    per_cmd = []
    all_flags = set()
    errors = {}

    def process(cmd):
        slug = cmd.replace(" ", "-")
        url = f"{BASE_URL}{slug}.1.html"
        page, err = fetch_page(url, cache)
        if err is not None:
            return cmd, url, "fetch_error", [], err
        flags = extract_flags(page)
        st = "ok" if flags else "ok_no_options"
        return cmd, url, st, flags, None

    with ThreadPoolExecutor(max_workers=12) as ex:
        futs = [ex.submit(process, c) for c in cmd_list]
        for fut in as_completed(futs):
            cmd, url, st, flags, err = fut.result()
            if err:
                errors[cmd] = err
            for fl in flags:
                all_flags.add(f"{cmd}::{fl}")
            per_cmd.append({
                "command": cmd,
                "source_url": url,
                "status": st,
                "option_count": len(flags),
                "error": err,
            })

    per_cmd.sort(key=lambda x: x["command"])
    all_flags = sorted(all_flags)
    both = sorted(set(all_flags) & remote_ids)
    linux_only = sorted(set(all_flags) - remote_ids)
    remote_only = sorted(remote_ids - set(all_flags))

    snap = {
        "captured_at": "2026-12-30T23:29:35+05:30",
        "version": "v6.2.1",
        "source": BASE_URL,
        "commands_total": len(cmd_list),
        "unique_urls_cached": len(cache),
        "commands_ok": sum(1 for c in per_cmd if c["status"] == "ok"),
        "commands_no_options": sum(1 for c in per_cmd if c["status"] == "ok_no_options"),
        "commands_errored": len(errors),
        "errors": errors,
        "linux_flag_rows": len(all_flags),
        "both_count": len(both),
        "linux_only_count": len(linux_only),
        "remote_only_count": len(remote_only),
        "per_command": per_cmd,
        "flags": all_flags,
    }
    (UP / "podman_linux_flags_snapshot.json").write_text(json.dumps(snap, indent=2) + "\n")

    row_objs = [
        {
            "id": fl,
            "kind": "cli_flag_linux_manpage",
            "status": "linux_and_remote" if fl in remote_ids else "linux_only",
            "evidence": "docs.podman.io v6.2.1 rendered HTML",
        }
        for fl in all_flags
    ]
    (ROWS / "podman_linux_cli_flags.json").write_text(json.dumps({
        "row_set": "podman_linux_cli_flags",
        "count": len(row_objs),
        "rows": row_objs,
    }, indent=2) + "\n")

    print(
        f"commands={len(cmd_list)} ok={snap['commands_ok']} no_opts={snap['commands_no_options']} "
        f"errors={len(errors)} linux_flag_rows={len(all_flags)} both={len(both)} "
        f"linux_only={len(linux_only)} remote_only={len(remote_only)}"
    )
    print("has podman network create::--subnet:", "podman network create::--subnet" in all_flags)


if __name__ == "__main__":
    main()
