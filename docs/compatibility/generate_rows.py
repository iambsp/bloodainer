#!/usr/bin/env python3
"""Generate normalized tracked row sets from pinned upstream snapshots."""
import json
from pathlib import Path

BASE = Path(__file__).resolve().parent
UP = BASE / "upstream"
ROWS = BASE / "rows"

# Known implemented/mock/stub routes in docker_api.blood (by method + normalized path prefix)
DOCKER_MOCK_ROUTES = {
    "GET /_ping": ("live_verified", "docker_api.blood:296"),
    "HEAD /_ping": ("live_verified", "docker_api.blood:296"),
    "GET /version": ("mock_control_plane", "docker_api.blood:344"),
    "GET /info": ("mock_control_plane", "docker_api.blood:349"),
    "GET /system/df": ("stub", "docker_api.blood:358"),
    "GET /events": ("mock_control_plane", "docker_api.blood:643"),
    "GET /containers/json": ("mock_control_plane", "docker_api.blood:367"),
    "POST /containers/create": ("mock_control_plane", "docker_api.blood:399"),
    "POST /containers/prune": ("mock_control_plane", "docker_api.blood:372"),
    "GET /containers/{id}/json": ("mock_control_plane", "docker_api.blood:490"),
    "GET /containers/{id}/logs": ("stub", "docker_api.blood:503"),
    "GET /containers/{id}/stats": ("stub", "docker_api.blood:498"),
    "GET /containers/{id}/top": ("stub", "docker_api.blood:506"),
    "POST /containers/{id}/start": ("mock_control_plane", "docker_api.blood:437"),
    "POST /containers/{id}/stop": ("mock_control_plane", "docker_api.blood:444"),
    "POST /containers/{id}/kill": ("mock_control_plane", "docker_api.blood:444"),
    "POST /containers/{id}/restart": ("mock_control_plane", "docker_api.blood:452"),
    "POST /containers/{id}/pause": ("mock_control_plane", "docker_api.blood:459"),
    "POST /containers/{id}/unpause": ("mock_control_plane", "docker_api.blood:463"),
    "POST /containers/{id}/wait": ("stub", "docker_api.blood:467"),
    "POST /containers/{id}/rename": ("mock_control_plane", "docker_api.blood:470"),
    "DELETE /containers/{id}": ("mock_control_plane", "docker_api.blood:509"),
    "GET /images/json": ("mock_control_plane", "docker_api.blood:526"),
    "POST /images/create": ("mock_control_plane", "docker_api.blood:530"),
    "POST /images/prune": ("stub", "docker_api.blood:547"),
    "GET /networks": ("mock_control_plane", "docker_api.blood:552"),
    "POST /networks/create": ("mock_control_plane", "docker_api.blood:556"),
    "POST /networks/prune": ("mock_control_plane", "docker_api.blood:572"),
    "GET /networks/{id}": ("mock_control_plane", "docker_api.blood:594"),
    "POST /networks/{id}/connect": ("stub", "docker_api.blood:598"),
    "POST /networks/{id}/disconnect": ("stub", "docker_api.blood:598"),
    "DELETE /networks/{id}": ("mock_control_plane", "docker_api.blood:601"),
    "GET /volumes": ("mock_control_plane", "docker_api.blood:610"),
    "POST /volumes/create": ("mock_control_plane", "docker_api.blood:614"),
    "POST /volumes/prune": ("mock_control_plane", "docker_api.blood:629"),
    "GET /volumes/{name}": ("mock_control_plane", "docker_api.blood:641"),
    "DELETE /volumes/{name}": ("mock_control_plane", "docker_api.blood:641"),
}


def write_rows(name, rows):
    ROWS.mkdir(parents=True, exist_ok=True)
    out = ROWS / f"{name}.json"
    out.write_text(json.dumps({"row_set": name, "count": len(rows), "rows": rows}, indent=2) + "\n")
    print(f"wrote {out.name}: {len(rows)} rows")


def main():
    # Docker Engine API
    d_api = json.loads((UP / "docker_engine_api_paths.json").read_text())
    d_rows = []
    for mp in d_api["method_paths"]:
        st, ev = DOCKER_MOCK_ROUTES.get(mp, ("missing", "docker_api.blood"))
        d_rows.append({"id": mp, "kind": "method_path", "status": st, "evidence": ev})
    write_rows("docker_engine_api", d_rows)

    # Podman API (compat vs native libpod)
    p_api = json.loads((UP / "podman_api_paths.json").read_text())
    p_compat_rows = [
        {"id": mp, "kind": "method_path_compat", "status": "unverified", "evidence": "podman_compat"}
        for mp in p_api["compat_method_paths"]
    ]
    p_native_rows = [
        {"id": mp, "kind": "method_path_libpod", "status": "missing", "evidence": "docker_api.blood"}
        for mp in p_api["native_libpod_method_paths"]
    ]
    write_rows("podman_api_compat", p_compat_rows)
    write_rows("podman_api_libpod", p_native_rows)

    # Podman CLI commands
    p_cli = json.loads((UP / "podman_cli_commands.json").read_text())
    p_cli_rows = [
        {"id": c, "kind": "cli_command", "status": "unverified", "evidence": "podman_v6.2.1_docs"}
        for c in p_cli["commands"]
    ]
    write_rows("podman_cli", p_cli_rows)

    # Local CLI snapshots (docker, compose, buildx)
    cli_snap = json.loads((UP / "cli_snapshot.json").read_text())
    for prod in ("docker_cli", "docker_compose", "docker_buildx"):
        info = cli_snap["products"][prod]
        rows = [
            {"id": c, "kind": "cli_command", "status": "unverified" if prod == "docker_cli" else "missing", "evidence": info["source"]}
            for c in info["commands"]
        ]
        write_rows(prod, rows)


if __name__ == "__main__":
    main()
