# Runtime Evidence Audit Report (Offline Baseline)

- **Branch**: `runtime-evidence`
- **Baseline commit**: `8335945` (`parity-review`)
- **Platform**: `darwin-arm64` (Apple Silicon HVF)
- **Combined binary status**: **Pending** (`task_1ca2161a011e` has not delivered a signed integrated binary yet)
- **Live HVF validation**: **Pending follow-up** (no real engine, no global state changes, no concurrent HVF load)

## Machine-Readable Evidence Ledger

- Ledger: `docs/compatibility/evidence_ledger.json`
- Validator: `docs/compatibility/validate_evidence_ledger.py`
- Negative-control tests: `tests/compatibility/test_evidence_ledger.py`

Current validation result:
- `upstream=6743` pinned rows across 13 row sets
- `entries=0` integrated runtime evidence entries (branch-local successes are **not** promoted to integrated passes)
- `defaulted_unverified=6743`
- `errors=0`

## Negative Controls Verified

Executed via `python3 -m unittest -v tests/compatibility/test_evidence_ledger.py` (7/7 passing):
1. Baseline ledger passes completeness and defaults all uncovered rows to `unverified`.
2. Valid `live_verified` entry passes when `runtime_commit`, `platform`, `client_version`, `test_steps`, and `observed_semantics` match.
3. **Omission**: removing a row from `docker_compose.json` fails validation.
4. **Orphan evidence**: unknown command/flag/method+path fails validation.
5. **Stale runtime commit**: mismatched `runtime_commit` against `--expected-runtime-commit` fails validation.
6. **Stale upstream version**: mismatched `upstream_version` fails validation.
7. **False promotions**: promoting a row to `live_verified` fails when flagged with any of:
   - `help_only`
   - `empty_list` (e.g., empty Compose label lists)
   - `missing_layer_content`
   - `fixture_shortcut` (e.g., guest-disk fixture shortcuts)
   - `metadata_only`
   - `fallback_builder`

## Exact Integration Invocation (Pending Combined Binary)

Once `task_1ca2161a011e` produces the signed combined binary at `<SIGNED_BIN>` from commit `<COMBINED_SHA>`:

```bash
# 1. Run black-box conformance suite in disposable private state
tests/compatibility/run_conformance.sh "<SIGNED_BIN>"

# 2. Validate populated evidence ledger against the exact combined commit
python3 docs/compatibility/validate_evidence_ledger.py \
  --ledger docs/compatibility/evidence_ledger.json \
  --expected-runtime-commit "<COMBINED_SHA>" \
  --check-rows-dir docs/compatibility/rows

# 3. Re-run row-set completeness and flag-to-command cross-check
python3 docs/compatibility/compare_inventory.py
```

## Gap Summary Toward Full Parity Goals

1. **Docker Engine API (`v1.47`) & CLI (`27.x`)**: 108 API paths (2 `live_verified`, 27 `mock_control_plane`, 8 `stub`, 71 `missing` in static row tracking); 281 CLI commands and 1,817 flags remain `unverified` in the integrated ledger.
2. **Podman (`v5.x` API / `v6.2.1` CLI)**: 62 compat paths (`unverified`), 131 native libpod paths (`missing`), 186 Linux CLI commands (`unverified`), 204 remote CLI commands (`unverified`), and 3,414 flag rows (`unverified` / static linux-vs-remote split).
3. **Docker Compose (`v2.x`)**: 37 commands (`missing` in static baseline) and 237 flags (`unverified`). Branch-local runs (`compose-live`) are not promoted until re-verified on the combined binary with non-empty label/service semantics.
4. **Docker Buildx (`v0.x`) / BuildKit**: 33 commands (`missing` in static baseline) and 233 flags (`unverified`). Branch-local runs (`buildkit`, `buildkit-relay`) are not promoted until re-verified with real layer content and without fallback builders.
5. **OrbStack-class host integration**: Desktop/GUI, macOS system networking/DNS, licensed/hosted features, and full multi-service VM lifecycle parity remain unimplemented or `platform_only` / `hosted_or_licensed` in `INVENTORY.json`.
