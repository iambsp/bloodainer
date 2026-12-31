# Bloodainer 1.0.0 Apple Silicon Operations Runbook

Scope: **Apple Silicon (arm64 macOS / HVF) only** for `1.0.0`.
All operational defaults below are approved for autonomous execution as of 2027-01-01.

## 1. Recommended RPO / RTO Defaults

| Tier | Target | Notes |
| --- | --- | --- |
| **RPO (Recovery Point Objective)** | `<= 15 minutes` (scheduled) / `0` before migrations | Always take a verified snapshot immediately prior to any schema/storage migration or upgrade. |
| **RTO (Recovery Time Objective)** | `<= 5 minutes` (local state) | Measured automatically by `restore_to_empty()` as `rto_ms` during every restore rehearsal. |
| **Backup Permissions** | `0700` dirs / `0600` files | Enforced by `ops/backup_restore.py`. |
| **Manifest Schema** | `schema_version: 1` | SHA-256 + byte size for every regular file; symlinks and path traversal are rejected. |

## 2. Backup, Verify, and Restore-to-Empty Rehearsal

Use disposable scratch directories during rehearsals; never mutate active user state directories directly.

1. **Create snapshot**:
   ```python
   from ops.backup_restore import create_backup, verify_backup, restore_to_empty
   manifest = create_backup(state_dir, backup_dir)
   ```
2. **Verify integrity**:
   ```python
   verify_backup(backup_dir)
   ```
   Rejects missing files, size/SHA-256 mismatches, unexpected extra files, and symlinks.
3. **Restore to empty target**:
   ```python
   result = restore_to_empty(backup_dir, empty_target_dir)
   # result["rto_ms"] records measured restore elapsed time in milliseconds.
   ```
   `restore_to_empty()` strictly refuses non-empty target directories and corrupt snapshots.

## 3. Rollback Procedure (Interrupted Migration)

1. Halt the Bloodainer daemon/CLI process so no new writes occur.
2. Move the partially migrated state directory aside (do **not** delete until triage finishes).
3. Create a fresh empty state directory with mode `0700`.
4. Run `restore_to_empty(last_verified_backup_dir, new_state_dir)` and verify `rto_ms` and `restored_files`.
5. Restart against the restored state directory and verify health before resuming traffic.

## 4. Alpha / Beta / RC Pause Thresholds

Pause rollout immediately and collect a redacted support bundle if any threshold is breached:

| Gate | Alpha | Beta | RC / 1.0.0 |
| --- | --- | --- | --- |
| Snapshot verify failure rate | `> 0%` | `> 0%` | `> 0%` |
| Restore-to-empty failure | `> 0` | `> 0` | `> 0` |
| Measured RTO (`rto_ms`) | `> 300000 ms` | `> 180000 ms` | `> 60000 ms` |
| Crash / panic rate | `> 1%` | `> 0.2%` | `> 0.05%` |
| Unredacted secret in support bundle | `> 0` | `> 0` | `> 0` |

## 5. Incident Triage & Support Bundle

1. Capture a redacted diagnostic bundle without touching credentials or sockets:
   ```python
   from ops.backup_restore import create_support_bundle
   create_support_bundle(state_dir, "support-bundle.tar.gz")
   ```
2. `create_support_bundle()` scrubs:
   - `token=...`
   - `password=...`
   - `authorization: ...`
   - `bearer ...`
   - PEM private keys (`-----BEGIN ... PRIVATE KEY-----`)
3. Confirm the bundle contains only `[REDACTED]` placeholders before sharing.
4. Record the incident timestamp, manifest `schema_version`, measured `rto_ms`, and root cause in the release tracker.
