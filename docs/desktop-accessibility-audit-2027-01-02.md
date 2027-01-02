# Bloodainer Desktop Accessibility Audit (2027-01-02)

Branch: `feat/wave15-desktop-a11y-polish`  
Base commit: `f539892c706578f9f4136bec9e0098081fdade37` (`engine-integration-v6`)

## Summary of Changes

1. **Tab / Tabpanel ARIA linkage (`desktop/index.html`)**
   - Added explicit `type="button"` to all `role="tab"` controls.
   - Verified strict 1:1 linkage across all 8 tabs (`Overview`, `Containers`, `Pods`, `Images`, `Volumes`, `Networks`, `Dynamic Resources`, `Settings`): every tab's `aria-controls` targets a `role="tabpanel"` whose `aria-labelledby` points back to that tab's `id`.
   - Added `role="alert"` on `#stale-banner` so engine-unreachable state is announced immediately.
   - Added `aria-describedby="confirm-text"` on `<dialog id="confirm-dialog">` and `aria-describedby="socket-hint"` on `<input id="socket-input">`.
   - Made inspect JSON `<pre>` boxes keyboard-scrollable (`tabindex="0"`) with descriptive `aria-label` attributes.

2. **Keyboard `Escape` & Focus Restoration (`desktop/app.js`)**
   - Added `openConfirmDialog` / `closeConfirmDialog` helpers capturing `lastTriggerEl`.
   - Wired both `cancel` (native modal Escape) and `keydown` (`Escape`) handlers on `#confirm-dialog` plus the Cancel button to close the dialog and restore focus to the triggering button (falling back to `#tab-containers` if the removed row button is detached after refresh).
   - Moved initial modal focus to `#confirm-cancel` on open to avoid accidental destructive confirmation.
   - Added `scope="col"` on table headers, `<caption class="sr-only">` per table, and row-specific `aria-label` text on action buttons (`Inspect`, `Start`, `Stop`, `Remove`).

3. **Contrast & Motion (`desktop/style.css`)**
   - **Bug fixed:** Dark-mode white text (`#ffffff`) on `--accent` (`#f97066`) measured **2.79:1** (failed WCAG 2.1 AA). Introduced `--accent-text` (`#ffffff` in light mode, `#0f1318` in dark mode) for `.brand-mark` and `.btn-primary`.
   - Increased `:focus-visible` outline thickness to `3px solid var(--focus)` with `2px` offset.
   - Added `dialog::backdrop` scrim and `.note-box` styling for honest host-metadata notices.
   - Verified `@media (prefers-reduced-motion: reduce)` rule remains present.

4. **Pods Tab (`desktop/app.py`, `desktop/index.html`, `desktop/app.js`)**
   - Added read-only proxy routes `GET /api/pods` -> `GET /libpod/pods/json` and `GET /api/pods/<id>/json` -> `GET /libpod/pods/<id>/json` with `_validate_resource_id` traversal protection and secret redaction.
   - Added the **Pods** tab and panel displaying honest `host-metadata` execution status and empty `SharedNamespaces: []` note when reported by the engine.

## Automated Checks Verified

Command executed against a freshly built and ad-hoc signed `bloodainer` binary in a disposable `0700` scratch directory (`/tmp/ba-w15ui-XXXXXX`):

```sh
BLOODAINER_BIN="$RUN_DIR/bloodainer" python3 -W error::ResourceWarning -m unittest -v tests/production/test_desktop.py
```

Result: `Ran 2 tests in 0.958s — OK` (zero `ResourceWarning`s).

| Check | Status | Notes |
| --- | --- | --- |
| 1:1 `role="tab"` / `role="tabpanel"` linkage (`aria-controls` / `aria-labelledby`) | Verified | All 8 tabs and panels validated |
| `Escape` / `cancel` handler & `lastTriggerEl` focus restoration in `app.js` | Verified | Static contract check in `test_accessible_reconcile` |
| `:focus-visible` and `@media (prefers-reduced-motion: reduce)` | Verified | Present in `desktop/style.css` |
| Semantic tables (`th.scope = "col"`, `sr-only` captions) & `role="alert"` | Verified | Checked in `test_accessible_reconcile` |
| Zero external CDN URLs (`https?://`) | Verified | Scanned `index.html`, `style.css`, `app.js` |
| CSRF `403` refusal on mutating endpoints | Verified | Tested against both mock and live signed daemon |
| Path traversal `400` refusal (incl. `/api/pods/..%2fetc/json`) | Verified | Tested in `test_accessible_reconcile` |
| Secret redaction (`api_key`, `Env` token entries) | Verified | `[REDACTED]` in unit and live proxy checks |
| Pods proxy against live signed `bloodainer` daemon | Verified | Created `desktop-demo-pod`, verified `/api/pods` & `/api/pods/desktop-demo-pod/json` (`ExecutionMode: "host-metadata"`, `SharedNamespaces: []`) |
| Loopback-only bind (`127.0.0.1`) & explicit `--socket` | Verified | Verified in both tests |
| Unreachable socket returns explicit `503` stale error | Verified | Verified after stopping live daemon |

### Verified Color Contrast Ratios (WCAG 2.1 AA >= 4.5:1)

| Theme | Foreground | Background | Ratio | Status |
| --- | --- | --- | ---: | --- |
| Light | `--text` (`#161b22`) | `--bg` (`#f6f7f9`) | 16.14:1 | Pass |
| Light | `--text` (`#161b22`) | `--surface` (`#ffffff`) | 17.30:1 | Pass |
| Light | `--muted` (`#525d6d`) | `--bg` (`#f6f7f9`) | 6.23:1 | Pass |
| Light | `--muted` (`#525d6d`) | `--surface` (`#ffffff`) | 6.68:1 | Pass |
| Light | `--accent` (`#b42318`) | `--surface` (`#ffffff`) | 6.57:1 | Pass |
| Light | `--accent-text` (`#ffffff`) | `--accent` (`#b42318`) | 6.57:1 | Pass |
| Light | `--accent-text` (`#ffffff`) | `--accent-hover` (`#912018`) | 8.66:1 | Pass |
| Light | `--ok-text` (`#065f46`) | `--ok-bg` (`#e7f6ec`) | 6.88:1 | Pass |
| Light | `--err-text` (`#b42318`) | `--err-bg` (`#fef3f2`) | 6.05:1 | Pass |
| Light | `--focus` (`#2563eb`) | `--surface` (`#ffffff`) | 5.17:1 | Pass |
| Dark | `--text` (`#e6edf3`) | `--bg` (`#0f1318`) | 15.77:1 | Pass |
| Dark | `--text` (`#e6edf3`) | `--surface` (`#171d24`) | 14.36:1 | Pass |
| Dark | `--muted` (`#9aa7b5`) | `--bg` (`#0f1318`) | 7.61:1 | Pass |
| Dark | `--muted` (`#9aa7b5`) | `--surface` (`#171d24`) | 6.92:1 | Pass |
| Dark | `--accent` (`#f97066`) | `--surface` (`#171d24`) | 6.09:1 | Pass |
| Dark | `--accent-text` (`#0f1318`) | `--accent` (`#f97066`) | 6.69:1 | Pass |
| Dark | `--accent-text` (`#0f1318`) | `--accent-hover` (`#f04438`) | 4.96:1 | Pass |
| Dark | `--ok-text` (`#6ee7b7`) | `--ok-bg` (`#052e23`) | 9.69:1 | Pass |
| Dark | `--err-text` (`#fda29b`) | `--err-bg` (`#3b1214`) | 8.43:1 | Pass |
| Dark | `--focus` (`#60a5fa`) | `--surface` (`#171d24`) | 6.67:1 | Pass |

## Manual Checks Pending (Not Executed in Headless Worker)

The following require an interactive macOS desktop session with Safari/Chrome and VoiceOver enabled:

- [ ] Keyboard-only tablist walkthrough (`ArrowLeft`, `ArrowRight`, `Home`, `End`) including the new **Pods** tab and confirming roving `tabindex` order.
- [ ] VoiceOver rotor announcement check for table captions, row-level action button labels (`Inspect container …`, `Inspect pod …`), and live region updates (`#live-status`, `#stale-banner` `role="alert"`).
- [ ] Interactive modal `<dialog>` verification: open Remove dialog, press `Escape`, confirm dialog closes and focus visibly returns to the exact triggering `Remove` button; repeat with destructive removal and confirm focus falls back cleanly to the `Containers` tab.
- [ ] Visual inspection of `:focus-visible` outlines and light/dark themes at 200% browser zoom and narrow viewport widths.
- [ ] Verification with macOS System Settings -> Accessibility -> Display -> Reduce motion enabled.
