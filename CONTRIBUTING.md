# Contributing to bloodainer

## Prerequisites
- macOS 15+ on Apple Silicon (arm64)
- Clang 16+ (Xcode Command Line Tools)
- [Blood](https://blood-lang.org) `0.0.26` (`export PATH="$HOME/.blood/bin:$PATH"`)
- Optional: Docker CLI (for live `tests/verify_e2e.sh` compatibility checks)

## Local Development Loop
```sh
blood check --all-errors
blood test
blood build -o bloodainer
codesign --sign - --entitlements entitlements.plist --force bloodainer
bash tests/verify_e2e.sh
```

## Engineering Rules
- Keep pure logic (`reclaim.blood`, `fdt.blood`, `kernel_image.blood`, `virtio_mmio.blood`, `json_util.blood`) free of FFI and covered by deterministic `blood test` unit tests.
- Keep `step_reclaim` zero-allocation (`@budget(max_heap_allocs: 0)`).
- Keep the C shim (`native/ba_shim.c`) minimal, overflow-checked, leak-free, and strictly bounded.
- Never introduce un-audited Blood TLS/crypto on security-sensitive paths.
