# Disposable Linux guest execution

Bloodainer runs a one-shot Linux ARM64 workload in Hypervisor.framework on Apple Silicon. Build with Blood 0.0.26 and ad-hoc sign with the supplied hypervisor entitlement before running the fixture.

```sh
export PATH="$HOME/.blood/bin:$PATH"
sh -n install.sh
blood check --all-errors
blood test
blood build -o bloodainer
codesign --sign - --entitlements entitlements.plist --force bloodainer
bash tests/verify_e2e.sh
bash tests/verify_guest_execution.sh /path/to/linux-virt-6.18.71-r0.apk /path/to/busybox-static.apk
```

The fixture checks the kernel APK against the digest in `scripts/fetch-kernel.sh` and the BusyBox supervisor APK against the digest in `scripts/build-workload-initramfs.sh`. It uses a private temporary directory copied from those inputs. It builds the scratch OCI image twice, changes its marker, runs the signed VM, compares raw output streams and status, rejects modified layer bytes, and checks three idle timer wakeups and guest UID and GID.

```sh
scripts/build-workload-initramfs.sh --base /path/to/busybox-static.apk /path/to/supervisor.gz
./bloodainer run-oci /path/to/Image /path/to/supervisor.gz /path/to/oci-layout image
./bloodainer run-stored /path/to/Image /path/to/supervisor.gz /path/to/state.tsv localhost/probe:latest 19
```

The operator supplies trusted kernel and supervisor artifacts. The guest OCI loader reads a matching Linux ARM64 index reference, verifies manifest, config and layer lengths and SHA-256 digests, verifies the uncompressed DiffID, and packs guest-only paths into the initramfs. It accepts one short-path tar or gzip layer with ordinary directories, files, earlier-file hardlinks and relative symlinks. Symlink ancestors, whiteouts, special files, additional layers and unsupported process config fields fail before boot. The fixed guest PATH is supported. Command arguments override OCI Cmd while preserving Entrypoint.

The PID 1 supervisor places the workload in a cgroup v2 with 64 MiB memory and 16 PIDs, creates mount, network, PID and UTS namespaces, and waits for the command. The launcher changes root and working directory, clears supplementary groups, drops to UID and GID 65534, sets no-new-privileges and executes inside the guest. The VM has no host mounts, disks or network adapter. The supervisor bounds output using file size limits, kills remaining cgroup tasks, removes the cgroup and reports separate streams and the guest wait status over PL011. Results require clean PSCI shutdown and successful HVF cleanup. A host watchdog limits boot and execution to 30 seconds.

This is a one-shot executor. The stock client lifecycle still requires attachment, concurrent wait, signal and exec delivery, and persistence for workload state and logs. Live ordinary memory reclamation remains gated off. The separate disposable balloon reporting benchmark is documented in [free-page reporting](engineering-review/free-page-reporting.md).
