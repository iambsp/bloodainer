# Runtime Controls Independent Verification Evidence

- **Date:** 2026-12-31
- **Host:** Apple Silicon (`arm64`, macOS 27.3.1, build `26C91`, `Darwin 27.3.0`)
- **Toolchain:** `blood 0.0.26 (#26b18274)`, ad-hoc `codesign` with `com.apple.security.hypervisor`
- **Guest Artifacts Used:**
  - `/tmp/bloodainer-kernel/Image` (`688bddc50a8df6972ec29014bfca87393acb38e2a39ceebbc8fdab90873aa3e6`)
  - `/tmp/bloodainer-kernel/linux-virt-6.18.71-r0.apk` (`e17336fb4cae37b378595d0853c700af8a2336707f219b94308439c8a10e73a0`)
  - `/tmp/bloodainer-kernel/busybox-static.apk` (`7da9066dac6d32fd2f308b6f43940efa04c2b96efb139a9900fa322cb65b9363`)
  - `/tmp/ba-workload-base.gz` (`d63b9df0e535c30a3fbf9473f4be0d6e208bec6c7e94fd54044d3667bf275e05`)
- **Checks:** `blood check --all-errors` ok, `blood test` `45/45` passed (including `log_redaction_tests.blood`), `tests/verify_guest_execution.sh` passed live on ARM64 Linux `6.18.71`, `tests/verify_runtime_controls.py` passed.

## Control Matrix (Source Observations vs. Live Measurements)

| Control | Source Observation | Live Measurement |
| :--- | :--- | :--- |
| Guest supervisor vs OCI workload identity | `guest/run-init.sh` runs as PID 1 root; `guest/launch.S` runs `chroot("/rootfs")`, `chdir("/")`, `setgroups(0, NULL)`, `setresgid(65534)`, `setresuid(65534)`, `PR_SET_NO_NEW_PRIVS`, `SECCOMP_MODE_FILTER`, then `execve`. | `verify_guest_execution.sh` confirmed guest UID `65534`, GID `65534`, no `/dev/console`, no `/proc/self`, three timer wakeups (`0.947s` wall, `0.178s` host CPU), clean exit. |
| Namespace separation | `guest/run-init.sh` runs `unshare -mpnuf` (or `-mpuf` when `bloodainer.net=udp\|local` is passed). | Live guest execution succeeded under `unshare -mpnuf`. |
| `no_new_privs` | `guest/launch.S` executes `prctl(38, 1, 0, 0, 0)`; `oci-spec` emits `"noNewPrivileges": true`. | Live guest `run-oci` probes (`first`, `repeat`, `changed`) succeeded with `no_new_privs` enabled. |
| `seccomp` | `guest/launch.S` installs a 15-instruction relocation-free BPF `SECCOMP_MODE_FILTER` blocking `io_uring_setup`, `io_uring_enter`, `io_uring_register`, `kexec_load`, `init_module`, `delete_module`, `finit_module`, `bpf`, `ptrace`, `perf_event_open`, `userfaultfd`, and `reboot` with `SECCOMP_RET_ERRNO \| EPERM`. | Live guest `run-oci` probes (`first`, `repeat`, `changed`) and `timer.gz` succeeded with the BPF filter installed by `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)`. |
| cgroup v2 CPU, memory, PID limits | `guest/run-init.sh` enables `+cpu +memory +pids` in `cgroup.subtree_control`, sets `cpu.max="100000 100000"`, `memory.max=67108864`, and `pids.max=16`. | Live guest kernel accepted `+cpu +memory +pids` and wrote `cpu.max`, `memory.max`, and `pids.max` without failing. |
| Mount scope & read-only behavior | `guest/run-init.sh` passes no `/dev` or console fd to workload; `oci-spec` emits `"readonly": true`. | Live guest confirmed `! -e /dev/console` and `! -e /proc/self`. |
| Local socket ownership | `docker_api.blood` uses `Unix.listen_with_mode(sock_path, 128, 0o600)`; `native/ba_shim.c` checks `getpeereid`. | Two concurrent live sockets confirmed `mode=0o600` and owner UID `501`. |
| Loopback defaults | `docker_api.blood` now validates `HostConfig.PortBindings` and `portmappings` in `handle_docker_http` *before* `st.next_seq += 1` (unconfigured clients) in addition to `one_shot_create` (configured clients). | Live test on 2 concurrent unconfigured `docker-api` daemons confirmed `HostIp: "0.0.0.0"` returns `501`, leaves `/containers/json?all=true` empty (`[]`), and `HostIp: "127.0.0.1"` returns `201`. |
| Verified inputs | `scripts/fetch-kernel.sh` and `scripts/build-workload-initramfs.sh` verify SHA-256 digests. | Live test rejected modified same-size OCI layer bytes before VM startup (`returncode=125`). |
| Log redaction | Connected `redact_log_line` in `json_util.blood` to daemon diagnostic `eprintln` sinks in `docker_api.blood` (`API $method $path`, `BUILDKIT_UPGRADE rejected: $error`, `listen_with_mode(0600) failed: $path`). Application `stdout`/`stderr` streams (`one_shot_send_logs`) are preserved unmodified. | Unit-tested in `log_redaction_tests.blood` (`45/45` passed) and verified live in `verify_runtime_controls.py` (`GET /_bloodainer/diag/token=SYNTH_DIAG_SECRET_99` masked as `token=[REDACTED]` in daemon stderr with no secret leak). |
| Cleanup | `guest/run-init.sh` writes `1` to `cgroup.kill`, removes `$cg`, and runs `poweroff -f`. | Live `run-oci` probes and concurrent `vm-smoke` / `docker-api` runs exited cleanly with HVF cleanup. |
| Two concurrent private workloads | — | Live: 2 concurrent `docker-api` daemons (`0600`, owner UID) and 2 concurrent HVF `vm-smoke` VMs exited `0`. |

## Reproducible Signed Regression Command

```sh
export PATH="$HOME/.blood/bin:$PATH"
blood check --all-errors && blood test && blood build -o bloodainer && \
  codesign --sign - --entitlements entitlements.plist --force bloodainer && \
  python3 tests/verify_runtime_controls.py ./bloodainer && \
  bash tests/verify_guest_execution.sh /tmp/bloodainer-kernel/linux-virt-6.18.71-r0.apk /tmp/bloodainer-kernel/busybox-static.apk
```

## Automated Regression Coverage

- [verify_runtime_controls.py](file:///Users/bhabani/orca/workspaces/bloodainer/runtime-controls/tests/verify_runtime_controls.py)
- [log_redaction_tests.blood](file:///Users/bhabani/orca/workspaces/bloodainer/runtime-controls/log_redaction_tests.blood)
- [verify_guest_execution.sh](file:///Users/bhabani/orca/workspaces/bloodainer/runtime-controls/tests/verify_guest_execution.sh)
