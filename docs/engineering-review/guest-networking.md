# Disposable Linux guest networking

`guest-run <Image> <initramfs> [loopback-udp-port]` enables a single IPv4 UDP path when a nonzero port is supplied. The guest initramfs configures `eth0` at `10.0.2.15/24` and uses `10.0.2.2:<port>` to reach one explicitly selected host service at `127.0.0.1:<port>`. The kernel assigns the outbound host socket an ephemeral port. A connected socket admits replies from the selected peer, and each VM instance owns its socket and guest network stack. There is no host listener. The ordinary three-argument command continues to isolate the workload in its own network namespace.

The single-vCPU VMM processes split-ring DMA while the vCPU is stopped. It negotiates Virtio 1 with a fixed MAC, validates descriptor chains and publishes used entries before asserting the SPI 51 interrupt. The Blood packet classifier allows gateway ARP and IPv4 UDP to the selected port. Host readiness only wakes the vCPU out of Hypervisor.framework. The boot thread owns queue and socket service. `GUEST_NET` on stderr reports consumed TX frames, completed RX frames and dropped frames. It includes ARP and is available to callers of the disposable CLI. The Docker API has no integration with this path.

Build and sign the executable, then run the fixture with the pinned Alpine aarch64 kernel image, the matching linux-virt APK and the pinned BusyBox static APK:

```sh
python3 tests/verify_guest_net.py ./bloodainer ./Image ./busybox-static.apk ./linux-virt-6.18.71-r0.apk
```

The fixture loads virtio-mmio, failover, net_failover and virtio-net from the matching kernel package. It checks payload bytes in each direction through two disposable guest workloads on distinct dynamically allocated loopback service ports. It also covers a datagram queued across process stop/resume and a local socket bind conflict while a guest is active followed by successful reuse after SIGTERM.

The signed run with Linux 6.18.71 reported `tx=9 rx=2 drops=7` for each workload and passed the stop/resume and socket conflict/release checks. Blood check, all 30 Blood tests, and the existing E2E suite with private temporary paths also passed.

The standalone transport is IPv4 UDP guest-to-host access over loopback. The optional adapter below adds TCP and DNS support.

## Optional TCP and system DNS adapter

`guest-run-net <Image> <initramfs> <absolute-adapter-path> <outbound-tcp-port> <guest-service-port> <host-bind-port-or-0> <udp-port-or-0>` adds one TCP destination on guest gateway `10.0.2.2`, one published guest TCP port, and UDP address queries at `10.0.2.2:53`. An inbound bind is always scoped to `127.0.0.1`. Port zero requests an ephemeral port directly from the kernel. The CLI reports the actual port with `GUEST_NET_LISTEN` after binding. The UDP payload path can run alongside the adapter by selecting a service port other than 53. Standalone UDP uses the original interface.

The optional adapter is loaded from an explicit trusted path. It uses libslirp for TCP sequencing, retransmission, flow control and host sockets. A Blood allowlist admits only gateway ARP, the configured loopback TCP/UDP service, published TCP replies and resolver requests. The adapter owns no guest memory, communicates through a bounded nonblocking datagram pair and caps host TCP sockets at 32, including the listener. It handles one active IPv4 UDP DNS A or AAAA request via the macOS system resolver, with a three-second deadline. The fixture selects the resolver explicitly. Root filesystem resolver configuration is a caller responsibility. DNS TCP fallback, concurrent DNS requests and general DNS record types are open.

Build against a clean upstream libslirp 4.9.1 checkout and a local GLib prefix. The adapter shares the guest-run boundary through the versioned declarations in `native/ba_net_backend.h` and can be built without changing the ordinary Blood build.

```sh
bash scripts/build-net-adapter.sh /path/to/libslirp /opt/homebrew /tmp/ba-net-adapter.dylib
python3 tests/verify_guest_tcp.py ./bloodainer /tmp/ba-net-adapter.dylib ./Image ./busybox-static.apk ./linux-virt-6.18.71-r0.apk
```

Repeat both commands with `BA_NET_TEST_DROP_SYN_ACK=1` to build and verify a fixture that drops the first TCP SYN-ACK on the virtual link. The fixture uses only disposable loopback endpoints and requests the local hostname `localhost.` through the guest DNS transport. It covers exact payloads on two independent TCP streams, host-to-guest publishing, a reply after the host half-closes, bind conflict and port reuse. It also exchanges a UDP payload while the adapter is active. The signed normal and loss-injection runs passed with one resolver reply each. The loss run recorded one discarded SYN-ACK and completed both streams. One-second idle guest process samples measured 0–1% of one core at macOS process-time resolution. Standalone UDP and the isolated baseline E2E passed again.

General NAT, IPv6 transport, named services, production network policy and workload isolation, physical sleep/wake, and shared runtime API wiring remain open. The adapter uses the [libslirp forwarding and poll API](https://qemu.googlesource.com/libslirp/+/refs/tags/v4.9.1/src/libslirp.h) and [macOS DNS Service Discovery API](https://developer.apple.com/documentation/dnssd/dns-service-discovery-c).

## Stored OCI integration

`run-stored-net <Image> <base-initramfs> <state-path> <reference> <absolute-adapter-path> <guest-port> <host-port-or-0> [args...]` uses the same verified OCI resolution and unprivileged guest launcher as `run-stored`. The supervisor must include the matching guest kernel modules. This opt-in path publishes one guest TCP service on `127.0.0.1`. It leaves outbound TCP, UDP, and DNS disabled. The guest retains the disposable VM network namespace so its workload can reach the virtio device. It still runs with UID/GID 65534, no-new-privileges and the supervisor cgroup limits.

The Blood entry point is `run_verified_oci_published`. A child-process caller can parse `GUEST_NET_LISTEN address=127.0.0.1 port=N` from stderr after successful host binding. The notification precedes Linux boot and describes host listener readiness. Application readiness requires an independent payload-level check. Bind failure exits 125 without the notification. Guest stdout and stderr are delivered after execution, the listener is released on guest exit, and the existing one-shot watchdog bounds the execution window.

```sh
python3 tests/verify_stored_publish.py ./bloodainer /tmp/ba-net-adapter.dylib \
  ./Image ./busybox-static.apk ./linux-virt-6.18.71-r0.apk /path/to/docker /path/to/podman
```

The fixture creates a scratch OCI image containing a Linux ARM64 socket probe through stock Docker on a private engine socket. It verifies that Docker and remote Podman can inspect the image, probes both clients' publishing behavior, then runs two concurrent `run-stored-net` children sharing the stored image. Each listener serves a distinct unique guest marker before accepting a final byte from the host. The fixture checks the actual assigned ports, a competing bind while the first workload remains active, and successful reuse of both ports after exit. The initial signed run measured 0.0% of a core for each guest in one one-second idle sample at process-time resolution.

On the committed synchronous daemon, Docker rejected port bindings and remote Podman accepted create but exposed no port. Both clients' ordinary one-shot lifecycle tests passed. Run the publishing fixture with `--stock-live` before the positional arguments once the daemon owns child launch and active bindings. That mode requires both clients to inspect the actual dynamic port while the guest is still running and verifies a unique guest response and release after exit. Stock-client publishing and concurrent API inspect remain open. IPv6, service discovery and stronger workload network isolation also remain open.
