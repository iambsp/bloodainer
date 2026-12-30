# Disposable Linux guest networking

`guest-run <Image> <initramfs> [loopback-udp-port]` enables a single IPv4 UDP path when a nonzero port is supplied. The guest initramfs configures `eth0` at `10.0.2.15/24` and uses `10.0.2.2:<port>` to reach one explicitly selected host service at `127.0.0.1:<port>`. The kernel assigns the outbound host socket an ephemeral port. A connected socket admits replies from the selected peer, and each VM instance owns its socket and guest network stack. There is no host listener. The ordinary three-argument command continues to isolate the workload in its own network namespace.

The single-vCPU VMM processes split-ring DMA while the vCPU is stopped. It negotiates Virtio 1 with a fixed MAC, validates descriptor chains and publishes used entries before asserting the SPI 51 interrupt. The Blood packet classifier allows gateway ARP and IPv4 UDP to the selected port. Host readiness only wakes the vCPU out of Hypervisor.framework. The boot thread owns queue and socket service. `GUEST_NET` on stderr reports consumed TX frames, completed RX frames and dropped frames. It includes ARP and is available to callers of the disposable CLI. The Docker API has no integration with this path.

Build and sign the executable, then run the fixture with the pinned Alpine aarch64 kernel image, the matching linux-virt APK and the pinned BusyBox static APK:

```sh
python3 tests/verify_guest_net.py ./bloodainer ./Image ./busybox-static.apk ./linux-virt-6.18.71-r0.apk
```

The fixture loads virtio-mmio, failover, net_failover and virtio-net from the matching kernel package. It checks payload bytes in each direction through two disposable guest workloads on distinct dynamically allocated loopback service ports. It also covers a datagram queued across process stop/resume and a local socket bind conflict while a guest is active followed by successful reuse after SIGTERM.

The signed run with Linux 6.18.71 reported `tx=9 rx=2 drops=7` for each workload and passed the stop/resume and socket conflict/release checks. Blood check, all 30 Blood tests, and the existing E2E suite with private temporary paths also passed.

IPv4 UDP guest-to-host access over loopback is the tested transport. General outbound NAT, host-network namespace mode, macOS DNS and service-name resolution, TCP, IPv6, published inbound ports, concurrent guest workloads, and physical macOS sleep/wake remain open.
