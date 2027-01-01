#!/bin/busybox sh
# Trusted initramfs supervisor. Workload receives neither a console fd nor /dev.
export PATH=/bin
bb=/bin/busybox
fail() {
    "$bb" poweroff -f
    exit 1
}

"$bb" mount -t devtmpfs devtmpfs /dev || fail
"$bb" mount -t proc proc /proc || fail
"$bb" mount -t sysfs sysfs /sys || fail
"$bb" mount -t cgroup2 cgroup2 /sys/fs/cgroup || fail
printf '+cpu +memory +pids\n' > /sys/fs/cgroup/cgroup.subtree_control || fail
cg=/sys/fs/cgroup/workload
"$bb" mkdir "$cg" || fail
printf '100000 100000\n' > "$cg/cpu.max" || fail
printf '67108864\n' > "$cg/memory.max" || fail
printf '16\n' > "$cg/pids.max" || fail

isolation=-mpnuf
case " $("$bb" cat /proc/cmdline) " in
    *" bloodainer.net=udp "*|*" bloodainer.net=local "*)
        for module in virtio_mmio failover net_failover virtio_net; do
            "$bb" insmod "/net-modules/$module.ko" || fail
        done
        "$bb" ip link set eth0 up || fail
        "$bb" ip addr add 10.0.2.15/24 dev eth0 || fail
        "$bb" ip route add default via 10.0.2.2 dev eth0 || true
        printf '0\n' > /proc/sys/net/ipv4/conf/all/rp_filter || true
        printf '0\n' > /proc/sys/net/ipv4/conf/eth0/rp_filter || true
        "$bb" mkdir -p /rootfs/etc || true
        printf 'nameserver 10.0.2.2\n' > /rootfs/etc/resolv.conf || true
        # The point-to-point link belongs to this disposable VM.
        isolation=-mpuf
        ;;
esac

# Optional validated virtio-fs bind mounts packed by the host (tag|target|mode per line).
if [ -f /bind ]; then
    [ -d /sys/module/virtio_mmio ] || "$bb" insmod /modules/virtio_mmio.ko || fail
    [ -d /sys/module/fuse ] || "$bb" insmod /modules/fuse.ko || fail
    [ -d /sys/module/virtiofs ] || "$bb" insmod /modules/virtiofs.ko || fail
    "$bb" sleep 0.2 || fail
    while IFS='|' read -r tag target mode; do
        [ -n "$tag" ] || continue
        "$bb" mkdir -p "/rootfs$target" || fail
        "$bb" mount -t virtiofs -o "$mode" "$tag" "/rootfs$target" || fail
    done < /bind
fi

# Optional persistent BAV1 exec/supervision agent when bundled in the initramfs.
if [ -x /bloodainer-agent ]; then
    for mod in virtio_mmio vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport; do
        if [ -f "/modules/$mod.ko" ]; then
            "$bb" insmod "/modules/$mod.ko" 2>/dev/null || true
        fi
    done
    /bloodainer-agent >/dev/null 2>&1 &
    agent_pid=$!
fi

# argv is generated as literal quoted shell words by the initramfs packer.
. /argv || fail
guest_path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
case "$1" in
    /*) ;;
    */*|'') fail ;;
    *)
        command="$1"
        shift
        executable=
        for dir in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do
            if [ -f "/rootfs$dir/$command" ] && [ -x "/rootfs$dir/$command" ]; then
                executable="$dir/$command"
                break
            fi
        done
        set -- "${executable:-/bin/$command}" "$@"
        ;;
esac
(
    printf '0\n' > "$cg/cgroup.procs" || exit 125
    ulimit -f 16 || exit 125
    exec "$bb" env -i PATH="$guest_path" HOME=/ \
        "$bb" unshare "$isolation" /bin/launch "$@"
) </dev/null >/out 2>/err &
child=$!
"$bb" mkdir -p /run || true
printf '%s\n' "$child" > /run/workload.pid || true
wait "$child"
status=$?
if [ -n "${agent_pid:-}" ]; then
    "$bb" kill "$agent_pid" 2>/dev/null || true
fi
if [ -f /bind ]; then
    while IFS='|' read -r tag target mode; do
        [ -n "$tag" ] || continue
        "$bb" umount "/rootfs$target" || true
    done < /bind
fi
printf '1\n' > "$cg/cgroup.kill" || fail
"$bb" rmdir "$cg" || fail
out=$("$bb" base64 -w 0 /out) || fail
err=$("$bb" base64 -w 0 /err) || fail
printf '\nBA-WORKLOAD-1\nBA-OUT %s\nBA-ERR %s\nBA-STATUS %s\n' "$out" "$err" "$status"
"$bb" poweroff -f
