// Single-vCPU virtio-net transport. Guest RAM is accessed only outside hv_vcpu_run.
#ifndef BA_GUEST_NET_H
#define BA_GUEST_NET_H

#define BA_NET_FEATURES (BA_VIRTIO_VERSION_1 | (UINT64_C(1) << 5))
#define BA_NET_HEADER 12u
#define BA_NET_FRAME 1514u

extern uint64_t ba_guest_net_classify(const uint8_t *, uint64_t, uint64_t, uint64_t, uint64_t);

typedef struct {
    ba_report_queue queues[2];
    uint64_t features;
    uint32_t device_sel, driver_sel, queue_sel, status, interrupt;
    uint32_t tx, rx, drops;
    uint16_t host_port, guest_port;
    uint16_t tcp_port, published_port;
    int fd, backend_fd;
    uint8_t pending[BA_NET_FRAME];
    size_t pending_len;
} ba_guest_net;

static uint32_t ba_guest_net_read(const ba_guest_net *n, uint64_t off) {
    switch (off) {
        case 0x000: return 0x74726976;
        case 0x004: return 2;
        case 0x008: return 1;
        case 0x00c: return 0x424c4f44;
        case 0x010: return n->device_sel < 2 ? (uint32_t)(BA_NET_FEATURES >> (32 * n->device_sel)) : 0;
        case 0x034: return n->queue_sel < 2 ? BA_REPORT_QUEUE_CAP : 0;
        case 0x044: return n->queue_sel < 2 && n->queues[n->queue_sel].ready;
        case 0x060: return n->interrupt;
        case 0x070: return n->status;
        case 0x100: return 2;
        case 0x101: return 0x42;
        case 0x102: return 0xba;
        case 0x103: case 0x104: return 0;
        case 0x105: return 2;
        default: return 0;
    }
}

static void ba_guest_net_write(ba_guest_net *n, uint64_t off, uint32_t value) {
    switch (off) {
        case 0x014: n->device_sel = value; return;
        case 0x024: n->driver_sel = value; return;
        case 0x020:
            if (n->driver_sel < 2 && !(n->status & 8)) {
                const unsigned shift = 32 * n->driver_sel;
                n->features = (n->features & ~(UINT64_C(0xffffffff) << shift)) |
                              ((uint64_t)value << shift);
            }
            return;
        case 0x030: n->queue_sel = value; return;
        case 0x064: n->interrupt &= ~value; return;
        case 0x070:
            if (value == 0) {
                memset(n->queues, 0, sizeof(n->queues));
                n->features = n->device_sel = n->driver_sel = n->queue_sel = n->interrupt = 0;
                n->guest_port = 0;
                n->pending_len = 0;
            }
            if ((value & 8) && n->features != BA_NET_FEATURES) value &= ~8u;
            n->status = value;
            return;
        default: break;
    }
    if (n->queue_sel >= 2) return;
    ba_report_queue *q = &n->queues[n->queue_sel];
    if (off == 0x044 && value == 1 && !(n->status & 4)) q->ready = true;
    if (q->ready || (n->status & 4)) return;
    switch (off) {
        case 0x038: q->count = value; break;
        case 0x080: q->desc = (q->desc & ~UINT64_C(0xffffffff)) | value; break;
        case 0x084: q->desc = (q->desc & UINT64_C(0xffffffff)) | ((uint64_t)value << 32); break;
        case 0x090: q->avail = (q->avail & ~UINT64_C(0xffffffff)) | value; break;
        case 0x094: q->avail = (q->avail & UINT64_C(0xffffffff)) | ((uint64_t)value << 32); break;
        case 0x0a0: q->used = (q->used & ~UINT64_C(0xffffffff)) | value; break;
        case 0x0a4: q->used = (q->used & UINT64_C(0xffffffff)) | ((uint64_t)value << 32); break;
        default: break;
    }
}

static uint16_t ba_net_word(const uint8_t *p) {
    return ((uint16_t)p[0] << 8) | p[1];
}

static void ba_net_word_set(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static void ba_guest_net_tx(ba_guest_net *n, const uint8_t *frame, size_t size) {
    switch (ba_guest_net_classify(frame, size, n->host_port, n->tcp_port, n->published_port)) {
        case 1:
            if (n->backend_fd >= 0) {
                if (send(n->backend_fd, frame, size, 0) == (ssize_t)size) return;
                break;
            }
            if (!n->pending_len &&
                ba_net_build_arp_reply(frame, size, n->pending, sizeof(n->pending)) == 42) {
                n->pending_len = 42;
                return;
            }
            break;
        case 2: {
            const uint16_t port = ba_net_word(frame + 34);
            size_t len = ba_net_word(frame + 38) - 8u;
            if ((!n->guest_port || n->guest_port == port) &&
                send(n->fd, frame + 42, len, 0) == (ssize_t)len) {
                n->guest_port = port;
                return;
            }
            break;
        }
        case 3:
            if (send(n->backend_fd, frame, size, 0) == (ssize_t)size) return;
            break;
        default: break;
    }
    n->drops++;
}

static void ba_guest_net_receive(ba_guest_net *n) {
    if (n->pending_len) return;
    if (n->backend_fd >= 0) {
        ssize_t nbytes = recv(n->backend_fd, n->pending, sizeof(n->pending), 0);
        if (nbytes > 0) {
            n->pending_len = (size_t)nbytes;
            return;
        }
    }
    if (!n->guest_port) return;
    uint8_t *frame = n->pending;
    struct iovec iov = {.iov_base = frame + 42, .iov_len = sizeof(n->pending) - 42};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    ssize_t len = recvmsg(n->fd, &msg, 0);
    if (len < 0) return;
    if (msg.msg_flags & MSG_TRUNC) {
        n->drops++;
        return;
    }
    static const uint8_t header[] = {
        2,0x42,0xba,0,0,2, 2,0x42,0xba,0,0,1, 8,0,
        0x45,0,0,0, 0,0,0x40,0, 64,17,0,0, 10,0,2,2, 10,0,2,15,
        0,0,0,0,0,0,0,0
    };
    memcpy(frame, header, sizeof(header));
    ba_net_word_set(frame + 16, 28 + len);
    uint32_t sum = 0;
    for (unsigned i = 14; i < 34; i += 2) sum += ba_net_word(frame + i);
    sum = (sum & 0xffffu) + (sum >> 16);
    ba_net_word_set(frame + 24, ~(uint16_t)sum);
    ba_net_word_set(frame + 34, n->host_port);
    ba_net_word_set(frame + 36, n->guest_port);
    ba_net_word_set(frame + 38, 8 + len);
    n->pending_len = 42 + len;
}

// Validate the complete chain before any write or host I/O.
static int ba_guest_net_queue(ba_guest_net *n, unsigned queue, uint8_t *ram,
                              uint64_t base, uint64_t size) {
    ba_report_queue *q = &n->queues[queue];
    if (!q->ready || (n->status & 15) != 15 || (n->status & 0xc0)) return 0;
    const uint32_t count = q->count;
    if (!count || count > BA_REPORT_QUEUE_CAP || (count & (count - 1)) ||
        (q->desc & 15) || (q->avail & 1) || (q->used & 3)) return -1;
    const ba_report_range rings[] = {
        {q->desc, q->desc + count * 16},
        {q->avail, q->avail + 4 + count * 2},
        {q->used, q->used + 4 + count * 8}
    };
    for (unsigned i = 0; i < 3; ++i) {
        if (rings[i].end < rings[i].start ||
            !ba_report_within(rings[i].start, rings[i].end - rings[i].start, base, size)) return -1;
        for (unsigned j = 0; j < i; ++j)
            if (ba_report_overlap(rings[i], rings[j])) return -1;
    }
    const uint8_t *descs = ram + (q->desc - base);
    const uint8_t *avail = ram + (q->avail - base);
    uint8_t *used = ram + (q->used - base);
    const uint16_t available = (uint16_t)(ba_report_get16(avail + 2) - q->completed);
    if (available > count) return -1;
    for (unsigned entry = 0; entry < available && (queue || n->pending_len); ++entry) {
        uint8_t bytes[BA_NET_HEADER + BA_NET_FRAME] = {0};
        ba_report_range chain[BA_REPORT_QUEUE_CAP];
        const uint16_t head = ba_report_get16(avail + 4 + 2 * (q->completed % count));
        uint16_t index = head;
        unsigned parts = 0;
        uint64_t length = 0;
        bool visited[BA_REPORT_QUEUE_CAP] = {0};
        for (;;) {
            if (index >= count || visited[index]) return -1;
            visited[index] = true;
            const uint8_t *d = descs + 16 * index;
            const uint64_t address = ba_report_load(d, 8);
            const uint32_t len = (uint32_t)ba_report_load(d + 8, 4);
            const uint16_t flags = ba_report_get16(d + 12);
            if ((flags & ~1u) != (queue ? 0u : 2u) ||
                !ba_report_within(address, len, base, size)) return -1;
            ba_report_range part = {address, address + len};
            if (!queue) {
                for (unsigned j = 0; j < 3; ++j)
                    if (ba_report_overlap(part, rings[j])) return -1;
                for (unsigned j = 0; j < parts; ++j)
                    if (ba_report_overlap(part, chain[j])) return -1;
            }
            chain[parts++] = part;
            length += len;
            if (!(flags & 1)) break;
            index = ba_report_get16(d + 14);
        }
        uint32_t written = 0;
        if (queue && length >= BA_NET_HEADER && length <= sizeof(bytes)) {
            size_t off = 0;
            for (unsigned i = 0; i < parts; ++i) {
                size_t len = chain[i].end - chain[i].start;
                memcpy(bytes + off, ram + (chain[i].start - base), len);
                off += len;
            }
            if (bytes[0] == 0 && bytes[1] == 0)
                ba_guest_net_tx(n, bytes + BA_NET_HEADER, length - BA_NET_HEADER);
            else n->drops++;
            n->tx++;
        } else if (!queue && length >= BA_NET_HEADER + n->pending_len) {
            bytes[10] = 1;
            memcpy(bytes + BA_NET_HEADER, n->pending, n->pending_len);
            written = BA_NET_HEADER + (uint32_t)n->pending_len;
            size_t off = 0;
            for (unsigned i = 0; i < parts && off < written; ++i) {
                size_t len = chain[i].end - chain[i].start;
                if (len > written - off) len = written - off;
                memcpy(ram + (chain[i].start - base), bytes + off, len);
                off += len;
            }
            n->rx++;
            n->pending_len = 0;
        } else {
            n->drops++;
        }
        uint8_t *element = used + 4 + 8 * (q->completed % count);
        ba_report_store(element, head, 4);
        ba_report_store(element + 4, written, 4);
        atomic_thread_fence(memory_order_release);
        ba_report_store(used + 2, ++q->completed, 2);
        if (!(ba_report_get16(avail) & 1)) n->interrupt = 1;
    }
    return 0;
}

static int ba_guest_net_service(ba_guest_net *n, uint8_t *ram, uint64_t base, uint64_t size) {
    ba_guest_net_receive(n);
    if (ba_guest_net_queue(n, 0, ram, base, size) ||
        ba_guest_net_queue(n, 1, ram, base, size) ||
        ba_guest_net_queue(n, 0, ram, base, size)) return -1;
    return hv_gic_set_spi(51, n->interrupt != 0) == HV_SUCCESS ? 0 : -1;
}
#endif
