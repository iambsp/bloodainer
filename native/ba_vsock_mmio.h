#ifndef BA_VSOCK_MMIO_H
#define BA_VSOCK_MMIO_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BA_VSOCK_QUEUE_CAP      256u
#define BA_VSOCK_VIRTIO_V1      (UINT64_C(1) << 32)
#define BA_VSOCK_GUEST_CID      3u
#define BA_VSOCK_HOST_CID       2u
#define BA_VSOCK_HOST_PORT      40000u
#define BA_VSOCK_GUEST_PORT     1024u
#define BA_VSOCK_BUF_ALLOC      65536u
#define BA_VSOCK_MAX_PAYLOAD    65536u

#define BA_VSOCK_HDR_LEN        44u
#define BA_VSOCK_TYPE_STREAM    1u

#define BA_VSOCK_OP_INVALID         0u
#define BA_VSOCK_OP_REQUEST         1u
#define BA_VSOCK_OP_RESPONSE        2u
#define BA_VSOCK_OP_RST             3u
#define BA_VSOCK_OP_SHUTDOWN        4u
#define BA_VSOCK_OP_RW              5u
#define BA_VSOCK_OP_CREDIT_UPDATE   6u
#define BA_VSOCK_OP_CREDIT_REQUEST  7u

#define BA_VSOCK_DESC_F_NEXT    1u
#define BA_VSOCK_DESC_F_WRITE   2u

#define BA_BAV1_MAGIC           0x42415631u
#define BA_BAV1_HDR_LEN         16u
#define BA_BAV1_KIND_CONTROL    1u

typedef struct {
    uint64_t desc, avail, used;
    uint32_t count;
    uint16_t last_avail;
    uint16_t last_used;
    bool ready;
} ba_vsock_vq_t;

typedef struct {
    uint64_t src_cid;
    uint64_t dst_cid;
    uint32_t src_port;
    uint32_t dst_port;
    uint32_t len;
    uint16_t type;
    uint16_t op;
    uint32_t flags;
    uint32_t buf_alloc;
    uint32_t fwd_cnt;
} __attribute__((packed)) ba_vsock_pkt_hdr_t;

typedef struct {
    ba_vsock_vq_t queues[3]; // 0=RX, 1=TX, 2=EVENT
    uint64_t driver_features;
    uint32_t device_sel, driver_sel, queue_sel;
    uint32_t status, interrupt_status;
    uint32_t notifies;

    // Packet counters for verification
    uint64_t tx_pkts;
    uint64_t rx_pkts;
    uint64_t rx_used;
    uint64_t tx_used;
    uint64_t irqs;
    uint64_t event_notifies;
    uint32_t peer_buf_alloc;
    uint32_t peer_fwd_cnt;
    uint32_t host_fwd_cnt;
    uint32_t last_credit_fwd_cnt;
    uint64_t next_retry_ns;
    uint32_t retry_count;
    uint32_t max_retries;
    bool retry_armed;

    // Live probe state machine
    // 0=idle, 1=req_sent, 2=connected, 3=ping_sent, 4=pong_verified, 5=poweroff_sent, 6=done, 99=failed
    int probe_state;
    bool probe_enabled;
    bool marker_verified;
    char marker[128];
    uint8_t rx_accum[4096];
    uint32_t rx_accum_len;
    bool irq_pending;
} ba_vsock_dev_t;

static inline uint16_t ba_vs_get16(const uint8_t *p) {
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t ba_vs_get32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void ba_vs_put16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void ba_vs_put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFu);
    p[1] = (uint8_t)((v >> 8) & 0xFFu);
    p[2] = (uint8_t)((v >> 16) & 0xFFu);
    p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void ba_vs_put64(uint8_t *p, uint64_t v) {
    ba_vs_put32(p, (uint32_t)(v & 0xFFFFFFFFull));
    ba_vs_put32(p + 4, (uint32_t)(v >> 32));
}

static inline bool ba_vs_range_ok(uint64_t addr, uint64_t len, uint64_t ram_base, uint64_t ram_sz) {
    if (addr < ram_base) return false;
    uint64_t off = addr - ram_base;
    if (off > ram_sz) return false;
    return len <= ram_sz - off;
}

static inline bool ba_vs_vq_valid(const ba_vsock_vq_t *q, uint64_t ram_base, uint64_t ram_sz) {
    if (!q->ready || q->count == 0 || q->count > BA_VSOCK_QUEUE_CAP) return false;
    if ((q->count & (q->count - 1u)) != 0u) return false;
    uint64_t desc_bytes = (uint64_t)q->count * 16ull;
    uint64_t avail_bytes = 6ull + (uint64_t)q->count * 2ull;
    uint64_t used_bytes = 6ull + (uint64_t)q->count * 8ull;
    return ba_vs_range_ok(q->desc, desc_bytes, ram_base, ram_sz) &&
           ba_vs_range_ok(q->avail, avail_bytes, ram_base, ram_sz) &&
           ba_vs_range_ok(q->used, used_bytes, ram_base, ram_sz);
}

static inline void ba_vsock_init(ba_vsock_dev_t *d, const char *marker) {
    memset(d, 0, sizeof(*d));
    d->max_retries = 100u;
    if (marker && marker[0] != '\0') {
        size_t n = strlen(marker);
        if (n >= sizeof(d->marker)) n = sizeof(d->marker) - 1;
        memcpy(d->marker, marker, n);
        d->marker[n] = '\0';
        d->probe_enabled = true;
    }
}

static inline uint32_t ba_vsock_mmio_read(const ba_vsock_dev_t *d, uint64_t off) {
    switch (off) {
        case 0x000: return 0x74726976u; // "virt"
        case 0x004: return 2u;          // virtio-mmio v2
        case 0x008: return 19u;         // VIRTIO_ID_VSOCK
        case 0x00C: return 0x424C4F44u; // "BLOD"
        case 0x010:
            if (d->device_sel == 0) return 0u;
            if (d->device_sel == 1) return 1u; // VIRTIO_F_VERSION_1 (bit 32)
            return 0u;
        case 0x034: return (d->queue_sel < 3u) ? BA_VSOCK_QUEUE_CAP : 0u;
        case 0x044: return (d->queue_sel < 3u && d->queues[d->queue_sel].ready) ? 1u : 0u;
        case 0x060: return d->interrupt_status;
        case 0x070: return d->status;
        case 0x100: return BA_VSOCK_GUEST_CID;
        case 0x104: return 0u;
        default:    return 0u;
    }
}

static inline void ba_vsock_mmio_write(ba_vsock_dev_t *d, uint64_t off, uint32_t val) {
    switch (off) {
        case 0x014: d->device_sel = val; return;
        case 0x024: d->driver_sel = val; return;
        case 0x020:
            if (d->driver_sel < 2u && !(d->status & 8u)) {
                unsigned shift = 32u * d->driver_sel;
                d->driver_features = (d->driver_features & ~(UINT64_C(0xFFFFFFFF) << shift)) |
                                     ((uint64_t)val << shift);
            }
            return;
        case 0x030: d->queue_sel = val; return;
        case 0x050: d->notifies++; return;
        case 0x064: d->interrupt_status &= ~val; return;
        case 0x070:
            if (val == 0u) {
                memset(d->queues, 0, sizeof(d->queues));
                d->driver_features = 0;
                d->device_sel = d->driver_sel = d->queue_sel = 0;
                d->interrupt_status = 0;
                d->irq_pending = false;
            }
            if ((val & 8u) && !(d->driver_features & BA_VSOCK_VIRTIO_V1)) {
                val &= ~8u;
            }
            d->status = val;
            return;
        default: break;
    }
    if (d->queue_sel >= 3u) return;
    ba_vsock_vq_t *q = &d->queues[d->queue_sel];
    if (off == 0x044) {
        if (val == 0u) {
            q->ready = false;
            q->last_avail = 0;
            q->last_used = 0;
        } else if (val == 1u) {
            q->ready = true;
        }
        return;
    }
    if (q->ready) return;
    switch (off) {
        case 0x038: q->count = val; break;
        case 0x080: q->desc  = (q->desc  & ~UINT64_C(0xFFFFFFFF)) | val; break;
        case 0x084: q->desc  = (uint32_t)q->desc  | ((uint64_t)val << 32); break;
        case 0x090: q->avail = (q->avail & ~UINT64_C(0xFFFFFFFF)) | val; break;
        case 0x094: q->avail = (uint32_t)q->avail | ((uint64_t)val << 32); break;
        case 0x0A0: q->used  = (q->used  & ~UINT64_C(0xFFFFFFFF)) | val; break;
        case 0x0A4: q->used  = (uint32_t)q->used  | ((uint64_t)val << 32); break;
        default: break;
    }
}

// Push one packet (44-byte hdr + optional payload) into guest RX queue (queue 0).
static inline bool ba_vsock_push_rx(ba_vsock_dev_t *d, uint8_t *hva, uint64_t ram_base, uint64_t ram_sz,
                                    const ba_vsock_pkt_hdr_t *hdr, const uint8_t *payload, uint32_t plen) {
    ba_vsock_vq_t *q = &d->queues[0];
    if (!ba_vs_vq_valid(q, ram_base, ram_sz)) return false;
    if (plen > BA_VSOCK_MAX_PAYLOAD) return false;

    uint8_t *avail = hva + (q->avail - ram_base);
    uint16_t avail_idx = ba_vs_get16(avail + 2);
    if (avail_idx == q->last_avail) return false; // no guest RX buffer posted

    uint16_t head = ba_vs_get16(avail + 4 + (uint32_t)(q->last_avail % q->count) * 2u);
    if (head >= q->count) return false;

    // Encode 44-byte header + payload into contiguous staging buffer
    uint8_t pkt[BA_VSOCK_HDR_LEN + 2048];
    if (plen > 2048u) return false;
    ba_vs_put64(pkt + 0,  hdr->src_cid);
    ba_vs_put64(pkt + 8,  hdr->dst_cid);
    ba_vs_put32(pkt + 16, hdr->src_port);
    ba_vs_put32(pkt + 20, hdr->dst_port);
    ba_vs_put32(pkt + 24, hdr->len);
    ba_vs_put16(pkt + 28, hdr->type);
    ba_vs_put16(pkt + 30, hdr->op);
    ba_vs_put32(pkt + 32, hdr->flags);
    ba_vs_put32(pkt + 36, hdr->buf_alloc);
    ba_vs_put32(pkt + 40, hdr->fwd_cnt);
    if (plen > 0 && payload) memcpy(pkt + BA_VSOCK_HDR_LEN, payload, plen);
    uint32_t total = BA_VSOCK_HDR_LEN + plen;

    // Copy into writable descriptor chain
    uint8_t *desc_tbl = hva + (q->desc - ram_base);
    uint16_t idx = head;
    uint32_t copied = 0;
    for (unsigned step = 0; step < q->count && copied < total; ++step) {
        const uint8_t *de = desc_tbl + (uint32_t)idx * 16u;
        uint64_t addr = (uint64_t)ba_vs_get32(de + 0) | ((uint64_t)ba_vs_get32(de + 4) << 32);
        uint32_t len  = ba_vs_get32(de + 8);
        uint16_t flags = ba_vs_get16(de + 12);
        uint16_t next = ba_vs_get16(de + 14);
        if ((flags & BA_VSOCK_DESC_F_WRITE) && len > 0) {
            if (!ba_vs_range_ok(addr, len, ram_base, ram_sz)) return false;
            uint32_t chunk = total - copied;
            if (chunk > len) chunk = len;
            memcpy(hva + (addr - ram_base), pkt + copied, chunk);
            copied += chunk;
        }
        if (!(flags & BA_VSOCK_DESC_F_NEXT)) break;
        if (next >= q->count) return false;
        idx = next;
    }
    if (copied < total) return false;

    q->last_avail++;
    uint8_t *used = hva + (q->used - ram_base);
    uint32_t slot = (uint32_t)(q->last_used % q->count);
    ba_vs_put32(used + 4 + slot * 8u, head);
    ba_vs_put32(used + 4 + slot * 8u + 4, total);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    q->last_used++;
    ba_vs_put16(used + 2, q->last_used);

    d->rx_pkts++;
    d->rx_used++;
    d->interrupt_status |= 1u;
    d->irq_pending = true;
    return true;
}

static inline bool ba_vsock_send_op(ba_vsock_dev_t *d, uint8_t *hva, uint64_t ram_base, uint64_t ram_sz,
                                    uint16_t op, const uint8_t *payload, uint32_t plen) {
    ba_vsock_pkt_hdr_t h;
    memset(&h, 0, sizeof(h));
    h.src_cid = BA_VSOCK_HOST_CID;
    h.dst_cid = BA_VSOCK_GUEST_CID;
    h.src_port = BA_VSOCK_HOST_PORT;
    h.dst_port = BA_VSOCK_GUEST_PORT;
    h.len = plen;
    h.type = BA_VSOCK_TYPE_STREAM;
    h.op = op;
    h.buf_alloc = BA_VSOCK_BUF_ALLOC;
    h.fwd_cnt = d->host_fwd_cnt;
    return ba_vsock_push_rx(d, hva, ram_base, ram_sz, &h, payload, plen);
}

static inline bool ba_vsock_send_bav1(ba_vsock_dev_t *d, uint8_t *hva, uint64_t ram_base, uint64_t ram_sz,
                                      uint8_t kind, const char *text) {
    uint32_t tlen = (uint32_t)strlen(text);
    uint8_t frame[BA_BAV1_HDR_LEN + 512];
    if (tlen > 512u) return false;
    ba_vs_put32(frame + 0, BA_BAV1_MAGIC);
    ba_vs_put32(frame + 4, 0u);
    frame[8] = kind;
    frame[9] = 0u;
    ba_vs_put16(frame + 10, 0u);
    ba_vs_put32(frame + 12, tlen);
    memcpy(frame + BA_BAV1_HDR_LEN, text, tlen);
    return ba_vsock_send_op(d, hva, ram_base, ram_sz, BA_VSOCK_OP_RW, frame, BA_BAV1_HDR_LEN + tlen);
}

static inline void ba_vsock_handle_guest_pkt(ba_vsock_dev_t *d, uint8_t *hva, uint64_t ram_base, uint64_t ram_sz,
                                             const ba_vsock_pkt_hdr_t *hdr, const uint8_t *payload, uint32_t plen) {
    d->tx_pkts++;
    d->peer_buf_alloc = hdr->buf_alloc;
    d->peer_fwd_cnt = hdr->fwd_cnt;

    if (hdr->op == BA_VSOCK_OP_CREDIT_REQUEST) {
        d->last_credit_fwd_cnt = d->host_fwd_cnt;
        (void)ba_vsock_send_op(d, hva, ram_base, ram_sz, BA_VSOCK_OP_CREDIT_UPDATE, NULL, 0);
        return;
    }
    if (hdr->op == BA_VSOCK_OP_RESPONSE && d->probe_state == 1) {
        fprintf(stderr, "VSOCK_HOST connected cid=%llu port=%u -> guest cid=%llu port=%u\n",
                (unsigned long long)hdr->dst_cid, (unsigned)hdr->dst_port,
                (unsigned long long)hdr->src_cid, (unsigned)hdr->src_port);
        d->probe_state = 2;
        d->retry_armed = false;
        return;
    }
    if (hdr->op == BA_VSOCK_OP_RW && plen > 0) {
        d->host_fwd_cnt += plen;
        if (d->host_fwd_cnt - d->last_credit_fwd_cnt >= (BA_VSOCK_BUF_ALLOC / 2u)) {
            d->last_credit_fwd_cnt = d->host_fwd_cnt;
            (void)ba_vsock_send_op(d, hva, ram_base, ram_sz, BA_VSOCK_OP_CREDIT_UPDATE, NULL, 0);
        }
        if (d->rx_accum_len + plen <= sizeof(d->rx_accum)) {
            memcpy(d->rx_accum + d->rx_accum_len, payload, plen);
            d->rx_accum_len += plen;
        }
        // Try parsing BAV1 control frame
        if (d->rx_accum_len >= BA_BAV1_HDR_LEN) {
            uint32_t magic = ba_vs_get32(d->rx_accum + 0);
            uint32_t flen = ba_vs_get32(d->rx_accum + 12);
            if (magic == BA_BAV1_MAGIC && d->rx_accum_len >= BA_BAV1_HDR_LEN + flen) {
                char msg[513];
                uint32_t cpy = flen < 512u ? flen : 512u;
                memcpy(msg, d->rx_accum + BA_BAV1_HDR_LEN, cpy);
                msg[cpy] = '\0';
                uint32_t consumed = BA_BAV1_HDR_LEN + flen;
                memmove(d->rx_accum, d->rx_accum + consumed, d->rx_accum_len - consumed);
                d->rx_accum_len -= consumed;
                fprintf(stderr, "VSOCK_HOST rx_control: %s", msg);
                if (d->probe_state == 3 && strstr(msg, d->marker) != NULL) {
                    d->marker_verified = true;
                    d->probe_state = 4;
                    fprintf(stderr, "VSOCK_HOST marker_verified=%s\n", d->marker);
                } else if (d->probe_state == 5) {
                    d->probe_state = 6;
                    fprintf(stderr, "VSOCK_HOST poweroff_ack=1\n");
                }
            }
        }
        return;
    }
    if (hdr->op == BA_VSOCK_OP_RST && d->probe_state == 1) {
        // Guest agent might not have called bind()/listen() yet; back off 10ms with bounded retries.
        if (d->retry_count >= d->max_retries) {
            d->retry_armed = false;
            d->probe_state = 99;
            fprintf(stderr, "VSOCK_HOST retry_deadline_exceeded retries=%u\n", d->retry_count);
            return;
        }
        d->retry_count++;
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t now = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
        d->next_retry_ns = now + 10000000ull;
        d->retry_armed = true;
        d->probe_state = 0;
        return;
    }
}

static inline void ba_vsock_process_tx(ba_vsock_dev_t *d, uint8_t *hva, uint64_t ram_base, uint64_t ram_sz) {
    ba_vsock_vq_t *q = &d->queues[1];
    if (!ba_vs_vq_valid(q, ram_base, ram_sz)) return;

    uint8_t *avail = hva + (q->avail - ram_base);
    uint16_t avail_idx = ba_vs_get16(avail + 2);
    uint8_t *desc_tbl = hva + (q->desc - ram_base);
    uint8_t *used = hva + (q->used - ram_base);
    bool did_work = false;

    for (unsigned budget = 0; budget < q->count && q->last_avail != avail_idx; ++budget) {
        uint16_t head = ba_vs_get16(avail + 4 + (uint32_t)(q->last_avail % q->count) * 2u);
        if (head >= q->count) break;
        q->last_avail++;

        uint8_t pkt[BA_VSOCK_HDR_LEN + 2048];
        uint32_t total = 0;
        uint16_t idx = head;
        for (unsigned step = 0; step < q->count; ++step) {
            const uint8_t *de = desc_tbl + (uint32_t)idx * 16u;
            uint64_t addr = (uint64_t)ba_vs_get32(de + 0) | ((uint64_t)ba_vs_get32(de + 4) << 32);
            uint32_t len  = ba_vs_get32(de + 8);
            uint16_t flags = ba_vs_get16(de + 12);
            uint16_t next = ba_vs_get16(de + 14);
            if (!(flags & BA_VSOCK_DESC_F_WRITE) && len > 0) {
                if (!ba_vs_range_ok(addr, len, ram_base, ram_sz)) break;
                if (total + len <= sizeof(pkt)) {
                    memcpy(pkt + total, hva + (addr - ram_base), len);
                    total += len;
                }
            }
            if (!(flags & BA_VSOCK_DESC_F_NEXT)) break;
            if (next >= q->count) break;
            idx = next;
        }

        if (total >= BA_VSOCK_HDR_LEN) {
            ba_vsock_pkt_hdr_t h;
            h.src_cid = (uint64_t)ba_vs_get32(pkt + 0) | ((uint64_t)ba_vs_get32(pkt + 4) << 32);
            h.dst_cid = (uint64_t)ba_vs_get32(pkt + 8) | ((uint64_t)ba_vs_get32(pkt + 12) << 32);
            h.src_port = ba_vs_get32(pkt + 16);
            h.dst_port = ba_vs_get32(pkt + 20);
            h.len = ba_vs_get32(pkt + 24);
            h.type = ba_vs_get16(pkt + 28);
            h.op = ba_vs_get16(pkt + 30);
            h.flags = ba_vs_get32(pkt + 32);
            h.buf_alloc = ba_vs_get32(pkt + 36);
            h.fwd_cnt = ba_vs_get32(pkt + 40);
            uint32_t plen = total - BA_VSOCK_HDR_LEN;
            if (plen > h.len) plen = h.len;
            ba_vsock_handle_guest_pkt(d, hva, ram_base, ram_sz, &h, pkt + BA_VSOCK_HDR_LEN, plen);
        }

        uint32_t slot = (uint32_t)(q->last_used % q->count);
        ba_vs_put32(used + 4 + slot * 8u, head);
        ba_vs_put32(used + 4 + slot * 8u + 4, 0u);
        __atomic_thread_fence(__ATOMIC_RELEASE);
        q->last_used++;
        ba_vs_put16(used + 2, q->last_used);
        d->tx_used++;
        did_work = true;
    }

    if (did_work) {
        d->interrupt_status |= 1u;
        d->irq_pending = true;
    }
}

static inline void ba_vsock_probe_tick(ba_vsock_dev_t *d, uint8_t *hva, uint64_t ram_base, uint64_t ram_sz) {
    if (!d->probe_enabled) return;
    if (!(d->queues[0].ready && d->queues[1].ready && d->queues[2].ready)) return;
    if (!(d->status & 4u)) return; // DRIVER_OK

    if (d->probe_state == 0) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t now = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
        if (d->next_retry_ns != 0 && now < d->next_retry_ns) return;
        if (ba_vsock_send_op(d, hva, ram_base, ram_sz, BA_VSOCK_OP_REQUEST, NULL, 0)) {
            d->probe_state = 1;
            d->retry_armed = false;
            fprintf(stderr, "VSOCK_HOST tx OP_REQUEST\n");
        }
    } else if (d->probe_state == 2) {
        char cmd[256];
        snprintf(cmd, sizeof(cmd), "PING %s", d->marker);
        if (ba_vsock_send_bav1(d, hva, ram_base, ram_sz, BA_BAV1_KIND_CONTROL, cmd)) {
            d->probe_state = 3;
            fprintf(stderr, "VSOCK_HOST tx PING marker=%s\n", d->marker);
        }
    } else if (d->probe_state == 4) {
        if (ba_vsock_send_bav1(d, hva, ram_base, ram_sz, BA_BAV1_KIND_CONTROL, "POWEROFF")) {
            d->probe_state = 5;
            fprintf(stderr, "VSOCK_HOST tx POWEROFF\n");
        }
    }
}

static inline void ba_vsock_dump_stats(const ba_vsock_dev_t *d) {
    fprintf(stderr, "VSOCK_STATS tx_pkts=%llu rx_pkts=%llu rx_used=%llu tx_used=%llu irqs=%llu notifies=%u marker_verified=%d state=%d\n",
            (unsigned long long)d->tx_pkts,
            (unsigned long long)d->rx_pkts,
            (unsigned long long)d->rx_used,
            (unsigned long long)d->tx_used,
            (unsigned long long)d->irqs,
            d->notifies,
            d->marker_verified ? 1 : 0,
            d->probe_state);
}

#endif
