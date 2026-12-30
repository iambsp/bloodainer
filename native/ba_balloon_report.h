// Single-owner split queues. Caller must stop every vCPU and quiesce other DMA.
#ifndef BA_BALLOON_REPORT_H
#define BA_BALLOON_REPORT_H

#include <stdbool.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define BA_REPORT_QUEUE_CAP 256u
#define BA_VIRTIO_VERSION_1 (UINT64_C(1) << 32)
#define BA_BALLOON_POISON (UINT64_C(1) << 4)
#define BA_BALLOON_REPORTING (UINT64_C(1) << 5)
#define BA_BALLOON_FEATURES (BA_VIRTIO_VERSION_1 | BA_BALLOON_POISON | BA_BALLOON_REPORTING)
#define BA_REPORT_PAGE 16384u
#define BA_REPORT_WINDOW_BYTES (128u * 1024u * 1024u)
#define BA_REPORT_WINDOW_NS UINT64_C(10000000000)
#define BA_REPORT_KICK_BYTES (32u * 1024u * 1024u)

typedef struct {
    uint64_t desc, avail, used;
    uint32_t count;
    uint16_t completed;
    bool ready;
} ba_report_queue;

typedef struct {
    ba_report_queue queues[5];
    uint64_t features;
    uint32_t device_sel, driver_sel, queue_sel;
    uint32_t status, interrupt;
    uint64_t window_ns, window_bytes, bytes, reports;
} ba_balloon_report;

typedef struct {
    uint64_t start, end;
} ba_report_range;

// 0: remapped; positive: unchanged; negative: caller must terminate VM.
typedef int (*ba_report_remap)(void *context, uint64_t gpa, size_t size);

static bool ba_report_valid_queue(uint32_t queue) {
    // Linux virtio-mmio packs optional queues, using 2; Virtio 1.2 names queue 4.
    return queue < 3 || queue == 4;
}

static uint16_t ba_report_get16(const uint8_t *p) {
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint64_t ba_report_load(const uint8_t *p, unsigned size) {
    uint64_t value = 0;
    for (unsigned i = 0; i < size; ++i) value |= (uint64_t)p[i] << (8 * i);
    return value;
}

static void ba_report_store(uint8_t *p, uint32_t value, unsigned size) {
    for (unsigned i = 0; i < size; ++i) p[i] = (uint8_t)(value >> (8 * i));
}

static uint32_t ba_balloon_read(const ba_balloon_report *b, uint64_t off) {
    switch (off) {
        case 0x000: return 0x74726976;
        case 0x004: return 2;
        case 0x008: return 5;
        case 0x00c: return 0x424c4f44;
        case 0x010: return b->device_sel < 2 ? (uint32_t)(BA_BALLOON_FEATURES >> (32 * b->device_sel)) : 0;
        case 0x034: return ba_report_valid_queue(b->queue_sel) ? BA_REPORT_QUEUE_CAP : 0;
        case 0x044: return ba_report_valid_queue(b->queue_sel) && b->queues[b->queue_sel].ready;
        case 0x060: return b->interrupt;
        case 0x070: return b->status;
        default: return 0; // num_pages/actual are both zero, no inflation.
    }
}

static void ba_balloon_write(ba_balloon_report *b, uint64_t off, uint32_t value) {
    switch (off) {
        case 0x014: b->device_sel = value; return;
        case 0x024: b->driver_sel = value; return;
        case 0x020:
            if (b->driver_sel < 2 && !(b->status & 8)) {
                const unsigned shift = 32 * b->driver_sel;
                b->features = (b->features & ~(UINT64_C(0xffffffff) << shift)) |
                              ((uint64_t)value << shift);
            }
            return;
        case 0x030: b->queue_sel = value; return;
        case 0x064: b->interrupt &= ~value; return;
        case 0x070:
            if (value == 0) {
                memset(b->queues, 0, sizeof(b->queues));
                b->features = b->device_sel = b->driver_sel = b->queue_sel = b->interrupt = 0;
            }
            if ((value & 8) && ((b->features & ~BA_BALLOON_FEATURES) ||
                                !(b->features & BA_VIRTIO_VERSION_1))) value &= ~8u;
            b->status = value;
            return;
        default: break;
    }
    if (!ba_report_valid_queue(b->queue_sel)) return;
    ba_report_queue *q = &b->queues[b->queue_sel];
    if (off == 0x044 && (value == 0 || value == 1)) {
        if (!value) q->completed = 0;
        q->ready = value == 1;
        return;
    }
    if (q->ready) return;
    switch (off) {
        case 0x038: q->count = value; break;
        case 0x080: q->desc = (q->desc & ~UINT64_C(0xffffffff)) | value; break;
        case 0x084: q->desc = (uint32_t)q->desc | ((uint64_t)value << 32); break;
        case 0x090: q->avail = (q->avail & ~UINT64_C(0xffffffff)) | value; break;
        case 0x094: q->avail = (uint32_t)q->avail | ((uint64_t)value << 32); break;
        case 0x0a0: q->used = (q->used & ~UINT64_C(0xffffffff)) | value; break;
        case 0x0a4: q->used = (uint32_t)q->used | ((uint64_t)value << 32); break;
        default: break;
    }
}

static bool ba_report_overlap(ba_report_range a, ba_report_range b) {
    return a.start < b.end && b.start < a.end;
}

static bool ba_report_within(uint64_t start, uint64_t len, uint64_t base, uint64_t size) {
    return start >= base && start - base <= size && len <= size - (start - base);
}

static int ba_report_compare(const void *lhs, const void *rhs) {
    const ba_report_range *a = lhs, *b = rhs;
    return (a->start > b->start) - (a->start < b->start);
}

static size_t ba_report_chain(const ba_report_queue *q, const uint8_t *descs, uint16_t head,
                              uint64_t base, uint64_t size, ba_report_range *ranges) {
    bool visited[BA_REPORT_QUEUE_CAP] = {0};
    for (size_t i = 0; i < q->count; ++i) {
        if (head >= q->count || visited[head]) return 0;
        visited[head] = true;
        const uint8_t *d = descs + 16 * head;
        const uint64_t address = ba_report_load(d, 8);
        const uint32_t len = (uint32_t)ba_report_load(d + 8, 4);
        const uint16_t flags = ba_report_get16(d + 12);
        // Writable direct buffers, optional NEXT, wholly inside RAM.
        if ((flags & ~1u) != 2u || !len || !ba_report_within(address, len, base, size)) return 0;
        ranges[i] = (ba_report_range){address, address + len};
        if (!(flags & 1)) return i + 1;
        head = ba_report_get16(d + 14);
    }
    return 0;
}

static bool ba_report_ring_ranges(const ba_balloon_report *b, uint64_t base, uint64_t size,
                                   ba_report_range *protected, size_t *count) {
    *count = 0;
    for (size_t i = 0; i < 5; ++i) {
        const ba_report_queue *q = &b->queues[i];
        if (!q->ready) continue;
        const uint32_t n = q->count;
        if (!n || n > BA_REPORT_QUEUE_CAP || (n & (n - 1)) ||
            q->desc % 16 || q->avail % 2 || q->used % 4) return false;
        const uint64_t starts[] = {q->desc, q->avail, q->used};
        const uint64_t lengths[] = {16 * n, 4 + 2 * n, 4 + 8 * n};
        for (size_t r = 0; r < 3; ++r) {
            if (!ba_report_within(starts[r], lengths[r], base, size)) return false;
            const ba_report_range range = {starts[r], starts[r] + lengths[r]};
            for (size_t p = 0; p < *count; ++p) {
                if (ba_report_overlap(range, protected[p])) return false;
            }
            protected[(*count)++] = range;
        }
    }
    return true;
}

static int ba_balloon_notify(ba_balloon_report *b, uint32_t index,
                             uint8_t *ram, uint64_t base, uint64_t size,
                             uint64_t now, uint64_t allowance, ba_report_remap remap, void *context) {
    if ((index != 2 && index != 4) || (b->status & 0xcfu) != 0xfu ||
        !(b->features & BA_BALLOON_REPORTING) || !b->queues[index].ready) return 0;
    if (!b->window_ns || now - b->window_ns >= BA_REPORT_WINDOW_NS) {
        b->window_ns = now;
        b->window_bytes = 0;
    }
    if (allowance > BA_REPORT_KICK_BYTES) allowance = BA_REPORT_KICK_BYTES;
    if (allowance > BA_REPORT_WINDOW_BYTES - b->window_bytes) {
        allowance = BA_REPORT_WINDOW_BYTES - b->window_bytes;
    }
    if (b->features & BA_BALLOON_POISON) allowance = 0;
    ba_report_range protected[15];
    size_t nprotected;
    if (size > UINT64_MAX - base || !ba_report_ring_ranges(b, base, size, protected, &nprotected)) return -1;
    ba_report_queue *q = &b->queues[index];
    const uint8_t *avail = ram + (q->avail - base);
    const uint8_t *descs = ram + (q->desc - base);
    uint8_t *used = ram + (q->used - base);
    const uint16_t pending = (uint16_t)(ba_report_get16(avail + 2) - q->completed);
    atomic_thread_fence(memory_order_acquire);
    if (pending > q->count) return -1;
    for (uint16_t i = 0; i < pending; ++i) {
        const uint16_t slot = q->completed % q->count;
        const uint16_t head = ba_report_get16(avail + 4 + 2 * slot);
        ba_report_range ranges[BA_REPORT_QUEUE_CAP];
        const size_t nr = ba_report_chain(q, descs, head, base, size, ranges);
        if (!nr) return -1;
        // Coalesce only descriptors in this one still-owned request.
        if (allowance >= BA_REPORT_PAGE) {
            qsort(ranges, nr, sizeof(ranges[0]), ba_report_compare);
            for (size_t r = 0; r < nr && allowance >= BA_REPORT_PAGE;) {
                ba_report_range span = ranges[r++];
                while (r < nr && ranges[r].start <= span.end) {
                    if (ranges[r].end > span.end) span.end = ranges[r].end;
                    ++r;
                }
                if (span.start > UINT64_MAX - (BA_REPORT_PAGE - 1)) continue;
                span.start = (span.start + BA_REPORT_PAGE - 1) & ~(uint64_t)(BA_REPORT_PAGE - 1);
                span.end &= ~(uint64_t)(BA_REPORT_PAGE - 1);
                if (span.start >= span.end) continue;
                bool overlaps = false;
                for (size_t p = 0; p < nprotected; ++p) {
                    overlaps |= ba_report_overlap(span, protected[p]);
                }
                if (overlaps) continue;
                uint64_t len = span.end - span.start;
                if (len > allowance) len = allowance & ~(uint64_t)(BA_REPORT_PAGE - 1);
                const int result = remap(context, span.start, (size_t)len);
                if (result < 0) return -1;
                if (result == 0) {
                    allowance -= len;
                    b->window_bytes += len;
                    b->bytes += len;
                }
            }
        }
        ba_report_store(used + 4 + 8 * slot, head, 4);
        ba_report_store(used + 8 + 8 * slot, 0, 4);
        atomic_thread_fence(memory_order_release);
        ba_report_store(used + 2, ++q->completed, 2);
        ++b->reports;
    }
    if (pending) b->interrupt |= 1;
    return 0;
}

#endif
