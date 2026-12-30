// Portable split-ring fixture. The callback models synchronous zero replacement.
#include "../../native/ba_balloon_report.h"
#include <assert.h>
#include <stdio.h>

#define PAGE BA_REPORT_PAGE
#define BASE 0x80000000
static uint8_t ram[8 * PAGE];
static unsigned remaps;
static bool fail_remap;

static int replace(void *context, uint64_t gpa, size_t size) {
    (void)context;
    assert(gpa % PAGE == 0 && size % PAGE == 0);
    if (fail_remap) return -1;
    memset(ram + (gpa - BASE), 0, size);
    ++remaps;
    return 0;
}

static void desc(ba_report_queue q, uint16_t id, uint32_t start, uint32_t len, uint16_t flags,
                 uint16_t next) {
    uint8_t *entry = ram + (q.desc - BASE) + 16 * id;
    ba_report_store(entry, BASE + start, 4);
    ba_report_store(entry + 8, len, 4);
    ba_report_store(entry + 12, flags, 2);
    ba_report_store(entry + 14, next, 2);
}

static int submit(ba_balloon_report *b, uint16_t head, uint64_t allowance) {
    ba_report_queue *q = &b->queues[2];
    uint8_t *avail = ram + (q->avail - BASE);
    ba_report_store(avail + 4 + 2 * (q->completed % q->count), head, 2);
    ba_report_store(avail + 2, (uint16_t)(q->completed + 1), 2);
    return ba_balloon_notify(b, 2, ram, BASE, sizeof(ram), 1, allowance, replace, NULL);
}

int main(void) {
    const ba_report_queue q = {.desc = BASE, .avail = BASE + 1024, .used = BASE + 2048,
                               .count = 8, .ready = true};
    ba_balloon_report b = {.status = 15, .features = BA_VIRTIO_VERSION_1 | BA_BALLOON_REPORTING,
                           .queues = {[2] = q}};
    memset(ram + PAGE, 0xa5, sizeof(ram) - PAGE);
    desc(q, 0, PAGE, PAGE / 2, 2, 0);
    assert(submit(&b, 0, PAGE) == 0 && remaps == 0);
    // Guest reuses the first half after its report is acknowledged.
    ram[PAGE] = 0x3c;
    desc(q, 1, PAGE + PAGE / 2, PAGE / 2, 2, 0);
    assert(submit(&b, 1, PAGE) == 0 && remaps == 0 && ram[PAGE] == 0x3c);
    assert(ba_report_get16(ram + 2050) == 2);

    // Disjoint reports in one chain cannot fill the intervening hole.
    desc(q, 0, 2 * PAGE, PAGE / 4, 3, 1);
    desc(q, 1, 2 * PAGE + PAGE / 2, PAGE / 2, 2, 0);
    assert(submit(&b, 0, PAGE) == 0 && remaps == 0);
    // Adjacent still-held ranges in reverse order do cover a full host page.
    desc(q, 0, 2 * PAGE + PAGE / 2, PAGE / 2, 3, 1);
    desc(q, 1, 2 * PAGE, PAGE / 2, 2, 0);
    assert(submit(&b, 0, PAGE) == 0 && remaps == 1 && b.bytes == PAGE);
    for (size_t i = 2 * PAGE; i < 3 * PAGE; ++i) assert(ram[i] == 0);
    assert(ram[2 * PAGE - 1] == 0xa5 && ram[3 * PAGE] == 0xa5);

    desc(q, 0, 3 * PAGE, PAGE, 2, 0);
    assert(submit(&b, 0, 0) == 0 && ram[3 * PAGE] == 0xa5); // DMA/PSI gate
    b.features |= BA_BALLOON_POISON;
    assert(submit(&b, 0, PAGE) == 0 && ram[3 * PAGE] == 0xa5);
    b.features &= ~BA_BALLOON_POISON;

    // Whole-host-page span contains a different active queue's ring metadata.
    b.queues[0] = q;
    b.queues[0].desc += 3 * PAGE;
    b.queues[0].avail += 3 * PAGE;
    b.queues[0].used += 3 * PAGE;
    assert(submit(&b, 0, PAGE) == 0 && ram[3 * PAGE] == 0xa5);
    b.queues[0].ready = false;

    b.window_bytes = BA_REPORT_WINDOW_BYTES;
    assert(submit(&b, 0, PAGE) == 0 && ram[3 * PAGE] == 0xa5);
    b.window_bytes = 0;

    // Reuse after used-ring slot wrap; repeated pages require a fresh report.
    assert(submit(&b, 0, PAGE) == 0 && remaps == 2 && ram[3 * PAGE] == 0);
    fail_remap = true;
    desc(q, 0, 4 * PAGE, PAGE, 2, 0);
    assert(submit(&b, 0, PAGE) < 0);
    assert(b.queues[2].completed == 9 && ba_report_get16(ram + 2050) == 9);

    // Looped descriptor and out-of-bounds range do not complete.
    desc(q, 0, 4 * PAGE, PAGE, 3, 0);
    assert(submit(&b, 0, PAGE) < 0 && b.queues[2].completed == 9);
    desc(q, 0, 7 * PAGE, 2 * PAGE, 2, 0);
    assert(submit(&b, 0, PAGE) < 0 && b.queues[2].completed == 9);
    puts("PASS balloon split-ring fixture");
}
