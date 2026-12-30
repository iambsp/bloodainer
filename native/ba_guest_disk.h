// Live single-vCPU virtio-blk transport. Included by ba_shim.c.
#define BA_DISK_BYTES (512ull * 1024 * 1024)
#define BA_DISK_MAX_IO (4u * 1024 * 1024)
#define BA_DISK_QUEUE 256u
#define BA_DISK_FEATURES ((1ull << 32) | (1ull << 9) | (1ull << 13))
#define BA_DISK_MAX_DISCARD (BA_DISK_MAX_IO / 512)

static int ba_disk_open(const char *path, bool create) {
    int fd = open(path, O_RDWR | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK |
                        (create ? O_CREAT | O_EXCL : 0), 0600);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        st.st_nlink != 1 || (st.st_mode & 07777) != 0600 ||
        flock(fd, LOCK_EX | LOCK_NB) ||
        (create ? ftruncate(fd, BA_DISK_BYTES) : st.st_size != BA_DISK_BYTES)) {
        close(fd);
        return -1;
    }
    return fd;
}

static uint32_t ba_disk_read_config(uint64_t off, unsigned width) {
    const uint64_t capacity = BA_DISK_BYTES / 512;
    // max_discard_sectors starts at byte 36 in struct virtio_blk_config.
    const uint32_t discard[] = { BA_DISK_MAX_DISCARD, 1, 32 };
    uint32_t result = 0;
    for (unsigned i = 0; i < width && i < 4; i++) {
        uint64_t pos = off - 0x100 + i;
        if (pos < 8) result |= ((capacity >> (8 * pos)) & 255) << (8 * i);
        if (pos >= 36 && pos < 48) {
            pos -= 36;
            result |= ((discard[pos / 4] >> (8 * (pos % 4))) & 255) << (8 * i);
        }
    }
    return result;
}

static bool ba_disk_overlaps(uint64_t a, uint64_t an, uint64_t b, uint64_t bn) {
    return a < b + bn && b < a + an;
}

typedef struct {
    uint8_t *ram;
    uint64_t base;
    size_t size;
    const ba_virtio_dev_t *dev;
    bool read_only;
} ba_disk_memory;

static uint8_t *ba_disk_buffer(const ba_disk_memory *m, ba_virtq_desc_t d) {
    uint8_t *p = ba_gpa_to_hva(m->ram, m->base, m->size, d.addr, d.len);
    const ba_virtio_dev_t *v = m->dev;
    if (!p || !d.len ||
        ba_disk_overlaps(d.addr, d.len, v->desc_addr, 16 * v->queue_num) ||
        ba_disk_overlaps(d.addr, d.len, v->driver_addr, 4 + 2 * v->queue_num) ||
        ba_disk_overlaps(d.addr, d.len, v->device_addr, 4 + 8 * v->queue_num))
        return NULL;
    return p;
}

static bool ba_disk_io(int fd, uint8_t *p, size_t len, uint64_t off, bool write) {
    while (len) {
        ssize_t n = write ? pwrite(fd, p, len, off) : pread(fd, p, len, off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        p += n;
        len -= n;
        off += n;
    }
    return true;
}

static uint8_t ba_disk_request(int fd, const ba_disk_memory *m,
                               const ba_virtq_desc_t *chain, unsigned count, uint32_t *written) {
    ba_blk_req_hdr_t header;
    uint8_t *head = ba_disk_buffer(m, chain[0]);
    if (!head || chain[0].flags != VIRTQ_DESC_F_NEXT || chain[0].len != sizeof(header))
        return VIRTIO_BLK_S_IOERR;
    memcpy(&header, head, sizeof(header));
    if (m->read_only && header.type != VIRTIO_BLK_T_IN) return VIRTIO_BLK_S_IOERR;
    if (header.type == VIRTIO_BLK_T_FLUSH)
        return count == 2 && fsync(fd) == 0 ? VIRTIO_BLK_S_OK : VIRTIO_BLK_S_IOERR;
    if (header.type == VIRTIO_BLK_T_DISCARD) {
        ba_blk_discard_seg_t segment;
        if (count != 3 || chain[1].flags != VIRTQ_DESC_F_NEXT ||
            chain[1].len != sizeof(segment)) return VIRTIO_BLK_S_IOERR;
        uint8_t *p = ba_disk_buffer(m, chain[1]);
        if (!p) return VIRTIO_BLK_S_IOERR;
        memcpy(&segment, p, sizeof(segment));
        if (segment.flags || !segment.num_sectors || segment.num_sectors > BA_DISK_MAX_DISCARD ||
            segment.sector >= BA_DISK_BYTES / 512 ||
            segment.num_sectors > BA_DISK_BYTES / 512 - segment.sector) return VIRTIO_BLK_S_IOERR;
        uint64_t start = (segment.sector * 512 + 16383) & ~16383ull;
        uint64_t end = ((segment.sector + segment.num_sectors) * 512) & ~16383ull;
        if (end > start) {
            fpunchhole_t hole = { .fp_offset = start, .fp_length = end - start };
            if (fcntl(fd, F_PUNCHHOLE, &hole) != 0) return VIRTIO_BLK_S_IOERR;
        }
        return VIRTIO_BLK_S_OK;
    }
    if (header.type != VIRTIO_BLK_T_IN && header.type != VIRTIO_BLK_T_OUT)
        return VIRTIO_BLK_S_UNSUPP;
    bool read = header.type == VIRTIO_BLK_T_IN;
    uint64_t total = 0;
    for (unsigned i = 1; i + 1 < count; i++) {
        if (chain[i].flags != (VIRTQ_DESC_F_NEXT | (read ? VIRTQ_DESC_F_WRITE : 0)) ||
            !ba_disk_buffer(m, chain[i])) return VIRTIO_BLK_S_IOERR;
        total += chain[i].len;
    }
    if (!total || total % 512 || total > BA_DISK_MAX_IO ||
        header.sector >= BA_DISK_BYTES / 512 || total > BA_DISK_BYTES - header.sector * 512)
        return VIRTIO_BLK_S_IOERR;
    uint64_t offset = header.sector * 512;
    for (unsigned i = 1; i + 1 < count; i++) {
        if (!ba_disk_io(fd, ba_disk_buffer(m, chain[i]), chain[i].len, offset, !read))
            return VIRTIO_BLK_S_IOERR;
        offset += chain[i].len;
        if (read) *written += chain[i].len;
    }
    return VIRTIO_BLK_S_OK;
}

static int ba_disk_notify(int fd, const ba_disk_memory *m, uint16_t *last) {
    const ba_virtio_dev_t *v = m->dev;
    unsigned n = v->queue_num;
    if (!n || n > BA_DISK_QUEUE || (n & (n - 1)) ||
        v->desc_addr % 16 || v->driver_addr % 2 || v->device_addr % 4) return -1;
    uint8_t *descs = ba_gpa_to_hva(m->ram, m->base, m->size, v->desc_addr, n * 16);
    uint8_t *avail = ba_gpa_to_hva(m->ram, m->base, m->size, v->driver_addr, 4 + n * 2);
    uint8_t *used = ba_gpa_to_hva(m->ram, m->base, m->size, v->device_addr, 4 + n * 8);
    if (!descs || !avail || !used ||
        ba_disk_overlaps(v->desc_addr, n * 16, v->driver_addr, 4 + n * 2) ||
        ba_disk_overlaps(v->desc_addr, n * 16, v->device_addr, 4 + n * 8) ||
        ba_disk_overlaps(v->driver_addr, 4 + n * 2, v->device_addr, 4 + n * 8)) return -1;
    uint16_t latest;
    memcpy(&latest, avail + 2, sizeof(latest));
    atomic_thread_fence(memory_order_acquire);
    uint16_t ready = latest - *last;
    if (ready > n) return -1;
    while (*last != latest) {
        uint16_t head;
        memcpy(&head, avail + 4 + 2 * (*last % n), sizeof(head));
        unsigned next = head, count = 0;
        ba_virtq_desc_t chain[BA_DISK_QUEUE];
        for (;;) {
            if (next >= n || count == n) return -1;
            ba_virtq_desc_t *d = &chain[count++];
            memcpy(d, descs + next * 16, 16);
            if (d->flags & ~(VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE)) return -1;
            if (!(d->flags & VIRTQ_DESC_F_NEXT)) break;
            next = d->next;
        }
        const ba_virtq_desc_t tail = chain[count - 1];
        uint8_t *status = ba_disk_buffer(m, tail);
        if (count < 2 || !status || tail.flags != VIRTQ_DESC_F_WRITE || tail.len != 1) return -1;
        uint32_t written = 1;
        *status = ba_disk_request(fd, m, chain, count, &written);
        uint32_t completion[2] = {head, written};
        memcpy(used + 4 + 8 * (*last % n), completion, sizeof(completion));
        ++*last;
        atomic_thread_fence(memory_order_release);
        memcpy(used + 2, last, sizeof(*last));
    }
    return ready != 0;
}
