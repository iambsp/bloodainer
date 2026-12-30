#include <Hypervisor/Hypervisor.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <mach/host_info.h>
#include <mach/mach.h>
#include <mach/mach_host.h>
#include <pthread.h>
#include <pthread/qos.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <unistd.h>

#define BA_HOST_PAGE_SIZE 16384u
#define BA_CMD_RPC 1u
#define BA_CMD_STREAM 2u
#define BA_CMD_QUIT 3u
#define BA_MAX_FRAME (16u * 1024u * 1024u)
#define BA_MAX_OUT_BUF (32u * 1024u * 1024u)
#define BA_INIT_BUF (131072u)
#define BA_SOCK_BUF (524288)
#define BA_MAX_EVENTS 128

static _Atomic uint32_t g_pressure_level = 0;
static dispatch_source_t g_pressure_src = NULL;
static dispatch_once_t g_pressure_once = 0;
static int32_t g_pressure_init_rc = 0;

int32_t ba_set_pcore_qos(void) {
    return (int32_t)pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0);
}

uint32_t ba_geteuid(void) {
    return (uint32_t)geteuid();
}

int32_t ba_unlink_path(const char *path) {
    if (!path || path[0] == '\0') return -1;
    if (unlink(path) == 0) return 0;
    return (errno == ENOENT) ? 0 : -1;
}

int32_t ba_set_sock_timeouts(int32_t fd, uint32_t secs) {
    if (fd < 0) return -1;
    struct timeval tv;
    tv.tv_sec = (long)secs;
    tv.tv_usec = 0;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) != 0) return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) != 0) return -1;
    return 0;
}

uint32_t ba_hvf_max_vcpus(void) {
    uint32_t max_vcpus = 0;
    if (hv_vm_get_max_vcpu_count(&max_vcpus) != HV_SUCCESS) return 0;
    return max_vcpus;
}

int64_t ba_hvf_guest_smoke_test(void) {
    const uint64_t gpa = 0x40000000ull;
    const size_t ram_sz = 65536u;

    if (hv_vm_create(NULL) != HV_SUCCESS) return -1;

    void *hva = mmap(NULL, ram_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (hva == MAP_FAILED) {
        (void)hv_vm_destroy();
        return -2;
    }

    uint32_t *code = (uint32_t *)hva;
    code[0] = 0xD2800540u; // MOVZ X0, #42
    code[1] = 0xD28001A1u; // MOVZ X1, #13
    code[2] = 0xD4000002u; // HVC #0

    if (hv_vm_map(hva, gpa, ram_sz, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS) {
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -3;
    }

    hv_vcpu_t vcpu = 0;
    hv_vcpu_exit_t *exit_info = NULL;
    if (hv_vcpu_create(&vcpu, &exit_info, NULL) != HV_SUCCESS) {
        (void)hv_vm_unmap(gpa, ram_sz);
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -4;
    }

    int64_t result = -5;
    if (hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x3c5ull) == HV_SUCCESS &&
        hv_vcpu_set_reg(vcpu, HV_REG_PC, gpa) == HV_SUCCESS &&
        hv_vcpu_run(vcpu) == HV_SUCCESS &&
        exit_info && exit_info->reason == HV_EXIT_REASON_EXCEPTION) {
        uint64_t x0 = 0, x1 = 0;
        if (hv_vcpu_get_reg(vcpu, HV_REG_X0, &x0) == HV_SUCCESS &&
            hv_vcpu_get_reg(vcpu, HV_REG_X1, &x1) == HV_SUCCESS &&
            x0 == 42 && x1 == 13) {
            // 3 consecutive live RemapZero cycles on page 1 while page 2 sentinel stays intact.
            // Do NOT touch w1[0] after MAP_FIXED before hv_vm_map, so the fresh zero page stays demand-paged.
            void *p1 = (uint8_t *)hva + BA_HOST_PAGE_SIZE;
            void *p2 = (uint8_t *)hva + (2 * BA_HOST_PAGE_SIZE);
            uint64_t *w1 = (uint64_t *)p1;
            uint64_t *w2 = (uint64_t *)p2;
            const uint64_t sentinel = 0xCAFEBABE12345678ull;
            w2[0] = sentinel;
            int cycles_ok = 1;
            for (int c = 0; c < 3; c++) {
                w1[0] = 0xDEADBEEFCAFEBABEull ^ (uint64_t)c;
                if (hv_vm_unmap(gpa + BA_HOST_PAGE_SIZE, BA_HOST_PAGE_SIZE) != HV_SUCCESS) {
                    cycles_ok = 0;
                    break;
                }
                void *r = mmap(p1, BA_HOST_PAGE_SIZE, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
                if (r == MAP_FAILED ||
                    hv_vm_map(p1, gpa + BA_HOST_PAGE_SIZE, BA_HOST_PAGE_SIZE,
                              HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS ||
                    w2[0] != sentinel) {
                    cycles_ok = 0;
                    break;
                }
            }
            // Verify final zero-fill after all 3 cycles
            if (cycles_ok && w1[0] == 0 && w2[0] == sentinel) {
                result = (int64_t)x0;
            } else {
                result = -7;
            }
        }
    }

    (void)hv_vcpu_destroy(vcpu);
    (void)hv_vm_unmap(gpa, ram_sz);
    (void)munmap(hva, ram_sz);
    (void)hv_vm_destroy();
    return result;
}

int64_t ba_hvf_pl011_boot_test(void) {
    const uint64_t gpa = 0x40000000ull;
    const uint64_t pl011_gpa = 0x09000000ull;
    const uint64_t pl011_size = 0x1000ull;
    const size_t ram_sz = 65536u;
    const char *msg = "BLOODAINER HVF PL011 OK!\n";

    if (hv_vm_create(NULL) != HV_SUCCESS) return -1;

    void *hva = mmap(NULL, ram_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (hva == MAP_FAILED) {
        (void)hv_vm_destroy();
        return -2;
    }

    memcpy((uint8_t *)hva + 0x100, msg, strlen(msg) + 1);
    uint32_t *code = (uint32_t *)hva;
    code[0] = 0xD2A12001u; // MOVZ X1, #0x0900, LSL #16
    code[1] = 0xD2A80002u; // MOVZ X2, #0x4000, LSL #16
    code[2] = 0x91040042u; // ADD  X2, X2, #0x100
    code[3] = 0x38401440u; // LDRB W0, [X2], #1
    code[4] = 0x34000060u; // CBZ  W0, +12
    code[5] = 0x39000020u; // STRB W0, [X1]
    code[6] = 0x17FFFFFDu; // B    -12
    code[7] = 0xD4000002u; // HVC  #0

    if (hv_vm_map(hva, gpa, ram_sz, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS) {
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -3;
    }

    hv_vcpu_t vcpu = 0;
    hv_vcpu_exit_t *exit_info = NULL;
    if (hv_vcpu_create(&vcpu, &exit_info, NULL) != HV_SUCCESS) {
        (void)hv_vm_unmap(gpa, ram_sz);
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -4;
    }

    if (hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x3c5ull) != HV_SUCCESS ||
        hv_vcpu_set_reg(vcpu, HV_REG_PC, gpa) != HV_SUCCESS) {
        (void)hv_vcpu_destroy(vcpu);
        (void)hv_vm_unmap(gpa, ram_sz);
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -5;
    }

    char out[128];
    size_t out_len = 0;
    uint64_t exits = 0;
    int ok = 0;
    for (int iter = 0; iter < 128; iter++) {
        hv_return_t rc = hv_vcpu_run(vcpu);
        exits++;
        if (rc != HV_SUCCESS || !exit_info || exit_info->reason != HV_EXIT_REASON_EXCEPTION) break;

        uint64_t syn = exit_info->exception.syndrome;
        uint64_t ec = (syn >> 26) & 0x3Full;
        if (ec == 0x16ull) {
            ok = 1;
            break;
        } else if (ec == 0x24ull) {
            uint64_t fault_ipa = exit_info->exception.physical_address;
            uint64_t isv = (syn >> 24) & 1ull;
            uint64_t sas = (syn >> 22) & 3ull;
            uint64_t srt = (syn >> 16) & 0x1Full;
            uint64_t wnr = (syn >> 6) & 1ull;
            if (fault_ipa >= pl011_gpa && fault_ipa < pl011_gpa + pl011_size && isv) {
                uint64_t off = fault_ipa - pl011_gpa;
                uint64_t val = 0;
                if (wnr) {
                    if (srt < 31) {
                        if (hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt), &val) != HV_SUCCESS) break;
                    }
                    // PL011 UARTDR = offset 0x000
                    if (off == 0 && out_len < sizeof(out) - 1) {
                        uint64_t mask = (sas == 0) ? 0xFFu : (sas == 1) ? 0xFFFFu : 0xFFFFFFFFu;
                        out[out_len++] = (char)(val & mask & 0xFFu);
                    }
                } else if (srt < 31) {
                    // PL011 UARTFR = offset 0x018 (TX FIFO empty = bit 7)
                    uint64_t rval = (off == 0x18) ? 0x80ull : 0ull;
                    if (hv_vcpu_set_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt), rval) != HV_SUCCESS) break;
                }
                uint64_t pc = 0;
                if (hv_vcpu_get_reg(vcpu, HV_REG_PC, &pc) != HV_SUCCESS) break;
                if (hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4) != HV_SUCCESS) break;
            } else {
                break;
            }
        } else {
            break;
        }
    }
    out[out_len] = '\0';

    (void)hv_vcpu_destroy(vcpu);
    (void)hv_vm_unmap(gpa, ram_sz);
    (void)munmap(hva, ram_sz);
    (void)hv_vm_destroy();

    if (!ok || strcmp(out, msg) != 0) {
        fprintf(stderr, "FAIL pl011: ok=%d exits=%llu got='%s'\n", ok, (unsigned long long)exits, out);
        return -10;
    }
    fprintf(stdout, "PL011_CONSOLE: %sPL011_EXITS: %llu\n", out, (unsigned long long)exits);
    fflush(stdout);
    return (int64_t)out_len;
}

uint64_t ba_host_mem_bytes(void) {
    uint64_t mem = 0;
    size_t len = sizeof(mem);
    if (sysctlbyname("hw.memsize", &mem, &len, NULL, 0) != 0) return 0;
    return mem;
}

static int ba_vm_stats(vm_statistics64_data_t *out, vm_size_t *page_size) {
    mach_port_t host = mach_host_self();
    kern_return_t kr = host_page_size(host, page_size);
    if (kr == KERN_SUCCESS) {
        mach_msg_type_number_t count = HOST_VM_INFO64_COUNT;
        kr = host_statistics64(host, HOST_VM_INFO64, (host_info64_t)out, &count);
    }
    // Always release the Mach send right to prevent port leaks!
    (void)mach_port_deallocate(mach_task_self(), host);
    return (kr == KERN_SUCCESS) ? 0 : -1;
}

uint64_t ba_host_free_bytes(void) {
    vm_statistics64_data_t vm;
    vm_size_t ps = 0;
    if (ba_vm_stats(&vm, &ps) != 0) return 0;
    return ((uint64_t)vm.free_count + (uint64_t)vm.speculative_count) * (uint64_t)ps;
}

uint64_t ba_host_compressor_bytes(void) {
    vm_statistics64_data_t vm;
    vm_size_t ps = 0;
    if (ba_vm_stats(&vm, &ps) != 0) return 0;
    return (uint64_t)vm.compressor_page_count * (uint64_t)ps;
}

int32_t ba_pressure_init(void) {
    dispatch_once(&g_pressure_once, ^{
        int level = 0;
        size_t len = sizeof(level);
        if (sysctlbyname("kern.memorystatus_vm_pressure_level", &level, &len, NULL, 0) == 0) {
            uint32_t mapped = (level >= 4) ? 2u : (level >= 2) ? 1u : 0u;
            atomic_store_explicit(&g_pressure_level, mapped, memory_order_release);
        }
        dispatch_queue_t q = dispatch_get_global_queue(QOS_CLASS_UTILITY, 0);
        unsigned long mask = DISPATCH_MEMORYPRESSURE_NORMAL |
                             DISPATCH_MEMORYPRESSURE_WARN |
                             DISPATCH_MEMORYPRESSURE_CRITICAL;
        dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_MEMORYPRESSURE, 0, mask, q);
        if (!src) {
            g_pressure_init_rc = -1;
            return;
        }
        dispatch_source_set_event_handler(src, ^{
            unsigned long ev = dispatch_source_get_data(src);
            uint32_t lvl = (ev & DISPATCH_MEMORYPRESSURE_CRITICAL) ? 2u :
                           (ev & DISPATCH_MEMORYPRESSURE_WARN) ? 1u : 0u;
            atomic_store_explicit(&g_pressure_level, lvl, memory_order_release);
        });
        dispatch_resume(src);
        g_pressure_src = src;
        g_pressure_init_rc = 0;
    });
    return g_pressure_init_rc;
}

uint32_t ba_pressure_poll(void) {
    return atomic_load_explicit(&g_pressure_level, memory_order_acquire);
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static int safe_mb_to_bytes(uint64_t size_mb, size_t *out) {
    const uint64_t max_mb = (uint64_t)(SIZE_MAX / (1024u * 1024u));
    if (size_mb == 0 || size_mb > max_mb) return -1;
    *out = (size_t)size_mb * 1024u * 1024u;
    return 0;
}

uint64_t ba_reclaim_unmap_free_test(uint64_t size_mb) {
    size_t sz = 0;
    if (safe_mb_to_bytes(size_mb, &sz) != 0) return 0;
    void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (p == MAP_FAILED) return 0;
    uint64_t *words = (uint64_t *)p;
    uint64_t x = 0x9e3779b97f4a7c15ull;
    for (size_t off = 0; off < sz / 8; off += 2048) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        words[off] = x;
        words[off + 1] = x ^ 0xa5a5a5a5a5a5a5a5ull;
    }
    uint64_t t0 = now_ns();
    for (size_t off = 0; off < sz; off += BA_HOST_PAGE_SIZE) {
        (void)madvise((uint8_t *)p + off, BA_HOST_PAGE_SIZE, MADV_FREE);
    }
    uint64_t dt = now_ns() - t0;
    (void)munmap(p, sz);
    return dt;
}

uint64_t ba_reclaim_remap_zero_test(uint64_t size_mb) {
    size_t sz = 0;
    if (safe_mb_to_bytes(size_mb, &sz) != 0) return 0;
    void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (p == MAP_FAILED) return 0;
    uint64_t *words = (uint64_t *)p;
    uint64_t x = 0xd1b54a32d192ed03ull;
    for (size_t off = 0; off < sz / 8; off += 2048) {
        x ^= x << 13; x ^= x >> 7; x ^= x << 17;
        words[off] = x;
    }
    uint64_t t0 = now_ns();
    void *r = mmap(p, sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
    uint64_t dt = now_ns() - t0;
    (void)munmap(p, sz);
    return (r == MAP_FAILED) ? 0 : dt;
}

// Fast inline uint64 -> decimal formatter (eliminates snprintf overhead on RPC hot path).
static inline size_t u64_to_dec(uint64_t v, char *dst) {
    char tmp[24];
    size_t n = 0;
    do {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v != 0);
    for (size_t i = 0; i < n; i++) {
        dst[i] = tmp[n - 1 - i];
    }
    return n;
}

static inline size_t format_rpc_resp(uint64_t seq, uint32_t flen, char *out) {
    // {"ok":true,"seq":<seq>,"echo_len":<flen>,"mem_reclaimed":4194304}
    static const char p1[] = "{\"ok\":true,\"seq\":";
    static const char p2[] = ",\"echo_len\":";
    static const char p3[] = ",\"mem_reclaimed\":4194304}";
    size_t pos = 0;
    memcpy(out + pos, p1, sizeof(p1) - 1); pos += sizeof(p1) - 1;
    pos += u64_to_dec(seq, out + pos);
    memcpy(out + pos, p2, sizeof(p2) - 1); pos += sizeof(p2) - 1;
    pos += u64_to_dec(flen, out + pos);
    memcpy(out + pos, p3, sizeof(p3) - 1); pos += sizeof(p3) - 1;
    return pos;
}

typedef struct {
    int fd;
    uint8_t *in_buf;
    size_t in_cap;
    size_t in_len;
    size_t in_pos;
    uint8_t *out_buf;
    size_t out_cap;
    size_t out_len;
    size_t out_pos;
    int write_armed;
    int closed;
} ba_conn_t;

static int set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void conn_free(ba_conn_t *c) {
    if (!c) return;
    if (c->fd >= 0) close(c->fd);
    free(c->in_buf);
    free(c->out_buf);
    free(c);
}

static int queue_bytes(ba_conn_t *c, const uint8_t *data, size_t len) {
    if (len == 0) return 0;
    if (len > SIZE_MAX - c->out_len) return -1;
    size_t need = c->out_len + len;
    if (need > BA_MAX_OUT_BUF) return -1;
    if (need > c->out_cap) {
        size_t ncap = c->out_cap ? c->out_cap : BA_INIT_BUF;
        while (ncap < need) {
            if (ncap > BA_MAX_OUT_BUF / 2) {
                ncap = need;
                break;
            }
            ncap *= 2;
        }
        uint8_t *nb = (uint8_t *)realloc(c->out_buf, ncap);
        if (!nb) return -1;
        c->out_buf = nb;
        c->out_cap = ncap;
    }
    memcpy(c->out_buf + c->out_len, data, len);
    c->out_len = need;
    return 0;
}

static void flush_out(ba_conn_t *c) {
    while (c->out_pos < c->out_len) {
        ssize_t n = write(c->fd, c->out_buf + c->out_pos, c->out_len - c->out_pos);
        if (n > 0) {
            c->out_pos += (size_t)n;
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return;
        } else {
            c->closed = 1;
            return;
        }
    }
    c->out_pos = 0;
    c->out_len = 0;
}

// Zero-copy writev fast path when out_buf is empty; queues only the unwritten tail.
static int send_pair_fast(ba_conn_t *c, const uint8_t *hdr, size_t hlen, const uint8_t *body, size_t blen) {
    if (c->out_len == 0) {
        struct iovec iov[2];
        iov[0].iov_base = (void *)hdr;
        iov[0].iov_len = hlen;
        iov[1].iov_base = (void *)body;
        iov[1].iov_len = blen;
        ssize_t n = writev(c->fd, iov, blen > 0 ? 2 : 1);
        if (n >= 0) {
            size_t sent = (size_t)n;
            if (sent >= hlen + blen) return 0;
            if (sent < hlen) {
                if (queue_bytes(c, hdr + sent, hlen - sent) != 0) return -1;
                return queue_bytes(c, body, blen);
            }
            size_t boff = sent - hlen;
            return queue_bytes(c, body + boff, blen - boff);
        } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
            return -1;
        }
    }
    if (queue_bytes(c, hdr, hlen) != 0) return -1;
    return queue_bytes(c, body, blen);
}

int32_t ba_kqueue_uds_serve(const char *sock_path, uint64_t *out_reqs) {
    (void)ba_set_pcore_qos();
    if (!sock_path || sock_path[0] == '\0') return -2;
    (void)unlink(sock_path);
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(lfd);
        return -2;
    }
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);
    // Restrict socket creation to owner-only (0600) atomically via umask + chmod.
    mode_t old_mask = umask(0177);
    int bind_rc = bind(lfd, (struct sockaddr *)&addr, sizeof(addr));
    umask(old_mask);
    if (bind_rc != 0) {
        close(lfd);
        return -3;
    }
    (void)chmod(sock_path, 0600);
    if (listen(lfd, 256) != 0 || set_nonblock(lfd) != 0) {
        close(lfd);
        (void)unlink(sock_path);
        return -4;
    }

    int kq = kqueue();
    if (kq < 0) {
        close(lfd);
        (void)unlink(sock_path);
        return -5;
    }
    struct kevent ev;
    EV_SET(&ev, lfd, EVFILT_READ, EV_ADD, 0, 0, NULL);
    if (kevent(kq, &ev, 1, NULL, 0, NULL) != 0) {
        close(kq);
        close(lfd);
        (void)unlink(sock_path);
        return -6;
    }

    const uid_t owner_uid = geteuid();
    fprintf(stderr, "READY %s\n", sock_path);
    fflush(stderr);

    struct kevent events[BA_MAX_EVENTS];
    ba_conn_t *dead_list[BA_MAX_EVENTS];
    uint64_t seq = 0;
    char resp[128];
    uint8_t hdr[5];

    for (;;) {
        int nev = kevent(kq, NULL, 0, events, BA_MAX_EVENTS, NULL);
        if (nev < 0) {
            if (errno == EINTR) continue;
            break;
        }
        int dead_n = 0;
        for (int i = 0; i < nev; i++) {
            int fd = (int)events[i].ident;
            if (fd == lfd) {
                for (;;) {
                    int cfd = accept(lfd, NULL, NULL);
                    if (cfd < 0) break;
                    // Owner-only rootless peer-UID check.
                    uid_t puid = 0;
                    gid_t pgid = 0;
                    if (getpeereid(cfd, &puid, &pgid) != 0 || puid != owner_uid) {
                        close(cfd);
                        continue;
                    }
                    if (set_nonblock(cfd) != 0) {
                        close(cfd);
                        continue;
                    }
                    int nosig = 1;
                    (void)setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
                    int sbuf = BA_SOCK_BUF;
                    (void)setsockopt(cfd, SOL_SOCKET, SO_SNDBUF, &sbuf, sizeof(sbuf));
                    (void)setsockopt(cfd, SOL_SOCKET, SO_RCVBUF, &sbuf, sizeof(sbuf));

                    ba_conn_t *c = (ba_conn_t *)calloc(1, sizeof(ba_conn_t));
                    if (!c) {
                        close(cfd);
                        continue;
                    }
                    c->fd = cfd;
                    c->in_cap = BA_INIT_BUF;
                    c->in_buf = (uint8_t *)malloc(c->in_cap);
                    c->out_cap = BA_INIT_BUF;
                    c->out_buf = (uint8_t *)malloc(c->out_cap);
                    if (!c->in_buf || !c->out_buf) {
                        conn_free(c);
                        continue;
                    }
                    struct kevent cev;
                    EV_SET(&cev, cfd, EVFILT_READ, EV_ADD, 0, 0, c);
                    if (kevent(kq, &cev, 1, NULL, 0, NULL) != 0) {
                        conn_free(c);
                    }
                }
            } else {
                ba_conn_t *c = (ba_conn_t *)events[i].udata;
                if (!c || c->closed) continue;
                if (events[i].filter == EVFILT_WRITE) {
                    flush_out(c);
                    if (c->out_len == 0 && !c->closed && c->write_armed) {
                        struct kevent wev;
                        EV_SET(&wev, c->fd, EVFILT_WRITE, EV_DELETE, 0, 0, c);
                        (void)kevent(kq, &wev, 1, NULL, 0, NULL);
                        c->write_armed = 0;
                    }
                } else if (events[i].filter == EVFILT_READ) {
                    for (;;) {
                        if (c->in_len == c->in_cap) {
                            if (c->in_pos > 0) {
                                size_t rem = c->in_len - c->in_pos;
                                memmove(c->in_buf, c->in_buf + c->in_pos, rem);
                                c->in_len = rem;
                                c->in_pos = 0;
                            } else if (c->in_cap < BA_MAX_FRAME + 5u) {
                                // Grow in_buf safely to prevent busy-spin deadlock on large frames.
                                size_t ncap = c->in_cap * 2;
                                if (ncap > BA_MAX_FRAME + 5u) ncap = BA_MAX_FRAME + 5u;
                                uint8_t *nb = (uint8_t *)realloc(c->in_buf, ncap);
                                if (!nb) {
                                    c->closed = 1;
                                    break;
                                }
                                c->in_buf = nb;
                                c->in_cap = ncap;
                            } else {
                                c->closed = 1;
                                break;
                            }
                        }
                        ssize_t n = read(c->fd, c->in_buf + c->in_len, c->in_cap - c->in_len);
                        if (n > 0) {
                            c->in_len += (size_t)n;
                        } else if (n == 0) {
                            c->closed = 1;
                            break;
                        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            break;
                        } else {
                            c->closed = 1;
                            break;
                        }
                        while (c->in_len - c->in_pos >= 5) {
                            uint8_t *p = c->in_buf + c->in_pos;
                            uint32_t flen = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
                                            ((uint32_t)p[2] << 8) | (uint32_t)p[3];
                            uint8_t kind = p[4];
                            if (flen > BA_MAX_FRAME) {
                                c->closed = 1;
                                break;
                            }
                            if (c->in_len - c->in_pos < 5u + flen) break;
                            uint8_t *body = p + 5;
                            c->in_pos += 5u + flen;
                            if (kind == BA_CMD_QUIT) {
                                c->closed = 1;
                                break;
                            }
                            seq++;
                            if (kind == BA_CMD_RPC) {
                                size_t rlen = format_rpc_resp(seq, flen, resp);
                                hdr[0] = (uint8_t)((rlen >> 24) & 0xff);
                                hdr[1] = (uint8_t)((rlen >> 16) & 0xff);
                                hdr[2] = (uint8_t)((rlen >> 8) & 0xff);
                                hdr[3] = (uint8_t)(rlen & 0xff);
                                hdr[4] = BA_CMD_RPC;
                                if (send_pair_fast(c, hdr, 5, (const uint8_t *)resp, rlen) != 0) {
                                    c->closed = 1;
                                    break;
                                }
                            } else if (kind == BA_CMD_STREAM) {
                                hdr[0] = (uint8_t)((flen >> 24) & 0xff);
                                hdr[1] = (uint8_t)((flen >> 16) & 0xff);
                                hdr[2] = (uint8_t)((flen >> 8) & 0xff);
                                hdr[3] = (uint8_t)(flen & 0xff);
                                hdr[4] = BA_CMD_STREAM;
                                if (send_pair_fast(c, hdr, 5, body, flen) != 0) {
                                    c->closed = 1;
                                    break;
                                }
                            }
                        }
                        if (c->in_pos > 0 && c->in_pos == c->in_len) {
                            c->in_pos = 0;
                            c->in_len = 0;
                        }
                        if (c->closed) break;
                    }
                    // Arm EVFILT_WRITE only on 0 -> 1 transition (eliminates redundant kevent syscalls).
                    if (c->out_len > 0 && !c->closed && !c->write_armed) {
                        struct kevent wev;
                        EV_SET(&wev, c->fd, EVFILT_WRITE, EV_ADD, 0, 0, c);
                        if (kevent(kq, &wev, 1, NULL, 0, NULL) == 0) {
                            c->write_armed = 1;
                        } else {
                            c->closed = 1;
                        }
                    }
                }
                if (c->closed && dead_n < BA_MAX_EVENTS) {
                    // Defer free until after the batch loop to prevent UAF on paired READ/WRITE events!
                    dead_list[dead_n++] = c;
                }
            }
        }
        for (int i = 0; i < dead_n; i++) {
            // close(fd) automatically removes all kqueue filters for this fd on macOS.
            conn_free(dead_list[i]);
        }
    }
    if (out_reqs) *out_reqs = seq;
    close(kq);
    close(lfd);
    (void)unlink(sock_path);
    return 0;
}
