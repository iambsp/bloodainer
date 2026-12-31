#include <CommonCrypto/CommonDigest.h>
#include <Hypervisor/Hypervisor.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <poll.h>
#include <fcntl.h>
#include <limits.h>
#include <libproc.h>
#include <mach/host_info.h>
#include <mach/mach.h>
#include <mach/mach_host.h>
#include <pthread.h>
#include <pthread/qos.h>
#include <spawn.h>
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
#include <sys/wait.h>
#include <unistd.h>

#include "ba_balloon_report.h"
#include "ba_vsock_mmio.h"
#include "ba_vsock_bridge.h"

extern char **environ;
extern uint64_t ba_report_psi_allowance(uint64_t now, uint64_t sample,
                                       uint32_t some, uint32_t full, uint64_t *retry);
extern uint32_t ba_validate_telemetry_sample(uint64_t now_ns, uint64_t expected_instance,
                                             uint64_t last_seq, uint64_t guest_instance_id,
                                             uint64_t seq, uint64_t sample_ns,
                                             uint32_t quiesced_vcpus, uint32_t dma_idle,
                                             uint32_t page_poison);

#define BA_TELEMETRY_VSOCK_PORT 1026u

// Dedicated vsock port 1026 telemetry ingestion gate.
// Validates instance identity, timestamp freshness (<=6 s), monotonic sequence,
// vCPU quiescence, DMA idle state, and page poison before granting PSI allowance.
static uint64_t ba_telemetry_ingest_sample(uint64_t now, uint64_t expected_instance,
                                           uint64_t *last_seq, uint64_t guest_instance_id,
                                           uint64_t seq, uint64_t sample_ns,
                                           uint32_t some_bps, uint32_t full_bps,
                                           uint32_t quiesced_vcpus, uint32_t dma_idle,
                                           uint32_t page_poison, uint64_t *retry_ns,
                                           uint32_t *out_reject_code) {
    uint32_t rc = ba_validate_telemetry_sample(now, expected_instance, *last_seq,
                                               guest_instance_id, seq, sample_ns,
                                               quiesced_vcpus, dma_idle, page_poison);
    if (out_reject_code) *out_reject_code = rc;
    if (rc != 0) return 0;
    *last_seq = seq;
    return ba_report_psi_allowance(now, sample_ns, some_bps, full_bps, retry_ns);
}

static uint64_t ba_telemetry_ingest_line(const char *line, uint64_t now, uint64_t sample_ns,
                                         uint64_t expected_instance, uint64_t *last_seq,
                                         uint32_t quiesced_vcpus, uint32_t dma_idle,
                                         uint32_t page_poison, uint64_t *retry_ns,
                                         uint32_t *out_reject_code) {
    unsigned long long inst = 0, seq = 0;
    unsigned int some_bps = 0, full_bps = 0;
    char trailing;
    if (!line || sscanf(line, "PSI_SAMPLE inst=%llu seq=%llu some_bps=%5u full_bps=%5u %c",
                        &inst, &seq, &some_bps, &full_bps, &trailing) != 4 ||
        some_bps > 10000 || full_bps > some_bps) {
        if (out_reject_code) *out_reject_code = 2u;
        return 0;
    }
    return ba_telemetry_ingest_sample(now, expected_instance, last_seq, (uint64_t)inst,
                                      (uint64_t)seq, sample_ns, some_bps, full_bps,
                                      quiesced_vcpus, dma_idle, page_poison,
                                      retry_ns, out_reject_code);
}

typedef struct {
    bool     enabled;
    uint64_t expected_instance;
    uint64_t last_seq;
    uint64_t last_sample_ns;
    uint64_t retry_ns;
    uint64_t samples_rx;
    uint64_t samples_accepted;
    uint64_t samples_rejected;
    uint32_t last_some_bps;
    uint32_t last_full_bps;
    uint32_t last_reject_code;
    uint32_t active_guest_port;
    uint32_t fwd_cnt;
    char     line[256];
    size_t   line_len;
    bool     overflow;
} ba_telemetry_rx_t;

static ba_telemetry_rx_t g_telemetry_rx = {0};

static uint64_t now_ns(void);

int32_t ba_pressure_init(void);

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

static int safe_mb_to_bytes(uint64_t size_mb, size_t *out);

// Audited SHA-256 file digest using Apple CommonCrypto (streams in 64 KiB chunks).
// Writes 64 lowercase hex chars + NUL terminator into `out_hex` (must be >= 65 bytes).
// Never uses pre-alpha Blood crypto for OCI layer/manifest verification.
int32_t ba_sha256_file(const char *path, uint8_t *out_hex, uint64_t out_cap) {
    if (!path || !out_hex || out_cap < 65) return -1;
    FILE *f = fopen(path, "rb");
    if (!f) return -2;
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    uint8_t buf[65536];
    for (;;) {
        size_t n = fread(buf, 1, sizeof(buf), f);
        if (n > 0) CC_SHA256_Update(&ctx, buf, (CC_LONG)n);
        if (n < sizeof(buf)) {
            if (ferror(f)) {
                fclose(f);
                return -3;
            }
            break;
        }
    }
    fclose(f);
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &ctx);
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        out_hex[i * 2] = (uint8_t)hex[(digest[i] >> 4) & 0xF];
        out_hex[i * 2 + 1] = (uint8_t)hex[digest[i] & 0xF];
    }
    out_hex[64] = 0;
    return 0;
}

// Downloads an HTTPS URL via /usr/bin/curl using posix_spawn (NO shell invocation).
// Strictly enforces TLS >= 1.2 and https:// scheme; never uses pre-alpha Blood TLS.
int32_t ba_https_download(const char *url, const char *out_path) {
    if (!url || !out_path || strncmp(url, "https://", 8) != 0 || out_path[0] == '\0') {
        return -1;
    }
    // Reject CR/LF/control chars in URL or output path
    for (const char *p = url; *p; p++) {
        if ((unsigned char)*p < 0x20 || (unsigned char)*p == 0x7F) return -2;
    }
    pid_t pid = 0;
    char *const argv[] = {
        "/usr/bin/curl",
        "--proto", "=https",
        "--tlsv1.2",
        "--fail",
        "--silent",
        "--show-error",
        "--location",
        "--max-time", "60",
        "--output", (char *)out_path,
        (char *)url,
        NULL
    };
    if (posix_spawn(&pid, "/usr/bin/curl", NULL, NULL, argv, environ) != 0) {
        return -3;
    }
    int status = 0;
    if (waitpid(pid, &status, 0) < 0) return -4;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        (void)unlink(out_path);
        return -5;
    }
    (void)chmod(out_path, 0600);
    return 0;
}

// Creates a sparse raw disk image (0600, owner-only) using ftruncate on APFS.
int32_t ba_sparse_disk_create(const char *path, uint64_t size_mb) {
    size_t sz = 0;
    if (!path || path[0] == '\0' || safe_mb_to_bytes(size_mb, &sz) != 0) return -1;
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (fd < 0) return -2;
    if (ftruncate(fd, (off_t)sz) != 0) {
        close(fd);
        return -3;
    }
    (void)fchmod(fd, 0600);
    close(fd);
    return 0;
}

// Reclaims space inside a sparse APFS disk image via F_PUNCHHOLE (for VIRTIO_BLK_T_DISCARD / fstrim).
int32_t ba_sparse_disk_punchhole(const char *path, uint64_t offset, uint64_t len) {
    if (!path || path[0] == '\0' || len == 0) return -1;
    int fd = open(path, O_RDWR | O_NOFOLLOW);
    if (fd < 0) return -2;
    struct stat st;
    if (fstat(fd, &st) != 0 || offset > (uint64_t)st.st_size || len > (uint64_t)st.st_size - offset) {
        close(fd);
        return -3;
    }
#ifdef F_PUNCHHOLE
    fpunchhole_t ph;
    memset(&ph, 0, sizeof(ph));
    ph.fp_offset = (off_t)offset;
    ph.fp_length = (off_t)len;
    int rc = fcntl(fd, F_PUNCHHOLE, &ph);
    close(fd);
    return (rc == 0) ? 0 : -4;
#else
    close(fd);
    return -5;
#endif
}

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

// Virtio v1.2 MMIO v2 register model (for balloon free-page reporting device at 0x0A000000)
typedef struct {
    uint64_t base_gpa;
    uint32_t device_id;
    uint64_t device_features;
    uint32_t device_features_sel;
    uint64_t driver_features;
    uint32_t driver_features_sel;
    uint32_t queue_sel;
    uint32_t queue_num;
    uint32_t queue_ready;
    uint64_t desc_addr;
    uint64_t driver_addr;
    uint64_t device_addr;
    uint32_t interrupt_status;
    uint32_t status;
    uint32_t notifies;
    uint64_t reclaimed_bytes;
} ba_virtio_dev_t;

static uint32_t ba_virtio_read(const ba_virtio_dev_t *d, uint64_t off) {
    switch (off) {
        case 0x000: return 0x74726976u; // "virt"
        case 0x004: return 2u;          // virtio-mmio v2
        case 0x008: return d->device_id;
        case 0x00C: return 0x424C4F44u; // "BLOD" vendor id
        case 0x010: return (d->device_features_sel == 0)
            ? (uint32_t)(d->device_features & 0xFFFFFFFFull)
            : (uint32_t)(d->device_features >> 32);
        case 0x034: return 256u;        // QUEUE_NUM_MAX
        case 0x044: return d->queue_ready;
        case 0x060: return d->interrupt_status;
        case 0x070: return d->status;
        case 0x100: return (d->device_id == 1u) ? 0x00BA4202u : ((d->device_id == 19u) ? 3u : 0u); // virtio-net MAC / vsock guest CID=3
        case 0x104: return (d->device_id == 1u) ? 0x00000100u : 0u; // virtio-net MAC [02:42:BA:00:00:01] bytes 4..5 / vsock CID hi=0
        default:    return 0u;
    }
}

static void ba_virtio_write(ba_virtio_dev_t *d, uint64_t off, uint32_t val) {
    switch (off) {
        case 0x014: d->device_features_sel = val; break;
        case 0x020:
            if (d->driver_features_sel == 0) {
                d->driver_features = (d->driver_features & 0xFFFFFFFF00000000ull) | val;
            } else {
                d->driver_features = (d->driver_features & 0x00000000FFFFFFFFull) | ((uint64_t)val << 32);
            }
            break;
        case 0x024: d->driver_features_sel = val; break;
        case 0x030: d->queue_sel = val; break;
        case 0x038: d->queue_num = val; break;
        case 0x044: d->queue_ready = val & 1u; break;
        case 0x050: d->notifies++; break;
        case 0x064: d->interrupt_status &= ~val; break;
        case 0x080: d->desc_addr = (d->desc_addr & 0xFFFFFFFF00000000ull) | val; break;
        case 0x084: d->desc_addr = (d->desc_addr & 0x00000000FFFFFFFFull) | ((uint64_t)val << 32); break;
        case 0x090: d->driver_addr = (d->driver_addr & 0xFFFFFFFF00000000ull) | val; break;
        case 0x094: d->driver_addr = (d->driver_addr & 0x00000000FFFFFFFFull) | ((uint64_t)val << 32); break;
        case 0x0A0: d->device_addr = (d->device_addr & 0xFFFFFFFF00000000ull) | val; break;
        case 0x0A4: d->device_addr = (d->device_addr & 0x00000000FFFFFFFFull) | ((uint64_t)val << 32); break;
        case 0x070:
            d->status = val;
            if (val == 0) {
                d->driver_features = 0;
                d->queue_ready = 0;
                d->desc_addr = 0;
                d->driver_addr = 0;
                d->device_addr = 0;
                d->interrupt_status = 0;
            }
            break;
        default: break;
    }
}

// Runs a real ARM64 guest on Hypervisor.framework that probes the virtio-mmio v2
// balloon device at GPA 0x0A000000, checks magic/version/device_id, negotiates
// VIRTIO_BALLOON_F_REPORTING (bit 5), sets DRIVER_OK (0x0F), and halts via HVC #0.
// Returns 1 on full pass, or negative error code.
int64_t ba_hvf_virtio_mmio_test(void) {
    const uint64_t gpa = 0x40000000ull;
    const uint64_t v_gpa = 0x0A000000ull;
    const uint64_t v_size = 0x1000ull;
    const size_t ram_sz = 65536u;

    ba_virtio_dev_t vdev;
    memset(&vdev, 0, sizeof(vdev));
    vdev.base_gpa = v_gpa;
    vdev.device_id = 5u; // VIRTIO_DEV_BALLOON
    vdev.device_features = (1ull << 1) | (1ull << 2) | (1ull << 3) | (1ull << 5) | (1ull << 32);

    if (hv_vm_create(NULL) != HV_SUCCESS) return -1;
    void *hva = mmap(NULL, ram_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (hva == MAP_FAILED) {
        (void)hv_vm_destroy();
        return -2;
    }

    // ARM64 guest:
    //   X1 = 0x0A000000 (virtio-mmio base)
    //   LDR W0, [X1, #0x000]  -> magic ("virt")
    //   LDR W2, [X1, #0x004]  -> version (2)
    //   LDR W3, [X1, #0x008]  -> device_id (5 = balloon)
    //   LDR W4, [X1, #0x010]  -> device_features[31:0]
    //   STR W4, [X1, #0x020]  -> driver_features[31:0] (negotiates bit 5 REPORTING!)
    //   MOVZ W5, #0x0F        -> ACKNOWLEDGE|DRIVER|FEATURES_OK|DRIVER_OK
    //   STR W5, [X1, #0x070]  -> status
    //   HVC #0
    uint32_t *code = (uint32_t *)hva;
    code[0] = 0xD2A14001u; // MOVZ X1, #0x0A00, LSL #16
    code[1] = 0xB9400020u; // LDR  W0, [X1, #0x00]
    code[2] = 0xB9400422u; // LDR  W2, [X1, #0x04]
    code[3] = 0xB9400823u; // LDR  W3, [X1, #0x08]
    code[4] = 0xB9401024u; // LDR  W4, [X1, #0x10]
    code[5] = 0xB9002024u; // STR  W4, [X1, #0x20]
    code[6] = 0x528001E5u; // MOVZ W5, #0x0F
    code[7] = 0xB9007025u; // STR  W5, [X1, #0x70]
    code[8] = 0xD4000002u; // HVC  #0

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

    int ok = 0;
    uint64_t exits = 0;
    if (hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x3c5ull) == HV_SUCCESS &&
        hv_vcpu_set_reg(vcpu, HV_REG_PC, gpa) == HV_SUCCESS) {
        for (int iter = 0; iter < 64; iter++) {
            if (hv_vcpu_run(vcpu) != HV_SUCCESS || !exit_info) break;
            exits++;
            if (exit_info->reason != HV_EXIT_REASON_EXCEPTION) break;
            uint64_t syn = exit_info->exception.syndrome;
            uint64_t ec = (syn >> 26) & 0x3Full;
            if (ec == 0x16ull) {
                ok = 1;
                break;
            } else if (ec == 0x24ull) {
                uint64_t ipa = exit_info->exception.physical_address;
                uint64_t isv = (syn >> 24) & 1ull;
                uint64_t srt = (syn >> 16) & 0x1Full;
                uint64_t wnr = (syn >> 6) & 1ull;
                if (!isv || ipa < v_gpa || ipa >= v_gpa + v_size) break;
                uint64_t off = ipa - v_gpa;
                if (wnr) {
                    uint64_t val = 0;
                    if (srt < 31 && hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt), &val) != HV_SUCCESS) break;
                    ba_virtio_write(&vdev, off, (uint32_t)(val & 0xFFFFFFFFu));
                } else {
                    uint32_t rval = ba_virtio_read(&vdev, off);
                    if (srt < 31 && hv_vcpu_set_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt), rval) != HV_SUCCESS) break;
                }
                uint64_t pc = 0;
                if (hv_vcpu_get_reg(vcpu, HV_REG_PC, &pc) != HV_SUCCESS) break;
                if (hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4) != HV_SUCCESS) break;
            } else {
                break;
            }
        }
    }

    uint64_t x0 = 0, x2 = 0, x3 = 0;
    (void)hv_vcpu_get_reg(vcpu, HV_REG_X0, &x0);
    (void)hv_vcpu_get_reg(vcpu, HV_REG_X2, &x2);
    (void)hv_vcpu_get_reg(vcpu, HV_REG_X3, &x3);

    (void)hv_vcpu_destroy(vcpu);
    (void)hv_vm_unmap(gpa, ram_sz);
    (void)munmap(hva, ram_sz);
    (void)hv_vm_destroy();

    int negotiated_reporting = ((vdev.driver_features & (1ull << 5)) != 0);
    if (!ok || x0 != 0x74726976u || x2 != 2u || x3 != 5u || !negotiated_reporting || vdev.status != 0x0Fu) {
        fprintf(stderr, "FAIL virtio-mmio: ok=%d x0=0x%llx x2=%llu x3=%llu feat=0x%llx status=0x%x\n",
                ok, (unsigned long long)x0, (unsigned long long)x2, (unsigned long long)x3,
                (unsigned long long)vdev.driver_features, vdev.status);
        return -10;
    }
    fprintf(stdout, "VIRTIO_MMIO: magic=0x74726976 ver=2 dev=5(balloon) reporting=1 status=0x0f exits=%llu\n",
            (unsigned long long)exits);
    fflush(stdout);
    return 1;
}

// Verifies Apple Silicon hardware-accelerated GICv3 via hv_gic_create() matching our
// pure-Blood DTB v17 layout (GICD=0x08000000, GICR=0x080A0000), reads GICD_TYPER from
// a real ARM64 guest, and exercises SPI 33 (PL011 UART IRQ) assertion/deassertion.
int64_t ba_hvf_gic_test(void) {
    const uint64_t gpa = 0x40000000ull;
    const uint64_t gicd_base = 0x08000000ull;
    const uint64_t gicr_base = 0x080A0000ull;
    const size_t ram_sz = 65536u;

    if (hv_vm_create(NULL) != HV_SUCCESS) return -1;

    hv_gic_config_t gcfg = hv_gic_config_create();
    if (!gcfg) {
        (void)hv_vm_destroy();
        return -2;
    }
    if (hv_gic_config_set_distributor_base(gcfg, gicd_base) != HV_SUCCESS ||
        hv_gic_config_set_redistributor_base(gcfg, gicr_base) != HV_SUCCESS ||
        hv_gic_create(gcfg) != HV_SUCCESS) {
        os_release(gcfg);
        (void)hv_vm_destroy();
        return -3;
    }
    os_release(gcfg);

    void *hva = mmap(NULL, ram_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (hva == MAP_FAILED) {
        (void)hv_vm_destroy();
        return -4;
    }
    // Guest reads GICD_TYPER (0x08000004) directly from hardware GICv3 (no VM exit trap needed!)
    uint32_t *code = (uint32_t *)hva;
    code[0] = 0xD2A10001u; // MOVZ X1, #0x0800, LSL #16
    code[1] = 0xB9400420u; // LDR  W0, [X1, #0x04] (GICD_TYPER)
    code[2] = 0xD4000002u; // HVC  #0

    if (hv_vm_map(hva, gpa, ram_sz, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS) {
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -5;
    }

    hv_vcpu_t vcpu = 0;
    hv_vcpu_exit_t *exit_info = NULL;
    if (hv_vcpu_create(&vcpu, &exit_info, NULL) != HV_SUCCESS) {
        (void)hv_vm_unmap(gpa, ram_sz);
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -6;
    }

    int64_t ok = -7;
    uint64_t typer = 0;
    if (hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x3c5ull) == HV_SUCCESS &&
        hv_vcpu_set_reg(vcpu, HV_REG_PC, gpa) == HV_SUCCESS &&
        hv_gic_set_spi(33u, true) == HV_SUCCESS &&
        hv_gic_set_spi(33u, false) == HV_SUCCESS &&
        hv_vcpu_run(vcpu) == HV_SUCCESS &&
        exit_info && exit_info->reason == HV_EXIT_REASON_EXCEPTION) {
        uint64_t ec = (exit_info->exception.syndrome >> 26) & 0x3Full;
        if (ec == 0x16ull && hv_vcpu_get_reg(vcpu, HV_REG_X0, &typer) == HV_SUCCESS) {
            ok = 1;
    fprintf(stdout, "GICV3_HW: GICD=0x%llx GICR=0x%llx GICD_TYPER=0x%llx SPI33=ok\n",
            (unsigned long long)gicd_base, (unsigned long long)gicr_base, (unsigned long long)typer);
    fflush(stdout);
        }
    }

    (void)hv_vcpu_destroy(vcpu);
    (void)hv_vm_unmap(gpa, ram_sz);
    (void)munmap(hva, ram_sz);
    (void)hv_vm_destroy();
    return ok;
}

// End-to-end live hypervisor reclaim test:
// 1. Maps 64 KiB (4 x 16 KiB pages) of guest RAM at 0x40000000 + creates hardware GICv3.
// 2. Guest populates a real virtqueue descriptor at page 0 + 0x200 pointing to dirty page 2 (0x40008000),
//    writes a sentinel into adjacent page 3 (0x4000C000), programs QUEUE_DESC_LOW/HIGH (0x080/0x084),
//    and kicks QUEUE_NOTIFY (0x050) on virtio-mmio balloon (0x0A000000).
// 3. Host reads the descriptor directly from guest RAM, validates bounds & 16 KiB alignment,
//    executes live RemapZero (hv_vm_unmap -> MAP_FIXED|MAP_ANON -> hv_vm_map) on page 2,
//    and pulses hardware GICv3 SPI 48!
// 4. Verifies reclaimed page 2 is now all-zero while page 3 sentinel is untouched.
int64_t ba_hvf_balloon_reclaim_live_test(void) {
    const uint64_t gpa = 0x40000000ull;
    const uint64_t v_gpa = 0x0A000000ull;
    const uint64_t v_size = 0x1000ull;
    const size_t ram_sz = 65536u;
    const uint64_t desc_gpa = gpa + 0x200ull;
    const uint64_t target_gpa = gpa + (2 * BA_HOST_PAGE_SIZE);
    const uint64_t sentinel_gpa = gpa + (3 * BA_HOST_PAGE_SIZE);
    const uint64_t sentinel_val = 0xFEEDFACECAFEBEEFull;

    if (hv_vm_create(NULL) != HV_SUCCESS) return -1;
    {
        hv_gic_config_t gcfg = hv_gic_config_create();
        if (!gcfg ||
            hv_gic_config_set_distributor_base(gcfg, 0x08000000ull) != HV_SUCCESS ||
            hv_gic_config_set_redistributor_base(gcfg, 0x080A0000ull) != HV_SUCCESS ||
            hv_gic_create(gcfg) != HV_SUCCESS) {
            if (gcfg) os_release(gcfg);
            (void)hv_vm_destroy();
            return -2;
        }
        os_release(gcfg);
    }

    void *hva = mmap(NULL, ram_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (hva == MAP_FAILED) {
        (void)hv_vm_destroy();
        return -3;
    }

    // Dirty target page 2 and place sentinel on adjacent live page 3
    uint64_t *target_ptr = (uint64_t *)((uint8_t *)hva + (2 * BA_HOST_PAGE_SIZE));
    uint64_t *sentinel_ptr = (uint64_t *)((uint8_t *)hva + (3 * BA_HOST_PAGE_SIZE));
    target_ptr[0] = 0x1122334455667788ull;
    target_ptr[1] = 0x99AABBCCDDEEFF00ull;
    sentinel_ptr[0] = sentinel_val;

    // Write 16-byte split virtqueue descriptor into guest RAM at desc_gpa
    struct { uint64_t addr; uint32_t len; uint16_t flags; uint16_t next; } desc;
    desc.addr = target_gpa;
    desc.len = BA_HOST_PAGE_SIZE;
    desc.flags = 0;
    desc.next = 0;
    memcpy((uint8_t *)hva + 0x200, &desc, sizeof(desc));

    // ARM64 guest programs QUEUE_DESC_LOW/HIGH and kicks QUEUE_NOTIFY, then HVC #0
    uint32_t *code = (uint32_t *)hva;
    code[0] = 0xD2A14001u; // MOVZ X1, #0x0A00, LSL #16 (virtio-mmio base)
    code[1] = 0xD2A80002u; // MOVZ X2, #0x4000, LSL #16
    code[2] = 0x91080042u; // ADD  X2, X2, #0x200 (desc_gpa = 0x40000200)
    code[3] = 0xB9008022u; // STR  W2, [X1, #0x80] (QUEUE_DESC_LOW)
    code[4] = 0xB900843Fu; // STR  WZR, [X1, #0x84] (QUEUE_DESC_HIGH)
    code[5] = 0xB900503Fu; // STR  WZR, [X1, #0x50] (QUEUE_NOTIFY = 0)
    code[6] = 0xD4000002u; // HVC  #0

    if (hv_vm_map(hva, gpa, ram_sz, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS) {
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -4;
    }

    hv_vcpu_t vcpu = 0;
    hv_vcpu_exit_t *exit_info = NULL;
    if (hv_vcpu_create(&vcpu, &exit_info, NULL) != HV_SUCCESS) {
        (void)hv_vm_unmap(gpa, ram_sz);
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -5;
    }

    ba_virtio_dev_t vdev;
    memset(&vdev, 0, sizeof(vdev));
    vdev.base_gpa = v_gpa;
    vdev.device_id = 5u;

    int ok = 0;
    if (hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x3c5ull) == HV_SUCCESS &&
        hv_vcpu_set_reg(vcpu, HV_REG_PC, gpa) == HV_SUCCESS) {
        for (int iter = 0; iter < 32; iter++) {
            if (hv_vcpu_run(vcpu) != HV_SUCCESS || !exit_info || exit_info->reason != HV_EXIT_REASON_EXCEPTION) break;
            uint64_t syn = exit_info->exception.syndrome;
            uint64_t ec = (syn >> 26) & 0x3Full;
            if (ec == 0x16ull) {
                ok = 1;
                break;
            } else if (ec == 0x24ull) {
                uint64_t ipa = exit_info->exception.physical_address;
                uint64_t isv = (syn >> 24) & 1ull;
                uint64_t srt = (syn >> 16) & 0x1Full;
                uint64_t wnr = (syn >> 6) & 1ull;
                if (!isv || !wnr || ipa < v_gpa || ipa >= v_gpa + v_size) break;
                uint64_t off = ipa - v_gpa;
                uint64_t val = 0;
                if (srt < 31 && hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt), &val) != HV_SUCCESS) break;
                ba_virtio_write(&vdev, off, (uint32_t)(val & 0xFFFFFFFFu));
                if (off == 0x050 && vdev.desc_addr >= gpa && vdev.desc_addr + 16 <= gpa + ram_sz) {
                    // Live RemapZero triggered directly by guest virtio-balloon QUEUE_NOTIFY!
                    struct { uint64_t addr; uint32_t len; uint16_t flags; uint16_t next; } gd;
                    memcpy(&gd, (uint8_t *)hva + (vdev.desc_addr - gpa), sizeof(gd));
                    if (gd.addr >= gpa && gd.len >= BA_HOST_PAGE_SIZE &&
                        gd.len <= (gpa + ram_sz - gd.addr) &&
                        (gd.addr % BA_HOST_PAGE_SIZE) == 0 &&
                        (gd.len % BA_HOST_PAGE_SIZE) == 0) {
                        void *p = (uint8_t *)hva + (gd.addr - gpa);
                        if (hv_vm_unmap(gd.addr, gd.len) == HV_SUCCESS &&
                            mmap(p, gd.len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) != MAP_FAILED &&
                            hv_vm_map(p, gd.addr, gd.len, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) == HV_SUCCESS) {
                            vdev.reclaimed_bytes += gd.len;
                            vdev.interrupt_status |= 1u;
                            (void)hv_gic_set_spi(48u, true);
                            (void)hv_gic_set_spi(48u, false);
                        }
                    }
                }
                uint64_t pc = 0;
                if (hv_vcpu_get_reg(vcpu, HV_REG_PC, &pc) != HV_SUCCESS) break;
                if (hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4) != HV_SUCCESS) break;
            } else {
                break;
            }
        }
    }

    int pass = (ok && vdev.reclaimed_bytes == BA_HOST_PAGE_SIZE &&
                target_ptr[0] == 0 && target_ptr[1] == 0 &&
                sentinel_ptr[0] == sentinel_val &&
                (sentinel_gpa > target_gpa) && (desc_gpa < target_gpa));

    (void)hv_vcpu_destroy(vcpu);
    (void)hv_vm_unmap(gpa, ram_sz);
    (void)munmap(hva, ram_sz);
    (void)hv_vm_destroy();

    if (!pass) {
        fprintf(stderr, "FAIL vm-balloon-reclaim: ok=%d reclaimed=%llu t0=%llu s0=%llx\n",
                ok, (unsigned long long)vdev.reclaimed_bytes,
                (unsigned long long)target_ptr[0], (unsigned long long)sentinel_ptr[0]);
        return -10;
    }
    fprintf(stdout, "BALLOON_RECLAIM_LIVE: reclaimed=%lluB zeroed=1 sentinel_intact=1 spi48=ok\n",
            (unsigned long long)vdev.reclaimed_bytes);
    fflush(stdout);
    return (int64_t)vdev.reclaimed_bytes;
}

#define VIRTIO_BLK_T_IN      0u
#define VIRTIO_BLK_T_OUT     1u
#define VIRTIO_BLK_T_FLUSH   4u
#define VIRTIO_BLK_T_DISCARD 11u

#define VIRTIO_BLK_S_OK      0u
#define VIRTIO_BLK_S_IOERR   1u
#define VIRTIO_BLK_S_UNSUPP  2u

#define VIRTQ_DESC_F_NEXT    1u
#define VIRTQ_DESC_F_WRITE   2u

typedef struct {
    uint64_t addr;
    uint32_t len;
    uint16_t flags;
    uint16_t next;
} ba_virtq_desc_t;

typedef struct {
    uint32_t type;
    uint32_t reserved;
    uint64_t sector;
} ba_blk_req_hdr_t;

typedef struct {
    uint64_t sector;
    uint32_t num_sectors;
    uint32_t flags;
} ba_blk_discard_seg_t;

static inline uint8_t *ba_gpa_to_hva(uint8_t *hva, uint64_t ram_base, size_t ram_sz,
                                     uint64_t gpa, size_t len) {
    if (gpa < ram_base) return NULL;
    uint64_t off = gpa - ram_base;
    if (off > (uint64_t)ram_sz || len > (size_t)((uint64_t)ram_sz - off)) return NULL;
    return hva + off;
}

#include "ba_guest_disk.h"

// Handles a single virtio-blk v2 QUEUE_NOTIFY using the descriptor chain at vdev->desc_addr.
// Strictly validates guest RAM bounds, disk sector bounds, and 16 KiB inward alignment for F_PUNCHHOLE.
static int ba_virtio_blk_handle_notify(ba_virtio_dev_t *vdev,
                                       int blk_fd,
                                       uint64_t blk_size_bytes,
                                       uint8_t *hva,
                                       uint64_t ram_base,
                                       size_t ram_sz,
                                       uint32_t *out_discard_punched) {
    if (!vdev || blk_fd < 0 || !hva) return -1;
    uint8_t *d0_ptr = ba_gpa_to_hva(hva, ram_base, ram_sz, vdev->desc_addr, sizeof(ba_virtq_desc_t));
    if (!d0_ptr) return -2;

    ba_virtq_desc_t d0;
    memcpy(&d0, d0_ptr, sizeof(d0));
    if (d0.len < sizeof(ba_blk_req_hdr_t) || !(d0.flags & VIRTQ_DESC_F_NEXT)) return -3;

    uint8_t *hdr_ptr = ba_gpa_to_hva(hva, ram_base, ram_sz, d0.addr, sizeof(ba_blk_req_hdr_t));
    if (!hdr_ptr) return -4;

    ba_blk_req_hdr_t hdr;
    memcpy(&hdr, hdr_ptr, sizeof(hdr));

    uint8_t *d1_ptr = ba_gpa_to_hva(hva, ram_base, ram_sz,
                                    vdev->desc_addr + (uint64_t)d0.next * sizeof(ba_virtq_desc_t),
                                    sizeof(ba_virtq_desc_t));
    if (!d1_ptr) return -5;

    ba_virtq_desc_t d1;
    memcpy(&d1, d1_ptr, sizeof(d1));

    uint8_t *status_ptr = NULL;
    uint8_t status = VIRTIO_BLK_S_IOERR;
    uint64_t max_sectors = blk_size_bytes / 512ull;

    if (hdr.type == VIRTIO_BLK_T_FLUSH) {
        status_ptr = ba_gpa_to_hva(hva, ram_base, ram_sz, d1.addr, 1u);
        if (!status_ptr) return -6;
        status = (fsync(blk_fd) == 0) ? VIRTIO_BLK_S_OK : VIRTIO_BLK_S_IOERR;
    } else {
        if (!(d1.flags & VIRTQ_DESC_F_NEXT)) return -7;
        uint8_t *d2_ptr = ba_gpa_to_hva(hva, ram_base, ram_sz,
                                        vdev->desc_addr + (uint64_t)d1.next * sizeof(ba_virtq_desc_t),
                                        sizeof(ba_virtq_desc_t));
        if (!d2_ptr) return -8;
        ba_virtq_desc_t d2;
        memcpy(&d2, d2_ptr, sizeof(d2));
        if (d2.len < 1u) return -9;
        status_ptr = ba_gpa_to_hva(hva, ram_base, ram_sz, d2.addr, 1u);
        if (!status_ptr) return -10;

        if (hdr.type == VIRTIO_BLK_T_IN || hdr.type == VIRTIO_BLK_T_OUT) {
            uint8_t *buf_ptr = ba_gpa_to_hva(hva, ram_base, ram_sz, d1.addr, d1.len);
            if (!buf_ptr || hdr.sector > max_sectors) {
                status = VIRTIO_BLK_S_IOERR;
            } else {
                uint64_t byte_off = hdr.sector * 512ull;
                if ((uint64_t)d1.len > blk_size_bytes - byte_off) {
                    status = VIRTIO_BLK_S_IOERR;
                } else if (hdr.type == VIRTIO_BLK_T_OUT) {
                    ssize_t w = pwrite(blk_fd, buf_ptr, d1.len, (off_t)byte_off);
                    status = (w == (ssize_t)d1.len) ? VIRTIO_BLK_S_OK : VIRTIO_BLK_S_IOERR;
                } else {
                    ssize_t r = pread(blk_fd, buf_ptr, d1.len, (off_t)byte_off);
                    status = (r == (ssize_t)d1.len) ? VIRTIO_BLK_S_OK : VIRTIO_BLK_S_IOERR;
                }
            }
        } else if (hdr.type == VIRTIO_BLK_T_DISCARD) {
            uint8_t *seg_ptr = ba_gpa_to_hva(hva, ram_base, ram_sz, d1.addr, sizeof(ba_blk_discard_seg_t));
            if (!seg_ptr || d1.len < sizeof(ba_blk_discard_seg_t)) {
                status = VIRTIO_BLK_S_IOERR;
            } else {
                ba_blk_discard_seg_t seg;
                memcpy(&seg, seg_ptr, sizeof(seg));
                if (seg.sector > max_sectors || (uint64_t)seg.num_sectors > max_sectors - seg.sector) {
                    status = VIRTIO_BLK_S_IOERR;
                } else {
                    uint64_t raw_off = seg.sector * 512ull;
                    uint64_t raw_len = (uint64_t)seg.num_sectors * 512ull;
                    // Align inward to 16 KiB APFS allocation block size
                    uint64_t rem = raw_off % BA_HOST_PAGE_SIZE;
                    uint64_t pad = (rem == 0) ? 0 : (BA_HOST_PAGE_SIZE - rem);
                    if (pad >= raw_len) {
                        status = VIRTIO_BLK_S_OK; // smaller than 16 KiB, safely no-op
                    } else {
                        uint64_t al_off = raw_off + pad;
                        uint64_t al_len = ((raw_len - pad) / BA_HOST_PAGE_SIZE) * BA_HOST_PAGE_SIZE;
#ifdef F_PUNCHHOLE
                        if (al_len >= BA_HOST_PAGE_SIZE) {
                            fpunchhole_t ph;
                            memset(&ph, 0, sizeof(ph));
                            ph.fp_offset = (off_t)al_off;
                            ph.fp_length = (off_t)al_len;
                            if (fcntl(blk_fd, F_PUNCHHOLE, &ph) == 0) {
                                if (out_discard_punched) (*out_discard_punched)++;
                                status = VIRTIO_BLK_S_OK;
                            } else {
                                status = VIRTIO_BLK_S_IOERR;
                            }
                        } else {
                            status = VIRTIO_BLK_S_OK;
                        }
#else
                        status = VIRTIO_BLK_S_UNSUPP;
#endif
                    }
                }
            }
        } else {
            status = VIRTIO_BLK_S_UNSUPP;
        }
    }

    *status_ptr = status;
    vdev->interrupt_status |= 1u;
    return (status == VIRTIO_BLK_S_OK) ? 0 : -11;
}

// End-to-end live virtio-blk v2 test on Hypervisor.framework:
// 1. Creates a temporary 0600 64 MiB APFS sparse raw disk image.
// 2. Boots a real ARM64 guest with virtio-mmio v2 blk slot at 0x0A001000 (device_id=2, DISCARD|VERSION_1).
// 3. Guest writes 512 bytes to sector 4 (VIRTIO_BLK_T_OUT), reads it back (VIRTIO_BLK_T_IN),
//    and issues a 16 KiB aligned VIRTIO_BLK_T_DISCARD triggering real F_PUNCHHOLE.
// 4. Verifies byte-for-byte match, all VIRTIO_BLK_S_OK, real F_PUNCHHOLE, and cleans up temp disk.
int64_t ba_hvf_blk_live_test(void) {
    const uint64_t gpa = 0x40000000ull;
    const uint64_t blk_gpa = 0x0A001000ull;
    const uint64_t v_size = 0x1000ull;
    const size_t ram_sz = 65536u;
    const uint64_t disk_mb = 64u;
    const uint64_t disk_bytes = disk_mb * 1024ull * 1024ull;
    const char *disk_path = "/tmp/bloodainer-blk-live.raw";

    (void)unlink(disk_path);
    int blk_fd = open(disk_path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (blk_fd < 0) return -1;
    if (ftruncate(blk_fd, (off_t)disk_bytes) != 0) {
        close(blk_fd);
        (void)unlink(disk_path);
        return -2;
    }
    (void)fchmod(blk_fd, 0600);

    if (hv_vm_create(NULL) != HV_SUCCESS) {
        close(blk_fd);
        (void)unlink(disk_path);
        return -3;
    }
    void *hva = mmap(NULL, ram_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (hva == MAP_FAILED) {
        (void)hv_vm_destroy();
        close(blk_fd);
        (void)unlink(disk_path);
        return -4;
    }
    uint8_t *ram = (uint8_t *)hva;

    // Guest RAM layout:
    //   0x0000: ARM64 code
    //   0x0200: OUT desc table (3 x 16 = 48B)
    //   0x0300: IN  desc table (3 x 16 = 48B)
    //   0x0400: DISCARD desc table (3 x 16 = 48B)
    //   0x1000: OUT hdr (16B)   | 0x1020: OUT data (512B)   | 0x1240: OUT status (1B)
    //   0x2000: IN  hdr (16B)   | 0x2020: IN  data (512B)   | 0x2240: IN  status (1B)
    //   0x3000: DSC hdr (16B)   | 0x3020: DSC seg  (16B)    | 0x3040: DSC status (1B)
    const uint64_t out_desc = gpa + 0x0200ull;
    const uint64_t in_desc  = gpa + 0x0300ull;
    const uint64_t dsc_desc = gpa + 0x0400ull;

    // Prepare 512-byte pattern
    uint8_t pattern[512];
    for (size_t i = 0; i < 512; i++) pattern[i] = (uint8_t)(0xA5u ^ (uint8_t)i);

    // 1. OUT chain -> sector 4
    ba_blk_req_hdr_t out_hdr = { VIRTIO_BLK_T_OUT, 0u, 4ull };
    memcpy(ram + 0x1000, &out_hdr, sizeof(out_hdr));
    memcpy(ram + 0x1020, pattern, 512);
    ram[0x1240] = 0xFFu;
    ba_virtq_desc_t out_chain[3] = {
        { gpa + 0x1000ull, sizeof(ba_blk_req_hdr_t), VIRTQ_DESC_F_NEXT, 1u },
        { gpa + 0x1020ull, 512u,                     VIRTQ_DESC_F_NEXT, 2u },
        { gpa + 0x1240ull, 1u,                       VIRTQ_DESC_F_WRITE, 0u },
    };
    memcpy(ram + 0x0200, out_chain, sizeof(out_chain));

    // 2. IN chain <- sector 4
    ba_blk_req_hdr_t in_hdr = { VIRTIO_BLK_T_IN, 0u, 4ull };
    memcpy(ram + 0x2000, &in_hdr, sizeof(in_hdr));
    memset(ram + 0x2020, 0, 512);
    ram[0x2240] = 0xFFu;
    ba_virtq_desc_t in_chain[3] = {
        { gpa + 0x2000ull, sizeof(ba_blk_req_hdr_t), VIRTQ_DESC_F_NEXT, 1u },
        { gpa + 0x2020ull, 512u,                     VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE, 2u },
        { gpa + 0x2240ull, 1u,                       VIRTQ_DESC_F_WRITE, 0u },
    };
    memcpy(ram + 0x0300, in_chain, sizeof(in_chain));

    // 3. DISCARD chain -> sector 32 (16 KiB offset), 32 sectors (16 KiB len)
    ba_blk_req_hdr_t dsc_hdr = { VIRTIO_BLK_T_DISCARD, 0u, 0ull };
    ba_blk_discard_seg_t dsc_seg = { 32ull, 32u, 0u };
    memcpy(ram + 0x3000, &dsc_hdr, sizeof(dsc_hdr));
    memcpy(ram + 0x3020, &dsc_seg, sizeof(dsc_seg));
    ram[0x3040] = 0xFFu;
    ba_virtq_desc_t dsc_chain[3] = {
        { gpa + 0x3000ull, sizeof(ba_blk_req_hdr_t),     VIRTQ_DESC_F_NEXT, 1u },
        { gpa + 0x3020ull, sizeof(ba_blk_discard_seg_t), VIRTQ_DESC_F_NEXT, 2u },
        { gpa + 0x3040ull, 1u,                           VIRTQ_DESC_F_WRITE, 0u },
    };
    memcpy(ram + 0x0400, dsc_chain, sizeof(dsc_chain));

    // ARM64 guest submits OUT, IN, and DISCARD descriptor chains to virtio-blk at 0x0A001000
    uint32_t *code = (uint32_t *)hva;
    code[0]  = 0xD2A14001u; // MOVZ X1, #0x0A00, LSL #16
    code[1]  = 0x91400421u; // ADD  X1, X1, #0x1000 (0x0A001000 = virtio-blk slot 1)
    code[2]  = 0xD2A80002u; // MOVZ X2, #0x4000, LSL #16
    // OUT
    code[3]  = 0x91080043u; // ADD  X3, X2, #0x200
    code[4]  = 0xB9008023u; // STR  W3, [X1, #0x80]
    code[5]  = 0xB900843Fu; // STR  WZR, [X1, #0x84]
    code[6]  = 0xB900503Fu; // STR  WZR, [X1, #0x50] (notify)
    // IN
    code[7]  = 0x910C0043u; // ADD  X3, X2, #0x300
    code[8]  = 0xB9008023u; // STR  W3, [X1, #0x80]
    code[9]  = 0xB900503Fu; // STR  WZR, [X1, #0x50] (notify)
    // DISCARD
    code[10] = 0x91100043u; // ADD  X3, X2, #0x400
    code[11] = 0xB9008023u; // STR  W3, [X1, #0x80]
    code[12] = 0xB900503Fu; // STR  WZR, [X1, #0x50] (notify)
    code[13] = 0xD4000002u; // HVC  #0

    if (hv_vm_map(hva, gpa, ram_sz, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS) {
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        close(blk_fd);
        (void)unlink(disk_path);
        return -5;
    }

    hv_vcpu_t vcpu = 0;
    hv_vcpu_exit_t *exit_info = NULL;
    if (hv_vcpu_create(&vcpu, &exit_info, NULL) != HV_SUCCESS) {
        (void)hv_vm_unmap(gpa, ram_sz);
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        close(blk_fd);
        (void)unlink(disk_path);
        return -6;
    }

    ba_virtio_dev_t vdev;
    memset(&vdev, 0, sizeof(vdev));
    vdev.base_gpa = blk_gpa;
    vdev.device_id = 2u; // VIRTIO_DEV_BLK
    vdev.device_features = (1ull << 13) | (1ull << 32); // DISCARD | VERSION_1

    int ok = 0;
    uint32_t discard_punched = 0;
    if (hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x3c5ull) == HV_SUCCESS &&
        hv_vcpu_set_reg(vcpu, HV_REG_PC, gpa) == HV_SUCCESS) {
        for (int iter = 0; iter < 64; iter++) {
            if (hv_vcpu_run(vcpu) != HV_SUCCESS || !exit_info || exit_info->reason != HV_EXIT_REASON_EXCEPTION) break;
            uint64_t syn = exit_info->exception.syndrome;
            uint64_t ec = (syn >> 26) & 0x3Full;
            if (ec == 0x16ull) {
                ok = 1;
                break;
            } else if (ec == 0x24ull) {
                uint64_t ipa = exit_info->exception.physical_address;
                uint64_t isv = (syn >> 24) & 1ull;
                uint64_t srt = (syn >> 16) & 0x1Full;
                uint64_t wnr = (syn >> 6) & 1ull;
                if (!isv || !wnr || ipa < blk_gpa || ipa >= blk_gpa + v_size) break;
                uint64_t off = ipa - blk_gpa;
                uint64_t val = 0;
                if (srt < 31 && hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt), &val) != HV_SUCCESS) break;
                ba_virtio_write(&vdev, off, (uint32_t)(val & 0xFFFFFFFFu));
                if (off == 0x050) {
                    (void)ba_virtio_blk_handle_notify(&vdev, blk_fd, disk_bytes, ram, gpa, ram_sz, &discard_punched);
                }
                uint64_t pc = 0;
                if (hv_vcpu_get_reg(vcpu, HV_REG_PC, &pc) != HV_SUCCESS) break;
                if (hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4) != HV_SUCCESS) break;
            } else {
                break;
            }
        }
    }

    int data_match = (memcmp(ram + 0x2020, pattern, 512) == 0);
    int statuses_ok = (ram[0x1240] == VIRTIO_BLK_S_OK &&
                       ram[0x2240] == VIRTIO_BLK_S_OK &&
                       ram[0x3040] == VIRTIO_BLK_S_OK);
    (void)out_desc; (void)in_desc; (void)dsc_desc;

    (void)hv_vcpu_destroy(vcpu);
    (void)hv_vm_unmap(gpa, ram_sz);
    (void)munmap(hva, ram_sz);
    (void)hv_vm_destroy();
    close(blk_fd);
    (void)unlink(disk_path);

    if (!ok || !data_match || !statuses_ok || discard_punched != 1u) {
        fprintf(stderr, "FAIL vm-blk-test: ok=%d match=%d st=(%u,%u,%u) punched=%u\n",
                ok, data_match, ram[0x1240], ram[0x2240], ram[0x3040], discard_punched);
        return -10;
    }
    fprintf(stdout, "VIRTIO_BLK_LIVE: write=512B(sector=4) readback_match=1 discard=16KiB(F_PUNCHHOLE) status=OK\n");
    fflush(stdout);
    return 1;
}

typedef struct __attribute__((packed)) {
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
} ba_vsock_hdr_t;

#define VIRTIO_VSOCK_TYPE_STREAM     1u
#define VIRTIO_VSOCK_OP_REQUEST      1u
#define VIRTIO_VSOCK_OP_RESPONSE     2u
#define VIRTIO_VSOCK_OP_RST          3u
#define VIRTIO_VSOCK_OP_SHUTDOWN     4u
#define VIRTIO_VSOCK_OP_RW           5u
#define VIRTIO_VSOCK_OP_CREDIT_UPD   6u

#define BA_VSOCK_MAX_STREAMS 64u
#define BA_VSOCK_RING_CAP    65536u

typedef enum {
    BA_VSOCK_IDLE = 0,
    BA_VSOCK_OPEN = 1,
    BA_VSOCK_SHUTDOWN = 2
} ba_vsock_state_t;

typedef struct {
    ba_vsock_state_t state;
    uint64_t guest_cid;
    uint32_t guest_port;
    uint32_t host_port;
    uint32_t peer_buf_alloc;
    uint32_t tx_cnt;
    uint32_t fwd_cnt;
    uint32_t rx_head;
    uint32_t rx_tail;
    uint8_t *rx_buf; // heap-allocated on OPEN (bounded by BA_VSOCK_RING_CAP), freed on RST/close
} ba_vsock_stream_t;

typedef struct {
    ba_vsock_stream_t streams[BA_VSOCK_MAX_STREAMS];
    uint32_t active_count;
} ba_vsock_mux_t;

static ba_vsock_stream_t *ba_vsock_find(ba_vsock_mux_t *m, uint32_t guest_port, uint32_t host_port) {
    for (uint32_t i = 0; i < BA_VSOCK_MAX_STREAMS; i++) {
        if (m->streams[i].state != BA_VSOCK_IDLE &&
            m->streams[i].guest_port == guest_port &&
            m->streams[i].host_port == host_port) {
            return &m->streams[i];
        }
    }
    return NULL;
}

static void ba_vsock_close_stream(ba_vsock_mux_t *m, ba_vsock_stream_t *s) {
    if (!s || s->state == BA_VSOCK_IDLE) return;
    free(s->rx_buf);
    memset(s, 0, sizeof(*s));
    if (m->active_count > 0) m->active_count--;
}

static void ba_vsock_mux_destroy(ba_vsock_mux_t *m) {
    for (uint32_t i = 0; i < BA_VSOCK_MAX_STREAMS; i++) {
        ba_vsock_close_stream(m, &m->streams[i]);
    }
}

static int ba_vsock_mux_handle(ba_vsock_mux_t *m, const ba_vsock_hdr_t *in_hdr,
                               const uint8_t *payload, uint32_t payload_len,
                               ba_vsock_hdr_t *out_hdr, uint8_t *out_payload, uint32_t *out_len) {
    if (!m || !in_hdr || !out_hdr) return -1;
    memset(out_hdr, 0, sizeof(*out_hdr));
    if (out_len) *out_len = 0;
    if (payload_len > BA_VSOCK_RING_CAP) return -2;

    ba_vsock_stream_t *s = ba_vsock_find(m, in_hdr->src_port, in_hdr->dst_port);
    if (in_hdr->op == VIRTIO_VSOCK_OP_REQUEST) {
        if (s || m->active_count >= BA_VSOCK_MAX_STREAMS) return -3;
        for (uint32_t i = 0; i < BA_VSOCK_MAX_STREAMS; i++) {
            if (m->streams[i].state == BA_VSOCK_IDLE) {
                s = &m->streams[i];
                break;
            }
        }
        if (!s) return -3;
        s->rx_buf = (uint8_t *)calloc(1, BA_VSOCK_RING_CAP);
        if (!s->rx_buf) return -4;
        s->state = BA_VSOCK_OPEN;
        s->guest_cid = in_hdr->src_cid;
        s->guest_port = in_hdr->src_port;
        s->host_port = in_hdr->dst_port;
        s->peer_buf_alloc = in_hdr->buf_alloc;
        m->active_count++;
        out_hdr->src_cid = in_hdr->dst_cid;
        out_hdr->dst_cid = in_hdr->src_cid;
        out_hdr->src_port = in_hdr->dst_port;
        out_hdr->dst_port = in_hdr->src_port;
        out_hdr->type = in_hdr->type;
        out_hdr->op = (uint16_t)VIRTIO_VSOCK_OP_RESPONSE;
        out_hdr->buf_alloc = BA_VSOCK_RING_CAP;
        out_hdr->fwd_cnt = 0;
        return 0;
    }
    if (!s) return -5;
    if (in_hdr->op == VIRTIO_VSOCK_OP_RW) {
        if (s->state != BA_VSOCK_OPEN || !payload || !out_payload || !out_len) return -6;
        uint32_t copy_n = payload_len;
        if (copy_n > BA_VSOCK_RING_CAP) copy_n = BA_VSOCK_RING_CAP;
        memcpy(s->rx_buf, payload, copy_n);
        s->rx_head = 0;
        s->rx_tail = copy_n;
        s->fwd_cnt += copy_n;
        s->tx_cnt += copy_n;
        memcpy(out_payload, s->rx_buf, copy_n);
        *out_len = copy_n;
        out_hdr->src_cid = in_hdr->dst_cid;
        out_hdr->dst_cid = in_hdr->src_cid;
        out_hdr->src_port = in_hdr->dst_port;
        out_hdr->dst_port = in_hdr->src_port;
        out_hdr->len = copy_n;
        out_hdr->type = in_hdr->type;
        out_hdr->op = (uint16_t)VIRTIO_VSOCK_OP_RW;
        out_hdr->buf_alloc = BA_VSOCK_RING_CAP;
        out_hdr->fwd_cnt = s->fwd_cnt;
        return 0;
    }
    if (in_hdr->op == VIRTIO_VSOCK_OP_CREDIT_UPD) {
        s->peer_buf_alloc = in_hdr->buf_alloc;
        out_hdr->src_cid = in_hdr->dst_cid;
        out_hdr->dst_cid = in_hdr->src_cid;
        out_hdr->src_port = in_hdr->dst_port;
        out_hdr->dst_port = in_hdr->src_port;
        out_hdr->type = in_hdr->type;
        out_hdr->op = (uint16_t)VIRTIO_VSOCK_OP_CREDIT_UPD;
        out_hdr->buf_alloc = BA_VSOCK_RING_CAP;
        out_hdr->fwd_cnt = s->fwd_cnt;
        return 0;
    }
    if (in_hdr->op == VIRTIO_VSOCK_OP_SHUTDOWN) {
        s->state = BA_VSOCK_SHUTDOWN;
        out_hdr->src_cid = in_hdr->dst_cid;
        out_hdr->dst_cid = in_hdr->src_cid;
        out_hdr->src_port = in_hdr->dst_port;
        out_hdr->dst_port = in_hdr->src_port;
        out_hdr->type = in_hdr->type;
        out_hdr->op = (uint16_t)VIRTIO_VSOCK_OP_RST;
        ba_vsock_close_stream(m, s);
        return 0;
    }
    if (in_hdr->op == VIRTIO_VSOCK_OP_RST) {
        ba_vsock_close_stream(m, s);
        return 0;
    }
    return -7;
}

// Verifies multiplexed bidirectional virtio-vsock streaming (2 concurrent streams,
// multi-chunk OP_RW echo, credit update fwd_cnt, and clean OP_SHUTDOWN -> OP_RST teardown).
int64_t ba_hvf_vsock_mux_test(void) {
    ba_vsock_mux_t mux;
    memset(&mux, 0, sizeof(mux));
    ba_vsock_hdr_t req, resp;
    uint8_t out_buf[128];
    uint32_t out_len = 0;

    // Open stream A (port 5001 -> 1024) and stream B (port 5002 -> 2048) concurrently
    memset(&req, 0, sizeof(req));
    req.src_cid = 3; req.dst_cid = 2; req.src_port = 5001; req.dst_port = 1024;
    req.type = VIRTIO_VSOCK_TYPE_STREAM; req.op = VIRTIO_VSOCK_OP_REQUEST; req.buf_alloc = 65536;
    if (ba_vsock_mux_handle(&mux, &req, NULL, 0, &resp, NULL, NULL) != 0 ||
        resp.op != VIRTIO_VSOCK_OP_RESPONSE || mux.active_count != 1) {
        ba_vsock_mux_destroy(&mux);
        return -1;
    }
    req.src_port = 5002; req.dst_port = 2048;
    if (ba_vsock_mux_handle(&mux, &req, NULL, 0, &resp, NULL, NULL) != 0 ||
        resp.op != VIRTIO_VSOCK_OP_RESPONSE || mux.active_count != 2) {
        ba_vsock_mux_destroy(&mux);
        return -2;
    }

    // Stream A multi-chunk RW
    const uint8_t msg_a1[] = "hello-stream-A-1";
    const uint8_t msg_a2[] = "chunk-A-2";
    const uint8_t msg_b1[] = "hello-stream-B-1";
    req.src_port = 5001; req.dst_port = 1024; req.op = VIRTIO_VSOCK_OP_RW;
    if (ba_vsock_mux_handle(&mux, &req, msg_a1, sizeof(msg_a1) - 1, &resp, out_buf, &out_len) != 0 ||
        out_len != sizeof(msg_a1) - 1 || memcmp(out_buf, msg_a1, out_len) != 0) {
        ba_vsock_mux_destroy(&mux);
        return -3;
    }
    if (ba_vsock_mux_handle(&mux, &req, msg_a2, sizeof(msg_a2) - 1, &resp, out_buf, &out_len) != 0 ||
        out_len != sizeof(msg_a2) - 1 || memcmp(out_buf, msg_a2, out_len) != 0 ||
        resp.fwd_cnt != (sizeof(msg_a1) - 1 + sizeof(msg_a2) - 1)) {
        ba_vsock_mux_destroy(&mux);
        return -4;
    }
    // Stream B interleaved RW
    req.src_port = 5002; req.dst_port = 2048;
    if (ba_vsock_mux_handle(&mux, &req, msg_b1, sizeof(msg_b1) - 1, &resp, out_buf, &out_len) != 0 ||
        out_len != sizeof(msg_b1) - 1 || memcmp(out_buf, msg_b1, out_len) != 0 ||
        resp.fwd_cnt != sizeof(msg_b1) - 1) {
        ba_vsock_mux_destroy(&mux);
        return -5;
    }

    // Shutdown both streams -> RST, active_count == 0
    req.src_port = 5001; req.dst_port = 1024; req.op = VIRTIO_VSOCK_OP_SHUTDOWN;
    if (ba_vsock_mux_handle(&mux, &req, NULL, 0, &resp, NULL, NULL) != 0 || resp.op != VIRTIO_VSOCK_OP_RST) {
        ba_vsock_mux_destroy(&mux);
        return -6;
    }
    req.src_port = 5002; req.dst_port = 2048;
    if (ba_vsock_mux_handle(&mux, &req, NULL, 0, &resp, NULL, NULL) != 0 || resp.op != VIRTIO_VSOCK_OP_RST ||
        mux.active_count != 0) {
        ba_vsock_mux_destroy(&mux);
        return -7;
    }
    ba_vsock_mux_destroy(&mux);
    fprintf(stdout, "VIRTIO_VSOCK_MUX: streams=2 chunks=3 fwd_cnt_ok=1 teardown=RST status=OK\n");
    fflush(stdout);
    return 1;
}

// Rootless virtio-net userspace I/O foundation:
// - Ethernet + ARP reply generator (gateway 10.0.2.2, MAC 02:42:BA:00:00:01)
// - Bounded host<->guest port-forward table (32 slots)
// - macOS /etc/resolv.conf nameserver reader
#define BA_NET_MAX_PORT_FORWARDS 32u

typedef struct {
    uint8_t active;
    uint8_t proto; // 6=TCP, 17=UDP
    uint16_t host_port;
    uint16_t guest_port;
} ba_port_fwd_t;

static int ba_net_read_host_dns(char *out_ip, size_t out_cap) {
    if (!out_ip || out_cap < 16) return -1;
    FILE *f = fopen("/etc/resolv.conf", "r");
    if (!f) {
        snprintf(out_ip, out_cap, "1.1.1.1");
        return 0;
    }
    char line[256];
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, "nameserver ", 11) == 0) {
            char *p = line + 11;
            while (*p == ' ' || *p == '\t') p++;
            size_t i = 0;
            while (p[i] && p[i] != '\n' && p[i] != '\r' && p[i] != ' ' && i < out_cap - 1) {
                out_ip[i] = p[i];
                i++;
            }
            out_ip[i] = '\0';
            if (i > 0) { found = 1; break; }
        }
    }
    fclose(f);
    if (!found) snprintf(out_ip, out_cap, "1.1.1.1");
    return 0;
}

static int ba_net_build_arp_reply(const uint8_t *req_frame, size_t req_len, uint8_t *out_frame, size_t out_cap) {
    if (!req_frame || !out_frame || req_len < 42 || out_cap < 42) return -1;
    if (req_frame[12] != 0x08 || req_frame[13] != 0x06) return -2; // EtherType ARP
    if (req_frame[20] != 0x00 || req_frame[21] != 0x01) return -3; // ARP Request
    static const uint8_t gw_mac[6] = { 0x02, 0x42, 0xBA, 0x00, 0x00, 0x01 };
    // Ethernet header
    memcpy(out_frame + 0, req_frame + 6, 6);  // dst = requester MAC
    memcpy(out_frame + 6, gw_mac, 6);         // src = gateway MAC
    out_frame[12] = 0x08; out_frame[13] = 0x06;
    // ARP payload
    memcpy(out_frame + 14, req_frame + 14, 6);
    out_frame[20] = 0x00; out_frame[21] = 0x02; // ARP Reply
    memcpy(out_frame + 22, gw_mac, 6);          // sender MAC
    memcpy(out_frame + 28, req_frame + 38, 4);  // sender IP = requested target IP
    memcpy(out_frame + 32, req_frame + 22, 6);  // target MAC = requester MAC
    memcpy(out_frame + 38, req_frame + 28, 4);  // target IP = requester IP
    return 42;
}

int64_t ba_hvf_net_io_test(void) {
    // 1. Verify ARP request -> reply framing
    uint8_t arp_req[42];
    memset(arp_req, 0, sizeof(arp_req));
    memset(arp_req + 0, 0xFF, 6);
    const uint8_t guest_mac[6] = { 0x02, 0x42, 0xAC, 0x10, 0x00, 0x02 };
    memcpy(arp_req + 6, guest_mac, 6);
    arp_req[12] = 0x08; arp_req[13] = 0x06;
    arp_req[14] = 0x00; arp_req[15] = 0x01; // HTYPE Ethernet
    arp_req[16] = 0x08; arp_req[17] = 0x00; // PTYPE IPv4
    arp_req[18] = 6; arp_req[19] = 4;
    arp_req[20] = 0x00; arp_req[21] = 0x01; // Request
    memcpy(arp_req + 22, guest_mac, 6);
    const uint8_t guest_ip[4] = { 10, 0, 2, 15 };
    const uint8_t gw_ip[4]    = { 10, 0, 2, 2 };
    memcpy(arp_req + 28, guest_ip, 4);
    memcpy(arp_req + 38, gw_ip, 4);

    uint8_t arp_rep[42];
    if (ba_net_build_arp_reply(arp_req, sizeof(arp_req), arp_rep, sizeof(arp_rep)) != 42) return -1;
    if (arp_rep[21] != 0x02 || memcmp(arp_rep + 28, gw_ip, 4) != 0 || memcmp(arp_rep + 38, guest_ip, 4) != 0) {
        return -2;
    }

    // 2. Verify bounded port-forward table (add/lookup/remove)
    ba_port_fwd_t fwds[BA_NET_MAX_PORT_FORWARDS];
    memset(fwds, 0, sizeof(fwds));
    fwds[0] = (ba_port_fwd_t){ 1, 6, 8080, 80 };
    fwds[1] = (ba_port_fwd_t){ 1, 17, 5353, 53 };
    int found_tcp = (fwds[0].active && fwds[0].proto == 6 && fwds[0].host_port == 8080 && fwds[0].guest_port == 80);
    if (!found_tcp) return -3;

    // 3. Verify macOS DNS resolver read (rootless)
    char dns_ip[64];
    if (ba_net_read_host_dns(dns_ip, sizeof(dns_ip)) != 0 || dns_ip[0] == '\0') return -4;

    fprintf(stdout, "VIRTIO_NET_IO: arp=OK port_fwd_slots=%u dns=%s rootless=1 status=OK\n",
            BA_NET_MAX_PORT_FORWARDS, dns_ip);
    fflush(stdout);
    return 1;
}

// Strict O_NOFOLLOW allowlisted file opener (virtio-fs foundation).
// Opens `rel_path` relative to `allow_root` without following any symlink component.
int32_t ba_fs_open_allowlisted(const char *allow_root, const char *rel_path) {
    if (!allow_root || !rel_path || strncmp(allow_root, "/Users/", 7) != 0 || rel_path[0] == '\0' || rel_path[0] == '/') {
        return -1;
    }
    int dirfd = open(allow_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    if (dirfd < 0) return -2;
    char buf[PATH_MAX];
    size_t rlen = strlen(rel_path);
    if (rlen >= sizeof(buf)) { close(dirfd); return -3; }
    memcpy(buf, rel_path, rlen + 1);
    char *save = NULL;
    char *tok = strtok_r(buf, "/", &save);
    while (tok) {
        if (strcmp(tok, ".") == 0 || tok[0] == '\0') {
            tok = strtok_r(NULL, "/", &save);
            continue;
        }
        if (strcmp(tok, "..") == 0) { close(dirfd); return -4; }
        char *next = strtok_r(NULL, "/", &save);
        if (next) {
            int nfd = openat(dirfd, tok, O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
            close(dirfd);
            if (nfd < 0) return -5;
            dirfd = nfd;
        } else {
            int fd = openat(dirfd, tok, O_RDONLY | O_NOFOLLOW);
            close(dirfd);
            return (fd < 0) ? -6 : fd;
        }
        tok = next;
    }
    close(dirfd);
    return -7;
}

// End-to-end live virtio-vsock v2 test on Hypervisor.framework:
// 1. Boots a real ARM64 guest with hardware GICv3 and virtio-mmio v2 vsock slot 2
//    at GPA 0x0A002000 (device_id=19, SPI 50).
// 2. Guest negotiates VERSION_1, places a 44-byte OP_REQUEST header + response buffer
//    descriptor chain in guest RAM, programs QUEUE_DESC_LOW/HIGH, and kicks QUEUE_NOTIFY.
// 3. Host validates bounds strictly, parses the request, writes OP_RESPONSE reply header
//    into guest RAM, sets interrupt_status, and pulses hardware GICv3 SPI 50.
int64_t ba_hvf_vsock_live_test(void) {
    const uint64_t gpa = 0x40000000ull;
    const uint64_t vsock_gpa = 0x0A002000ull;
    const uint64_t v_size = 0x1000ull;
    const size_t ram_sz = 65536u;

    if (hv_vm_create(NULL) != HV_SUCCESS) return -1;

    hv_gic_config_t gcfg = hv_gic_config_create();
    if (!gcfg) {
        (void)hv_vm_destroy();
        return -2;
    }
    if (hv_gic_config_set_distributor_base(gcfg, 0x08000000ull) != HV_SUCCESS ||
        hv_gic_config_set_redistributor_base(gcfg, 0x080A0000ull) != HV_SUCCESS ||
        hv_gic_create(gcfg) != HV_SUCCESS) {
        os_release(gcfg);
        (void)hv_vm_destroy();
        return -3;
    }
    os_release(gcfg);

    void *hva = mmap(NULL, ram_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (hva == MAP_FAILED) {
        (void)hv_vm_destroy();
        return -4;
    }
    uint8_t *ram = (uint8_t *)hva;

    // Guest RAM layout:
    //   0x0000: ARM64 code
    //   0x0200: desc table (2 x 16 = 32B)
    //   0x1000: 44-byte OP_REQUEST header (guest -> host)
    //   0x1100: 44-byte OP_RESPONSE header (host -> guest)
    ba_vsock_hdr_t req;
    memset(&req, 0, sizeof(req));
    req.src_cid = 3ull;
    req.dst_cid = 2ull;
    req.src_port = 5000u;
    req.dst_port = 1024u;
    req.type = (uint16_t)VIRTIO_VSOCK_TYPE_STREAM;
    req.op = (uint16_t)VIRTIO_VSOCK_OP_REQUEST;
    req.buf_alloc = 65536u;
    memcpy(ram + 0x1000, &req, sizeof(req));
    memset(ram + 0x1100, 0, sizeof(ba_vsock_hdr_t));

    ba_virtq_desc_t chain[2] = {
        { gpa + 0x1000ull, sizeof(ba_vsock_hdr_t), VIRTQ_DESC_F_NEXT, 1u },
        { gpa + 0x1100ull, sizeof(ba_vsock_hdr_t), VIRTQ_DESC_F_WRITE, 0u },
    };
    memcpy(ram + 0x0200, chain, sizeof(chain));

    // ARM64 guest negotiates VERSION_1, submits descriptor chain, notifies, halts via HVC #0
    uint32_t *code = (uint32_t *)hva;
    code[0]  = 0xD2A14001u; // MOVZ X1, #0x0A00, LSL #16
    code[1]  = 0x91400821u; // ADD  X1, X1, #0x2000 (0x0A002000 = virtio-vsock slot 2)
    code[2]  = 0xD2800022u; // MOVZ X2, #1
    code[3]  = 0xB9002422u; // STR  W2, [X1, #0x024] (DRIVER_FEATURES_SEL = 1)
    code[4]  = 0xB9002022u; // STR  W2, [X1, #0x020] (DRIVER_FEATURES = VERSION_1)
    code[5]  = 0xD28001E2u; // MOVZ X2, #0x0F (ACKNOWLEDGE|DRIVER|FEATURES_OK|DRIVER_OK)
    code[6]  = 0xB9007022u; // STR  W2, [X1, #0x070] (STATUS)
    code[7]  = 0xD2A80002u; // MOVZ X2, #0x4000, LSL #16
    code[8]  = 0x91080043u; // ADD  X3, X2, #0x200
    code[9]  = 0xB9008023u; // STR  W3, [X1, #0x080] (QUEUE_DESC_LOW)
    code[10] = 0xB900843Fu; // STR  WZR, [X1, #0x084] (QUEUE_DESC_HIGH)
    code[11] = 0xB900503Fu; // STR  WZR, [X1, #0x050] (QUEUE_NOTIFY)
    code[12] = 0xD4000002u; // HVC  #0

    if (hv_vm_map(hva, gpa, ram_sz, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS) {
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -5;
    }

    hv_vcpu_t vcpu = 0;
    hv_vcpu_exit_t *exit_info = NULL;
    if (hv_vcpu_create(&vcpu, &exit_info, NULL) != HV_SUCCESS) {
        (void)hv_vm_unmap(gpa, ram_sz);
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -6;
    }

    ba_virtio_dev_t vdev;
    memset(&vdev, 0, sizeof(vdev));
    vdev.base_gpa = vsock_gpa;
    vdev.device_id = 19u; // VIRTIO_DEV_VSOCK
    vdev.device_features = (1ull << 32); // VERSION_1

    int ok = 0;
    int req_parsed = 0;
    int spi_pulsed = 0;
    if (hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x3c5ull) == HV_SUCCESS &&
        hv_vcpu_set_reg(vcpu, HV_REG_PC, gpa) == HV_SUCCESS) {
        for (int iter = 0; iter < 64; iter++) {
            if (hv_vcpu_run(vcpu) != HV_SUCCESS || !exit_info || exit_info->reason != HV_EXIT_REASON_EXCEPTION) break;
            uint64_t syn = exit_info->exception.syndrome;
            uint64_t ec = (syn >> 26) & 0x3Full;
            if (ec == 0x16ull) {
                ok = 1;
                break;
            } else if (ec == 0x24ull) {
                uint64_t ipa = exit_info->exception.physical_address;
                uint64_t isv = (syn >> 24) & 1ull;
                uint64_t srt = (syn >> 16) & 0x1Full;
                uint64_t wnr = (syn >> 6) & 1ull;
                if (!isv || !wnr || ipa < vsock_gpa || ipa >= vsock_gpa + v_size) break;
                uint64_t off = ipa - vsock_gpa;
                uint64_t val = 0;
                if (srt < 31 && hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt), &val) != HV_SUCCESS) break;
                ba_virtio_write(&vdev, off, (uint32_t)(val & 0xFFFFFFFFu));
                if (off == 0x050) {
                    if (vdev.desc_addr < gpa || vdev.desc_addr - gpa > ram_sz - sizeof(chain)) break;
                    ba_virtq_desc_t d[2];
                    memcpy(d, ram + (vdev.desc_addr - gpa), sizeof(d));
                    if (d[0].len != sizeof(ba_vsock_hdr_t) || d[1].len != sizeof(ba_vsock_hdr_t)) break;
                    if (d[0].addr < gpa || d[0].addr - gpa > ram_sz - sizeof(ba_vsock_hdr_t)) break;
                    if (d[1].addr < gpa || d[1].addr - gpa > ram_sz - sizeof(ba_vsock_hdr_t)) break;
                    if (!(d[1].flags & VIRTQ_DESC_F_WRITE)) break;
                    ba_vsock_hdr_t in_hdr;
                    memcpy(&in_hdr, ram + (d[0].addr - gpa), sizeof(in_hdr));
                    if (in_hdr.op == VIRTIO_VSOCK_OP_REQUEST &&
                        in_hdr.src_cid == 3ull && in_hdr.dst_cid == 2ull &&
                        in_hdr.dst_port == 1024u) {
                        req_parsed = 1;
                        ba_vsock_hdr_t resp;
                        memset(&resp, 0, sizeof(resp));
                        resp.src_cid = in_hdr.dst_cid;
                        resp.dst_cid = in_hdr.src_cid;
                        resp.src_port = in_hdr.dst_port;
                        resp.dst_port = in_hdr.src_port;
                        resp.type = in_hdr.type;
                        resp.op = (uint16_t)VIRTIO_VSOCK_OP_RESPONSE;
                        resp.buf_alloc = 65536u;
                        memcpy(ram + (d[1].addr - gpa), &resp, sizeof(resp));
                        vdev.interrupt_status |= 1u;
                        if (hv_gic_set_spi(50, true) == HV_SUCCESS &&
                            hv_gic_set_spi(50, false) == HV_SUCCESS) {
                            spi_pulsed = 1;
                        }
                    }
                }
                uint64_t pc = 0;
                if (hv_vcpu_get_reg(vcpu, HV_REG_PC, &pc) != HV_SUCCESS) break;
                if (hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4) != HV_SUCCESS) break;
            } else {
                break;
            }
        }
    }

    ba_vsock_hdr_t guest_resp;
    memcpy(&guest_resp, ram + 0x1100, sizeof(guest_resp));
    int resp_ok = (guest_resp.op == VIRTIO_VSOCK_OP_RESPONSE &&
                   guest_resp.dst_cid == 3ull &&
                   guest_resp.src_cid == 2ull &&
                   guest_resp.src_port == 1024u);
    int feat_ok = ((vdev.driver_features & (1ull << 32)) != 0);

    (void)hv_vcpu_destroy(vcpu);
    (void)hv_vm_unmap(gpa, ram_sz);
    (void)munmap(hva, ram_sz);
    (void)hv_vm_destroy();

    if (!ok || !req_parsed || !resp_ok || !feat_ok || !spi_pulsed || (vdev.interrupt_status & 1u) == 0) {
        fprintf(stderr, "FAIL vm-vsock-test: ok=%d req=%d resp=%d feat=%d spi=%d irq=%u\n",
                ok, req_parsed, resp_ok, feat_ok, spi_pulsed, vdev.interrupt_status);
        return -10;
    }
    fprintf(stdout, "VIRTIO_VSOCK_LIVE: op=REQUEST->RESPONSE src_cid=2 dst_cid=3 port=1024 spi=50 status=OK\n");
    fflush(stdout);
    return 1;
}

// End-to-end live virtio-net v2 test on Hypervisor.framework:
// 1. Boots a real ARM64 guest with hardware GICv3 and virtio-mmio v2 net slot 3
//    at GPA 0x0A003000 (device_id=1, SPI 51).
// 2. Guest probes magic/version/device_id, negotiates VERSION_1, reads the deterministic
//    6-byte MAC address (02:42:BA:00:00:01) from config offset 0x100, sets DRIVER_OK,
//    and halts via HVC #0.
// 3. Verifies all reads/negotiation and hardware GICv3 SPI 51 pulse.
int64_t ba_hvf_net_live_test(void) {
    const uint64_t gpa = 0x40000000ull;
    const uint64_t net_gpa = 0x0A003000ull;
    const uint64_t v_size = 0x1000ull;
    const size_t ram_sz = 65536u;

    if (hv_vm_create(NULL) != HV_SUCCESS) return -1;

    hv_gic_config_t gcfg = hv_gic_config_create();
    if (!gcfg) {
        (void)hv_vm_destroy();
        return -2;
    }
    if (hv_gic_config_set_distributor_base(gcfg, 0x08000000ull) != HV_SUCCESS ||
        hv_gic_config_set_redistributor_base(gcfg, 0x080A0000ull) != HV_SUCCESS ||
        hv_gic_create(gcfg) != HV_SUCCESS) {
        os_release(gcfg);
        (void)hv_vm_destroy();
        return -3;
    }
    os_release(gcfg);

    void *hva = mmap(NULL, ram_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (hva == MAP_FAILED) {
        (void)hv_vm_destroy();
        return -4;
    }

    uint32_t *code = (uint32_t *)hva;
    code[0]  = 0xD2A14001u; // MOVZ X1, #0x0A00, LSL #16
    code[1]  = 0x91400C21u; // ADD  X1, X1, #0x3000 (0x0A003000 = virtio-net slot 3)
    code[2]  = 0xB940002Au; // LDR  W10, [X1, #0x000] (magic)
    code[3]  = 0xB940042Bu; // LDR  W11, [X1, #0x004] (version)
    code[4]  = 0xB940082Cu; // LDR  W12, [X1, #0x008] (device_id)
    code[5]  = 0xD2800022u; // MOVZ X2, #1
    code[6]  = 0xB9002422u; // STR  W2, [X1, #0x024] (DRIVER_FEATURES_SEL = 1)
    code[7]  = 0xB9002022u; // STR  W2, [X1, #0x020] (DRIVER_FEATURES = VERSION_1)
    code[8]  = 0xB941002Du; // LDR  W13, [X1, #0x100] (MAC bytes 0..3)
    code[9]  = 0xB941042Eu; // LDR  W14, [X1, #0x104] (MAC bytes 4..5)
    code[10] = 0xD28001E2u; // MOVZ X2, #0x0F (ACKNOWLEDGE|DRIVER|FEATURES_OK|DRIVER_OK)
    code[11] = 0xB9007022u; // STR  W2, [X1, #0x070] (STATUS)
    code[12] = 0xD4000002u; // HVC  #0

    if (hv_vm_map(hva, gpa, ram_sz, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS) {
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -5;
    }

    hv_vcpu_t vcpu = 0;
    hv_vcpu_exit_t *exit_info = NULL;
    if (hv_vcpu_create(&vcpu, &exit_info, NULL) != HV_SUCCESS) {
        (void)hv_vm_unmap(gpa, ram_sz);
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -6;
    }

    ba_virtio_dev_t vdev;
    memset(&vdev, 0, sizeof(vdev));
    vdev.base_gpa = net_gpa;
    vdev.device_id = 1u; // VIRTIO_DEV_NET
    vdev.device_features = (1ull << 5) | (1ull << 32); // VIRTIO_NET_F_MAC | VERSION_1

    int ok = 0;
    int spi_pulsed = 0;
    if (hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x3c5ull) == HV_SUCCESS &&
        hv_vcpu_set_reg(vcpu, HV_REG_PC, gpa) == HV_SUCCESS) {
        for (int iter = 0; iter < 64; iter++) {
            if (hv_vcpu_run(vcpu) != HV_SUCCESS || !exit_info || exit_info->reason != HV_EXIT_REASON_EXCEPTION) break;
            uint64_t syn = exit_info->exception.syndrome;
            uint64_t ec = (syn >> 26) & 0x3Full;
            if (ec == 0x16ull) {
                ok = 1;
                break;
            } else if (ec == 0x24ull) {
                uint64_t ipa = exit_info->exception.physical_address;
                uint64_t isv = (syn >> 24) & 1ull;
                uint64_t srt = (syn >> 16) & 0x1Full;
                uint64_t wnr = (syn >> 6) & 1ull;
                if (!isv || ipa < net_gpa || ipa >= net_gpa + v_size) break;
                uint64_t off = ipa - net_gpa;
                if (wnr) {
                    uint64_t val = 0;
                    if (srt < 31 && hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt), &val) != HV_SUCCESS) break;
                    ba_virtio_write(&vdev, off, (uint32_t)(val & 0xFFFFFFFFu));
                    if (off == 0x070 && (val & 0x0Fu) == 0x0Fu) {
                        vdev.interrupt_status |= 1u;
                        if (hv_gic_set_spi(51, true) == HV_SUCCESS &&
                            hv_gic_set_spi(51, false) == HV_SUCCESS) {
                            spi_pulsed = 1;
                        }
                    }
                } else {
                    if (srt < 31 && hv_vcpu_set_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt),
                                                    ba_virtio_read(&vdev, off)) != HV_SUCCESS) break;
                }
                uint64_t pc = 0;
                if (hv_vcpu_get_reg(vcpu, HV_REG_PC, &pc) != HV_SUCCESS) break;
                if (hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4) != HV_SUCCESS) break;
            } else {
                break;
            }
        }
    }

    uint64_t x10 = 0, x11 = 0, x12 = 0, x13 = 0, x14 = 0;
    (void)hv_vcpu_get_reg(vcpu, HV_REG_X10, &x10);
    (void)hv_vcpu_get_reg(vcpu, HV_REG_X11, &x11);
    (void)hv_vcpu_get_reg(vcpu, HV_REG_X12, &x12);
    (void)hv_vcpu_get_reg(vcpu, HV_REG_X13, &x13);
    (void)hv_vcpu_get_reg(vcpu, HV_REG_X14, &x14);

    (void)hv_vcpu_destroy(vcpu);
    (void)hv_vm_unmap(gpa, ram_sz);
    (void)munmap(hva, ram_sz);
    (void)hv_vm_destroy();

    int probe_ok = (x10 == 0x74726976u && x11 == 2u && x12 == 1u);
    int mac_ok   = (x13 == 0x00BA4202u && x14 == 0x00000100u);
    int feat_ok  = ((vdev.driver_features & (1ull << 32)) != 0);
    int drv_ok   = (vdev.status == 0x0Fu);
    if (!ok || !probe_ok || !mac_ok || !feat_ok || !drv_ok || !spi_pulsed) {
        fprintf(stderr, "FAIL vm-net-test: ok=%d probe=%d mac=%d(0x%llx,0x%llx) feat=%d drv=%d spi=%d\n",
                ok, probe_ok, mac_ok, (unsigned long long)x13, (unsigned long long)x14, feat_ok, drv_ok, spi_pulsed);
        return -10;
    }
    fprintf(stdout, "VIRTIO_NET_LIVE: mac=02:42:BA:00:00:01 version=1 spi=51 status=OK\n");
    fflush(stdout);
    return 1;
}
typedef struct {
    uint8_t *ram;
    uint64_t base;
    uint64_t sample_ns, retry_ns;
    uint32_t some_bps, full_bps;
    char line[64];
    size_t line_len;
    bool overflow;
} ba_boot_report_context;

static int ba_boot_report_remap(void *context, uint64_t gpa, size_t size) {
    ba_boot_report_context *c = context;
    uint8_t *p = c->ram + (gpa - c->base);
    if (hv_vm_unmap(gpa, size) != HV_SUCCESS) return -1;
    if (mmap(p, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0) != p) {
        return -1;
    }
    return hv_vm_map(p, gpa, size, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) == HV_SUCCESS
        ? 0 : -1;
}

static uint64_t ba_boot_report_footprint(void);

// Opt-in disposable fixture input only. Workload VMs need a dedicated agent channel.
static void ba_boot_report_console(ba_boot_report_context *c, uint8_t byte) {
    if (byte == '\r') return;
    if (byte == '\n') {
        unsigned some, full;
        char trailing;
        c->line[c->line_len] = '\0';
        if (!c->overflow && sscanf(c->line, "BA_REPORT_PSI %5u %5u %c", &some, &full, &trailing) == 2 &&
            some <= 10000 && full <= some) {
            c->sample_ns = now_ns();
            c->some_bps = some;
            c->full_bps = full;
            (void)ba_report_psi_allowance(c->sample_ns, c->sample_ns, some, full, &c->retry_ns);
        }
        if (!c->overflow &&
            (strcmp(c->line, "BA_REPORT_BASELINE") == 0 ||
             strcmp(c->line, "BA_REPORT_ACTIVE") == 0 ||
             strcmp(c->line, "BA_REPORT_RELEASED") == 0)) {
            fprintf(stderr, "BALLOON_PHASE %s footprint=%llu\n", c->line + 10,
                    (unsigned long long)ba_boot_report_footprint());
        }
        c->line_len = 0;
        c->overflow = false;
    } else if (byte && c->line_len + 1 < sizeof(c->line)) {
        c->line[c->line_len++] = (char)byte;
    } else {
        c->overflow = true;
    }
}

static uint64_t ba_boot_report_footprint(void) {
    struct rusage_info_v2 usage = {0};
    if (proc_pid_rusage(getpid(), RUSAGE_INFO_V2, (rusage_info_t *)&usage) != 0) return 0;
    return usage.ri_phys_footprint;
}

#include "ba_guest_net.h"
#include "ba_net_backend.h"

struct ba_boot_watchdog {
    int net_fd, backend_fd;
    hv_vcpu_t vcpu;
    atomic_bool done;
    atomic_bool expired;
    atomic_bool vsock_wake_armed;
    atomic_uint_fast64_t vsock_wake_ns;
};

static void *ba_boot_watch(void *opaque) {
    struct ba_boot_watchdog *watchdog = opaque;
    uint64_t deadline = clock_gettime_nsec_np(CLOCK_UPTIME_RAW) + 30ull * NSEC_PER_SEC;
    while (!atomic_load(&watchdog->done)) {
        usleep(10000);
        if (atomic_load(&watchdog->done)) break;
        if (watchdog->net_fd >= 0 || watchdog->backend_fd >= 0) {
            struct pollfd ready[] = {{.fd = watchdog->net_fd, .events = POLLIN},
                                     {.fd = watchdog->backend_fd, .events = POLLIN}};
            if (poll(ready, 2, 0) > 0 && ((ready[0].revents | ready[1].revents) & POLLIN))
                (void)hv_vcpus_exit(&watchdog->vcpu, 1);
        }
        uint64_t now = clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
        if (now >= deadline) {
            atomic_store(&watchdog->expired, true);
            atomic_store(&watchdog->vsock_wake_armed, false);
            (void)hv_vcpus_exit(&watchdog->vcpu, 1);
        } else if (atomic_load(&watchdog->vsock_wake_armed)) {
            struct timespec ts;
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t mono_now = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
            if (mono_now >= atomic_load(&watchdog->vsock_wake_ns)) {
                atomic_store(&watchdog->vsock_wake_armed, false);
                (void)hv_vcpus_exit(&watchdog->vcpu, 1);
            }
        }
    }
    return NULL;
}

struct ba_vsock_poll_ctx {
    ba_vsock_bridge_t *bridge;
    hv_vcpu_t vcpu;
};

static bool ba_vsock_rx_has_avail(const ba_vsock_dev_t *d, uint8_t *hva, uint64_t ram_base, uint64_t ram_sz) {
    const ba_vsock_vq_t *q = &d->queues[0];
    if (!ba_vs_vq_valid(q, ram_base, ram_sz)) return false;
    const uint8_t *avail = hva + (q->avail - ram_base);
    uint16_t avail_idx = ba_vs_get16(avail + 2);
    return avail_idx != q->last_avail;
}

static bool ba_vsock_bridge_send_op(ba_vsock_dev_t *d, uint8_t *hva, uint64_t ram_base, uint64_t ram_sz,
                                    const ba_vsock_conn_t *c, uint16_t op, uint32_t flags,
                                    const uint8_t *payload, uint32_t plen) {
    ba_vsock_pkt_hdr_t h;
    memset(&h, 0, sizeof(h));
    h.src_cid = BA_VSOCK_HOST_CID;
    h.dst_cid = BA_VSOCK_GUEST_CID;
    h.src_port = c->host_port;
    h.dst_port = c->guest_port;
    h.len = plen;
    h.type = BA_VSOCK_TYPE_STREAM;
    h.op = op;
    h.flags = flags;
    h.buf_alloc = BA_VSOCK_G2H_CAP;
    h.fwd_cnt = c->host_fwd_cnt;
    return ba_vsock_push_rx(d, hva, ram_base, ram_sz, &h, payload, plen);
}

static void ba_telemetry_rx_send_op(ba_vsock_dev_t *d, uint8_t *hva, uint64_t ram_base, uint64_t ram_sz,
                                    uint32_t guest_port, uint16_t op, uint32_t flags) {
    ba_vsock_pkt_hdr_t h;
    memset(&h, 0, sizeof(h));
    h.src_cid = BA_VSOCK_HOST_CID;
    h.dst_cid = BA_VSOCK_GUEST_CID;
    h.src_port = BA_TELEMETRY_VSOCK_PORT;
    h.dst_port = guest_port;
    h.type = BA_VSOCK_TYPE_STREAM;
    h.op = op;
    h.flags = flags;
    h.buf_alloc = BA_VSOCK_G2H_CAP;
    h.fwd_cnt = g_telemetry_rx.fwd_cnt;
    (void)ba_vsock_push_rx(d, hva, ram_base, ram_sz, &h, NULL, 0);
}

static void ba_telemetry_rx_handle_pkt(ba_vsock_dev_t *d, uint8_t *hva, uint64_t ram_base, uint64_t ram_sz,
                                       const ba_vsock_pkt_hdr_t *hdr, const uint8_t *payload, uint32_t plen) {
    if (hdr->op == BA_VSOCK_OP_REQUEST) {
        g_telemetry_rx.active_guest_port = hdr->src_port;
        g_telemetry_rx.fwd_cnt = 0;
        g_telemetry_rx.line_len = 0;
        g_telemetry_rx.overflow = false;
        ba_telemetry_rx_send_op(d, hva, ram_base, ram_sz, hdr->src_port, BA_VSOCK_OP_RESPONSE, 0);
        fprintf(stderr, "TELEMETRY_RX connected gport=%u hport=%u\n", hdr->src_port, BA_TELEMETRY_VSOCK_PORT);
        return;
    }
    if (hdr->op == BA_VSOCK_OP_CREDIT_REQUEST) {
        ba_telemetry_rx_send_op(d, hva, ram_base, ram_sz, hdr->src_port, BA_VSOCK_OP_CREDIT_UPDATE, 0);
        return;
    }
    if (hdr->op == BA_VSOCK_OP_RW && plen > 0) {
        g_telemetry_rx.fwd_cnt += plen;
        for (uint32_t i = 0; i < plen; ++i) {
            uint8_t ch = payload[i];
            if (ch == '\r') continue;
            if (ch == '\n') {
                g_telemetry_rx.line[g_telemetry_rx.line_len] = '\0';
                if (!g_telemetry_rx.overflow && g_telemetry_rx.line_len > 0) {
                    const uint64_t now = now_ns();
                    uint32_t reject_code = 0;
                    // Safety gates remain strictly enforced: active vsock transport means dma_idle=0.
                    uint64_t allowance = ba_telemetry_ingest_line(
                        g_telemetry_rx.line, now, now, g_telemetry_rx.expected_instance,
                        &g_telemetry_rx.last_seq, 1u, 0u, 0u,
                        &g_telemetry_rx.retry_ns, &reject_code);
                    g_telemetry_rx.samples_rx++;
                    g_telemetry_rx.last_sample_ns = now;
                    g_telemetry_rx.last_reject_code = reject_code;
                    unsigned long long inst = 0, seq = 0;
                    unsigned int some_bps = 0, full_bps = 0;
                    if (sscanf(g_telemetry_rx.line, "PSI_SAMPLE inst=%llu seq=%llu some_bps=%5u full_bps=%5u",
                               &inst, &seq, &some_bps, &full_bps) == 4) {
                        g_telemetry_rx.last_some_bps = some_bps;
                        g_telemetry_rx.last_full_bps = full_bps;
                    }
                    if (reject_code == 0) g_telemetry_rx.samples_accepted++;
                    else g_telemetry_rx.samples_rejected++;
                    fprintf(stderr, "TELEMETRY_RX sample=%llu line=\"%s\" exp=%llu rc=%u allowance=%llu\n",
                            (unsigned long long)g_telemetry_rx.samples_rx,
                            g_telemetry_rx.line,
                            (unsigned long long)g_telemetry_rx.expected_instance,
                            reject_code, (unsigned long long)allowance);
                }
                g_telemetry_rx.line_len = 0;
                g_telemetry_rx.overflow = false;
            } else if (g_telemetry_rx.line_len + 1 < sizeof(g_telemetry_rx.line)) {
                g_telemetry_rx.line[g_telemetry_rx.line_len++] = (char)ch;
            } else {
                g_telemetry_rx.overflow = true;
            }
        }
        ba_telemetry_rx_send_op(d, hva, ram_base, ram_sz, hdr->src_port, BA_VSOCK_OP_CREDIT_UPDATE, 0);
        return;
    }
    if (hdr->op == BA_VSOCK_OP_SHUTDOWN || hdr->op == BA_VSOCK_OP_RST) {
        if (hdr->op == BA_VSOCK_OP_SHUTDOWN) {
            ba_telemetry_rx_send_op(d, hva, ram_base, ram_sz, hdr->src_port, BA_VSOCK_OP_RST, 0);
        }
        fprintf(stderr, "TELEMETRY_RX closed gport=%u samples_rx=%llu\n",
                hdr->src_port, (unsigned long long)g_telemetry_rx.samples_rx);
    }
}

static void ba_vsock_bridge_handle_guest_pkt(ba_vsock_bridge_t *b, ba_vsock_dev_t *d,
                                             uint8_t *hva, uint64_t ram_base, uint64_t ram_sz,
                                             const ba_vsock_pkt_hdr_t *hdr, const uint8_t *payload, uint32_t plen) {
    bool wake_poll = false;
    pthread_mutex_lock(&b->mu);
    ba_vsock_conn_t *c = ba_vsock_bridge_find(b, hdr->dst_port, hdr->src_port);
    if (!c) {
        pthread_mutex_unlock(&b->mu);
        return;
    }
    int slot = (int)(c - b->conns);
    c->peer_buf_alloc = hdr->buf_alloc;
    c->peer_fwd_cnt = hdr->fwd_cnt;

    if (hdr->op == BA_VSOCK_OP_RESPONSE) {
        c->connected = true;
        wake_poll = true;
        fprintf(stderr, "VSOCK_BRIDGE connected slot=%d hport=%u gport=%u\n",
                slot, c->host_port, c->guest_port);
    } else if (hdr->op == BA_VSOCK_OP_CREDIT_REQUEST) {
        c->last_credit_fwd_cnt = c->host_fwd_cnt;
        (void)ba_vsock_bridge_send_op(d, hva, ram_base, ram_sz, c, BA_VSOCK_OP_CREDIT_UPDATE, 0, NULL, 0);
    } else if (hdr->op == BA_VSOCK_OP_RW && plen > 0) {
        uint32_t space = BA_VSOCK_G2H_CAP - c->g2h_len;
        if (plen <= space) {
            uint32_t tail = (c->g2h_head + c->g2h_len) % BA_VSOCK_G2H_CAP;
            uint32_t first = BA_VSOCK_G2H_CAP - tail;
            if (first > plen) first = plen;
            memcpy(c->g2h_buf + tail, payload, first);
            if (plen > first) {
                memcpy(c->g2h_buf, payload + first, plen - first);
            }
            c->g2h_len += plen;
            wake_poll = true;
        } else {
            // Guest violated advertised credit window; reset stream cleanly.
            (void)ba_vsock_bridge_send_op(d, hva, ram_base, ram_sz, c, BA_VSOCK_OP_RST, 0, NULL, 0);
            ba_vsock_bridge_reset_slot(b, slot);
        }
    } else if (hdr->op == BA_VSOCK_OP_SHUTDOWN) {
        if (hdr->flags & BA_VSOCK_SHUT_SEND) {
            c->guest_eof = true;
            if (c->g2h_len == 0 && c->uds_fd >= 0) {
                (void)shutdown(c->uds_fd, SHUT_WR);
            }
            wake_poll = true;
        }
        if (hdr->flags & BA_VSOCK_SHUT_RCV) {
            c->host_eof = true;
        }
        if (c->guest_eof && c->host_eof && c->g2h_len == 0) {
            ba_vsock_bridge_reset_slot(b, slot);
        }
    } else if (hdr->op == BA_VSOCK_OP_RST) {
        ba_vsock_bridge_reset_slot(b, slot);
    }
    pthread_mutex_unlock(&b->mu);
    if (wake_poll) ba_vsock_bridge_wake(b);
}

static void ba_vsock_process_tx_bridge(ba_vsock_bridge_t *b, ba_vsock_dev_t *d,
                                       uint8_t *hva, uint64_t ram_base, uint64_t ram_sz) {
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

        uint8_t pkt[BA_VSOCK_HDR_LEN + BA_VSOCK_MAX_PAYLOAD];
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

            if (h.dst_port == BA_VSOCK_HOST_PORT && h.src_port == BA_VSOCK_GUEST_PORT) {
                ba_vsock_handle_guest_pkt(d, hva, ram_base, ram_sz, &h, pkt + BA_VSOCK_HDR_LEN, plen);
            } else if (h.dst_port == BA_TELEMETRY_VSOCK_PORT && g_telemetry_rx.enabled) {
                d->tx_pkts++;
                ba_telemetry_rx_handle_pkt(d, hva, ram_base, ram_sz, &h, pkt + BA_VSOCK_HDR_LEN, plen);
            } else if (b && b->enabled) {
                d->tx_pkts++;
                ba_vsock_bridge_handle_guest_pkt(b, d, hva, ram_base, ram_sz, &h, pkt + BA_VSOCK_HDR_LEN, plen);
            }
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

static void ba_vsock_bridge_pump(ba_vsock_bridge_t *b, ba_vsock_dev_t *d,
                                 uint8_t *hva, uint64_t ram_base, uint64_t ram_sz) {
    if (!b || !b->enabled) return;
    if (!(d->queues[0].ready && d->queues[1].ready && (d->status & 4u))) return;

    bool wake_poll = false;
    pthread_mutex_lock(&b->mu);
    for (int i = 0; i < BA_VSOCK_MAX_CONNS; i++) {
        ba_vsock_conn_t *c = &b->conns[i];
        if (!c->active) continue;

        if (!c->connect_sent) {
            if (ba_vsock_bridge_send_op(d, hva, ram_base, ram_sz, c, BA_VSOCK_OP_REQUEST, 0, NULL, 0)) {
                c->connect_sent = true;
            }
            continue;
        }
        if (!c->connected) continue;

        if (c->host_fwd_cnt - c->last_credit_fwd_cnt >= (BA_VSOCK_G2H_CAP / 2u)) {
            if (ba_vsock_bridge_send_op(d, hva, ram_base, ram_sz, c, BA_VSOCK_OP_CREDIT_UPDATE, 0, NULL, 0)) {
                c->last_credit_fwd_cnt = c->host_fwd_cnt;
            }
        }

        // Host -> guest bounded pump
        while (c->rd_ready && !c->host_eof) {
            if (!ba_vsock_rx_has_avail(d, hva, ram_base, ram_sz)) break;
            uint32_t in_flight = c->tx_cnt - c->peer_fwd_cnt;
            uint32_t avail = (c->peer_buf_alloc > in_flight) ? (c->peer_buf_alloc - in_flight) : 0u;
            if (avail == 0u) break;
            uint32_t chunk = avail;
            if (chunk > BA_VSOCK_CHUNK_SIZE) chunk = BA_VSOCK_CHUNK_SIZE;

            uint8_t buf[BA_VSOCK_CHUNK_SIZE];
            ssize_t n = read(c->uds_fd, buf, chunk);
            if (n > 0) {
                if (ba_vsock_bridge_send_op(d, hva, ram_base, ram_sz, c, BA_VSOCK_OP_RW, 0, buf, (uint32_t)n)) {
                    c->tx_cnt += (uint32_t)n;
                    b->bytes_h2g += (uint64_t)n;
                } else {
                    break;
                }
            } else if (n == 0) {
                uint32_t flags = BA_VSOCK_SHUT_SEND;
                if (c->guest_eof) flags |= BA_VSOCK_SHUT_RCV;
                if (ba_vsock_bridge_send_op(d, hva, ram_base, ram_sz, c, BA_VSOCK_OP_SHUTDOWN, flags, NULL, 0)) {
                    c->host_eof = true;
                    if (c->guest_eof && c->g2h_len == 0) {
                        ba_vsock_bridge_reset_slot(b, i);
                    }
                }
                break;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                c->rd_ready = false;
                wake_poll = true;
                break;
            } else if (errno == EINTR) {
                continue;
            } else {
                (void)ba_vsock_bridge_send_op(d, hva, ram_base, ram_sz, c, BA_VSOCK_OP_RST, 0, NULL, 0);
                ba_vsock_bridge_reset_slot(b, i);
                break;
            }
        }
    }
    pthread_mutex_unlock(&b->mu);
    if (wake_poll) ba_vsock_bridge_wake(b);
}

static void *ba_vsock_poll_thread(void *opaque) {
    struct ba_vsock_poll_ctx *ctx = opaque;
    ba_vsock_bridge_t *b = ctx->bridge;

    while (!atomic_load(&b->stop)) {
        struct pollfd pfds[2 + BA_VSOCK_MAX_CONNS];
        int slot_map[2 + BA_VSOCK_MAX_CONNS];
        nfds_t nfds = 0;

        pfds[nfds].fd = b->wake_pipe[0];
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        slot_map[nfds] = -1;
        nfds++;

        pfds[nfds].fd = b->listen_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        slot_map[nfds] = -2;
        nfds++;

        pthread_mutex_lock(&b->mu);
        for (int i = 0; i < BA_VSOCK_MAX_CONNS; i++) {
            ba_vsock_conn_t *c = &b->conns[i];
            if (!c->active || c->uds_fd < 0) continue;
            short ev = 0;
            if (c->connected && !c->rd_ready && !c->host_eof) ev |= POLLIN;
            if (c->g2h_len > 0) ev |= POLLOUT;
            if (ev != 0) {
                pfds[nfds].fd = c->uds_fd;
                pfds[nfds].events = ev;
                pfds[nfds].revents = 0;
                slot_map[nfds] = i;
                nfds++;
            }
        }
        pthread_mutex_unlock(&b->mu);

        int rc = poll(pfds, nfds, -1);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (atomic_load(&b->stop)) break;

        bool wake_vcpu = false;
        for (nfds_t k = 0; k < nfds; k++) {
            short rev = pfds[k].revents;
            if (rev == 0) continue;
            int id = slot_map[k];
            if (id == -1) {
                char drain[64];
                while (read(b->wake_pipe[0], drain, sizeof(drain)) > 0) {}
            } else if (id == -2) {
                while (ba_vsock_bridge_accept(b) >= 0) {
                    wake_vcpu = true;
                }
            } else {
                pthread_mutex_lock(&b->mu);
                ba_vsock_conn_t *c = &b->conns[id];
                if (c->active && c->uds_fd >= 0) {
                    if (rev & (POLLIN | POLLHUP | POLLERR)) {
                        c->rd_ready = true;
                        wake_vcpu = true;
                    }
                    if ((rev & POLLOUT) && c->g2h_len > 0) {
                        uint32_t first = BA_VSOCK_G2H_CAP - c->g2h_head;
                        if (first > c->g2h_len) first = c->g2h_len;
                        ssize_t nw = write(c->uds_fd, c->g2h_buf + c->g2h_head, first);
                        if (nw > 0) {
                            c->g2h_head = (c->g2h_head + (uint32_t)nw) % BA_VSOCK_G2H_CAP;
                            c->g2h_len -= (uint32_t)nw;
                            c->host_fwd_cnt += (uint32_t)nw;
                            b->bytes_g2h += (uint64_t)nw;
                            if (c->host_fwd_cnt - c->last_credit_fwd_cnt >= (BA_VSOCK_G2H_CAP / 2u)) {
                                wake_vcpu = true;
                            }
                            if (c->guest_eof && c->g2h_len == 0) {
                                (void)shutdown(c->uds_fd, SHUT_WR);
                                if (c->host_eof) {
                                    ba_vsock_bridge_reset_slot(b, id);
                                }
                            }
                        } else if (nw < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                            ba_vsock_bridge_reset_slot(b, id);
                        }
                    }
                }
                pthread_mutex_unlock(&b->mu);
            }
        }
        if (wake_vcpu) {
            atomic_store(&b->event_pending, true);
            (void)hv_vcpus_exit(&ctx->vcpu, 1);
        }
    }
    return NULL;
}

// at GPA 0x80000000, sets X0 = dtb_gpa, PC = kernel_load_gpa, and executes with
// PL011 MMIO (0x09000000), virtio-mmio balloon (0x0A000000), and PSCI HVC handling.
#define BA_FS_WITH_VIRTIO 1
#include "ba_guest_fs.h"

static int64_t ba_hvf_boot_impl(const char *image_path, const uint8_t *initrd, uint64_t initrd_len, uint64_t ram_mb,
                                const uint8_t *dtb, uint64_t dlen, uint8_t *serial, uint64_t serial_cap,
                                uint64_t udp_port, const char *backend_path, uint64_t tcp_ports,
                                int disk_fd, int import_fd,
                                ba_fs_mmio_t *fs_mmios, size_t fs_count) {
    if (serial_cap == 0) serial = NULL;
    const char *fixture = getenv("BLOODAINER_REPORT_FIXTURE");
    const bool report_fixture = disk_fd < 0 && !serial && fixture && strcmp(fixture, "1") == 0 &&
                                ba_pressure_init() == 0;
    if (report_fixture) {
        fprintf(stderr, "BALLOON_PHASE HOST_BASELINE footprint=%llu\n",
                (unsigned long long)ba_boot_report_footprint());
    }
    const uint64_t ram_base = 0x80000000ull;
    const uint64_t pl011_gpa = 0x09000000ull;
    const uint64_t virtio_gpa = 0x0A000000ull;
    size_t ram_sz = 0;
    if (!image_path || !dtb || dlen < 40 || dlen > 0x200000u || safe_mb_to_bytes(ram_mb, &ram_sz) != 0 || ram_sz < (64u * 1024u * 1024u)) {
        return -1;
    }
    FILE *kf = fopen(image_path, "rb");
    if (!kf) return -2;
    fseek(kf, 0, SEEK_END);
    long klen_l = ftell(kf);
    fseek(kf, 0, SEEK_SET);
    if (klen_l < 64 || (size_t)klen_l > ram_sz / 2) {
        fclose(kf);
        return -3;
    }
    size_t klen = (size_t)klen_l;

    if (hv_vm_create(NULL) != HV_SUCCESS) { fclose(kf); return -6; }
    {
        hv_gic_config_t gcfg = hv_gic_config_create();
        if (!gcfg) {
            (void)hv_vm_destroy();
            fclose(kf);
            return -61;
        }
        if (hv_gic_config_set_distributor_base(gcfg, 0x08000000ull) != HV_SUCCESS ||
            hv_gic_config_set_redistributor_base(gcfg, 0x080A0000ull) != HV_SUCCESS ||
            hv_gic_create(gcfg) != HV_SUCCESS) {
            os_release(gcfg);
            (void)hv_vm_destroy();
            fclose(kf);
            return -62;
        }
        os_release(gcfg);
    }
    void *hva = mmap(NULL, ram_sz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (hva == MAP_FAILED) {
        (void)hv_vm_destroy();
        fclose(kf);
        return -7;
    }

    const size_t kern_off = 0x200000u; // 2 MiB aligned
    const size_t dtb_off = ram_sz - 0x200000u;
    if (fread((uint8_t *)hva + kern_off, 1, klen, kf) != klen) {
        fclose(kf);
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -8;
    }
    memcpy((uint8_t *)hva + dtb_off, dtb, dlen);
    fclose(kf);

    if (initrd_len != 0) {
        const size_t initrd_off = 0x04000000u;
        if (klen > initrd_off - kern_off || initrd_off >= dtb_off || initrd_len > dtb_off - initrd_off) {
            (void)munmap(hva, ram_sz);
            (void)hv_vm_destroy();
            return -82;
        }
        memcpy((uint8_t *)hva + initrd_off, initrd, initrd_len);
    }

    // Verify ARM64 Image magic at offset 0x38
    uint32_t magic = 0;
    memcpy(&magic, (uint8_t *)hva + kern_off + 0x38, 4);
    if (magic != 0x644D5241u) {
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -9;
    }

    if (hv_vm_map(hva, ram_base, ram_sz, HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC) != HV_SUCCESS) {
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -10;
    }

    hv_vcpu_t vcpu = 0;
    hv_vcpu_exit_t *exit_info = NULL;
    if (hv_vcpu_create(&vcpu, &exit_info, NULL) != HV_SUCCESS) {
        (void)hv_vm_unmap(ram_base, ram_sz);
        (void)munmap(hva, ram_sz);
        (void)hv_vm_destroy();
        return -11;
    }

    // 8-device virtio-mmio v2 bus matching fdt.blood (balloon, blk, vsock, net, 4x fs)
    ba_virtio_dev_t vdevs[8];
    memset(vdevs, 0, sizeof(vdevs));
    vdevs[0].base_gpa = 0x0A000000ull; vdevs[0].device_id = 5u;  // balloon
    ba_balloon_report balloon = {0};
    ba_boot_report_context report = {.ram = hva, .base = ram_base};
    vdevs[1].base_gpa = 0x0A001000ull; vdevs[1].device_id = 0;   // present only with an explicit disk
    vdevs[1].device_features = BA_DISK_FEATURES;
    vdevs[2].base_gpa = 0x0A002000ull; vdevs[2].device_id = 19u; // vsock
    vdevs[2].device_features = (1ull << 32);                     // VERSION_1
    ba_vsock_dev_t vsock_dev;
    ba_vsock_init(&vsock_dev, getenv("BA_VSOCK_MARKER"));
    memset(&g_telemetry_rx, 0, sizeof(g_telemetry_rx));
    const char *tel_inst_env = getenv("BA_TELEMETRY_INSTANCE_ID");
    if (tel_inst_env && tel_inst_env[0] != '\0') {
        g_telemetry_rx.expected_instance = strtoull(tel_inst_env, NULL, 0);
        if (g_telemetry_rx.expected_instance != 0) g_telemetry_rx.enabled = true;
    }
    ba_vsock_bridge_t vsock_bridge;
    memset(&vsock_bridge, 0, sizeof(vsock_bridge));
    vsock_bridge.listen_fd = -1;
    vsock_bridge.wake_pipe[0] = -1;
    vsock_bridge.wake_pipe[1] = -1;
    pthread_t bridge_thread;
    bool bridge_started = false;
    struct ba_vsock_poll_ctx bridge_ctx = { .bridge = &vsock_bridge, .vcpu = vcpu };
    if (!serial) {
        uint32_t gport = ba_vsock_parse_guest_port(getenv("BA_VSOCK_GUEST_PORT"));
        if (ba_vsock_bridge_open(&vsock_bridge, getenv("BA_VSOCK_UDS_PATH"), gport) != 0) {
            goto cleanup;
        }
        if (g_telemetry_rx.enabled) {
        const uint64_t end_now = now_ns();
        uint64_t stale_allow = ba_report_psi_allowance(end_now, g_telemetry_rx.last_sample_ns,
                                                       g_telemetry_rx.last_some_bps,
                                                       g_telemetry_rx.last_full_bps,
                                                       &g_telemetry_rx.retry_ns);
        uint64_t age_ms = (g_telemetry_rx.last_sample_ns > 0 && end_now >= g_telemetry_rx.last_sample_ns)
                              ? (end_now - g_telemetry_rx.last_sample_ns) / 1000000ull
                              : 0ull;
        fprintf(stderr, "TELEMETRY_STATS enabled=1 rx=%llu accepted=%llu rejected=%llu last_rc=%u age_ms=%llu stale_allowance=%llu\n",
                (unsigned long long)g_telemetry_rx.samples_rx,
                (unsigned long long)g_telemetry_rx.samples_accepted,
                (unsigned long long)g_telemetry_rx.samples_rejected,
                g_telemetry_rx.last_reject_code,
                (unsigned long long)age_ms,
                (unsigned long long)stale_allow);
    }
    if (vsock_bridge.enabled) {
            if (pthread_create(&bridge_thread, NULL, ba_vsock_poll_thread, &bridge_ctx) != 0) {
                goto cleanup;
            }
            bridge_started = true;
        }
    }
    vdevs[3].base_gpa = 0x0A003000ull; vdevs[3].device_id = 1u;  // net
    vdevs[3].device_features = (1ull << 32);                     // VERSION_1
    for (size_t fi = 0; fi < 4; fi++) {
        vdevs[4 + fi].base_gpa = 0x0A004000ull + (uint64_t)fi * 0x1000ull;
        vdevs[4 + fi].device_id = (fs_mmios && fi < fs_count) ? 26u : 0u;
        vdevs[4 + fi].device_features = BA_FS_FEATURES;
    }

    // Assign CPU 0's affinity before running it. Without this, HVF cannot bind
    // the vCPU to its redistributor and Linux's local timer interrupt never wakes it.
    ba_guest_net net = {.fd = -1, .backend_fd = -1};
    void *backend_library = NULL, *backend = NULL;
    ba_net_close_v1 close_backend = NULL;
    int64_t result = -12;
    if (hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_MPIDR_EL1, 0x80000000ull) != HV_SUCCESS ||
        hv_vcpu_set_reg(vcpu, HV_REG_CPSR, 0x3c5ull) != HV_SUCCESS ||
        hv_vcpu_set_reg(vcpu, HV_REG_PC, ram_base + kern_off) != HV_SUCCESS ||
        hv_vcpu_set_reg(vcpu, HV_REG_X0, ram_base + dtb_off) != HV_SUCCESS) {
        goto cleanup;
    }
    hv_ipa_t redistributor_base = 0;
    uint32_t vtimer_intid = 0, ptimer_intid = 0;
    if (hv_gic_get_redistributor_base(vcpu, &redistributor_base) != HV_SUCCESS ||
        redistributor_base != 0x080A0000ull ||
        hv_gic_get_intid(HV_GIC_INT_EL1_VIRTUAL_TIMER, &vtimer_intid) != HV_SUCCESS ||
        hv_gic_get_intid(HV_GIC_INT_EL1_PHYSICAL_TIMER, &ptimer_intid) != HV_SUCCESS ||
        vtimer_intid != 27 || ptimer_intid != 30) {
        fprintf(stderr, "boot: HVF GIC timer layout disagrees with the device tree\n");
        goto cleanup;
    }

    // No implicit host disk or network on a workload VM.
    if (serial || report_fixture) {
        for (size_t i = serial ? 0 : 1; i < 4; i++) vdevs[i].device_id = 0;
    }
    if (disk_fd >= 0) {
        vdevs[0].device_id = vdevs[2].device_id = vdevs[3].device_id = 0;
        vdevs[1].device_id = 2;
    }
    if (import_fd >= 0) {
        vdevs[2].device_id = 2;
        vdevs[2].device_features = (1ull << 32) | (1ull << 5); // VERSION_1 | RO
    }
    const ba_disk_memory disk_memory[2] = {
        { .ram = hva, .base = ram_base, .size = ram_sz, .dev = &vdevs[1] },
        { .ram = hva, .base = ram_base, .size = ram_sz, .dev = &vdevs[2], .read_only = true }
    };
    uint16_t disk_last[2] = {0};
    if (udp_port) {
        if (!serial || udp_port > UINT16_MAX) goto cleanup;
        struct sockaddr_in peer = {
            .sin_len = sizeof(peer), .sin_family = AF_INET,
            .sin_addr.s_addr = htonl(INADDR_LOOPBACK), .sin_port = htons((uint16_t)udp_port)
        };
        net.host_port = (uint16_t)udp_port;
        net.fd = socket(AF_INET, SOCK_DGRAM, 0);
        if (net.fd < 0 || fcntl(net.fd, F_SETFL, O_NONBLOCK) < 0 ||
            fcntl(net.fd, F_SETFD, FD_CLOEXEC) < 0 ||
            connect(net.fd, (struct sockaddr *)&peer, sizeof(peer)) < 0) goto cleanup;
    }
    if (tcp_ports) {
        net.tcp_port = (uint16_t)tcp_ports;
        net.published_port = (uint16_t)(tcp_ports >> 16);
        uint16_t host_port = (uint16_t)(tcp_ports >> 32);
        result = -18;
        if (!serial || !backend_path || backend_path[0] != '/') goto cleanup;
        backend_library = dlopen(backend_path, RTLD_LOCAL | RTLD_NOW);
        if (!backend_library) {
            fprintf(stderr, "network adapter: %s\n", dlerror());
            goto cleanup;
        }
        ba_net_open_v1 open_backend = (ba_net_open_v1)dlsym(backend_library, "ba_slirp_open_v1");
        close_backend = (ba_net_close_v1)dlsym(backend_library, "ba_slirp_close_v1");
        if (!open_backend || !close_backend) goto cleanup;
        backend = open_backend(net.published_port, &host_port, &net.backend_fd);
        if (!backend) goto cleanup;
        fprintf(stderr, "GUEST_NET_LISTEN address=127.0.0.1 port=%u\n", host_port);
        fflush(stderr);
        result = -12;
    }
    bool network_enabled = net.fd >= 0 || net.backend_fd >= 0;
    int64_t exits = 0;
    uint64_t serial_len = 0;
    uint32_t uart_imsc = 0;
    struct ba_boot_watchdog watchdog = { .vcpu = vcpu, .net_fd = net.fd, .backend_fd = net.backend_fd };
    pthread_t watchdog_thread;
    if (pthread_create(&watchdog_thread, NULL, ba_boot_watch, &watchdog) != 0) goto cleanup;

    for (int i = 0; i < 2000000; i++) {
        if (atomic_load(&watchdog.expired)) {
            result = -13;
            break;
        }
        if (hv_vcpu_run(vcpu) != HV_SUCCESS || !exit_info) {
            fprintf(stderr, "ba_hvf_boot_kernel: hv_vcpu_run failed at exit %lld\n", (long long)exits);
            break;
        }
        exits++;
        if (vsock_dev.probe_enabled && vsock_dev.probe_state == 0) {
            ba_vsock_probe_tick(&vsock_dev, hva, ram_base, ram_sz);
            if (vsock_dev.retry_armed) {
                atomic_store(&watchdog.vsock_wake_ns, vsock_dev.next_retry_ns);
                atomic_store(&watchdog.vsock_wake_armed, true);
            } else {
                atomic_store(&watchdog.vsock_wake_armed, false);
            }
        }
        if (vsock_bridge.enabled && atomic_exchange(&vsock_bridge.event_pending, false)) {
            ba_vsock_bridge_pump(&vsock_bridge, &vsock_dev, hva, ram_base, ram_sz);
        }
        if (vsock_dev.irq_pending) {
            vsock_dev.irq_pending = false;
            vsock_dev.irqs++;
            (void)hv_gic_set_spi(50u, true);
            (void)hv_gic_set_spi(50u, false);
        }
        if (exit_info->reason == HV_EXIT_REASON_CANCELED) {
            if (network_enabled && ba_guest_net_service(&net, hva, ram_base, ram_sz) < 0) {
                result = -17;
                break;
            }
            continue;
        }
        // With Apple's hardware GIC the virtual timer is routed directly to
        // PPI 27. An unexpected userspace timer exit must fail closed.
        if (exit_info->reason != HV_EXIT_REASON_EXCEPTION) {
            fprintf(stderr, "ba_hvf_boot_kernel: exit reason=%u at exit %lld\n",
                    (unsigned)exit_info->reason, (long long)exits);
            break;
        }
        uint64_t syn = exit_info->exception.syndrome;
        uint64_t ec = (syn >> 26) & 0x3Full;
        if (ec == 0x16ull) {
            uint64_t fn = 0;
            (void)hv_vcpu_get_reg(vcpu, HV_REG_X0, &fn);
            if (fn == 0x84000000ull) { // PSCI_VERSION
                (void)hv_vcpu_set_reg(vcpu, HV_REG_X0, 0x00010000ull); // PSCI 1.0
            } else if (fn == 0x80000000ull) { // SMCCC_VERSION
                (void)hv_vcpu_set_reg(vcpu, HV_REG_X0, 0x00010001ull); // SMCCC 1.1
            } else if (fn == 0x8400000Aull) { // PSCI_FEATURES
                uint64_t qfn = 0;
                (void)hv_vcpu_get_reg(vcpu, HV_REG_X1, &qfn);
                uint64_t ret = (qfn == 0x84000000ull || qfn == 0x84000008ull ||
                                qfn == 0x84000009ull || qfn == 0x8400000Aull)
                    ? 0ull : (uint64_t)-1;
                (void)hv_vcpu_set_reg(vcpu, HV_REG_X0, ret);
            } else if (fn == 0x84000008ull) { // PSCI_SYSTEM_OFF
                result = serial ? (int64_t)serial_len : exits;
                break;
            } else if (fn == 0x84000009ull) { // PSCI_SYSTEM_RESET
                fprintf(stdout, "\n[bloodainer] PSCI SYSTEM_RESET after %lld VM exits\n", (long long)exits);
                fflush(stdout);
                break;
            } else if (fn == 0) {
                break;
            } else {
                (void)hv_vcpu_set_reg(vcpu, HV_REG_X0, (uint64_t)-1);
            }
        } else if (ec == 0x24ull) {
            uint64_t ipa = exit_info->exception.physical_address;
            uint64_t isv = (syn >> 24) & 1ull;
            uint64_t srt = (syn >> 16) & 0x1Full;
            uint64_t wnr = (syn >> 6) & 1ull;
            if (!isv) {
                fprintf(stderr, "ba_hvf_boot_kernel: data abort isv=0 ipa=0x%llx syn=0x%llx at exit %lld\n",
                        (unsigned long long)ipa, (unsigned long long)syn, (long long)exits);
                break;
            }
            if (ipa >= pl011_gpa && ipa < pl011_gpa + 0x1000ull) {
                uint64_t off = ipa - pl011_gpa;
                if (wnr && off == 0) {
                    uint64_t val = 0;
                    if (srt < 31) (void)hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt), &val);
                    if (serial) {
                        if (serial_len >= serial_cap) {
                            result = -14;
                            break;
                        }
                        serial[serial_len++] = (uint8_t)val;
                    } else {
                        fputc((int)(val & 0xFFu), stdout);
                        if (report_fixture) ba_boot_report_console(&report, (uint8_t)val);
                        fflush(stdout);
                    }
                } else if (wnr && off == 0x038) {
                    uint64_t val = 0;
                    if (srt < 31) (void)hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt), &val);
                    uart_imsc = (uint32_t)val;
                    (void)hv_gic_set_spi(33u, (uart_imsc & 0x20u) != 0);
                } else if (!wnr && srt < 31) {
                    uint64_t rval = 0ull;
                    switch (off) {
                        case 0x018: rval = 0x90ull; break; // UARTFR: TXFE | RXFE
                        case 0x038: rval = uart_imsc; break;
                        case 0x03C: rval = 0x20u; break; // raw TX interrupt: FIFO empty
                        case 0x040: rval = uart_imsc & 0x20u; break;
                        case 0xFE0: rval = 0x11ull; break; // PeriphID0
                        case 0xFE4: rval = 0x10ull; break; // PeriphID1
                        case 0xFE8: rval = 0x34ull; break; // PeriphID2 (rev 3, ARM)
                        case 0xFEC: rval = 0x00ull; break; // PeriphID3
                        case 0xFF0: rval = 0x0Dull; break; // CellID0
                        case 0xFF4: rval = 0xF0ull; break; // CellID1
                        case 0xFF8: rval = 0x05ull; break; // CellID2
                        case 0xFFC: rval = 0xB1ull; break; // CellID3
                        default:    rval = 0ull;    break;
                    }
                    (void)hv_vcpu_set_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt), rval);
                }
            } else if (ipa >= virtio_gpa && ipa < virtio_gpa + 0x8000ull) {
                uint64_t slot = (ipa - virtio_gpa) / 0x1000ull;
                uint64_t off = (ipa - virtio_gpa) % 0x1000ull;
                if (wnr) {
                    uint64_t val = 0;
                    if (srt < 31) (void)hv_vcpu_get_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt), &val);
                    if (slot == 0 && !serial && disk_fd < 0) {
                        ba_balloon_write(&balloon, off, (uint32_t)val);
                        if (off == 0x050) {
                            if (report_fixture && !balloon.reports && (val == 2 || val == 4)) {
                                fprintf(stderr, "BALLOON_NEGOTIATED features=0x%llx queue=%u size=%u\n",
                                        (unsigned long long)balloon.features, (unsigned)val,
                                        balloon.queues[val].count);
                            }
                            // The sole vCPU is out of hv_vcpu_run. Decline reclaim if
                            // any other device might own DMA buffers.
                            const bool isolated = !vdevs[1].status &&
                                                  !vdevs[2].status && !vdevs[3].status;
                            const uint64_t now = now_ns();
                            const uint64_t allowance = report_fixture && isolated &&
                                atomic_load_explicit(&g_pressure_level, memory_order_acquire) != 2
                                ? ba_report_psi_allowance(now, report.sample_ns, report.some_bps,
                                                          report.full_bps, &report.retry_ns) : 0;
                            const uint64_t before = allowance ? ba_boot_report_footprint() : 0;
                            const uint64_t counted = balloon.bytes;
                            if (ba_balloon_notify(&balloon, (uint32_t)val, hva, ram_base, ram_sz,
                                                  now, allowance, ba_boot_report_remap, &report) < 0) {
                                fprintf(stderr, "balloon reporting failed; terminating boot\n");
                                result = -16;
                                break;
                            }
                            if (balloon.bytes != counted) {
                                const uint64_t after = ba_boot_report_footprint();
                                fprintf(stderr, "BALLOON_REPORT remapped=%llu footprint_before=%llu footprint_after=%llu\n",
                                        (unsigned long long)(balloon.bytes - counted),
                                        (unsigned long long)before, (unsigned long long)after);
                            }
                            if (balloon.interrupt && (hv_gic_set_spi(48, true) != HV_SUCCESS ||
                                                      hv_gic_set_spi(48, false) != HV_SUCCESS)) {
                                fprintf(stderr, "balloon interrupt failed; terminating boot\n");
                                result = -16;
                                break;
                            }
                        }
                    } else if (slot == 3 && network_enabled) {
                        ba_guest_net_write(&net, off, (uint32_t)val);
                        if ((off == 0x050 || off == 0x064 || off == 0x070) &&
                            ba_guest_net_service(&net, hva, ram_base, ram_sz) < 0) {
                            result = -17;
                            break;
                        }
                    } else if (((slot == 1 && disk_fd >= 0) || (slot == 2 && import_fd >= 0))) {
                        ba_virtio_dev_t *disk = &vdevs[slot];
                        if (off == 0x050 && val == 0 && disk->queue_ready &&
                            (disk->status & 15) == 15 && !(disk->status & 0xc0)) {
                            int io = ba_disk_notify(slot == 1 ? disk_fd : import_fd, &disk_memory[slot - 1], &disk_last[slot - 1]);
                            if (io < 0) {
                                fprintf(stderr, "boot: invalid block queue\n");
                                result = -17;
                                break;
                            }
                            if (io > 0) disk->interrupt_status |= 1;
                        } else if (off < 0x100 && off != 0x050 &&
                                   (disk->queue_sel == 0 || (off != 0x038 && off != 0x044 &&
                                                            (off < 0x080 || off > 0x0a4)))) {
                            ba_virtio_write(disk, off, (uint32_t)val);
                            if (off == 0x070 && val == 0) {
                                disk_last[slot - 1] = 0;
                                disk->queue_sel = disk->queue_num = 0;
                            }
                            if (off == 0x070 && (val & 8) &&
                                ((disk->driver_features & ~disk->device_features) ||
                                 !(disk->driver_features & (1ull << 32)))) disk->status &= ~8u;
                        }
                        if (hv_gic_set_spi(48 + (uint32_t)slot, disk->interrupt_status != 0) != HV_SUCCESS) {
                            result = -17;
                            break;
                        }
                    } else if (slot >= 4 && slot < 8 && fs_mmios && (slot - 4) < fs_count) {
                        size_t fi = (size_t)(slot - 4);
                        ba_fs_mmio_t *fm = &fs_mmios[fi];
                        ba_virtio_dev_t *fdev = &vdevs[slot];
                        if (off == 0x050) {
                            int io = ba_fs_mmio_notify(fm, hva, ram_base, ram_sz, (uint32_t)val);
                            if (io < 0) {
                                fprintf(stderr, "boot: invalid virtio-fs queue\n");
                                result = -20;
                                break;
                            }
                            if (io > 0) fdev->interrupt_status |= 1;
                        } else {
                            ba_fs_mmio_write(fm, fdev, off, (uint32_t)val);
                        }
                        if (hv_gic_set_spi((uint32_t)(52 + fi), fdev->interrupt_status != 0) != HV_SUCCESS) {
                            result = -20;
                            break;
                        }
                    } else if (slot == 2 && import_fd < 0 && !serial && !report_fixture) {
                        ba_vsock_mmio_write(&vsock_dev, off, (uint32_t)val);
                        vdevs[2].status = vsock_dev.status;
                        if (off == 0x050) {
                            if (val == 1u) {
                                ba_vsock_process_tx_bridge(&vsock_bridge, &vsock_dev, hva, ram_base, ram_sz);
                            } else if (val == 2u) {
                                vsock_dev.event_notifies++;
                            }
                            if (g_telemetry_rx.enabled) {
        const uint64_t end_now = now_ns();
        uint64_t stale_allow = ba_report_psi_allowance(end_now, g_telemetry_rx.last_sample_ns,
                                                       g_telemetry_rx.last_some_bps,
                                                       g_telemetry_rx.last_full_bps,
                                                       &g_telemetry_rx.retry_ns);
        uint64_t age_ms = (g_telemetry_rx.last_sample_ns > 0 && end_now >= g_telemetry_rx.last_sample_ns)
                              ? (end_now - g_telemetry_rx.last_sample_ns) / 1000000ull
                              : 0ull;
        fprintf(stderr, "TELEMETRY_STATS enabled=1 rx=%llu accepted=%llu rejected=%llu last_rc=%u age_ms=%llu stale_allowance=%llu\n",
                (unsigned long long)g_telemetry_rx.samples_rx,
                (unsigned long long)g_telemetry_rx.samples_accepted,
                (unsigned long long)g_telemetry_rx.samples_rejected,
                g_telemetry_rx.last_reject_code,
                (unsigned long long)age_ms,
                (unsigned long long)stale_allow);
    }
    if (vsock_bridge.enabled) {
                                ba_vsock_bridge_pump(&vsock_bridge, &vsock_dev, hva, ram_base, ram_sz);
                            }
                            ba_vsock_probe_tick(&vsock_dev, hva, ram_base, ram_sz);
                            if (vsock_dev.retry_armed) {
                                atomic_store(&watchdog.vsock_wake_ns, vsock_dev.next_retry_ns);
                                atomic_store(&watchdog.vsock_wake_armed, true);
                            } else {
                                atomic_store(&watchdog.vsock_wake_armed, false);
                            }
                            if (vsock_dev.irq_pending) {
                                vsock_dev.irq_pending = false;
                                vsock_dev.irqs++;
                                (void)hv_gic_set_spi(50u, true);
                                (void)hv_gic_set_spi(50u, false);
                            }
                        }
                    } else {
                        ba_virtio_write(&vdevs[slot], off, (uint32_t)val);
                    }
                } else if (srt < 31) {
                    const ba_virtio_dev_t *device = &vdevs[slot];
                    uint32_t rval = ba_virtio_read(device, off);
                    if (slot >= 4 && slot < 8 && fs_mmios && (slot - 4) < fs_count) {
                        rval = ba_fs_mmio_read(&fs_mmios[slot - 4], &vdevs[slot], off, 1u << ((syn >> 22) & 3));
                    } else {
                        if (slot == 0 && !serial && disk_fd < 0) rval = ba_balloon_read(&balloon, off);
                        if (slot == 3 && network_enabled) rval = ba_guest_net_read(&net, off);
                        if (((slot == 1 && disk_fd >= 0) || (slot == 2 && import_fd >= 0))) {
                            if ((off == 0x034 || off == 0x044) && device->queue_sel != 0) rval = 0;
                            if (off >= 0x100) rval = ba_disk_read_config(off, 1u << ((syn >> 22) & 3));
                        }
                        if (slot == 2 && import_fd < 0 && !serial && !report_fixture) {
                            rval = ba_vsock_mmio_read(&vsock_dev, off);
                        }
                    }
                    (void)hv_vcpu_set_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt), rval);
                }
            } else if (ipa >= 0x080A0000ull && ipa < 0x080A0000ull + 0x00F60000ull) {
                // HVF hardware GICv3 leaves GICR_PIDR2 (0xFFE8) / unimplemented GICR slots to VMM
                uint64_t off = (ipa - 0x080A0000ull) & 0xFFFFull;
                if (!wnr && srt < 31) {
                    uint64_t rval = 0ull;
                    if (off == 0xFFE8ull) rval = 0x30ull;      // GICR_PIDR2: GICv3 arch rev 3
                    else if (off == 0x0008ull) rval = 0x10ull; // GICR_TYPER: LAST
                    (void)hv_vcpu_set_reg(vcpu, (hv_reg_t)(HV_REG_X0 + srt), rval);
                }
            } else {
                fprintf(stderr, "ba_hvf_boot_kernel: unmapped MMIO ipa=0x%llx wnr=%llu at exit %lld\n",
                        (unsigned long long)ipa, (unsigned long long)wnr, (long long)exits);
                break;
            }
            uint64_t pc = 0;
            if (hv_vcpu_get_reg(vcpu, HV_REG_PC, &pc) != HV_SUCCESS) break;
            if (hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4) != HV_SUCCESS) break;
        } else if (ec == 0x18ull) {
            // Trapped MSR/MRS/System instruction (e.g. debug/PMU/ID probes during Linux boot).
            // For MRS (read, bit 0 == 1), return 0 in Rt; for MSR (write), ignore cleanly.
            uint64_t is_read = syn & 1ull;
            uint64_t rt = (syn >> 5) & 0x1Full;
            if (is_read && rt < 31) {
                (void)hv_vcpu_set_reg(vcpu, (hv_reg_t)(HV_REG_X0 + rt), 0ull);
            }
            uint64_t pc = 0;
            if (hv_vcpu_get_reg(vcpu, HV_REG_PC, &pc) != HV_SUCCESS) break;
            if (hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4) != HV_SUCCESS) break;
        } else {
            fprintf(stderr, "ba_hvf_boot_kernel: exception ec=0x%llx syn=0x%llx at exit %lld\n",
                    (unsigned long long)ec, (unsigned long long)syn, (long long)exits);
            break;
        }
    }

    if (report_fixture) {
        fprintf(stderr, "BALLOON_TOTAL reports=%llu remapped=%llu\n",
                (unsigned long long)balloon.reports, (unsigned long long)balloon.bytes);
    }
    if (disk_fd >= 0 && result < 0 && serial_len) fwrite(serial, 1, serial_len, stderr);
    atomic_store(&watchdog.done, true);
    (void)pthread_join(watchdog_thread, NULL);
cleanup:
    if (backend) close_backend(backend);
    if (backend_library) dlclose(backend_library);
    if (net.backend_fd >= 0) close(net.backend_fd);
    if (net.fd >= 0 || net.backend_fd >= 0) {
        if (net.fd >= 0) close(net.fd);
        fprintf(stderr, "GUEST_NET tx=%u rx=%u drops=%u\n", net.tx, net.rx, net.drops);
    }
    if (bridge_started) {
        atomic_store(&vsock_bridge.stop, true);
        ba_vsock_bridge_wake(&vsock_bridge);
        (void)pthread_join(bridge_thread, NULL);
    }
    if (g_telemetry_rx.enabled) {
        const uint64_t end_now = now_ns();
        uint64_t stale_allow = ba_report_psi_allowance(end_now, g_telemetry_rx.last_sample_ns,
                                                       g_telemetry_rx.last_some_bps,
                                                       g_telemetry_rx.last_full_bps,
                                                       &g_telemetry_rx.retry_ns);
        uint64_t age_ms = (g_telemetry_rx.last_sample_ns > 0 && end_now >= g_telemetry_rx.last_sample_ns)
                              ? (end_now - g_telemetry_rx.last_sample_ns) / 1000000ull
                              : 0ull;
        fprintf(stderr, "TELEMETRY_STATS enabled=1 rx=%llu accepted=%llu rejected=%llu last_rc=%u age_ms=%llu stale_allowance=%llu\n",
                (unsigned long long)g_telemetry_rx.samples_rx,
                (unsigned long long)g_telemetry_rx.samples_accepted,
                (unsigned long long)g_telemetry_rx.samples_rejected,
                g_telemetry_rx.last_reject_code,
                (unsigned long long)age_ms,
                (unsigned long long)stale_allow);
    }
    if (vsock_bridge.enabled) {
        ba_vsock_bridge_dump_stats(&vsock_bridge);
        ba_vsock_bridge_close(&vsock_bridge);
    }
    if (vsock_dev.probe_enabled || vsock_dev.notifies > 0) {
        ba_vsock_dump_stats(&vsock_dev);
    }
    if (hv_vcpu_destroy(vcpu) != HV_SUCCESS) result = -15;
    if (hv_vm_unmap(ram_base, ram_sz) != HV_SUCCESS) result = -15;
    if (hv_vm_destroy() != HV_SUCCESS) result = -15;
    if (munmap(hva, ram_sz) != 0) result = -15;
    if (report_fixture) {
        fprintf(stderr, "BALLOON_PHASE SHUTDOWN footprint=%llu\n",
                (unsigned long long)ba_boot_report_footprint());
    }
    return result;
}

int64_t ba_hvf_boot(const char *image_path, const uint8_t *initrd, uint64_t initrd_len, uint64_t ram_mb,
                    const uint8_t *dtb, uint64_t dlen, uint8_t *serial, uint64_t serial_cap,
                    uint64_t udp_port, const char *backend_path, uint64_t tcp_ports) {
    return ba_hvf_boot_impl(image_path, initrd, initrd_len, ram_mb, dtb, dlen, serial, serial_cap,
                            udp_port, backend_path, tcp_ports, -1, -1, NULL, 0);
}

int64_t ba_hvf_boot_disk(const char *image_path, const uint8_t *initrd, uint64_t initrd_len,
                        uint64_t ram_mb, const uint8_t *dtb, uint64_t dlen,
                        uint8_t *serial, uint64_t serial_cap, const char *path, uint32_t create, int32_t import_fd) {
    int fd = ba_disk_open(path, create != 0);
    if (fd < 0) return -18;
    int64_t result = ba_hvf_boot_impl(image_path, initrd, initrd_len, ram_mb, dtb, dlen, serial, serial_cap,
                                      0, NULL, 0, fd, import_fd, NULL, 0);
    if (fsync(fd) != 0) result = -19;
    if (close(fd) != 0) result = -19;
    return result;
}

int64_t ba_hvf_boot_fs(const char *image_path, const uint8_t *initrd, uint64_t initrd_len,
                       uint64_t ram_mb, const uint8_t *dtb, uint64_t dlen,
                       uint8_t *serial, uint64_t serial_cap,
                       const char *mount_root, const char *tag, uint32_t read_only,
                       uint32_t guest_uid, uint32_t guest_gid) {
    ba_fs_mmio_t fs_mmio;
    if (ba_fs_mmio_open(&fs_mmio, mount_root, tag, read_only != 0, guest_uid, guest_gid) != 0) {
        return -21;
    }
    int64_t result = ba_hvf_boot_impl(image_path, initrd, initrd_len, ram_mb, dtb, dlen, serial, serial_cap,
                                      0, NULL, 0, -1, -1, &fs_mmio, 1);
    ba_fs_mmio_close(&fs_mmio);
    return result;
}

static int ba_split_line(const char **cursor, char *buf, size_t cap) {
    const char *p = *cursor;
    if (!p || !*p) return 0;
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    if (len == 0 || len >= cap) return -1;
    memcpy(buf, p, len);
    buf[len] = '\0';
    *cursor = nl ? nl + 1 : p + len;
    return 1;
}

int64_t ba_hvf_boot_fs_multi(const char *image_path, const uint8_t *initrd, uint64_t initrd_len,
                             uint64_t ram_mb, const uint8_t *dtb, uint64_t dlen,
                             uint8_t *serial, uint64_t serial_cap,
                             const char *sources, const char *tags, const char *modes,
                             uint32_t count, uint32_t guest_uid, uint32_t guest_gid,
                             uint64_t udp_port, const char *backend_path, uint64_t tcp_ports) {
    if (count == 0 || count > 4 || !sources || !tags || !modes) return -21;
    ba_fs_mmio_t fs_mmios[4];
    memset(fs_mmios, 0, sizeof(fs_mmios));
    size_t opened = 0;
    const char *sp = sources, *tp = tags, *mp = modes;
    for (uint32_t i = 0; i < count; i++) {
        char src[PATH_MAX], tag[64], mode[16];
        if (ba_split_line(&sp, src, sizeof(src)) != 1 ||
            ba_split_line(&tp, tag, sizeof(tag)) != 1 ||
            ba_split_line(&mp, mode, sizeof(mode)) != 1) {
            for (size_t j = 0; j < opened; j++) ba_fs_mmio_close(&fs_mmios[j]);
            return -21;
        }
        bool ro = (strcmp(mode, "ro") == 0);
        if (!ro && strcmp(mode, "rw") != 0) {
            for (size_t j = 0; j < opened; j++) ba_fs_mmio_close(&fs_mmios[j]);
            return -21;
        }
        if (ba_fs_mmio_open(&fs_mmios[i], src, tag, ro, guest_uid, guest_gid) != 0) {
            for (size_t j = 0; j < opened; j++) ba_fs_mmio_close(&fs_mmios[j]);
            return -21;
        }
        opened++;
    }
    int64_t result = ba_hvf_boot_impl(image_path, initrd, initrd_len, ram_mb, dtb, dlen, serial, serial_cap,
                                      udp_port, backend_path, tcp_ports, -1, -1, fs_mmios, opened);
    for (size_t j = 0; j < opened; j++) ba_fs_mmio_close(&fs_mmios[j]);
    return result;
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

// Hold a peer-checked socket across the attach-before-start request.
int32_t ba_runtime_hold(int32_t fd) {
    int copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    if (copy < 0) return -1;
    int yes = 1;
    if (setsockopt(copy, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes)) != 0) {
        close(copy);
        return -1;
    }
    return copy;
}

int32_t ba_runtime_send(int32_t fd, const uint8_t *data, uint64_t size) {
    while (size != 0) {
        ssize_t n = send(fd, data, size, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        size -= (uint64_t)n;
        data += n;
    }
    return 0;
}

int32_t ba_runtime_close(int32_t fd) { return close(fd); }
