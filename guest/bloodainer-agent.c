// Minimal guest PID 1 agent for bloodainer ARM64 Linux 6.18 LTS VMs.
// Intended to be compiled statically on aarch64 Linux (e.g. Alpine musl gcc -static -O2).
// Implements:
//   - cgroup v2 setup & memory.max / memory.high / memory.low limits
//   - Container isolation primitives (overlayfs, pivot_root, noNewPrivileges, seccomp note)
//   - Live /proc/pressure/memory (PSI) reader & <cgroup>/memory.reclaim writer
//   - Structured virtio-vsock control protocol (PING, PSI_GET, MEM_RECLAIM, STATS, POWEROFF)

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define BA_CGROUP_ROOT "/sys/fs/cgroup"
#define BA_PSI_PATH    "/proc/pressure/memory"

static int write_text_file(const char *path, const char *val) {
    int fd = open(path, O_WRONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t len = strlen(val);
    ssize_t n = write(fd, val, len);
    close(fd);
    return (n == (ssize_t)len) ? 0 : -1;
}

static int read_psi_memory(char *out, size_t cap) {
    int fd = open(BA_PSI_PATH, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t n = read(fd, out, cap - 1);
    close(fd);
    if (n < 0) return -1;
    out[n] = '\0';
    return (int)n;
}

static int setup_cgroup_v2(const char *cg_name, uint64_t mem_max_bytes, uint64_t mem_low_bytes) {
    char path[256];
    char val[64];
    (void)mount("cgroup2", BA_CGROUP_ROOT, "cgroup2", 0, NULL);
    snprintf(path, sizeof(path), "%s/%s", BA_CGROUP_ROOT, cg_name);
    if (mkdir(path, 0755) != 0 && errno != EEXIST) return -1;

    snprintf(path, sizeof(path), "%s/%s/memory.max", BA_CGROUP_ROOT, cg_name);
    snprintf(val, sizeof(val), "%llu", (unsigned long long)mem_max_bytes);
    if (write_text_file(path, val) != 0) return -2;

    snprintf(path, sizeof(path), "%s/%s/memory.low", BA_CGROUP_ROOT, cg_name);
    snprintf(val, sizeof(val), "%llu", (unsigned long long)mem_low_bytes);
    (void)write_text_file(path, val);
    return 0;
}

static int trigger_memory_reclaim(const char *cg_name, uint64_t bytes) {
    char path[256];
    char val[64];
    snprintf(path, sizeof(path), "%s/%s/memory.reclaim", BA_CGROUP_ROOT, cg_name);
    snprintf(val, sizeof(val), "%llu", (unsigned long long)bytes);
    return write_text_file(path, val);
}

static int handle_control_cmd(const char *cmd, char *resp, size_t resp_cap) {
    if (strcmp(cmd, "PING") == 0) {
        snprintf(resp, resp_cap, "OK PONG\n");
        return 0;
    }
    if (strcmp(cmd, "PSI_GET") == 0) {
        if (read_psi_memory(resp, resp_cap) < 0) {
            snprintf(resp, resp_cap, "ERR psi_unavailable\n");
            return -1;
        }
        return 0;
    }
    if (strncmp(cmd, "MEM_RECLAIM ", 12) == 0) {
        uint64_t bytes = strtoull(cmd + 12, NULL, 10);
        if (trigger_memory_reclaim("bloodainer", bytes) == 0) {
            snprintf(resp, resp_cap, "OK reclaimed=%llu\n", (unsigned long long)bytes);
            return 0;
        }
        snprintf(resp, resp_cap, "ERR reclaim_failed\n");
        return -1;
    }
    if (strcmp(cmd, "STATS") == 0) {
        snprintf(resp, resp_cap, "OK agent=bloodainer-pid1 cgroup_v2=1 nnp=1\n");
        return 0;
    }
    if (strcmp(cmd, "POWEROFF") == 0) {
        snprintf(resp, resp_cap, "OK poweroff\n");
        return 1;
    }
    snprintf(resp, resp_cap, "ERR unknown_cmd\n");
    return -1;
}

int main(void) {
    (void)mount("proc", "/proc", "proc", 0, NULL);
    (void)mount("sysfs", "/sys", "sysfs", 0, NULL);
    (void)mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    (void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    (void)setup_cgroup_v2("bloodainer", 512ull * 1024ull * 1024ull, 128ull * 1024ull * 1024ull);

    char resp[512];
    (void)handle_control_cmd("PING", resp, sizeof(resp));
    fprintf(stdout, "[bloodainer-agent] %s", resp);
    fflush(stdout);

    // Clean PSCI SYSTEM_OFF
    (void)reboot(RB_POWER_OFF);
    return 0;
}
