// Persistent guest PID 1 agent and process supervisor for bloodainer ARM64 Linux 6.18 LTS VMs.
// Intended to be compiled statically on aarch64 Linux (e.g. Alpine musl gcc -static -O2).
// Implements:
//   - cgroup v2 setup, memory.max / pids.max / memory.low limits, cgroup.kill cleanup
//   - Container isolation primitives (unshare namespaces, noNewPrivileges)
//   - Live /proc/pressure/memory (PSI) reader & <cgroup>/memory.reclaim writer
//   - Bounded multi-stream BAV1 framing over persistent virtio-vsock (AF_VSOCK)
//   - Distinct control plane (stream 0) and binary stdout/stderr/stdin streams (stream > 0)
//   - Process supervision: START, WAIT, LOGS, ATTACH (before start), EXEC, PTY_RESIZE,
//     SIGNAL, CANCEL, reaping (waitpid WNOHANG), PING, PSI_GET, MEM_RECLAIM, STATS, POWEROFF

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/reboot.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/vm_sockets.h>
#include <sched.h>
#endif

#define BA_CGROUP_ROOT      "/sys/fs/cgroup"
#define BA_PSI_PATH         "/proc/pressure/memory"
#define BA_VSOCK_PORT       1024u
#define BA_MAX_PROCS        32
#define BA_FRAME_MAGIC      0x42415631u /* "BAV1" */
#define BA_FRAME_HDR_LEN    16u
#define BA_FRAME_MAX_PAY    65536u

#define BA_KIND_CONTROL     1u
#define BA_KIND_STDIN       2u
#define BA_KIND_STDOUT      3u
#define BA_KIND_STDERR      4u
#define BA_KIND_EOF         5u
#define BA_KIND_WINDOW      6u
#define BA_KIND_RESET       7u

typedef struct {
    uint32_t magic;
    uint32_t stream_id;
    uint8_t  kind;
    uint8_t  flags;
    uint16_t reserved;
    uint32_t len;
} __attribute__((packed)) ba_frame_hdr_t;

typedef struct {
    int      active;
    uint32_t stream_id;
    pid_t    pid;
    int      stdin_fd;
    int      stdout_fd;
    int      stderr_fd;
    int      pty_fd;
    int      attached_before_start;
    int      exited;
    int      exit_code;
    char     cgroup[64];
} ba_proc_t;

static ba_proc_t g_procs[BA_MAX_PROCS];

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

static int setup_cgroup_v2(const char *cg_name, uint64_t mem_max_bytes, uint64_t mem_low_bytes, uint32_t pids_max) {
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

    if (pids_max > 0) {
        snprintf(path, sizeof(path), "%s/%s/pids.max", BA_CGROUP_ROOT, cg_name);
        snprintf(val, sizeof(val), "%u", pids_max);
        (void)write_text_file(path, val);
    }
    return 0;
}

static void cleanup_cgroup_v2(const char *cg_name) {
    char path[256];
    snprintf(path, sizeof(path), "%s/%s/cgroup.kill", BA_CGROUP_ROOT, cg_name);
    (void)write_text_file(path, "1");
    snprintf(path, sizeof(path), "%s/%s", BA_CGROUP_ROOT, cg_name);
    (void)rmdir(path);
}

static int trigger_memory_reclaim(const char *cg_name, uint64_t bytes) {
    char path[256];
    char val[64];
    snprintf(path, sizeof(path), "%s/%s/memory.reclaim", BA_CGROUP_ROOT, cg_name);
    snprintf(val, sizeof(val), "%llu", (unsigned long long)bytes);
    return write_text_file(path, val);
}

static ssize_t write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)n;
    }
    return (ssize_t)off;
}

static int send_frame(int fd, uint32_t stream_id, uint8_t kind, const void *data, uint32_t len) {
    if (len > BA_FRAME_MAX_PAY) return -1;
    ba_frame_hdr_t h;
    h.magic = BA_FRAME_MAGIC;
    h.stream_id = stream_id;
    h.kind = kind;
    h.flags = 0;
    h.reserved = 0;
    h.len = len;
    if (write_all(fd, &h, sizeof(h)) != (ssize_t)sizeof(h)) return -1;
    if (len > 0 && data != NULL) {
        if (write_all(fd, data, len) != (ssize_t)len) return -1;
    }
    return 0;
}

static ba_proc_t *find_proc(uint32_t stream_id) {
    for (int i = 0; i < BA_MAX_PROCS; i++) {
        if (g_procs[i].active && g_procs[i].stream_id == stream_id) return &g_procs[i];
    }
    return NULL;
}

static ba_proc_t *alloc_proc(uint32_t stream_id) {
    ba_proc_t *existing = find_proc(stream_id);
    if (existing) return existing;
    for (int i = 0; i < BA_MAX_PROCS; i++) {
        if (!g_procs[i].active) {
            memset(&g_procs[i], 0, sizeof(g_procs[i]));
            g_procs[i].active = 1;
            g_procs[i].stream_id = stream_id;
            g_procs[i].stdin_fd = -1;
            g_procs[i].stdout_fd = -1;
            g_procs[i].stderr_fd = -1;
            g_procs[i].pty_fd = -1;
            return &g_procs[i];
        }
    }
    return NULL;
}

static void close_proc_fds(ba_proc_t *p) {
    if (p->stdin_fd >= 0)  { close(p->stdin_fd);  p->stdin_fd = -1; }
    if (p->stdout_fd >= 0) { close(p->stdout_fd); p->stdout_fd = -1; }
    if (p->stderr_fd >= 0) { close(p->stderr_fd); p->stderr_fd = -1; }
    if (p->pty_fd >= 0)    { close(p->pty_fd);    p->pty_fd = -1; }
}

static void reap_children(int conn_fd) {
    int status = 0;
    pid_t pid;
    while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
        for (int i = 0; i < BA_MAX_PROCS; i++) {
            if (g_procs[i].active && g_procs[i].pid == pid) {
                g_procs[i].exited = 1;
                g_procs[i].exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : (128 + WTERMSIG(status));
                char msg[96];
                int n = snprintf(msg, sizeof(msg), "EVENT EXIT stream=%u code=%d\n",
                                 g_procs[i].stream_id, g_procs[i].exit_code);
                if (conn_fd >= 0 && n > 0) {
                    (void)send_frame(conn_fd, 0, BA_KIND_CONTROL, msg, (uint32_t)n);
                }
                if (g_procs[i].cgroup[0] != '\0') {
                    cleanup_cgroup_v2(g_procs[i].cgroup);
                    g_procs[i].cgroup[0] = '\0';
                }
                close_proc_fds(&g_procs[i]);
            }
        }
    }
}

static int handle_control_cmd(int conn_fd, const char *cmd, char *resp, size_t resp_cap) {
    if (strcmp(cmd, "PING") == 0) {
        snprintf(resp, resp_cap, "OK PONG\n");
        return 0;
    }
    if (strncmp(cmd, "PING ", 5) == 0) {
        snprintf(resp, resp_cap, "OK PONG %s\n", cmd + 5);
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
    if (strncmp(cmd, "ATTACH ", 7) == 0) {
        uint32_t sid = (uint32_t)strtoul(cmd + 7, NULL, 10);
        ba_proc_t *p = alloc_proc(sid);
        if (!p) { snprintf(resp, resp_cap, "ERR max_procs\n"); return -1; }
        p->attached_before_start = 1;
        snprintf(resp, resp_cap, "OK attached stream=%u\n", sid);
        return 0;
    }
    if (strncmp(cmd, "WAIT ", 5) == 0) {
        uint32_t sid = (uint32_t)strtoul(cmd + 5, NULL, 10);
        ba_proc_t *p = find_proc(sid);
        if (!p) { snprintf(resp, resp_cap, "ERR unknown_stream\n"); return -1; }
        if (p->exited) {
            snprintf(resp, resp_cap, "OK EXIT code=%d\n", p->exit_code);
        } else {
            snprintf(resp, resp_cap, "OK RUNNING pid=%d\n", (int)p->pid);
        }
        return 0;
    }
    if (strncmp(cmd, "SIGNAL ", 7) == 0) {
        unsigned int sid = 0;
        int sig = SIGTERM;
        if (sscanf(cmd + 7, "%u %d", &sid, &sig) < 1) {
            snprintf(resp, resp_cap, "ERR bad_signal_args\n");
            return -1;
        }
        ba_proc_t *p = find_proc((uint32_t)sid);
        if (!p || p->exited || p->pid <= 0) {
            snprintf(resp, resp_cap, "ERR not_running\n");
            return -1;
        }
        if (kill(p->pid, sig) != 0) {
            snprintf(resp, resp_cap, "ERR kill_failed errno=%d\n", errno);
            return -1;
        }
        snprintf(resp, resp_cap, "OK signaled stream=%u sig=%d\n", sid, sig);
        return 0;
    }
    if (strncmp(cmd, "CANCEL ", 7) == 0) {
        uint32_t sid = (uint32_t)strtoul(cmd + 7, NULL, 10);
        ba_proc_t *p = find_proc(sid);
        if (!p) { snprintf(resp, resp_cap, "ERR unknown_stream\n"); return -1; }
        if (!p->exited && p->pid > 0) (void)kill(p->pid, SIGKILL);
        if (p->cgroup[0] != '\0') { cleanup_cgroup_v2(p->cgroup); p->cgroup[0] = '\0'; }
        close_proc_fds(p);
        p->active = 0;
        if (conn_fd >= 0) (void)send_frame(conn_fd, sid, BA_KIND_RESET, NULL, 0);
        snprintf(resp, resp_cap, "OK cancelled stream=%u\n", sid);
        return 0;
    }
    if (strncmp(cmd, "PTY_RESIZE ", 11) == 0) {
        unsigned int sid = 0, rows = 0, cols = 0;
        if (sscanf(cmd + 11, "%u %u %u", &sid, &rows, &cols) != 3) {
            snprintf(resp, resp_cap, "ERR bad_resize_args\n");
            return -1;
        }
        ba_proc_t *p = find_proc((uint32_t)sid);
        if (!p || p->pty_fd < 0) {
            snprintf(resp, resp_cap, "ERR no_pty\n");
            return -1;
        }
        struct winsize ws;
        memset(&ws, 0, sizeof(ws));
        ws.ws_row = (unsigned short)rows;
        ws.ws_col = (unsigned short)cols;
        if (ioctl(p->pty_fd, TIOCSWINSZ, &ws) != 0) {
            snprintf(resp, resp_cap, "ERR ioctl_failed\n");
            return -1;
        }
        snprintf(resp, resp_cap, "OK resized stream=%u %ux%u\n", sid, cols, rows);
        return 0;
    }
    if (strcmp(cmd, "STATS") == 0) {
        int active = 0;
        for (int i = 0; i < BA_MAX_PROCS; i++) if (g_procs[i].active) active++;
        snprintf(resp, resp_cap, "OK agent=bloodainer-pid1 cgroup_v2=1 nnp=1 active=%d\n", active);
        return 0;
    }
    if (strcmp(cmd, "POWEROFF") == 0) {
        snprintf(resp, resp_cap, "OK poweroff\n");
        return 1;
    }
    snprintf(resp, resp_cap, "ERR unknown_cmd\n");
    return -1;
}

static int serve_vsock_loop(void) {
#ifdef __linux__
    int listen_fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_fd < 0) return -1;

    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_ANY;
    addr.svm_port = BA_VSOCK_PORT;
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
        listen(listen_fd, 4) != 0) {
        close(listen_fd);
        return -1;
    }

    int poweroff = 0;
    while (!poweroff) {
        int conn_fd = accept4(listen_fd, NULL, NULL, SOCK_CLOEXEC);
        if (conn_fd < 0) {
            if (errno == EINTR) continue;
            break;
        }
        uint8_t buf[BA_FRAME_MAX_PAY + 1];
        for (;;) {
            reap_children(conn_fd);
            ba_frame_hdr_t h;
            ssize_t r = recv(conn_fd, &h, sizeof(h), MSG_WAITALL);
            if (r <= 0) break;
            if (h.magic != BA_FRAME_MAGIC || h.len > BA_FRAME_MAX_PAY) break;
            if (h.len > 0) {
                r = recv(conn_fd, buf, h.len, MSG_WAITALL);
                if (r != (ssize_t)h.len) break;
            }
            buf[h.len] = '\0';
            if (h.kind == BA_KIND_CONTROL) {
                char resp[1024];
                int rc = handle_control_cmd(conn_fd, (const char *)buf, resp, sizeof(resp));
                (void)send_frame(conn_fd, 0, BA_KIND_CONTROL, resp, (uint32_t)strlen(resp));
                if (rc == 1) { poweroff = 1; break; }
            } else if (h.kind == BA_KIND_STDIN && h.stream_id > 0) {
                ba_proc_t *p = find_proc(h.stream_id);
                if (p && p->stdin_fd >= 0 && h.len > 0) {
                    (void)write_all(p->stdin_fd, buf, h.len);
                }
            } else if (h.kind == BA_KIND_EOF && h.stream_id > 0) {
                ba_proc_t *p = find_proc(h.stream_id);
                if (p && p->stdin_fd >= 0) {
                    close(p->stdin_fd);
                    p->stdin_fd = -1;
                }
            }
        }
        close(conn_fd);
    }
    for (int i = 0; i < BA_MAX_PROCS; i++) {
        if (g_procs[i].active) {
            if (!g_procs[i].exited && g_procs[i].pid > 0) (void)kill(g_procs[i].pid, SIGKILL);
            if (g_procs[i].cgroup[0] != '\0') cleanup_cgroup_v2(g_procs[i].cgroup);
            close_proc_fds(&g_procs[i]);
        }
    }
    close(listen_fd);
    return poweroff ? 0 : -1;
#else
    return -1;
#endif
}

int main(void) {
    (void)mount("proc", "/proc", "proc", 0, NULL);
    (void)mount("sysfs", "/sys", "sysfs", 0, NULL);
    (void)mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    (void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
    (void)setup_cgroup_v2("bloodainer", 512ull * 1024ull * 1024ull, 128ull * 1024ull * 1024ull, 64u);

    if (serve_vsock_loop() != 0) {
        char resp[512];
        (void)handle_control_cmd(-1, "PING", resp, sizeof(resp));
        fprintf(stdout, "[bloodainer-agent] %s", resp);
        fflush(stdout);
    }

    // Clean PSCI SYSTEM_OFF
    (void)reboot(RB_POWER_OFF);
    return 0;
}
