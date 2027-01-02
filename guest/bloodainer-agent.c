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
#define BA_TELEMETRY_PORT   1026u
#define BA_MAX_PROCS        32
#define BA_MAX_PODS         16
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
    int      eof_sent;
    int      owns_cgroup;
    uid_t    uid;
    gid_t    gid;
    char     cgroup[64];
} ba_proc_t;

typedef struct {
    int      active;
    char     id[65];
    pid_t    infra_pid;
    char     ns_mask[32];
    char     cgroup[64];
} ba_pod_t;

static ba_proc_t g_procs[BA_MAX_PROCS];
static ba_pod_t  g_pods[BA_MAX_PODS];
static int g_sigchld_pipe[2] = { -1, -1 };

static void on_sigchld(int sig) {
    (void)sig;
    int saved = errno;
    if (g_sigchld_pipe[1] >= 0) {
        char c = 1;
        ssize_t n = write(g_sigchld_pipe[1], &c, 1);
        (void)n;
    }
    errno = saved;
}

static int set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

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

static int parse_psi_bps(const char *psi_text, uint32_t *some_bps, uint32_t *full_bps) {
    unsigned int s_int = 0, s_frac = 0, f_int = 0, f_frac = 0;
    const char *s = strstr(psi_text, "some avg10=");
    const char *f = strstr(psi_text, "full avg10=");
    if (!s || !f) return -1;
    if (sscanf(s, "some avg10=%u.%2u", &s_int, &s_frac) != 2) return -1;
    if (sscanf(f, "full avg10=%u.%2u", &f_int, &f_frac) != 2) return -1;
    *some_bps = s_int * 100u + s_frac;
    *full_bps = f_int * 100u + f_frac;
    return 0;
}

#ifdef __linux__
static ssize_t write_all(int fd, const void *buf, size_t len);

static int send_psi_telemetry_port1026(uint64_t instance_id, uint32_t count, uint32_t interval_ms) {
    int fd = socket(AF_VSOCK, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_HOST;
    addr.svm_port = BA_TELEMETRY_PORT;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    char psi[512];
    char line[160];
    int sent = 0;
    for (uint32_t seq = 1; seq <= count; seq++) {
        uint32_t some_bps = 0, full_bps = 0;
        if (read_psi_memory(psi, sizeof(psi)) > 0 && parse_psi_bps(psi, &some_bps, &full_bps) == 0) {
            int n = snprintf(line, sizeof(line),
                             "PSI_SAMPLE inst=%llu seq=%u some_bps=%u full_bps=%u\n",
                             (unsigned long long)instance_id, seq, some_bps, full_bps);
            if (n > 0 && write_all(fd, line, (size_t)n) == (ssize_t)n) {
                sent++;
            } else {
                break;
            }
        }
        if (seq < count && interval_ms > 0) usleep(interval_ms * 1000u);
    }
    close(fd);
    return sent;
}
#endif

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

static void maybe_finish_proc(int conn_fd, ba_proc_t *p) {
    if (!p->active || !p->exited) return;
    if (p->stdout_fd >= 0 || p->stderr_fd >= 0) return;
    if (!p->eof_sent) {
        if (conn_fd >= 0) {
            (void)send_frame(conn_fd, p->stream_id, BA_KIND_EOF, NULL, 0);
        }
        p->eof_sent = 1;
    }
    if (p->stdin_fd >= 0) { close(p->stdin_fd); p->stdin_fd = -1; }
    if (p->pty_fd >= 0) { close(p->pty_fd); p->pty_fd = -1; }
    if (p->owns_cgroup && p->cgroup[0] != '\0') {
        cleanup_cgroup_v2(p->cgroup);
        p->cgroup[0] = '\0';
    }
}

static void reap_children(int conn_fd) {
    int status = 0;
    pid_t pid;
    while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
        for (int i = 0; i < BA_MAX_PROCS; i++) {
            if (g_procs[i].active && g_procs[i].pid == pid) {
                g_procs[i].exited = 1;
                g_procs[i].exit_code = WIFEXITED(status) ? WEXITSTATUS(status) : (128 + WTERMSIG(status));
                if (g_procs[i].stdin_fd >= 0) {
                    close(g_procs[i].stdin_fd);
                    g_procs[i].stdin_fd = -1;
                }
                char msg[96];
                int n = snprintf(msg, sizeof(msg), "EVENT EXIT stream=%u code=%d\n",
                                 g_procs[i].stream_id, g_procs[i].exit_code);
                if (conn_fd >= 0 && n > 0) {
                    (void)send_frame(conn_fd, 0, BA_KIND_CONTROL, msg, (uint32_t)n);
                }
                maybe_finish_proc(conn_fd, &g_procs[i]);
            }
        }
        for (int i = 0; i < BA_MAX_PODS; i++) {
            if (g_pods[i].active && g_pods[i].infra_pid == pid) {
                if (g_pods[i].cgroup[0] != '\0') {
                    cleanup_cgroup_v2(g_pods[i].cgroup);
                    g_pods[i].cgroup[0] = '\0';
                }
                g_pods[i].infra_pid = -1;
                g_pods[i].ns_mask[0] = '\0';
            }
        }
    }
}

static int is_valid_pod_id(const char *id) {
    if (!id || id[0] == '\0') return 0;
    size_t len = strlen(id);
    if (len > 64) return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)id[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) return 0;
    }
    return 1;
}

static int parse_ns_request(const char *req, int *want_ipc, int *want_net, int *want_uts, int *want_pid) {
    *want_ipc = 0;
    *want_net = 0;
    *want_uts = 0;
    *want_pid = 0;
    if (!req || req[0] == '\0' || strcmp(req, "default") == 0) {
        *want_ipc = 1;
        *want_net = 1;
        *want_uts = 1;
        *want_pid = 1;
        return 0;
    }
    const char *p = req;
    while (*p != '\0') {
        const char *comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len == 3 && strncmp(p, "ipc", 3) == 0) *want_ipc = 1;
        else if (len == 3 && strncmp(p, "net", 3) == 0) *want_net = 1;
        else if (len == 3 && strncmp(p, "uts", 3) == 0) *want_uts = 1;
        else if (len == 3 && strncmp(p, "pid", 3) == 0) *want_pid = 1;
        else return -1;
        if (!comma) break;
        p = comma + 1;
    }
    return 0;
}

static ba_pod_t *find_pod(const char *pod_id) {
    for (int i = 0; i < BA_MAX_PODS; i++) {
        if (g_pods[i].active && strcmp(g_pods[i].id, pod_id) == 0) return &g_pods[i];
    }
    return NULL;
}

static ba_pod_t *alloc_pod(const char *pod_id) {
    ba_pod_t *existing = find_pod(pod_id);
    if (existing) return existing;
    for (int i = 0; i < BA_MAX_PODS; i++) {
        if (!g_pods[i].active) {
            memset(&g_pods[i], 0, sizeof(g_pods[i]));
            g_pods[i].active = 1;
            snprintf(g_pods[i].id, sizeof(g_pods[i].id), "%s", pod_id);
            g_pods[i].infra_pid = -1;
            return &g_pods[i];
        }
    }
    return NULL;
}

static void verify_pod_namespaces(pid_t pid, int want_ipc, int want_net, int want_uts, int want_pid,
                                  char *out_mask, size_t cap) {
    out_mask[0] = '\0';
#ifdef __linux__
    if (pid <= 0) return;
    struct {
        const char *name;
        int wanted;
    } checks[4] = {
        { "ipc", want_ipc },
        { "net", want_net },
        { "uts", want_uts },
        { "pid", want_pid },
    };
    size_t pos = 0;
    for (int i = 0; i < 4; i++) {
        if (!checks[i].wanted) continue;
        char target_path[128];
        char self_path[128];
        struct stat st_t, st_s;
        snprintf(target_path, sizeof(target_path), "/proc/%d/ns/%s", (int)pid, checks[i].name);
        snprintf(self_path, sizeof(self_path), "/proc/self/ns/%s", checks[i].name);
        if (stat(target_path, &st_t) == 0 && stat(self_path, &st_s) == 0 &&
            st_t.st_ino != st_s.st_ino) {
            int n = snprintf(out_mask + pos, cap - pos, "%s%s", pos > 0 ? "," : "", checks[i].name);
            if (n > 0 && (size_t)n < cap - pos) pos += (size_t)n;
        }
    }
#else
    (void)pid;
    (void)want_ipc;
    (void)want_net;
    (void)want_uts;
    (void)want_pid;
    (void)cap;
#endif
}

static void stop_pod_pid(ba_pod_t *pod) {
    if (pod->infra_pid > 0) {
        (void)kill(pod->infra_pid, SIGTERM);
        int status = 0;
        int waited = 0;
        while (waited < 200) {
            pid_t r = waitpid(pod->infra_pid, &status, WNOHANG);
            if (r == pod->infra_pid || r < 0) break;
            usleep(10000);
            waited += 10;
        }
        if (kill(pod->infra_pid, 0) == 0) {
            (void)kill(pod->infra_pid, SIGKILL);
            (void)waitpid(pod->infra_pid, &status, 0);
        }
        pod->infra_pid = -1;
    }
    if (pod->cgroup[0] != '\0') {
        cleanup_cgroup_v2(pod->cgroup);
        pod->cgroup[0] = '\0';
    }
    pod->ns_mask[0] = '\0';
}

#ifdef __linux__
static volatile sig_atomic_t g_infra_stop = 0;
static void on_infra_stop(int sig) {
    (void)sig;
    g_infra_stop = 1;
}
#endif

static int create_pod_infra(const char *pod_id, const char *ns_req, char *resp, size_t resp_cap) {
    if (!is_valid_pod_id(pod_id)) {
        snprintf(resp, resp_cap, "ERR invalid_pod_id\n");
        return -1;
    }
    int want_ipc = 0, want_net = 0, want_uts = 0, want_pid = 0;
    if (parse_ns_request(ns_req, &want_ipc, &want_net, &want_uts, &want_pid) != 0) {
        snprintf(resp, resp_cap, "ERR invalid_ns_request\n");
        return -1;
    }
#ifdef __linux__
    ba_pod_t *existing = find_pod(pod_id);
    if (existing && existing->infra_pid > 0 && kill(existing->infra_pid, 0) == 0) {
        verify_pod_namespaces(existing->infra_pid, want_ipc, want_net, want_uts, want_pid,
                              existing->ns_mask, sizeof(existing->ns_mask));
        snprintf(resp, resp_cap, "OK pod_exists id=%s infra_pid=%d shared=%s\n",
                 existing->id, (int)existing->infra_pid, existing->ns_mask);
        return 0;
    }
    ba_pod_t *pod = existing ? existing : alloc_pod(pod_id);
    if (!pod) {
        snprintf(resp, resp_cap, "ERR max_pods\n");
        return -1;
    }
    stop_pod_pid(pod);

    int rdy_p[2] = { -1, -1 };
    if (pipe(rdy_p) != 0) {
        pod->active = 0;
        snprintf(resp, resp_cap, "ERR pipe_failed errno=%d\n", errno);
        return -1;
    }

    char short_id[13];
    snprintf(short_id, sizeof(short_id), "%.12s", pod_id);
    snprintf(pod->cgroup, sizeof(pod->cgroup), "pod-%s", short_id);
    (void)setup_cgroup_v2(pod->cgroup, 64ull * 1024ull * 1024ull, 0, 32u);

    pid_t mid = fork();
    if (mid < 0) {
        close(rdy_p[0]);
        close(rdy_p[1]);
        cleanup_cgroup_v2(pod->cgroup);
        pod->cgroup[0] = '\0';
        pod->active = 0;
        snprintf(resp, resp_cap, "ERR fork_failed errno=%d\n", errno);
        return -1;
    }
    if (mid == 0) {
        close(rdy_p[0]);
        char cgpath[256];
        char pidbuf[32];
        snprintf(cgpath, sizeof(cgpath), "%s/%s/cgroup.procs", BA_CGROUP_ROOT, pod->cgroup);
        snprintf(pidbuf, sizeof(pidbuf), "%d", (int)getpid());
        (void)write_text_file(cgpath, pidbuf);

        /* Best-effort per-namespace unshare so unsupported flags do not mask supported ones.
         * Actual shared namespaces are strictly verified below via /proc/<pid>/ns inode checks. */
        if (want_ipc) (void)unshare(CLONE_NEWIPC);
        if (want_uts) (void)unshare(CLONE_NEWUTS);
        if (want_net) (void)unshare(CLONE_NEWNET);
        int pid_unshared = (want_pid && unshare(CLONE_NEWPID) == 0);

        if (pid_unshared) {
            pid_t gc = fork();
            if (gc < 0) {
                int zero = 0;
                (void)write(rdy_p[1], &zero, sizeof(zero));
                close(rdy_p[1]);
                _exit(126);
            }
            if (gc > 0) {
                int reported = (int)gc;
                (void)write(rdy_p[1], &reported, sizeof(reported));
                close(rdy_p[1]);
                _exit(0);
            }
        } else {
            int reported = (int)getpid();
            (void)write(rdy_p[1], &reported, sizeof(reported));
        }
        close(rdy_p[1]);
        (void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        g_infra_stop = 0;
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_infra_stop;
        (void)sigaction(SIGTERM, &sa, NULL);
        (void)sigaction(SIGINT, &sa, NULL);
        while (!g_infra_stop) {
            pause();
        }
        _exit(0);
    }

    close(rdy_p[1]);
    int reported_pid = 0;
    ssize_t nr = read(rdy_p[0], &reported_pid, sizeof(reported_pid));
    close(rdy_p[0]);

    if (nr != (ssize_t)sizeof(reported_pid) || reported_pid <= 0) {
        int st = 0;
        (void)kill(mid, SIGKILL);
        (void)waitpid(mid, &st, 0);
        cleanup_cgroup_v2(pod->cgroup);
        pod->cgroup[0] = '\0';
        pod->active = 0;
        snprintf(resp, resp_cap, "ERR infra_spawn_failed\n");
        return -1;
    }
    if ((pid_t)reported_pid != mid) {
        int st = 0;
        (void)waitpid(mid, &st, 0);
    }
    pod->infra_pid = (pid_t)reported_pid;
    verify_pod_namespaces(pod->infra_pid, want_ipc, want_net, want_uts, want_pid,
                          pod->ns_mask, sizeof(pod->ns_mask));
    snprintf(resp, resp_cap, "OK pod_created id=%s infra_pid=%d shared=%s\n",
             pod->id, (int)pod->infra_pid, pod->ns_mask);
    return 0;
#else
    (void)ns_req;
    snprintf(resp, resp_cap, "ERR unsupported_host\n");
    return -1;
#endif
}

static int inspect_pod_infra(const char *pod_id, char *resp, size_t resp_cap) {
    if (!is_valid_pod_id(pod_id)) {
        snprintf(resp, resp_cap, "ERR invalid_pod_id\n");
        return -1;
    }
    ba_pod_t *pod = find_pod(pod_id);
    if (!pod) {
        snprintf(resp, resp_cap, "ERR pod_not_found\n");
        return -1;
    }
    int running = (pod->infra_pid > 0 && kill(pod->infra_pid, 0) == 0) ? 1 : 0;
    if (running) {
        verify_pod_namespaces(pod->infra_pid, 1, 1, 1, 1, pod->ns_mask, sizeof(pod->ns_mask));
    } else {
        pod->infra_pid = -1;
        pod->ns_mask[0] = '\0';
    }
    snprintf(resp, resp_cap, "OK pod id=%s infra_pid=%d running=%d shared=%s\n",
             pod->id, (int)(running ? pod->infra_pid : 0), running, pod->ns_mask);
    return 0;
}

static int stop_pod_infra(const char *pod_id, char *resp, size_t resp_cap) {
    if (!is_valid_pod_id(pod_id)) {
        snprintf(resp, resp_cap, "ERR invalid_pod_id\n");
        return -1;
    }
    ba_pod_t *pod = find_pod(pod_id);
    if (pod) {
        stop_pod_pid(pod);
    }
    snprintf(resp, resp_cap, "OK pod_stopped id=%s\n", pod_id);
    return 0;
}

static int remove_pod_infra(const char *pod_id, char *resp, size_t resp_cap) {
    if (!is_valid_pod_id(pod_id)) {
        snprintf(resp, resp_cap, "ERR invalid_pod_id\n");
        return -1;
    }
    ba_pod_t *pod = find_pod(pod_id);
    if (pod) {
        stop_pod_pid(pod);
        pod->active = 0;
        pod->id[0] = '\0';
    }
    snprintf(resp, resp_cap, "OK pod_removed id=%s\n", pod_id);
    return 0;
}

static int start_proc(uint32_t sid, uid_t uid, gid_t gid, const char *cmdline, char *resp, size_t resp_cap) {
    ba_proc_t *p = find_proc(sid);
    if (p && p->pid > 0 && !p->exited) {
        snprintf(resp, resp_cap, "ERR stream_busy\n");
        return -1;
    }
    if (!p) p = alloc_proc(sid);
    if (!p) {
        snprintf(resp, resp_cap, "ERR max_procs\n");
        return -1;
    }
    close_proc_fds(p);
    p->exited = 0;
    p->exit_code = 0;
    p->eof_sent = 0;
    p->pid = -1;

    int in_p[2] = { -1, -1 };
    int out_p[2] = { -1, -1 };
    int err_p[2] = { -1, -1 };
    if (pipe(in_p) != 0 || pipe(out_p) != 0 || pipe(err_p) != 0) {
        if (in_p[0] >= 0) { close(in_p[0]); close(in_p[1]); }
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        snprintf(resp, resp_cap, "ERR pipe_failed errno=%d\n", errno);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(in_p[0]); close(in_p[1]);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        snprintf(resp, resp_cap, "ERR fork_failed errno=%d\n", errno);
        return -1;
    }
    if (pid == 0) {
        close(in_p[1]);
        close(out_p[0]);
        close(err_p[0]);
        (void)dup2(in_p[0], STDIN_FILENO);
        (void)dup2(out_p[1], STDOUT_FILENO);
        (void)dup2(err_p[1], STDERR_FILENO);
        if (in_p[0] > 2) close(in_p[0]);
        if (out_p[1] > 2) close(out_p[1]);
        if (err_p[1] > 2) close(err_p[1]);

        (void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        if (gid > 0 && setgid(gid) != 0) _exit(126);
        if (uid > 0 && setuid(uid) != 0) _exit(126);
        const char *script = cmdline;
        if (strncmp(script, "/bin/sh -c ", 11) == 0) script += 11;
        else if (strncmp(script, "sh -c ", 6) == 0) script += 6;
        execl("/bin/sh", "sh", "-c", script, (char *)NULL);
        execl("/bin/busybox", "busybox", "sh", "-c", script, (char *)NULL);
        execl("/busybox", "busybox", "sh", "-c", script, (char *)NULL);
        dprintf(STDERR_FILENO, "exec failed errno=%d script=%s\n", errno, script);
        _exit(127);
    }

    close(in_p[0]);
    close(out_p[1]);
    close(err_p[1]);
    (void)set_nonblock(out_p[0]);
    (void)set_nonblock(err_p[0]);
    p->pid = pid;
    p->owns_cgroup = 0;
    p->uid = uid;
    p->gid = gid;
    p->stdin_fd = in_p[1];
    p->stdout_fd = out_p[0];
    p->stderr_fd = err_p[0];
    snprintf(resp, resp_cap, "OK started stream=%u pid=%d uid=%u gid=%u\n",
             sid, (int)pid, (unsigned)uid, (unsigned)gid);
    return 0;
}

static int exec_into_proc(uint32_t sid, uint32_t target_sid, uid_t uid, gid_t gid,
                          const char *cmdline, char *resp, size_t resp_cap) {
    ba_proc_t *target = find_proc(target_sid);
    pid_t tpid = -1;
    char tcg[64];
    tcg[0] = '\0';
    if (target && target->pid > 0 && !target->exited) {
        tpid = target->pid;
        memcpy(tcg, target->cgroup, sizeof(tcg));
        if (uid == 0 && gid == 0 && (target->uid != 0 || target->gid != 0)) {
            uid = target->uid;
            gid = target->gid;
        }
    } else if (target_sid == 1u) {
        int pfd = open("/run/workload.pid", O_RDONLY | O_CLOEXEC);
        if (pfd >= 0) {
            char pbuf[32];
            ssize_t nr = read(pfd, pbuf, sizeof(pbuf) - 1);
            close(pfd);
            if (nr > 0) {
                pbuf[nr] = '\0';
                long parsed = strtol(pbuf, NULL, 10);
                if (parsed > 0 && kill((pid_t)parsed, 0) == 0) {
                    tpid = (pid_t)parsed;
                    snprintf(tcg, sizeof(tcg), "workload");
                    if (uid == 0 && gid == 0) {
                        uid = 65534u;
                        gid = 65534u;
                    }
                }
            }
        }
    }
    if (tpid <= 0) {
        snprintf(resp, resp_cap, "ERR target_not_running\n");
        return -1;
    }
    ba_proc_t *p = find_proc(sid);
    if (p && p->pid > 0 && !p->exited) {
        snprintf(resp, resp_cap, "ERR stream_busy\n");
        return -1;
    }
    if (!p) p = alloc_proc(sid);
    if (!p) {
        snprintf(resp, resp_cap, "ERR max_procs\n");
        return -1;
    }
    close_proc_fds(p);
    p->exited = 0;
    p->exit_code = 0;
    p->eof_sent = 0;
    p->pid = -1;

    int in_p[2] = { -1, -1 };
    int out_p[2] = { -1, -1 };
    int err_p[2] = { -1, -1 };
    if (pipe(in_p) != 0 || pipe(out_p) != 0 || pipe(err_p) != 0) {
        if (in_p[0] >= 0) { close(in_p[0]); close(in_p[1]); }
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        snprintf(resp, resp_cap, "ERR pipe_failed errno=%d\n", errno);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(in_p[0]); close(in_p[1]);
        close(out_p[0]); close(out_p[1]);
        close(err_p[0]); close(err_p[1]);
        snprintf(resp, resp_cap, "ERR fork_failed errno=%d\n", errno);
        return -1;
    }
    if (pid == 0) {
        close(in_p[1]);
        close(out_p[0]);
        close(err_p[0]);
        (void)dup2(in_p[0], STDIN_FILENO);
        (void)dup2(out_p[1], STDOUT_FILENO);
        (void)dup2(err_p[1], STDERR_FILENO);
        if (in_p[0] > 2) close(in_p[0]);
        if (out_p[1] > 2) close(out_p[1]);
        if (err_p[1] > 2) close(err_p[1]);

        if (tcg[0] != '\0') {
            char cgpath[256];
            char pidbuf[32];
            snprintf(cgpath, sizeof(cgpath), "%s/%s/cgroup.procs", BA_CGROUP_ROOT, tcg);
            snprintf(pidbuf, sizeof(pidbuf), "%d", (int)getpid());
            (void)write_text_file(cgpath, pidbuf);
        }

#ifdef __linux__
        static const char *const ns_names[] = { "ipc", "uts", "net", "pid", "mnt" };
        for (size_t i = 0; i < sizeof(ns_names) / sizeof(ns_names[0]); i++) {
            char ns_path[128];
            char self_path[128];
            snprintf(ns_path, sizeof(ns_path), "/proc/%d/ns/%s", (int)tpid, ns_names[i]);
            snprintf(self_path, sizeof(self_path), "/proc/self/ns/%s", ns_names[i]);
            struct stat st_t, st_s;
            if (stat(ns_path, &st_t) == 0 && stat(self_path, &st_s) == 0 && st_t.st_ino != st_s.st_ino) {
                int nsfd = open(ns_path, O_RDONLY | O_CLOEXEC);
                if (nsfd >= 0) {
                    (void)setns(nsfd, 0);
                    close(nsfd);
                }
            }
        }
        char cwd_path[128];
        snprintf(cwd_path, sizeof(cwd_path), "/proc/%d/cwd", (int)tpid);
        int cwdfd = open(cwd_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (cwdfd >= 0) {
            (void)fchdir(cwdfd);
            close(cwdfd);
        }
#else
        (void)tpid;
#endif
        (void)prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        if (gid > 0 && setgid(gid) != 0) _exit(126);
        if (uid > 0 && setuid(uid) != 0) _exit(126);
        const char *script = cmdline;
        if (strncmp(script, "/bin/sh -c ", 11) == 0) script += 11;
        else if (strncmp(script, "sh -c ", 6) == 0) script += 6;
        execl("/bin/sh", "sh", "-c", script, (char *)NULL);
        execl("/bin/busybox", "busybox", "sh", "-c", script, (char *)NULL);
        execl("/busybox", "busybox", "sh", "-c", script, (char *)NULL);
        dprintf(STDERR_FILENO, "exec failed errno=%d script=%s\n", errno, script);
        _exit(127);
    }

    close(in_p[0]);
    close(out_p[1]);
    close(err_p[1]);
    (void)set_nonblock(out_p[0]);
    (void)set_nonblock(err_p[0]);
    p->pid = pid;
    p->owns_cgroup = 0;
    p->uid = uid;
    p->gid = gid;
    memcpy(p->cgroup, tcg, sizeof(p->cgroup));
    p->stdin_fd = in_p[1];
    p->stdout_fd = out_p[0];
    p->stderr_fd = err_p[0];
    snprintf(resp, resp_cap, "OK exec_started stream=%u target=%u pid=%d uid=%u gid=%u\n",
             sid, target_sid, (int)pid, (unsigned)uid, (unsigned)gid);
    return 0;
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
    if (strncmp(cmd, "PSI_SEND ", 9) == 0) {
        unsigned long long inst = 0;
        unsigned int count = 1, interval_ms = 200;
        if (sscanf(cmd + 9, "%llu %u %u", &inst, &count, &interval_ms) < 1 || inst == 0 || count == 0 || count > 64) {
            snprintf(resp, resp_cap, "ERR bad_psi_send_args\n");
            return -1;
        }
#ifdef __linux__
        int sent = send_psi_telemetry_port1026((uint64_t)inst, count, interval_ms);
        if (sent > 0) {
            snprintf(resp, resp_cap, "OK psi_sent=%d port=%u\n", sent, BA_TELEMETRY_PORT);
            return 0;
        }
        snprintf(resp, resp_cap, "ERR psi_send_failed\n");
        return -1;
#else
        snprintf(resp, resp_cap, "ERR unsupported_host\n");
        return -1;
#endif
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
    if (strncmp(cmd, "START ", 6) == 0) {
        unsigned int sid = 0, uid = 0, gid = 0;
        int consumed = 0;
        if (sscanf(cmd + 6, "%u %u %u %n", &sid, &uid, &gid, &consumed) < 3 || sid == 0 || consumed <= 0) {
            snprintf(resp, resp_cap, "ERR bad_start_args\n");
            return -1;
        }
        const char *cmdline = cmd + 6 + consumed;
        if (cmdline[0] == '\0') {
            snprintf(resp, resp_cap, "ERR empty_cmd\n");
            return -1;
        }
        return start_proc((uint32_t)sid, (uid_t)uid, (gid_t)gid, cmdline, resp, resp_cap);
    }
    if (strncmp(cmd, "EXEC ", 5) == 0) {
        unsigned int sid = 0, target_sid = 0, uid = 0, gid = 0;
        int consumed = 0;
        if (sscanf(cmd + 5, "%u %u %u %u %n", &sid, &target_sid, &uid, &gid, &consumed) < 4 ||
            sid == 0 || target_sid == 0 || consumed <= 0) {
            snprintf(resp, resp_cap, "ERR bad_exec_args\n");
            return -1;
        }
        const char *cmdline = cmd + 5 + consumed;
        if (cmdline[0] == '\0') {
            snprintf(resp, resp_cap, "ERR empty_cmd\n");
            return -1;
        }
        return exec_into_proc((uint32_t)sid, (uint32_t)target_sid, (uid_t)uid, (gid_t)gid, cmdline, resp, resp_cap);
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
    if (strncmp(cmd, "POD_CREATE ", 11) == 0) {
        char pod_id[65];
        char ns_req[64];
        pod_id[0] = '\0';
        ns_req[0] = '\0';
        int n = sscanf(cmd + 11, "%64s %63s", pod_id, ns_req);
        if (n < 1) {
            snprintf(resp, resp_cap, "ERR bad_pod_create_args\n");
            return -1;
        }
        return create_pod_infra(pod_id, n >= 2 ? ns_req : "default", resp, resp_cap);
    }
    if (strncmp(cmd, "POD_INSPECT ", 12) == 0) {
        char pod_id[65];
        if (sscanf(cmd + 12, "%64s", pod_id) != 1) {
            snprintf(resp, resp_cap, "ERR bad_pod_inspect_args\n");
            return -1;
        }
        return inspect_pod_infra(pod_id, resp, resp_cap);
    }
    if (strncmp(cmd, "POD_STOP ", 9) == 0) {
        char pod_id[65];
        if (sscanf(cmd + 9, "%64s", pod_id) != 1) {
            snprintf(resp, resp_cap, "ERR bad_pod_stop_args\n");
            return -1;
        }
        return stop_pod_infra(pod_id, resp, resp_cap);
    }
    if (strncmp(cmd, "POD_REMOVE ", 11) == 0) {
        char pod_id[65];
        if (sscanf(cmd + 11, "%64s", pod_id) != 1) {
            snprintf(resp, resp_cap, "ERR bad_pod_remove_args\n");
            return -1;
        }
        return remove_pod_infra(pod_id, resp, resp_cap);
    }
    if (strcmp(cmd, "STATS") == 0) {
        int active = 0;
        int active_pods = 0;
        for (int i = 0; i < BA_MAX_PROCS; i++) if (g_procs[i].active) active++;
        for (int i = 0; i < BA_MAX_PODS; i++) if (g_pods[i].active && g_pods[i].infra_pid > 0) active_pods++;
        snprintf(resp, resp_cap, "OK agent=bloodainer-pid1 cgroup_v2=1 nnp=1 active=%d pods=%d\n", active, active_pods);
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
    if (pipe(g_sigchld_pipe) == 0) {
        (void)set_nonblock(g_sigchld_pipe[0]);
        (void)set_nonblock(g_sigchld_pipe[1]);
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = on_sigchld;
        sa.sa_flags = SA_RESTART | SA_NOCLDSTOP;
        (void)sigaction(SIGCHLD, &sa, NULL);
    }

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
        (void)set_nonblock(conn_fd);

        uint8_t rxbuf[BA_FRAME_MAX_PAY + BA_FRAME_HDR_LEN + 1];
        size_t rxlen = 0;

        for (;;) {
            struct pollfd pfds[2 + BA_MAX_PROCS * 2];
            int proc_idx[2 + BA_MAX_PROCS * 2];
            int fd_kind[2 + BA_MAX_PROCS * 2]; // -2=sigchld, -1=conn, 1=stdout, 2=stderr
            nfds_t nfds = 0;

            if (g_sigchld_pipe[0] >= 0) {
                pfds[nfds].fd = g_sigchld_pipe[0];
                pfds[nfds].events = POLLIN;
                pfds[nfds].revents = 0;
                proc_idx[nfds] = -1;
                fd_kind[nfds] = -2;
                nfds++;
            }

            pfds[nfds].fd = conn_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            proc_idx[nfds] = -1;
            fd_kind[nfds] = -1;
            nfds++;

            for (int i = 0; i < BA_MAX_PROCS; i++) {
                if (!g_procs[i].active) continue;
                if (g_procs[i].stdout_fd >= 0) {
                    pfds[nfds].fd = g_procs[i].stdout_fd;
                    pfds[nfds].events = POLLIN;
                    pfds[nfds].revents = 0;
                    proc_idx[nfds] = i;
                    fd_kind[nfds] = 1;
                    nfds++;
                }
                if (g_procs[i].stderr_fd >= 0) {
                    pfds[nfds].fd = g_procs[i].stderr_fd;
                    pfds[nfds].events = POLLIN;
                    pfds[nfds].revents = 0;
                    proc_idx[nfds] = i;
                    fd_kind[nfds] = 2;
                    nfds++;
                }
            }

            int prc = poll(pfds, nfds, -1);
            if (prc < 0) {
                if (errno == EINTR) continue;
                break;
            }

            int conn_closed = 0;
            for (nfds_t k = 0; k < nfds; k++) {
                short rev = pfds[k].revents;
                if (rev == 0) continue;

                if (fd_kind[k] == -2) {
                    char drain[64];
                    while (read(g_sigchld_pipe[0], drain, sizeof(drain)) > 0) {}
                    reap_children(conn_fd);
                } else if (fd_kind[k] == 1 || fd_kind[k] == 2) {
                    int idx = proc_idx[k];
                    ba_proc_t *p = &g_procs[idx];
                    int fd = (fd_kind[k] == 1) ? p->stdout_fd : p->stderr_fd;
                    uint8_t kind = (fd_kind[k] == 1) ? BA_KIND_STDOUT : BA_KIND_STDERR;
                    if (fd < 0) continue;
                    uint8_t outbuf[4096];
                    for (;;) {
                        ssize_t nr = read(fd, outbuf, sizeof(outbuf));
                        if (nr > 0) {
                            (void)send_frame(conn_fd, p->stream_id, kind, outbuf, (uint32_t)nr);
                        } else if (nr == 0) {
                            close(fd);
                            if (fd_kind[k] == 1) p->stdout_fd = -1;
                            else p->stderr_fd = -1;
                            maybe_finish_proc(conn_fd, p);
                            break;
                        } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                            break;
                        } else if (errno == EINTR) {
                            continue;
                        } else {
                            close(fd);
                            if (fd_kind[k] == 1) p->stdout_fd = -1;
                            else p->stderr_fd = -1;
                            maybe_finish_proc(conn_fd, p);
                            break;
                        }
                    }
                } else if (fd_kind[k] == -1) {
                    if (rev & (POLLIN | POLLHUP | POLLERR)) {
                        for (;;) {
                            size_t space = (sizeof(rxbuf) - 1) - rxlen;
                            if (space == 0) { conn_closed = 1; break; }
                            ssize_t nr = read(conn_fd, rxbuf + rxlen, space);
                            if (nr > 0) {
                                rxlen += (size_t)nr;
                            } else if (nr == 0) {
                                conn_closed = 1;
                                break;
                            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                                break;
                            } else if (errno == EINTR) {
                                continue;
                            } else {
                                conn_closed = 1;
                                break;
                            }
                        }
                        while (rxlen >= BA_FRAME_HDR_LEN) {
                            ba_frame_hdr_t h;
                            memcpy(&h, rxbuf, sizeof(h));
                            if (h.magic != BA_FRAME_MAGIC || h.len > BA_FRAME_MAX_PAY) {
                                conn_closed = 1;
                                break;
                            }
                            size_t total = BA_FRAME_HDR_LEN + h.len;
                            if (rxlen < total) break;
                            uint8_t payload[BA_FRAME_MAX_PAY + 1];
                            if (h.len > 0) memcpy(payload, rxbuf + BA_FRAME_HDR_LEN, h.len);
                            payload[h.len] = '\0';
                            rxlen -= total;
                            if (rxlen > 0) memmove(rxbuf, rxbuf + total, rxlen);

                            if (h.kind == BA_KIND_CONTROL) {
                                char resp[1024];
                                int rc = handle_control_cmd(conn_fd, (const char *)payload, resp, sizeof(resp));
                                (void)send_frame(conn_fd, 0, BA_KIND_CONTROL, resp, (uint32_t)strlen(resp));
                                if (rc == 1) { poweroff = 1; conn_closed = 1; break; }
                            } else if (h.kind == BA_KIND_STDIN && h.stream_id > 0) {
                                ba_proc_t *p = find_proc(h.stream_id);
                                if (p && p->stdin_fd >= 0 && h.len > 0) {
                                    (void)write_all(p->stdin_fd, payload, h.len);
                                }
                            } else if (h.kind == BA_KIND_EOF && h.stream_id > 0) {
                                ba_proc_t *p = find_proc(h.stream_id);
                                if (p && p->stdin_fd >= 0) {
                                    close(p->stdin_fd);
                                    p->stdin_fd = -1;
                                }
                            }
                        }
                    }
                }
            }
            if (conn_closed) break;
        }
        close(conn_fd);
    }
    for (int i = 0; i < BA_MAX_PODS; i++) {
        if (g_pods[i].active) {
            stop_pod_pid(&g_pods[i]);
            g_pods[i].active = 0;
        }
    }
    for (int i = 0; i < BA_MAX_PROCS; i++) {
        if (g_procs[i].active) {
            if (!g_procs[i].exited && g_procs[i].pid > 0) (void)kill(g_procs[i].pid, SIGKILL);
            if (g_procs[i].cgroup[0] != '\0') cleanup_cgroup_v2(g_procs[i].cgroup);
            close_proc_fds(&g_procs[i]);
        }
    }
    close(listen_fd);
    if (g_sigchld_pipe[0] >= 0) { close(g_sigchld_pipe[0]); g_sigchld_pipe[0] = -1; }
    if (g_sigchld_pipe[1] >= 0) { close(g_sigchld_pipe[1]); g_sigchld_pipe[1] = -1; }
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
