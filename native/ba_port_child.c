#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

static int set_nonblock_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -1;
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) < 0) return -1;
    return 0;
}

int32_t ba_port_child_self_exe(uint8_t *out, uint64_t cap) {
    if (!out || cap == 0) return -1;
    char raw[4096];
    uint32_t sz = (uint32_t)sizeof(raw);
    if (_NSGetExecutablePath(raw, &sz) != 0) return -1;
    char resolved[4096];
    if (!realpath(raw, resolved)) return -1;
    size_t len = strlen(resolved);
    if (len >= cap) return -1;
    memcpy(out, resolved, len);
    return (int32_t)len;
}

int32_t ba_port_child_getenv_adapter(uint8_t *out, uint64_t cap) {
    if (!out || cap == 0) return -1;
    const char *val = getenv("BLOODAINER_NET_ADAPTER");
    if (!val || val[0] == '\0') return 0;
    size_t len = strlen(val);
    if (len >= cap) return -1;
    memcpy(out, val, len);
    return (int32_t)len;
}

int32_t ba_port_child_setenv_binds(const char *val) {
    if (!val || val[0] == '\0') {
        unsetenv("BLOODAINER_BINDS");
        return 0;
    }
    return setenv("BLOODAINER_BINDS", val, 1);
}

int32_t ba_port_child_setenv_dns(const char *val) {
    if (!val || val[0] == '\0') {
        unsetenv("BLOODAINER_DNS");
        return 0;
    }
    return setenv("BLOODAINER_DNS", val, 1);
}

int32_t ba_port_child_setenv_net_sock(const char *val) {
    if (!val || val[0] == '\0') {
        unsetenv("BLOODAINER_NET_SOCK");
        return 0;
    }
    return setenv("BLOODAINER_NET_SOCK", val, 1);
}

int32_t ba_port_child_getenv_net_sock(uint8_t *out, uint64_t cap) {
    if (!out || cap == 0) return -1;
    const char *val = getenv("BLOODAINER_NET_SOCK");
    if (!val || val[0] == '\0') return 0;
    size_t len = strlen(val);
    if (len >= cap) return -1;
    memcpy(out, val, len);
    return (int32_t)len;
}

int32_t ba_port_child_setenv_self_ip(const char *val) {
    if (!val || val[0] == '\0') {
        unsetenv("BLOODAINER_SELF_IP");
        return 0;
    }
    return setenv("BLOODAINER_SELF_IP", val, 1);
}

int32_t ba_port_child_spawn_relay(const char *exe, const char *sock_path) {
    if (!exe || !sock_path || sock_path[0] == '\0') return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            if (devnull > 2) close(devnull);
        }
        char *argv[4];
        argv[0] = (char *)exe;
        argv[1] = "net-relay";
        argv[2] = (char *)sock_path;
        argv[3] = NULL;
        execve(exe, argv, environ);
        _exit(127);
    }
    return (int32_t)pid;
}

int32_t ba_port_child_getenv_binds(uint8_t *out, uint64_t cap) {
    if (!out || cap == 0) return -1;
    const char *val = getenv("BLOODAINER_BINDS");
    if (!val || val[0] == '\0') return 0;
    size_t len = strlen(val);
    if (len >= cap) return -1;
    memcpy(out, val, len);
    return (int32_t)len;
}

int32_t ba_port_child_spawn(
    const char *exe,
    const char *image,
    const char *base,
    const char *state_path,
    const char *reference,
    const char *adapter_path,
    uint32_t guest_port,
    uint32_t host_port,
    const uint8_t *args_buf,
    uint64_t args_len,
    uint32_t arg_count,
    int32_t *out_pid,
    int32_t *out_stdout_fd,
    int32_t *out_stderr_fd
) {
    if (!exe || !image || !base || !state_path || !reference || !adapter_path ||
        !out_pid || !out_stdout_fd || !out_stderr_fd) {
        return -1;
    }
    if (arg_count > 64) return -1;

    char gport[16];
    char hport[16];
    snprintf(gport, sizeof(gport), "%u", guest_port);
    snprintf(hport, sizeof(hport), "%u", host_port);

    // Fixed args: exe, "run-stored-net", image, base, state_path, reference, adapter, gport, hport
    const uint32_t fixed = 9;
    char **argv = calloc((size_t)(fixed + arg_count + 1), sizeof(char *));
    if (!argv) return -1;
    argv[0] = (char *)exe;
    argv[1] = "run-stored-net";
    argv[2] = (char *)image;
    argv[3] = (char *)base;
    argv[4] = (char *)state_path;
    argv[5] = (char *)reference;
    argv[6] = (char *)adapter_path;
    argv[7] = gport;
    argv[8] = hport;

    uint64_t off = 0;
    for (uint32_t i = 0; i < arg_count; i++) {
        if (!args_buf || off >= args_len) {
            free(argv);
            return -1;
        }
        const char *s = (const char *)(args_buf + off);
        size_t max_rem = (size_t)(args_len - off);
        size_t slen = strnlen(s, max_rem);
        if (slen == max_rem) {
            fprintf(stderr, "ba_port_child_spawn: arg %u missing NUL (off=%llu len=%llu)\n", i, (unsigned long long)off, (unsigned long long)args_len);
            free(argv);
            return -1;
        }
        argv[fixed + i] = (char *)s;
        off += (uint64_t)slen + 1;
    }
    argv[fixed + arg_count] = NULL;

    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};
    if (pipe(out_pipe) != 0) {
        free(argv);
        return -1;
    }
    if (pipe(err_pipe) != 0) {
        close(out_pipe[0]);
        close(out_pipe[1]);
        free(argv);
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(out_pipe[0]); close(out_pipe[1]);
        close(err_pipe[0]); close(err_pipe[1]);
        free(argv);
        return -1;
    }
    if (pid == 0) {
        // Child: detach stdin to /dev/null, wire stdout/stderr to pipes.
        int devnull = open("/dev/null", O_RDONLY);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (devnull > 2) close(devnull);
        }
        dup2(out_pipe[1], STDOUT_FILENO);
        dup2(err_pipe[1], STDERR_FILENO);
        close(out_pipe[0]); close(out_pipe[1]);
        close(err_pipe[0]); close(err_pipe[1]);
        execve(exe, argv, environ);
        _exit(127);
    }

    // Parent
    close(out_pipe[1]);
    close(err_pipe[1]);
    free(argv);
    if (set_nonblock_cloexec(out_pipe[0]) != 0 || set_nonblock_cloexec(err_pipe[0]) != 0) {
        close(out_pipe[0]);
        close(err_pipe[0]);
        kill(pid, SIGKILL);
        int st = 0;
        (void)waitpid(pid, &st, 0);
        return -1;
    }
    *out_pid = (int32_t)pid;
    *out_stdout_fd = out_pipe[0];
    *out_stderr_fd = err_pipe[0];
    return 0;
}

// Returns >0 bytes read, 0 if EAGAIN, -1 on EOF, -2 on error.
int32_t ba_port_child_read(int32_t fd, uint8_t *out, uint64_t cap) {
    if (fd < 0 || !out || cap == 0) return -2;
    ssize_t n = read(fd, out, (size_t)cap);
    if (n > 0) return (int32_t)n;
    if (n == 0) return -1;
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return 0;
    return -2;
}

// Returns 1 if exited, 0 if still running, -1 on error.
int32_t ba_port_child_wait_nb(int32_t pid, int32_t *out_status) {
    if (pid <= 0 || !out_status) return -1;
    int st = 0;
    pid_t r = waitpid((pid_t)pid, &st, WNOHANG);
    if (r == 0) return 0;
    if (r < 0) return -1;
    if (WIFEXITED(st)) *out_status = WEXITSTATUS(st);
    else if (WIFSIGNALED(st)) *out_status = 128 + WTERMSIG(st);
    else *out_status = 125;
    return 1;
}

int32_t ba_port_child_kill(int32_t pid, int32_t sig) {
    if (pid <= 0) return -1;
    return kill((pid_t)pid, sig) == 0 ? 0 : -1;
}

// Wait up to timeout_ms for pid to exit; escalate to SIGKILL if needed.
int32_t ba_port_child_wait_timeout(int32_t pid, int32_t timeout_ms, int32_t *out_status) {
    if (pid <= 0 || !out_status) return -1;
    int waited = 0;
    while (waited < timeout_ms) {
        int32_t r = ba_port_child_wait_nb(pid, out_status);
        if (r != 0) return r;
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 10 * 1000 * 1000 };
        nanosleep(&ts, NULL);
        waited += 10;
    }
    (void)kill((pid_t)pid, SIGKILL);
    int st = 0;
    pid_t r = waitpid((pid_t)pid, &st, 0);
    if (r < 0) return -1;
    if (WIFEXITED(st)) *out_status = WEXITSTATUS(st);
    else if (WIFSIGNALED(st)) *out_status = 128 + WTERMSIG(st);
    else *out_status = 125;
    return 1;
}

// Returns bitmask: bit 0 = listen_fd readable, bit 1 = child fd readable/hup.
int32_t ba_port_child_poll_accept(int32_t listen_fd, int32_t timeout_ms) {
    struct pollfd pfd = { .fd = listen_fd, .events = POLLIN };
    int r = poll(&pfd, 1, timeout_ms);
    if (r > 0 && (pfd.revents & POLLIN)) return 1;
    return 0;
}

int32_t ba_port_child_setenv_vsock_uds(const char *val) {
    if (!val || val[0] == '\0') {
        unsetenv("BA_VSOCK_UDS_PATH");
        unsetenv("BA_VSOCK_GUEST_PORT");
        return 0;
    }
    (void)setenv("BA_VSOCK_GUEST_PORT", "1024", 1);
    return setenv("BA_VSOCK_UDS_PATH", val, 1);
}

int32_t ba_port_child_getenv_pod_vsock_uds(uint8_t *out, uint64_t cap) {
    if (!out || cap == 0) return -1;
    const char *v = getenv("BA_POD_VSOCK_UDS");
    if (!v || v[0] == '\0') return 0;
    size_t n = strlen(v);
    if (n >= cap) return -1;
    if (strstr(v, "..") != NULL) return -1;
    memcpy(out, v, n);
    out[n] = '\0';
    return (int32_t)n;
}

int32_t ba_port_child_exec_bav1(
    const char *uds_path,
    uint32_t stream_id,
    uint32_t target_sid,
    uint32_t uid,
    uint32_t gid,
    const char *cmdline,
    uint8_t *stdout_buf,
    uint64_t stdout_cap,
    uint64_t *out_stdout_len,
    uint8_t *stderr_buf,
    uint64_t stderr_cap,
    uint64_t *out_stderr_len,
    int32_t *out_exit_code
) {
    if (!uds_path || uds_path[0] == '\0' || !cmdline || !out_stdout_len || !out_stderr_len || !out_exit_code) {
        return -1;
    }
    *out_stdout_len = 0;
    *out_stderr_len = 0;
    *out_exit_code = -1;

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -2;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(uds_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -3;
    }
    memcpy(addr.sun_path, uds_path, strlen(uds_path) + 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        fprintf(stderr, "ba_port_child_exec_bav1: connect(%s) failed errno=%d (%s)\n", uds_path, errno, strerror(errno));
        close(fd);
        return -4;
    }

    char cmd[4096];
    int clen = snprintf(cmd, sizeof(cmd), "EXEC %u %u %u %u %s", stream_id, target_sid, uid, gid, cmdline);
    if (clen <= 0 || (size_t)clen >= sizeof(cmd)) {
        close(fd);
        return -5;
    }

    struct __attribute__((packed)) {
        uint32_t magic;
        uint32_t stream_id;
        uint8_t  kind;
        uint8_t  flags;
        uint16_t reserved;
        uint32_t len;
    } hdr;
    hdr.magic = 0x42415631u;
    hdr.stream_id = 0;
    hdr.kind = 1u; // CONTROL
    hdr.flags = 0;
    hdr.reserved = 0;
    hdr.len = (uint32_t)clen;

    if (write(fd, &hdr, sizeof(hdr)) != (ssize_t)sizeof(hdr) ||
        write(fd, cmd, (size_t)clen) != (ssize_t)clen) {
        close(fd);
        return -6;
    }

    uint64_t out_len = 0, err_len = 0;
    int got_exit = 0, got_eof = 0;
    int32_t exit_code = 0;
    uint8_t payload[65536];

    while (!(got_exit && got_eof)) {
        ssize_t r = recv(fd, &hdr, sizeof(hdr), MSG_WAITALL);
        if (r != (ssize_t)sizeof(hdr) || hdr.magic != 0x42415631u || hdr.len > sizeof(payload)) {
            break;
        }
        if (hdr.len > 0) {
            r = recv(fd, payload, hdr.len, MSG_WAITALL);
            if (r != (ssize_t)hdr.len) break;
        }
        if (hdr.kind == 1u) { // CONTROL
            payload[hdr.len < sizeof(payload) - 1 ? hdr.len : sizeof(payload) - 1] = '\0';
            if (strncmp((const char *)payload, "ERR ", 4) == 0) {
                fprintf(stderr, "ba_port_child_exec_bav1: guest error: %s", (const char *)payload);
                close(fd);
                return -7;
            }
            unsigned int es = 0;
            int ec = 0;
            if (sscanf((const char *)payload, "EVENT EXIT stream=%u code=%d", &es, &ec) == 2 && es == stream_id) {
                exit_code = ec;
                got_exit = 1;
            }
        } else if (hdr.kind == 3u && hdr.stream_id == stream_id && stdout_buf) { // STDOUT
            uint64_t copy = hdr.len;
            if (out_len + copy > stdout_cap) copy = stdout_cap - out_len;
            if (copy > 0) {
                memcpy(stdout_buf + out_len, payload, (size_t)copy);
                out_len += copy;
            }
        } else if (hdr.kind == 4u && hdr.stream_id == stream_id && stderr_buf) { // STDERR
            uint64_t copy = hdr.len;
            if (err_len + copy > stderr_cap) copy = stderr_cap - err_len;
            if (copy > 0) {
                memcpy(stderr_buf + err_len, payload, (size_t)copy);
                err_len += copy;
            }
        } else if (hdr.kind == 5u && hdr.stream_id == stream_id) { // EOF
            got_eof = 1;
        }
    }

    close(fd);
    *out_stdout_len = out_len;
    *out_stderr_len = err_len;
    *out_exit_code = exit_code;
    if (!got_exit) {
        fprintf(stderr, "ba_port_child_exec_bav1: stream ended without EVENT EXIT (got_eof=%d out=%llu err=%llu)\n",
                got_eof, (unsigned long long)out_len, (unsigned long long)err_len);
    }
    return got_exit ? 0 : -8;
}

int32_t ba_port_child_control_bav1(
    const char *uds_path,
    const char *cmd,
    uint8_t *resp_buf,
    uint64_t resp_cap,
    uint64_t *out_resp_len
) {
    if (!uds_path || uds_path[0] == '\0' || !cmd || cmd[0] == '\0' ||
        !resp_buf || resp_cap < 2 || !out_resp_len) {
        return -1;
    }
    *out_resp_len = 0;
    size_t clen = strlen(cmd);
    if (clen > 4096) return -1;

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -2;

    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(uds_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return -3;
    }
    memcpy(addr.sun_path, uds_path, strlen(uds_path) + 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -4;
    }

    struct __attribute__((packed)) {
        uint32_t magic;
        uint32_t stream_id;
        uint8_t  kind;
        uint8_t  flags;
        uint16_t reserved;
        uint32_t len;
    } hdr;
    hdr.magic = 0x42415631u;
    hdr.stream_id = 0;
    hdr.kind = 1u; // CONTROL
    hdr.flags = 0;
    hdr.reserved = 0;
    hdr.len = (uint32_t)clen;

    if (write(fd, &hdr, sizeof(hdr)) != (ssize_t)sizeof(hdr) ||
        write(fd, cmd, clen) != (ssize_t)clen) {
        close(fd);
        return -5;
    }

    ssize_t r = recv(fd, &hdr, sizeof(hdr), MSG_WAITALL);
    if (r != (ssize_t)sizeof(hdr) || hdr.magic != 0x42415631u || hdr.kind != 1u || hdr.len >= resp_cap) {
        close(fd);
        return -6;
    }
    if (hdr.len > 0) {
        r = recv(fd, resp_buf, hdr.len, MSG_WAITALL);
        if (r != (ssize_t)hdr.len) {
            close(fd);
            return -7;
        }
    }
    resp_buf[hdr.len] = '\0';
    *out_resp_len = hdr.len;
    close(fd);
    return 0;
}

void ba_port_child_ms_sleep(int32_t ms) {
    if (ms <= 0) return;
    struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}
