#include <errno.h>
#include <fcntl.h>
#include <mach-o/dyld.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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

void ba_port_child_ms_sleep(int32_t ms) {
    if (ms <= 0) return;
    struct timespec ts = { .tv_sec = ms / 1000, .tv_nsec = (long)(ms % 1000) * 1000000L };
    nanosleep(&ts, NULL);
}
