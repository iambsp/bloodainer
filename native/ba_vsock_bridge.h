#ifndef BA_VSOCK_BRIDGE_H
#define BA_VSOCK_BRIDGE_H

// Reusable private same-user Unix domain socket <-> guest AF_VSOCK stream bridge.
// Interface contract for callers (e.g. buildkit-relay):
//   - Set BA_VSOCK_UDS_PATH=/path/to/private.sock (created 0600, verified via getpeereid == geteuid()).
//   - Set BA_VSOCK_GUEST_PORT=<port> (optional, default 1025; distinct from BAV1 supervisor port 1024).
//   - Each UDS connection maps 1:1 to a virtio-vsock stream:
//     (host_cid=2, host_port=40001+slot) -> (guest_cid=3, guest_port).
//   - Supports up to BA_VSOCK_MAX_CONNS (8) concurrent raw binary streams with credit backpressure,
//     half-close (OP_SHUTDOWN), reset (OP_RST), slot reuse, and teardown cleanup.
//   - Blocks in poll(..., -1) with zero periodic wakeups when idle.

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define BA_VSOCK_MAX_CONNS          8
#define BA_VSOCK_BASE_HPORT         40001u
#define BA_VSOCK_DEFAULT_GPORT      1025u
#define BA_VSOCK_CHUNK_SIZE         2048u
#define BA_VSOCK_G2H_CAP            65536u

#define BA_VSOCK_SHUT_RCV           1u
#define BA_VSOCK_SHUT_SEND          2u

typedef struct {
    bool     active;
    bool     connect_sent;
    bool     connected;
    bool     host_eof;
    bool     guest_eof;
    bool     rd_ready;
    int      uds_fd;
    uint32_t host_port;
    uint32_t guest_port;
    uint32_t tx_cnt;
    uint32_t peer_buf_alloc;
    uint32_t peer_fwd_cnt;
    uint32_t host_fwd_cnt;
    uint32_t last_credit_fwd_cnt;
    uint32_t g2h_head;
    uint32_t g2h_len;
    uint8_t  g2h_buf[BA_VSOCK_G2H_CAP];
} ba_vsock_conn_t;

typedef struct {
    int             listen_fd;
    int             wake_pipe[2];
    char            uds_path[256];
    uint32_t        guest_port;
    uint32_t        next_host_port;
    bool            enabled;
    atomic_bool     stop;
    atomic_bool     event_pending;
    pthread_mutex_t mu;
    ba_vsock_conn_t conns[BA_VSOCK_MAX_CONNS];
    uint64_t        accepts;
    uint32_t        next_hport;
    uint64_t        peer_rejects;
    uint64_t        bytes_h2g;
    uint64_t        bytes_g2h;
    uint64_t        resets;
} ba_vsock_bridge_t;

static inline uint32_t ba_vsock_parse_guest_port(const char *env_val) {
    if (!env_val || env_val[0] == '\0') return BA_VSOCK_DEFAULT_GPORT;
    char *end = NULL;
    unsigned long v = strtoul(env_val, &end, 10);
    if (end == env_val || *end != '\0' || v == 0 || v > 65535ul) {
        return BA_VSOCK_DEFAULT_GPORT;
    }
    return (uint32_t)v;
}

static inline int ba_vsock_bridge_open(ba_vsock_bridge_t *b, const char *uds_path, uint32_t guest_port) {
    memset(b, 0, sizeof(*b));
    b->listen_fd = -1;
    b->wake_pipe[0] = -1;
    b->wake_pipe[1] = -1;
    b->guest_port = guest_port ? guest_port : BA_VSOCK_DEFAULT_GPORT;
    for (int i = 0; i < BA_VSOCK_MAX_CONNS; i++) b->conns[i].uds_fd = -1;
    pthread_mutex_init(&b->mu, NULL);

    if (!uds_path || uds_path[0] == '\0') return 0;
    size_t plen = strlen(uds_path);
    if (plen >= sizeof(b->uds_path) || plen >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        fprintf(stderr, "VSOCK_BRIDGE path_too_long\n");
        return -1;
    }
    if (pipe(b->wake_pipe) != 0) return -1;
    (void)fcntl(b->wake_pipe[0], F_SETFL, O_NONBLOCK);
    (void)fcntl(b->wake_pipe[1], F_SETFL, O_NONBLOCK);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    (void)fcntl(fd, F_SETFL, O_NONBLOCK);

    struct stat st;
    if (lstat(uds_path, &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            close(fd);
            return -1;
        }
        (void)unlink(uds_path);
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, uds_path, plen + 1);

    mode_t old_umask = umask(0077);
    int brc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    umask(old_umask);
    if (brc != 0 || chmod(uds_path, 0600) != 0 || listen(fd, BA_VSOCK_MAX_CONNS) != 0) {
        close(fd);
        return -1;
    }

    b->listen_fd = fd;
    memcpy(b->uds_path, uds_path, plen + 1);
    b->enabled = true;
    if (getenv("BA_VSOCK_DEBUG")) {
        fprintf(stderr, "VSOCK_BRIDGE listening path=%s mode=0600 guest_port=%u max_conns=%d\n",
                b->uds_path, b->guest_port, BA_VSOCK_MAX_CONNS);
    }
    return 0;
}

static inline void ba_vsock_bridge_wake(ba_vsock_bridge_t *b) {
    if (b->wake_pipe[1] >= 0) {
        char c = 1;
        (void)write(b->wake_pipe[1], &c, 1);
    }
}

static inline void ba_vsock_bridge_close(ba_vsock_bridge_t *b) {
    atomic_store(&b->stop, true);
    ba_vsock_bridge_wake(b);
    pthread_mutex_lock(&b->mu);
    for (int i = 0; i < BA_VSOCK_MAX_CONNS; i++) {
        if (b->conns[i].uds_fd >= 0) {
            close(b->conns[i].uds_fd);
            b->conns[i].uds_fd = -1;
        }
        b->conns[i].active = false;
    }
    pthread_mutex_unlock(&b->mu);
    if (b->listen_fd >= 0) {
        close(b->listen_fd);
        b->listen_fd = -1;
    }
    if (b->uds_path[0] != '\0') {
        (void)unlink(b->uds_path);
        b->uds_path[0] = '\0';
    }
    if (b->wake_pipe[0] >= 0) { close(b->wake_pipe[0]); b->wake_pipe[0] = -1; }
    if (b->wake_pipe[1] >= 0) { close(b->wake_pipe[1]); b->wake_pipe[1] = -1; }
    b->enabled = false;
    pthread_mutex_destroy(&b->mu);
}

static inline int ba_vsock_bridge_accept(ba_vsock_bridge_t *b) {
    if (!b->enabled || b->listen_fd < 0) return -1;
    int cfd = accept(b->listen_fd, NULL, NULL);
    if (cfd < 0) return -1;

    uid_t euid = (uid_t)-1;
    gid_t egid = (gid_t)-1;
    if (getpeereid(cfd, &euid, &egid) != 0 || euid != geteuid()) {
        b->peer_rejects++;
        close(cfd);
        return -1;
    }
    (void)fcntl(cfd, F_SETFL, O_NONBLOCK);
#ifdef SO_NOSIGPIPE
    {
        int one = 1;
        (void)setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
    }
#endif

    pthread_mutex_lock(&b->mu);
    int slot = -1;
    for (int i = 0; i < BA_VSOCK_MAX_CONNS; i++) {
        if (!b->conns[i].active) {
            slot = i;
            memset(&b->conns[i], 0, sizeof(b->conns[i]));
            b->conns[i].active = true;
            b->conns[i].uds_fd = cfd;
            b->conns[i].host_port = BA_VSOCK_BASE_HPORT + (b->next_host_port++ & 0xFFFFu);
            b->conns[i].guest_port = b->guest_port;
            b->conns[i].peer_buf_alloc = 65536u;
            b->accepts++;
            break;
        }
    }
    pthread_mutex_unlock(&b->mu);
    if (slot < 0) {
        close(cfd);
        return -1;
    }
    return slot;
}

static inline ba_vsock_conn_t *ba_vsock_bridge_find(ba_vsock_bridge_t *b, uint32_t host_port, uint32_t guest_port) {
    for (int i = 0; i < BA_VSOCK_MAX_CONNS; i++) {
        if (b->conns[i].active &&
            b->conns[i].host_port == host_port &&
            b->conns[i].guest_port == guest_port) {
            return &b->conns[i];
        }
    }
    return NULL;
}

static inline void ba_vsock_bridge_reset_slot(ba_vsock_bridge_t *b, int slot) {
    if (slot < 0 || slot >= BA_VSOCK_MAX_CONNS) return;
    if (b->conns[slot].uds_fd >= 0) {
        close(b->conns[slot].uds_fd);
        b->conns[slot].uds_fd = -1;
    }
    b->conns[slot].active = false;
    b->conns[slot].connected = false;
    b->conns[slot].connect_sent = false;
    b->conns[slot].g2h_head = 0;
    b->conns[slot].g2h_len = 0;
    b->resets++;
}

static inline void ba_vsock_bridge_dump_stats(const ba_vsock_bridge_t *b) {
    if (!getenv("BA_VSOCK_DEBUG")) return;
    fprintf(stderr, "VSOCK_BRIDGE_STATS accepts=%llu peer_rejects=%llu bytes_h2g=%llu bytes_g2h=%llu resets=%llu guest_port=%u\n",
            (unsigned long long)b->accepts,
            (unsigned long long)b->peer_rejects,
            (unsigned long long)b->bytes_h2g,
            (unsigned long long)b->bytes_g2h,
            (unsigned long long)b->resets,
            b->guest_port);
}

#endif
