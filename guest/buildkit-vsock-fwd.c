#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/vm_sockets.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* Dedicated AF_VSOCK port for BuildKit gRPC/h2c forwarding.
 * Supervisor control remains on port 1024. */
enum {
    BK_VSOCK_PORT = 1025,
    BK_HOST_CID = 2,
    BK_BUF_SIZE = 65536,
    BK_MAX_CONNS = 16,
    BK_POLL_TIMEOUT_MS = 30000
};

typedef struct {
    uint8_t buf[BK_BUF_SIZE];
    size_t head;
    size_t tail;
    size_t used;
} ring_t;

typedef struct {
    int vsock_fd;
    int unix_fd;
    ring_t v2u;
    ring_t u2v;
} conn_t;

static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_active = 0;

static int set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static size_t ring_free(const ring_t *r) { return BK_BUF_SIZE - r->used; }
static size_t ring_used(const ring_t *r) { return r->used; }

static ssize_t ring_recv(ring_t *r, int fd) {
    size_t cap = ring_free(r);
    if (cap == 0) return 0;
    size_t chunk = BK_BUF_SIZE - r->tail;
    if (chunk > cap) chunk = cap;
    ssize_t n;
    do { n = recv(fd, r->buf + r->tail, chunk, 0); } while (n < 0 && errno == EINTR);
    if (n > 0) {
        r->tail = (r->tail + (size_t)n) % BK_BUF_SIZE;
        r->used += (size_t)n;
    }
    return n;
}

static ssize_t ring_send(ring_t *r, int fd) {
    if (r->used == 0) return 0;
    size_t chunk = BK_BUF_SIZE - r->head;
    if (chunk > r->used) chunk = r->used;
    ssize_t n;
    do { n = send(fd, r->buf + r->head, chunk, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
    if (n > 0) {
        r->head = (r->head + (size_t)n) % BK_BUF_SIZE;
        r->used -= (size_t)n;
    }
    return n;
}

static int connect_unix(const char *path) {
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(addr.sun_path)) return -1;
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, len + 1);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void *forward_thread(void *arg) {
    conn_t *c = (conn_t *)arg;
    int v_eof = 0, u_eof = 0;
    int v_shut = 0, u_shut = 0;

    if (set_nonblock(c->vsock_fd) != 0 || set_nonblock(c->unix_fd) != 0) {
        goto done;
    }

    for (;;) {
        struct pollfd pfds[2];
        pfds[0].fd = c->vsock_fd;
        pfds[0].events = 0;
        pfds[0].revents = 0;
        pfds[1].fd = c->unix_fd;
        pfds[1].events = 0;
        pfds[1].revents = 0;

        if (!v_eof && ring_free(&c->v2u) > 0) pfds[0].events |= POLLIN;
        if (ring_used(&c->u2v) > 0) pfds[0].events |= POLLOUT;
        if (!u_eof && ring_free(&c->u2v) > 0) pfds[1].events |= POLLIN;
        if (ring_used(&c->v2u) > 0) pfds[1].events |= POLLOUT;

        if (v_eof && u_eof && ring_used(&c->v2u) == 0 && ring_used(&c->u2v) == 0) break;
        if (pfds[0].events == 0 && pfds[1].events == 0) break;

        int rc = poll(pfds, 2, BK_POLL_TIMEOUT_MS);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) break;

        if (pfds[0].revents & (POLLIN | POLLHUP)) {
            if (!v_eof && ring_free(&c->v2u) > 0) {
                ssize_t n = ring_recv(&c->v2u, c->vsock_fd);
                if (n == 0) v_eof = 1;
                else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) break;
            } else if (pfds[0].revents & POLLHUP) {
                v_eof = 1;
            }
        }
        if (pfds[0].revents & POLLERR) break;

        if (pfds[1].revents & (POLLIN | POLLHUP)) {
            if (!u_eof && ring_free(&c->u2v) > 0) {
                ssize_t n = ring_recv(&c->u2v, c->unix_fd);
                if (n == 0) u_eof = 1;
                else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) break;
            } else if (pfds[1].revents & POLLHUP) {
                u_eof = 1;
            }
        }
        if (pfds[1].revents & POLLERR) break;

        if (pfds[1].revents & POLLOUT) {
            ssize_t n = ring_send(&c->v2u, c->unix_fd);
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) break;
        }
        if (pfds[0].revents & POLLOUT) {
            ssize_t n = ring_send(&c->u2v, c->vsock_fd);
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) break;
        }

        if (v_eof && ring_used(&c->v2u) == 0 && !u_shut) {
            (void)shutdown(c->unix_fd, SHUT_WR);
            u_shut = 1;
        }
        if (u_eof && ring_used(&c->u2v) == 0 && !v_shut) {
            (void)shutdown(c->vsock_fd, SHUT_WR);
            v_shut = 1;
        }
    }

done:
    close(c->vsock_fd);
    close(c->unix_fd);
    free(c);
    pthread_mutex_lock(&g_mu);
    if (g_active > 0) g_active--;
    pthread_mutex_unlock(&g_mu);
    return NULL;
}

int main(int argc, char **argv) {
    const char *unix_path = (argc > 1 && argv[1][0]) ? argv[1] : "/run/buildkit/buildkitd.sock";
    unsigned int port = (argc > 2) ? (unsigned int)strtoul(argv[2], NULL, 10) : BK_VSOCK_PORT;
    if (port == 0 || port == 1024) {
        fprintf(stderr, "buildkit-vsock-fwd: refusing invalid or supervisor port %u\n", port);
        return 2;
    }

    signal(SIGPIPE, SIG_IGN);

    int srv = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (srv < 0) {
        perror("buildkit-vsock-fwd: socket(AF_VSOCK)");
        return 1;
    }
    struct sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_ANY;
    addr.svm_port = port;
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("buildkit-vsock-fwd: bind");
        close(srv);
        return 1;
    }
    if (listen(srv, BK_MAX_CONNS) != 0) {
        perror("buildkit-vsock-fwd: listen");
        close(srv);
        return 1;
    }

    fprintf(stderr, "buildkit-vsock-fwd: listening AF_VSOCK port %u -> %s (host CID %u only)\n",
            port, unix_path, BK_HOST_CID);
    for (;;) {
        struct sockaddr_vm peer;
        socklen_t plen = sizeof(peer);
        int cli = accept(srv, (struct sockaddr *)&peer, &plen);
        if (cli < 0) {
            if (errno == EINTR) continue;
            perror("buildkit-vsock-fwd: accept");
            break;
        }
        if (peer.svm_cid != BK_HOST_CID) {
            close(cli);
            continue;
        }
        pthread_mutex_lock(&g_mu);
        if (g_active >= BK_MAX_CONNS) {
            pthread_mutex_unlock(&g_mu);
            close(cli);
            continue;
        }
        g_active++;
        pthread_mutex_unlock(&g_mu);

        int ufd = connect_unix(unix_path);
        if (ufd < 0) {
            close(cli);
            pthread_mutex_lock(&g_mu);
            if (g_active > 0) g_active--;
            pthread_mutex_unlock(&g_mu);
            continue;
        }
        conn_t *c = (conn_t *)calloc(1, sizeof(*c));
        if (!c) {
            close(cli);
            close(ufd);
            pthread_mutex_lock(&g_mu);
            if (g_active > 0) g_active--;
            pthread_mutex_unlock(&g_mu);
            continue;
        }
        c->vsock_fd = cli;
        c->unix_fd = ufd;

        pthread_attr_t attr;
        pthread_t tid;
        pthread_attr_init(&attr);
        pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
        if (pthread_create(&tid, &attr, forward_thread, c) != 0) {
            close(cli);
            close(ufd);
            free(c);
            pthread_mutex_lock(&g_mu);
            if (g_active > 0) g_active--;
            pthread_mutex_unlock(&g_mu);
        }
        pthread_attr_destroy(&attr);
    }

    close(srv);
    return 0;
}
