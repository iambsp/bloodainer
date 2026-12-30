#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <libslirp.h>
#include "ba_net_backend.h"
#include "ba_slirp_dns.h"

#define BA_SLIRP_SOCKETS 32
#define BA_FRAME_MAX 1514

typedef struct {
    Slirp *slirp;
    int fd, listener;
    struct pollfd pollfds[BA_SLIRP_SOCKETS + 4];
    unsigned nfds, sockets;
    unsigned sent, received, dropped, queries, answers, fixture_drops;
    atomic_bool stop;
    pthread_t thread;
    ba_slirp_dns dns;
} ba_slirp_backend;

static int64_t backend_clock(void *opaque) {
    (void)opaque;
    return (int64_t)clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

static void backend_register(int fd, void *opaque) {
    ba_slirp_backend *b = opaque;
    int yes = 1;
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));
    if (!b->sockets) b->listener = fd;
    b->sockets++;
}

static void backend_unregister(int fd, void *opaque) {
    ba_slirp_backend *b = opaque;
    if (b->listener == fd) b->listener = -1;
    if (b->sockets) b->sockets--;
}

static void backend_notify(void *opaque) { (void)opaque; }

static ssize_t backend_send(const void *frame, size_t length, void *opaque) {
    ba_slirp_backend *b = opaque;
#ifdef BA_NET_TEST_DROP_SYN_ACK
    const uint8_t *bytes = frame;
    if (!b->fixture_drops && length >= 54 && bytes[12] == 8 && bytes[13] == 0 &&
        bytes[23] == 6 && (bytes[47] & 0x12) == 0x12) {
        b->fixture_drops++;
        return (ssize_t)length;
    }
#endif
    if (length > BA_FRAME_MAX || send(b->fd, frame, length, 0) != (ssize_t)length) {
        b->dropped++;
        return 0;
    }
    b->sent++;
    return (ssize_t)length;
}

static int backend_add_poll(int fd, int events, void *opaque) {
    ba_slirp_backend *b = opaque;
    if (b->nfds >= sizeof(b->pollfds) / sizeof(b->pollfds[0])) return -1;
    short flags = 0;
    if (events & SLIRP_POLL_IN) flags |= POLLIN;
    if (events & SLIRP_POLL_OUT) flags |= POLLOUT;
    if (events & SLIRP_POLL_PRI) flags |= POLLPRI;
    if (fd == b->listener && b->sockets >= BA_SLIRP_SOCKETS) flags &= ~POLLIN;
    unsigned pos = b->nfds++;
    b->pollfds[pos] = (struct pollfd){.fd = fd, .events = flags};
    return (int)pos;
}

static int backend_events(int pos, void *opaque) {
    ba_slirp_backend *b = opaque;
    if (pos < 0 || (unsigned)pos >= b->nfds) return 0;
    short ready = b->pollfds[pos].revents;
    return ((ready & POLLIN) ? SLIRP_POLL_IN : 0) |
           ((ready & POLLOUT) ? SLIRP_POLL_OUT : 0) |
           ((ready & POLLPRI) ? SLIRP_POLL_PRI : 0) |
           ((ready & (POLLERR | POLLNVAL)) ? SLIRP_POLL_ERR : 0) |
           ((ready & POLLHUP) ? SLIRP_POLL_HUP : 0);
}

static void backend_input(ba_slirp_backend *b) {
    for (unsigned i = 0; i < 16 && !atomic_load(&b->stop); ++i) {
        uint8_t frame[BA_FRAME_MAX + 1];
        ssize_t size = recv(b->fd, frame, sizeof(frame), 0);
        if (size <= 0) return;
        if (size > BA_FRAME_MAX) { b->dropped++; continue; }
        b->received++;
        if (size >= 42 && frame[23] == 17 && dns_word(frame + 36) == 53) {
            size_t ip_end = 14u + dns_word(frame + 16);
            if (ip_end <= (size_t)size && dns_start(&b->dns, frame, ip_end, backend_clock(NULL)))
                b->queries++;
            else b->dropped++;
            continue;
        }
        if (b->sockets >= BA_SLIRP_SOCKETS && size >= 54 &&
            frame[23] == 6 && (frame[47] & 0x12) == 2) {
            b->dropped++;
            continue;
        }
        slirp_input(b->slirp, frame, (int)size);
    }
}

static void *backend_run(void *opaque) {
    ba_slirp_backend *b = opaque;
    while (!atomic_load(&b->stop)) {
        b->nfds = 2;
        b->pollfds[0] = (struct pollfd){.fd = b->fd, .events = POLLIN};
        int dns_fd = b->dns.ref ? DNSServiceRefSockFD(b->dns.ref) : -1;
        b->pollfds[1] = (struct pollfd){.fd = dns_fd, .events = POLLIN};
        uint32_t timeout = b->dns.ref ? 100 : 1000;
        slirp_pollfds_fill_socket(b->slirp, &timeout, backend_add_poll, b);
        int result = poll(b->pollfds, b->nfds, (int)timeout);
        if (atomic_load(&b->stop)) break;
        if (result < 0 && errno == EINTR) continue;
        if (result < 0 || (b->pollfds[0].revents & (POLLERR | POLLHUP | POLLNVAL))) break;
        slirp_pollfds_poll(b->slirp, 0, backend_events, b);
        if (b->dns.ref) {
            bool failed = backend_clock(NULL) >= b->dns.deadline ||
                          (b->pollfds[1].revents & (POLLERR | POLLHUP | POLLNVAL));
            if (!failed && (b->pollfds[1].revents & POLLIN))
                failed = DNSServiceProcessResult(b->dns.ref) != kDNSServiceErr_NoError;
            if (failed || b->dns.done) {
                if (b->dns.answers) b->answers++;
                size_t size = dns_finish(&b->dns, failed);
                backend_send(b->dns.reply, size, b);
            }
        }
        if (b->pollfds[0].revents & POLLIN) backend_input(b);
    }
    if (b->dns.ref) DNSServiceRefDeallocate(b->dns.ref);
    slirp_cleanup(b->slirp);
    return NULL;
}

void *ba_slirp_open_v1(uint16_t guest_port, uint16_t *host_port, int *fd) {
    static const SlirpCb callbacks = {
        .send_packet = backend_send, .clock_get_ns = backend_clock,
        .register_poll_socket = backend_register, .unregister_poll_socket = backend_unregister,
        .notify = backend_notify,
    };
    SlirpConfig config = {
        .version = 6, .in_enabled = true, .disable_dns = true, .disable_dhcp = true,
        .vnetwork.s_addr = htonl(0x0a000200), .vnetmask.s_addr = htonl(0xffffff00),
        .vhost.s_addr = htonl(0x0a000202), .vdhcp_start.s_addr = htonl(0x0a00020f),
    };
    ba_slirp_backend *b = calloc(1, sizeof(*b));
    if (!b) return NULL;
    b->listener = -1;
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) < 0) { free(b); return NULL; }
    b->fd = pair[1];
    for (unsigned i = 0; i < 2; i++) {
        if (fcntl(pair[i], F_SETFL, O_NONBLOCK) < 0 ||
            fcntl(pair[i], F_SETFD, FD_CLOEXEC) < 0) goto fail;
    }
    b->slirp = slirp_new(&config, &callbacks, b);
    if (!b->slirp) goto fail;
    struct in_addr host = {.s_addr = htonl(INADDR_LOOPBACK)};
    if (slirp_add_hostfwd(b->slirp, 0, host, *host_port, config.vdhcp_start, guest_port) < 0) {
        fprintf(stderr, "loopback TCP bind failed: %s\n", strerror(errno));
        goto fail;
    }
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);
    if (b->listener < 0 || getsockname(b->listener, (struct sockaddr *)&addr, &len) < 0 ||
        addr.sin_family != AF_INET || addr.sin_addr.s_addr != host.s_addr) goto fail;
    *host_port = ntohs(addr.sin_port);
    if (pthread_create(&b->thread, NULL, backend_run, b) != 0) goto fail;
    *fd = pair[0];
    return b;
fail:
    if (b->slirp) slirp_cleanup(b->slirp);
    close(pair[0]);
    close(pair[1]);
    free(b);
    return NULL;
}

void ba_slirp_close_v1(void *opaque) {
    ba_slirp_backend *b = opaque;
    atomic_store(&b->stop, true);
    pthread_join(b->thread, NULL);
    close(b->fd);
    fprintf(stderr, "GUEST_NET_BACKEND in=%u out=%u drops=%u dns_queries=%u dns_answers=%u fixture_drops=%u\n",
            b->received, b->sent, b->dropped, b->queries, b->answers, b->fixture_drops);
    free(b);
}
