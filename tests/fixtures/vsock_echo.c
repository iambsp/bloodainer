#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef AF_VSOCK
#define AF_VSOCK 40
#endif

#ifndef VMADDR_CID_ANY
#define VMADDR_CID_ANY 0xFFFFFFFFu
#endif

struct ba_sockaddr_vm {
    unsigned short svm_family;
    unsigned short svm_reserved1;
    unsigned int   svm_port;
    unsigned int   svm_cid;
    unsigned char  svm_zero[4];
};

#define MAX_CONNS 8
#define BUF_CAP   32768

struct conn {
    int fd;
    int read_eof;
    int write_shut;
    size_t head;
    size_t len;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    uint8_t buf[BUF_CAP];
};

static int set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0) return -1;
    return fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

int main(int argc, char **argv) {
    unsigned int port = 1025u;
    int target_conns = 0; // 0 = serve forever
    if (argc > 1) port = (unsigned int)strtoul(argv[1], NULL, 10);
    if (argc > 2) target_conns = atoi(argv[2]);

    int lfd = socket(AF_VSOCK, SOCK_STREAM, 0);
    if (lfd < 0) {
        perror("socket(AF_VSOCK)");
        return 1;
    }

    struct ba_sockaddr_vm addr;
    memset(&addr, 0, sizeof(addr));
    addr.svm_family = AF_VSOCK;
    addr.svm_cid = VMADDR_CID_ANY;
    addr.svm_port = port;

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        return 1;
    }
    if (listen(lfd, MAX_CONNS) != 0) {
        perror("listen");
        return 1;
    }
    (void)set_nonblock(lfd);

    fprintf(stdout, "[vsock-echo] listening on port %u target_conns=%d\n", port, target_conns);
    fflush(stdout);

    struct conn conns[MAX_CONNS];
    for (int i = 0; i < MAX_CONNS; i++) {
        memset(&conns[i], 0, sizeof(conns[i]));
        conns[i].fd = -1;
    }

    int completed = 0;
    for (;;) {
        struct pollfd pfds[1 + MAX_CONNS];
        pfds[0].fd = lfd;
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;

        int active = 0;
        for (int i = 0; i < MAX_CONNS; i++) {
            pfds[1 + i].fd = conns[i].fd;
            pfds[1 + i].events = 0;
            pfds[1 + i].revents = 0;
            if (conns[i].fd >= 0) {
                active++;
                if (!conns[i].read_eof && conns[i].len < BUF_CAP) {
                    pfds[1 + i].events |= POLLIN;
                }
                if (conns[i].len > 0 && !conns[i].write_shut) {
                    pfds[1 + i].events |= POLLOUT;
                }
            }
        }

        if (target_conns > 0 && completed >= target_conns && active == 0) {
            fprintf(stdout, "[vsock-echo] completed=%d exiting\n", completed);
            fflush(stdout);
            break;
        }

        int rc = poll(pfds, 1 + MAX_CONNS, -1);
        if (rc < 0) {
            if (errno == EINTR) continue;
            perror("poll");
            return 1;
        }

        if (pfds[0].revents & POLLIN) {
            for (;;) {
                int cfd = accept(lfd, NULL, NULL);
                if (cfd < 0) break;
                (void)set_nonblock(cfd);
                int slot = -1;
                for (int i = 0; i < MAX_CONNS; i++) {
                    if (conns[i].fd < 0) { slot = i; break; }
                }
                if (slot < 0) {
                    close(cfd);
                    continue;
                }
                memset(&conns[slot], 0, sizeof(conns[slot]));
                conns[slot].fd = cfd;
                fprintf(stdout, "[vsock-echo] accepted slot=%d\n", slot);
                fflush(stdout);
            }
        }

        for (int i = 0; i < MAX_CONNS; i++) {
            struct conn *c = &conns[i];
            if (c->fd < 0) continue;
            short rev = pfds[1 + i].revents;

            if ((rev & (POLLIN | POLLHUP | POLLERR)) && !c->read_eof && c->len < BUF_CAP) {
                size_t space = BUF_CAP - c->len;
                size_t tail = (c->head + c->len) % BUF_CAP;
                size_t first = BUF_CAP - tail;
                if (first > space) first = space;
                ssize_t n = read(c->fd, c->buf + tail, first);
                if (n > 0) {
                    c->len += (size_t)n;
                    c->rx_bytes += (uint64_t)n;
                } else if (n == 0) {
                    c->read_eof = 1;
                } else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    c->read_eof = 1;
                }
            }

            if (c->len > 0 && !c->write_shut) {
                size_t first = BUF_CAP - c->head;
                if (first > c->len) first = c->len;
                ssize_t n = write(c->fd, c->buf + c->head, first);
                if (n > 0) {
                    c->head = (c->head + (size_t)n) % BUF_CAP;
                    c->len -= (size_t)n;
                    c->tx_bytes += (uint64_t)n;
                } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                    c->write_shut = 1;
                }
            }

            if (c->read_eof && c->len == 0 && !c->write_shut) {
                (void)shutdown(c->fd, SHUT_WR);
                c->write_shut = 1;
            }

            if (c->read_eof && c->write_shut && c->len == 0) {
                fprintf(stdout, "[vsock-echo] closed slot=%d rx=%llu tx=%llu\n",
                        i, (unsigned long long)c->rx_bytes, (unsigned long long)c->tx_bytes);
                fflush(stdout);
                close(c->fd);
                c->fd = -1;
                completed++;
            }
        }
    }

    close(lfd);
    return 0;
}
