// Minimal, rootless per-network L2 frame relay over a private 0600 Unix domain socket.
// Broadcasts each length-prefixed Ethernet frame (uint16_t BE len + payload) to all
// other guests connected to the same network socket. Never binds TCP/UDP or 0.0.0.0.
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#define BA_RELAY_MAX_CLIENTS 32
#define BA_RELAY_MAX_FRAME 1514u
#define BA_RELAY_HDR_LEN 2u

static volatile sig_atomic_t g_stop = 0;

static void ba_relay_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static int ba_relay_write_all(int fd, const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = send(fd, buf + off, len - off, MSG_NOSIGNAL);
        if (n > 0) {
            off += (size_t)n;
        } else if (n < 0 && (errno == EINTR)) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

int ba_net_relay_run(const char *sock_path) {
    if (!sock_path || sock_path[0] == '\0' || strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        fprintf(stderr, "net-relay: invalid socket path\n");
        return 2;
    }
    signal(SIGINT, ba_relay_sig);
    signal(SIGTERM, ba_relay_sig);
    signal(SIGPIPE, SIG_IGN);

    mode_t prev = umask(0177);
    int lfd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (lfd < 0) {
        umask(prev);
        perror("net-relay: socket");
        return 1;
    }
    (void)unlink(sock_path);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);
    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        umask(prev);
        perror("net-relay: bind");
        close(lfd);
        return 1;
    }
    (void)chmod(sock_path, 0600);
    umask(prev);
    if (listen(lfd, BA_RELAY_MAX_CLIENTS) != 0) {
        perror("net-relay: listen");
        close(lfd);
        (void)unlink(sock_path);
        return 1;
    }

    int clients[BA_RELAY_MAX_CLIENTS];
    for (int i = 0; i < BA_RELAY_MAX_CLIENTS; i++) clients[i] = -1;

    while (!g_stop) {
        struct pollfd fds[BA_RELAY_MAX_CLIENTS + 1];
        int map[BA_RELAY_MAX_CLIENTS + 1];
        nfds_t nfds = 0;
        fds[nfds].fd = lfd;
        fds[nfds].events = POLLIN;
        fds[nfds].revents = 0;
        map[nfds] = -1;
        nfds++;

        for (int i = 0; i < BA_RELAY_MAX_CLIENTS; i++) {
            if (clients[i] >= 0) {
                fds[nfds].fd = clients[i];
                fds[nfds].events = POLLIN;
                fds[nfds].revents = 0;
                map[nfds] = i;
                nfds++;
            }
        }

        int rc = poll(fds, nfds, 250);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) continue;

        if (fds[0].revents & POLLIN) {
            int cfd = accept(lfd, NULL, NULL);
            if (cfd >= 0) {
                int placed = 0;
                for (int i = 0; i < BA_RELAY_MAX_CLIENTS; i++) {
                    if (clients[i] < 0) {
                        clients[i] = cfd;
                        placed = 1;
                        break;
                    }
                }
                if (!placed) close(cfd);
            }
        }

        for (nfds_t j = 1; j < nfds; j++) {
            int idx = map[j];
            if (idx < 0 || clients[idx] < 0) continue;
            if (!(fds[j].revents & (POLLIN | POLLHUP | POLLERR))) continue;

            uint8_t hdr[BA_RELAY_HDR_LEN];
            ssize_t r = recv(clients[idx], hdr, BA_RELAY_HDR_LEN, MSG_WAITALL);
            if (r != BA_RELAY_HDR_LEN) {
                close(clients[idx]);
                clients[idx] = -1;
                continue;
            }
            uint16_t flen = (uint16_t)(((uint16_t)hdr[0] << 8) | hdr[1]);
            if (flen == 0 || flen > BA_RELAY_MAX_FRAME) {
                close(clients[idx]);
                clients[idx] = -1;
                continue;
            }
            uint8_t pkt[BA_RELAY_HDR_LEN + BA_RELAY_MAX_FRAME];
            pkt[0] = hdr[0];
            pkt[1] = hdr[1];
            r = recv(clients[idx], pkt + BA_RELAY_HDR_LEN, flen, MSG_WAITALL);
            if (r != (ssize_t)flen) {
                close(clients[idx]);
                clients[idx] = -1;
                continue;
            }
            for (int k = 0; k < BA_RELAY_MAX_CLIENTS; k++) {
                if (k != idx && clients[k] >= 0) {
                    if (ba_relay_write_all(clients[k], pkt, (size_t)BA_RELAY_HDR_LEN + flen) != 0) {
                        close(clients[k]);
                        clients[k] = -1;
                    }
                }
            }
        }
    }

    for (int i = 0; i < BA_RELAY_MAX_CLIENTS; i++) {
        if (clients[i] >= 0) close(clients[i]);
    }
    close(lfd);
    (void)unlink(sock_path);
    return 0;
}

#ifdef BA_NET_RELAY_MAIN
int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <unix-socket-path>\n", argv[0]);
        return 2;
    }
    return ba_net_relay_run(argv[1]);
}
#endif
