#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

enum {
    BA_RELAY_BUF_SIZE = 65536,
    BA_RELAY_MAX_SESSIONS = 32,
    BA_RELAY_CONNECT_TIMEOUT_MS = 3000,
    BA_RELAY_DEFAULT_IDLE_TIMEOUT_MS = 30000,
    BA_RELAY_MAX_DURATION_MS = 300000,
    BA_RELAY_POLL_TICK_MS = 250,
    BA_SESSION_MAX_HEADERS = 32,
    BA_SESSION_MAX_KEY = 64,
    BA_SESSION_MAX_VAL = 256
};

typedef struct {
    char key[BA_SESSION_MAX_KEY];
    char val[BA_SESSION_MAX_VAL];
} ba_session_kv_t;

typedef struct {
    ba_session_kv_t items[BA_SESSION_MAX_HEADERS];
    size_t count;
    int has_uuid;
} ba_session_meta_t;

static int ascii_casecmp_n(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (tolower(ca) != tolower(cb)) return (int)tolower(ca) - (int)tolower(cb);
    }
    return 0;
}

static int has_ctl_bytes(const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c == 0x7f) return 1;
    }
    return 0;
}

/* Parse x-docker-expose-session-* headers from an HTTP/1.1 POST /session head.
 * Returns 0 on success (with meta->has_uuid == 1), -1 on malformed/missing UUID. */
int ba_buildkit_parse_session_headers(const uint8_t *head, size_t head_len, ba_session_meta_t *meta) {
    if (!head || head_len == 0 || !meta) return -1;
    memset(meta, 0, sizeof(*meta));

    static const char k_prefix[] = "x-docker-expose-session-";
    const size_t prefix_len = sizeof(k_prefix) - 1;
    static const char k_uuid[] = "x-docker-expose-session-uuid";

    const char *p = (const char *)head;
    const char *end = p + head_len;

    /* Skip request line. */
    const char *nl = memchr(p, '\n', (size_t)(end - p));
    if (!nl) return -1;
    p = nl + 1;

    while (p < end) {
        const char *line_end = memchr(p, '\n', (size_t)(end - p));
        size_t line_len = line_end ? (size_t)(line_end - p) : (size_t)(end - p);
        size_t raw_len = line_len;
        if (line_len > 0 && p[line_len - 1] == '\r') line_len--;
        if (line_len == 0) break;

        const char *colon = memchr(p, ':', line_len);
        if (colon) {
            size_t klen = (size_t)(colon - p);
            while (klen > 0 && (p[klen - 1] == ' ' || p[klen - 1] == '\t')) klen--;

            if (klen >= prefix_len && ascii_casecmp_n(p, k_prefix, prefix_len) == 0) {
                const char *vp = colon + 1;
                size_t vlen = line_len - (size_t)(vp - p);
                while (vlen > 0 && (*vp == ' ' || *vp == '\t')) { vp++; vlen--; }
                while (vlen > 0 && (vp[vlen - 1] == ' ' || vp[vlen - 1] == '\t')) vlen--;

                if (klen >= BA_SESSION_MAX_KEY || vlen == 0 || vlen >= BA_SESSION_MAX_VAL) return -1;
                if (has_ctl_bytes(p, klen) || has_ctl_bytes(vp, vlen)) return -1;
                if (meta->count >= BA_SESSION_MAX_HEADERS) return -1;

                ba_session_kv_t *kv = &meta->items[meta->count++];
                for (size_t i = 0; i < klen; i++) kv->key[i] = (char)tolower((unsigned char)p[i]);
                kv->key[klen] = '\0';
                memcpy(kv->val, vp, vlen);
                kv->val[vlen] = '\0';

                if (klen == sizeof(k_uuid) - 1 && memcmp(kv->key, k_uuid, klen) == 0) {
                    meta->has_uuid = 1;
                }
            }
        }
        p += raw_len + (line_end ? 1 : 0);
    }

    return meta->has_uuid ? 0 : -1;
}

static int hpack_write_literal(uint8_t *out, size_t cap, size_t *pos,
                               const char *name, const char *value) {
    size_t nlen = strlen(name);
    size_t vlen = strlen(value);
    /* RFC 7541 literal without indexing (0x00), 7-bit prefix lengths (<127). */
    if (nlen >= 127 || vlen >= 127) return -1;
    if (*pos + 3 + nlen + vlen > cap) return -1;
    out[(*pos)++] = 0x00;
    out[(*pos)++] = (uint8_t)nlen;
    memcpy(out + *pos, name, nlen);
    *pos += nlen;
    out[(*pos)++] = (uint8_t)vlen;
    memcpy(out + *pos, value, vlen);
    *pos += vlen;
    return 0;
}

/* Encode an HTTP/2-prior-knowledge opening sequence for moby.buildkit.v1.Control/Session.
 * Writes: client preface + empty SETTINGS frame + HEADERS frame on stream 1.
 * Returns total bytes written, or -1 on error/overflow. */
int ba_buildkit_encode_control_session_h2(const ba_session_meta_t *meta,
                                          uint8_t *out, size_t cap) {
    if (!meta || !meta->has_uuid || !out) return -1;

    static const uint8_t k_preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const size_t preface_len = sizeof(k_preface) - 1;
    /* Empty SETTINGS frame (9-byte header, type=0x4, flags=0x0, stream=0). */
    static const uint8_t k_settings[9] = {0, 0, 0, 0x04, 0x00, 0, 0, 0, 0};

    size_t pos = 0;
    if (cap < preface_len + sizeof(k_settings) + 9) return -1;
    memcpy(out + pos, k_preface, preface_len);
    pos += preface_len;
    memcpy(out + pos, k_settings, sizeof(k_settings));
    pos += sizeof(k_settings);

    size_t hdr_frame_off = pos;
    pos += 9; /* Reserve 9-byte HTTP/2 frame header. */

    if (hpack_write_literal(out, cap, &pos, ":method", "POST") != 0) return -1;
    if (hpack_write_literal(out, cap, &pos, ":scheme", "http") != 0) return -1;
    if (hpack_write_literal(out, cap, &pos, ":path", "/moby.buildkit.v1.Control/Session") != 0) return -1;
    if (hpack_write_literal(out, cap, &pos, ":authority", "localhost") != 0) return -1;
    if (hpack_write_literal(out, cap, &pos, "content-type", "application/grpc") != 0) return -1;
    if (hpack_write_literal(out, cap, &pos, "te", "trailers") != 0) return -1;

    for (size_t i = 0; i < meta->count; i++) {
        if (hpack_write_literal(out, cap, &pos, meta->items[i].key, meta->items[i].val) != 0) {
            return -1;
        }
    }

    size_t payload_len = pos - (hdr_frame_off + 9);
    if (payload_len > 0xFFFFFFu) return -1;
    out[hdr_frame_off + 0] = (uint8_t)((payload_len >> 16) & 0xFFu);
    out[hdr_frame_off + 1] = (uint8_t)((payload_len >> 8) & 0xFFu);
    out[hdr_frame_off + 2] = (uint8_t)(payload_len & 0xFFu);
    out[hdr_frame_off + 3] = 0x01; /* HEADERS */
    out[hdr_frame_off + 4] = 0x04; /* END_HEADERS */
    out[hdr_frame_off + 5] = 0x00;
    out[hdr_frame_off + 6] = 0x00;
    out[hdr_frame_off + 7] = 0x00;
    out[hdr_frame_off + 8] = 0x01; /* stream ID 1 */

    return (int)pos;
}

/* Translate Docker BuildKit exporter name to a standalone buildkitd exporter.
 * Returns NULL for unsupported exporters. */
const char *ba_buildkit_exporter_translate(const char *exporter) {
    if (!exporter || !exporter[0]) return NULL;
    if (strcmp(exporter, "moby") == 0) return "oci";
    if (strcmp(exporter, "oci") == 0 ||
        strcmp(exporter, "docker") == 0 ||
        strcmp(exporter, "tar") == 0 ||
        strcmp(exporter, "local") == 0) {
        return exporter;
    }
    return NULL;
}

/* Guard atomic image store tag publication against partial or canceled exports. */
int ba_buildkit_can_publish_export(int complete, int canceled, uint64_t byte_count) {
    return (complete && !canceled && byte_count > 0) ? 1 : 0;
}

typedef struct {
    uint8_t buf[BA_RELAY_BUF_SIZE];
    size_t head;
    size_t tail;
    size_t used;
} ba_ring_t;

typedef struct {
    int client_fd;
    int guest_fd;
    int idle_timeout_ms;
    ba_ring_t c2g;
    ba_ring_t g2c;
} ba_relay_session_t;

static pthread_mutex_t g_relay_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_active_relays = 0;
static volatile int g_stop_all = 0;

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static size_t ring_free(const ba_ring_t *r) {
    return BA_RELAY_BUF_SIZE - r->used;
}

static size_t ring_used(const ba_ring_t *r) {
    return r->used;
}

static size_t ring_push(ba_ring_t *r, const uint8_t *src, size_t len) {
    size_t cap = ring_free(r);
    if (len > cap) len = cap;
    size_t copied = 0;
    while (copied < len) {
        size_t chunk = BA_RELAY_BUF_SIZE - r->tail;
        if (chunk > len - copied) chunk = len - copied;
        memcpy(r->buf + r->tail, src + copied, chunk);
        r->tail = (r->tail + chunk) % BA_RELAY_BUF_SIZE;
        r->used += chunk;
        copied += chunk;
    }
    return copied;
}

static ssize_t ring_recv(ba_ring_t *r, int fd) {
    size_t cap = ring_free(r);
    if (cap == 0) return 0;
    size_t chunk = BA_RELAY_BUF_SIZE - r->tail;
    if (chunk > cap) chunk = cap;
    ssize_t n;
    do { n = recv(fd, r->buf + r->tail, chunk, 0); } while (n < 0 && errno == EINTR);
    if (n > 0) {
        r->tail = (r->tail + (size_t)n) % BA_RELAY_BUF_SIZE;
        r->used += (size_t)n;
    }
    return n;
}

static ssize_t ring_send(ba_ring_t *r, int fd) {
    if (r->used == 0) return 0;
    size_t chunk = BA_RELAY_BUF_SIZE - r->head;
    if (chunk > r->used) chunk = r->used;
    ssize_t n;
    do { n = send(fd, r->buf + r->head, chunk, 0); } while (n < 0 && errno == EINTR);
    if (n > 0) {
        r->head = (r->head + (size_t)n) % BA_RELAY_BUF_SIZE;
        r->used -= (size_t)n;
    }
    return n;
}

static void set_nosigpipe(int fd) {
#ifdef SO_NOSIGPIPE
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#else
    (void)fd;
#endif
}

static int set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int write_all_blocking(int fd, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    while (len > 0) {
        ssize_t n;
        do { n = send(fd, p, len, 0); } while (n < 0 && errno == EINTR);
        if (n <= 0) return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int connect_guest_sock(const char *path, int timeout_ms, int *err_out) {
    if (path[0] != '/') {
        *err_out = -2;
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(addr.sun_path)) {
        *err_out = -2;
        return -1;
    }
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, len + 1);

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        *err_out = -3;
        return -1;
    }
    set_nosigpipe(fd);
    if (set_nonblock(fd) != 0) {
        close(fd);
        *err_out = -3;
        return -1;
    }

    int rc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (rc < 0 && errno != EINPROGRESS) {
        fprintf(stderr, "BUILDKIT_RELAY connect failed path=%s errno=%d (%s)\n",
                path, errno, strerror(errno));
        close(fd);
        *err_out = -3;
        return -1;
    }
    if (rc < 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT, .revents = 0 };
        int prc = poll(&pfd, 1, timeout_ms);
        if (prc <= 0) {
            fprintf(stderr, "BUILDKIT_RELAY connect poll failed path=%s prc=%d errno=%d (%s)\n",
                    path, prc, errno, strerror(errno));
            close(fd);
            *err_out = -3;
            return -1;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            fprintf(stderr, "BUILDKIT_RELAY connect SO_ERROR path=%s so_err=%d (%s)\n",
                    path, so_err, strerror(so_err));
            close(fd);
            *err_out = -3;
            return -1;
        }
    }

    uid_t peer_uid = (uid_t)-1;
    gid_t peer_gid = (gid_t)-1;
    if (getpeereid(fd, &peer_uid, &peer_gid) != 0 || peer_uid != geteuid()) {
        close(fd);
        *err_out = -4;
        return -1;
    }

    return fd;
}

static int configured_idle_timeout_ms(void) {
    const char *env = getenv("BLOODAINER_BUILDKIT_IDLE_TIMEOUT_MS");
    if (!env || !env[0]) return BA_RELAY_DEFAULT_IDLE_TIMEOUT_MS;
    char *end = NULL;
    long v = strtol(env, &end, 10);
    if (end == env || *end != '\0' || v < 100 || v > BA_RELAY_MAX_DURATION_MS) {
        return BA_RELAY_DEFAULT_IDLE_TIMEOUT_MS;
    }
    return (int)v;
}

static void *relay_thread(void *arg) {
    ba_relay_session_t *s = (ba_relay_session_t *)arg;
    int client_eof = 0;
    int guest_eof = 0;
    int guest_shutdown_wr = 0;
    int client_shutdown_wr = 0;
    uint64_t start = now_ms();
    uint64_t last_activity = start;
    uint64_t c2g_bytes = 0;
    uint64_t g2c_bytes = 0;
    const char *exit_reason = "eof";

    set_nosigpipe(s->client_fd);
    set_nosigpipe(s->guest_fd);
    if (set_nonblock(s->client_fd) != 0 || set_nonblock(s->guest_fd) != 0) {
        goto done;
    }

    while (!g_stop_all) {
        uint64_t now = now_ms();
        if (now - start >= (uint64_t)BA_RELAY_MAX_DURATION_MS) break;
        if (now - last_activity >= (uint64_t)s->idle_timeout_ms) break;

        struct pollfd pfds[2];
        pfds[0].fd = s->client_fd;
        pfds[0].events = 0;
        pfds[0].revents = 0;
        pfds[1].fd = s->guest_fd;
        pfds[1].events = 0;
        pfds[1].revents = 0;

        if (!client_eof && ring_free(&s->c2g) > 0) pfds[0].events |= POLLIN;
        if (ring_used(&s->g2c) > 0) pfds[0].events |= POLLOUT;
        if (!guest_eof && ring_free(&s->g2c) > 0) pfds[1].events |= POLLIN;
        if (ring_used(&s->c2g) > 0) pfds[1].events |= POLLOUT;

        if (client_eof && guest_eof && ring_used(&s->c2g) == 0 && ring_used(&s->g2c) == 0) {
            break;
        }
        if (pfds[0].events == 0 && pfds[1].events == 0) {
            break;
        }

        int rc = poll(pfds, 2, BA_RELAY_POLL_TICK_MS);
        if (rc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (rc == 0) continue;

        if (pfds[0].revents & (POLLIN | POLLHUP)) {
            if (!client_eof && ring_free(&s->c2g) > 0) {
                ssize_t n = ring_recv(&s->c2g, s->client_fd);
                if (n > 0) {
                    last_activity = now_ms();
                } else if (n == 0) {
                    client_eof = 1;
                } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    break;
                }
            } else if (pfds[0].revents & POLLHUP) {
                client_eof = 1;
            }
        }
        if (pfds[0].revents & POLLERR) break;

        if (pfds[1].revents & (POLLIN | POLLHUP)) {
            if (!guest_eof && ring_free(&s->g2c) > 0) {
                ssize_t n = ring_recv(&s->g2c, s->guest_fd);
                if (n > 0) {
                    last_activity = now_ms();
                } else if (n == 0) {
                    guest_eof = 1;
                } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    break;
                }
            } else if (pfds[1].revents & POLLHUP) {
                guest_eof = 1;
            }
        }
        if (pfds[1].revents & POLLERR) break;

        if (pfds[1].revents & POLLOUT) {
            ssize_t n = ring_send(&s->c2g, s->guest_fd);
            if (n > 0) {
                c2g_bytes += (uint64_t)n;
                last_activity = now_ms();
            } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                exit_reason = "guest_send_err";
                break;
            }
        }
        if (pfds[0].revents & POLLOUT) {
            ssize_t n = ring_send(&s->g2c, s->client_fd);
            if (n > 0) {
                g2c_bytes += (uint64_t)n;
                last_activity = now_ms();
            } else if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
                exit_reason = "client_send_err";
                break;
            }
        }

        if (client_eof && ring_used(&s->c2g) == 0 && !guest_shutdown_wr) {
            (void)shutdown(s->guest_fd, SHUT_WR);
            guest_shutdown_wr = 1;
        }
        if (guest_eof && ring_used(&s->g2c) == 0 && !client_shutdown_wr) {
            (void)shutdown(s->client_fd, SHUT_WR);
            client_shutdown_wr = 1;
        }
    }

done:
    fprintf(stderr, "BUILDKIT_RELAY done reason=%s c2g=%llu g2c=%llu client_eof=%d guest_eof=%d\n",
            exit_reason, (unsigned long long)c2g_bytes, (unsigned long long)g2c_bytes,
            client_eof, guest_eof);
    close(s->client_fd);
    close(s->guest_fd);
    free(s);
    pthread_mutex_lock(&g_relay_mu);
    if (g_active_relays > 0) g_active_relays--;
    pthread_mutex_unlock(&g_relay_mu);
    return NULL;
}

int32_t ba_buildkit_relay_start(int32_t client_fd, const uint8_t *head, uint64_t head_len) {
    const char *guest_path = getenv("BLOODAINER_BUILDKIT_GUEST_SOCK");
    if (!guest_path || !guest_path[0]) {
        return -1;
    }

    if (head_len > BA_RELAY_BUF_SIZE) {
        return -6;
    }

    pthread_mutex_lock(&g_relay_mu);
    if (g_stop_all || g_active_relays >= BA_RELAY_MAX_SESSIONS) {
        pthread_mutex_unlock(&g_relay_mu);
        return -5;
    }
    g_active_relays++;
    pthread_mutex_unlock(&g_relay_mu);

    int conn_err = -3;
    int guest_fd = connect_guest_sock(guest_path, BA_RELAY_CONNECT_TIMEOUT_MS, &conn_err);
    if (guest_fd < 0) {
        pthread_mutex_lock(&g_relay_mu);
        if (g_active_relays > 0) g_active_relays--;
        pthread_mutex_unlock(&g_relay_mu);
        return conn_err;
    }

    int dup_client = dup(client_fd);
    if (dup_client < 0) {
        close(guest_fd);
        pthread_mutex_lock(&g_relay_mu);
        if (g_active_relays > 0) g_active_relays--;
        pthread_mutex_unlock(&g_relay_mu);
        return -6;
    }
    set_nosigpipe(dup_client);

    static const char k101[] =
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Connection: Upgrade\r\n"
        "Upgrade: h2c\r\n"
        "\r\n";
    if (write_all_blocking(dup_client, k101, sizeof(k101) - 1) != 0) {
        close(dup_client);
        close(guest_fd);
        pthread_mutex_lock(&g_relay_mu);
        if (g_active_relays > 0) g_active_relays--;
        pthread_mutex_unlock(&g_relay_mu);
        return -6;
    }

    ba_relay_session_t *s = (ba_relay_session_t *)calloc(1, sizeof(*s));
    if (!s) {
        close(dup_client);
        close(guest_fd);
        pthread_mutex_lock(&g_relay_mu);
        if (g_active_relays > 0) g_active_relays--;
        pthread_mutex_unlock(&g_relay_mu);
        return -6;
    }
    s->client_fd = dup_client;
    s->guest_fd = guest_fd;
    s->idle_timeout_ms = configured_idle_timeout_ms();
    const char *session_bridge = getenv("BLOODAINER_BUILDKIT_SESSION_BRIDGE");
    const int is_session_req = (head && head_len >= 13 && memcmp(head, "POST /session", 13) == 0);
    if (session_bridge && session_bridge[0] == '1' && is_session_req) {
        ba_session_meta_t meta;
        if (ba_buildkit_parse_session_headers(head, (size_t)head_len, &meta) != 0) {
            close(dup_client);
            close(guest_fd);
            free(s);
            pthread_mutex_lock(&g_relay_mu);
            if (g_active_relays > 0) g_active_relays--;
            pthread_mutex_unlock(&g_relay_mu);
            return -7;
        }
        uint8_t h2buf[4096];
        int h2len = ba_buildkit_encode_control_session_h2(&meta, h2buf, sizeof(h2buf));
        if (h2len <= 0) {
            close(dup_client);
            close(guest_fd);
            free(s);
            pthread_mutex_lock(&g_relay_mu);
            if (g_active_relays > 0) g_active_relays--;
            pthread_mutex_unlock(&g_relay_mu);
            return -7;
        }
        (void)ring_push(&s->c2g, h2buf, (size_t)h2len);
        /* Log only header count, never secret header values. */
        fprintf(stderr, "BUILDKIT_RELAY start status=101 session_bridge=1 meta_count=%zu h2_len=%d\n",
                meta.count, h2len);
    } else {
        const char *strip_head = getenv("BLOODAINER_BUILDKIT_STRIP_HEAD");
        int should_strip = (strip_head && strip_head[0] == '1' && head &&
                            ((head_len >= 10 && memcmp(head, "POST /grpc", 10) == 0) ||
                             is_session_req));
        if (!should_strip && head && head_len > 0) {
            (void)ring_push(&s->c2g, head, (size_t)head_len);
        }
        fprintf(stderr, "BUILDKIT_RELAY start status=101 strip=%d head_len=%llu\n",
                should_strip, (unsigned long long)head_len);
    }

    pthread_attr_t attr;
    pthread_t tid;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int prc = pthread_create(&tid, &attr, relay_thread, s);
    pthread_attr_destroy(&attr);
    if (prc != 0) {
        close(dup_client);
        close(guest_fd);
        free(s);
        pthread_mutex_lock(&g_relay_mu);
        if (g_active_relays > 0) g_active_relays--;
        pthread_mutex_unlock(&g_relay_mu);
        return -6;
    }

    return 0;
}

void ba_buildkit_relay_stop_all(void) {
    g_stop_all = 1;
}

int32_t ba_buildkit_relay_active(void) {
    pthread_mutex_lock(&g_relay_mu);
    int n = g_active_relays;
    pthread_mutex_unlock(&g_relay_mu);
    return n;
}
