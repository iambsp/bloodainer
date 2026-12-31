// Single-vCPU virtio-net transport. Guest RAM is accessed only outside hv_vcpu_run.
#ifndef BA_GUEST_NET_H
#define BA_GUEST_NET_H

#define BA_NET_FEATURES (BA_VIRTIO_VERSION_1 | (UINT64_C(1) << 5))
#define BA_NET_HEADER 12u
#define BA_NET_FRAME 1514u
#define BA_NET_DNS_MAX 32u

typedef struct {
    char alias[128];
    uint8_t ip[4];
} ba_dns_entry;

extern uint64_t ba_guest_net_classify(const uint8_t *, uint64_t, uint64_t, uint64_t, uint64_t);

typedef struct {
    ba_report_queue queues[2];
    uint64_t features;
    uint32_t device_sel, driver_sel, queue_sel, status, interrupt;
    uint32_t tx, rx, drops;
    uint16_t host_port, guest_port;
    uint16_t tcp_port, published_port;
    int fd, backend_fd;
    uint8_t pending[BA_NET_FRAME];
    size_t pending_len;
    ba_dns_entry dns[BA_NET_DNS_MAX];
    uint32_t dns_count;
    bool dns_loaded;
    int relay_fd;
    bool relay_tried;
    uint8_t self_ip[4];
    bool has_self_ip;
} ba_guest_net;

static uint32_t ba_guest_net_read(const ba_guest_net *n, uint64_t off) {
    switch (off) {
        case 0x000: return 0x74726976;
        case 0x004: return 2;
        case 0x008: return 1;
        case 0x00c: return 0x424c4f44;
        case 0x010: return n->device_sel < 2 ? (uint32_t)(BA_NET_FEATURES >> (32 * n->device_sel)) : 0;
        case 0x034: return n->queue_sel < 2 ? BA_REPORT_QUEUE_CAP : 0;
        case 0x044: return n->queue_sel < 2 && n->queues[n->queue_sel].ready;
        case 0x060: return n->interrupt;
        case 0x070: return n->status;
        case 0x100: return 2;
        case 0x101: return 0x42;
        case 0x102: return 0xba;
        case 0x103: case 0x104: return 0;
        case 0x105: return 2;
        default: return 0;
    }
}

static void ba_guest_net_write(ba_guest_net *n, uint64_t off, uint32_t value) {
    switch (off) {
        case 0x014: n->device_sel = value; return;
        case 0x024: n->driver_sel = value; return;
        case 0x020:
            if (n->driver_sel < 2 && !(n->status & 8)) {
                const unsigned shift = 32 * n->driver_sel;
                n->features = (n->features & ~(UINT64_C(0xffffffff) << shift)) |
                              ((uint64_t)value << shift);
            }
            return;
        case 0x030: n->queue_sel = value; return;
        case 0x064: n->interrupt &= ~value; return;
        case 0x070:
            if (value == 0) {
                memset(n->queues, 0, sizeof(n->queues));
                n->features = n->device_sel = n->driver_sel = n->queue_sel = n->interrupt = 0;
                n->guest_port = 0;
                n->pending_len = 0;
            }
            if ((value & 8) && n->features != BA_NET_FEATURES) value &= ~8u;
            n->status = value;
            return;
        default: break;
    }
    if (n->queue_sel >= 2) return;
    ba_report_queue *q = &n->queues[n->queue_sel];
    if (off == 0x044 && value == 1 && !(n->status & 4)) q->ready = true;
    if (q->ready || (n->status & 4)) return;
    switch (off) {
        case 0x038: q->count = value; break;
        case 0x080: q->desc = (q->desc & ~UINT64_C(0xffffffff)) | value; break;
        case 0x084: q->desc = (q->desc & UINT64_C(0xffffffff)) | ((uint64_t)value << 32); break;
        case 0x090: q->avail = (q->avail & ~UINT64_C(0xffffffff)) | value; break;
        case 0x094: q->avail = (q->avail & UINT64_C(0xffffffff)) | ((uint64_t)value << 32); break;
        case 0x0a0: q->used = (q->used & ~UINT64_C(0xffffffff)) | value; break;
        case 0x0a4: q->used = (q->used & UINT64_C(0xffffffff)) | ((uint64_t)value << 32); break;
        default: break;
    }
}

static uint16_t ba_net_word(const uint8_t *p) {
    return ((uint16_t)p[0] << 8) | p[1];
}

static void ba_net_word_set(uint8_t *p, uint16_t value) {
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

static void ba_guest_net_load_dns(ba_guest_net *n) {
    if (n->dns_loaded) return;
    n->dns_loaded = true;
    n->dns_count = 0;
    const char *env = getenv("BLOODAINER_DNS");
    if (!env || env[0] == '\0') return;
    const char *p = env;
    while (*p && n->dns_count < BA_NET_DNS_MAX) {
        while (*p == '\n' || *p == ' ' || *p == '\r') p++;
        if (!*p) break;
        const char *eq = strchr(p, '=');
        const char *nl = strchr(p, '\n');
        if (!eq || (nl && eq > nl)) {
            if (!nl) break;
            p = nl + 1;
            continue;
        }
        size_t alen = (size_t)(eq - p);
        if (alen > 0 && alen < sizeof(n->dns[0].alias)) {
            unsigned a = 0, b = 0, c = 0, d = 0;
            if (sscanf(eq + 1, "%u.%u.%u.%u", &a, &b, &c, &d) == 4 &&
                a <= 255 && b <= 255 && c <= 255 && d <= 255) {
                ba_dns_entry *e = &n->dns[n->dns_count];
                for (size_t i = 0; i < alen; i++) {
                    char ch = p[i];
                    if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
                    e->alias[i] = ch;
                }
                e->alias[alen] = '\0';
                e->ip[0] = (uint8_t)a;
                e->ip[1] = (uint8_t)b;
                e->ip[2] = (uint8_t)c;
                e->ip[3] = (uint8_t)d;
                n->dns_count++;
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
}

static bool ba_guest_net_try_dns_reply(ba_guest_net *n, const uint8_t *frame, size_t size) {
    ba_guest_net_load_dns(n);
    if (n->dns_count == 0 || n->pending_len != 0) return false;
    if (size < 54 || ba_net_word(frame + 12) != 0x0800) return false;
    if (frame[14] != 0x45 || frame[23] != 17) return false;
    uint16_t ip_len = ba_net_word(frame + 16);
    if (ip_len < 40 || (size_t)(14 + ip_len) > size) return false;
    if (ba_net_word(frame + 36) != 53) return false; // dst port == 53
    uint16_t udp_len = ba_net_word(frame + 38);
    if (udp_len < 20 || udp_len != ip_len - 20) return false;
    const uint8_t *dns = frame + 42;
    size_t dns_len = (size_t)(udp_len - 8);
    if (dns_len < 17) return false;
    if ((dns[2] & 0x80) != 0) return false; // must be query (QR=0)
    if (ba_net_word(dns + 4) < 1) return false; // QDCOUNT >= 1
    char qname[128];
    size_t qpos = 12, npos = 0;
    while (qpos < dns_len) {
        uint8_t llen = dns[qpos++];
        if (llen == 0) break;
        if ((llen & 0xc0) != 0 || qpos + llen > dns_len) return false;
        if (npos > 0) {
            if (npos + 1 >= sizeof(qname)) return false;
            qname[npos++] = '.';
        }
        if (npos + llen >= sizeof(qname)) return false;
        for (uint8_t i = 0; i < llen; i++) {
            char ch = (char)dns[qpos++];
            if (ch >= 'A' && ch <= 'Z') ch = (char)(ch + 32);
            qname[npos++] = ch;
        }
    }
    if (qpos + 4 > dns_len) return false;
    qname[npos] = '\0';
    uint16_t qtype = ba_net_word(dns + qpos);
    uint16_t qclass = ba_net_word(dns + qpos + 2);
    size_t question_end = qpos + 4;
    if ((qtype != 1 && qtype != 28) || qclass != 1) return false; // A or AAAA / IN
    const uint8_t *matched_ip = NULL;
    for (uint32_t i = 0; i < n->dns_count; i++) {
        if (strcmp(n->dns[i].alias, qname) == 0) {
            matched_ip = n->dns[i].ip;
            break;
        }
    }
    if (getenv("BLOODAINER_NET_DEBUG")) {
        fprintf(stderr, "[net-debug] dns query=%s qtype=%u matched=%d count=%u\n", qname, qtype, matched_ip != NULL, n->dns_count);
    }
    if (!matched_ip) return false;
    bool is_a = (qtype == 1);
    size_t resp_dns_len = question_end + (is_a ? 16 : 0);
    size_t total_len = 42 + resp_dns_len;
    if (total_len > sizeof(n->pending)) return false;
    uint8_t *out = n->pending;
    memcpy(out, frame + 6, 6);     // dst MAC = guest MAC
    memcpy(out + 6, frame, 6);     // src MAC = gateway MAC
    out[12] = 0x08; out[13] = 0x00;
    out[14] = 0x45; out[15] = 0x00;
    ba_net_word_set(out + 16, (uint16_t)(28 + resp_dns_len));
    out[18] = 0; out[19] = 0; out[20] = 0x40; out[21] = 0;
    out[22] = 64; out[23] = 17; out[24] = 0; out[25] = 0;
    memcpy(out + 26, frame + 30, 4); // src IP = original dst IP
    memcpy(out + 30, frame + 26, 4); // dst IP = guest IP
    uint32_t sum = 0;
    for (unsigned i = 14; i < 34; i += 2) sum += ba_net_word(out + i);
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    ba_net_word_set(out + 24, (uint16_t)(~sum));
    memcpy(out + 34, frame + 36, 2); // src port = 53
    memcpy(out + 36, frame + 34, 2); // dst port = guest src port
    ba_net_word_set(out + 38, (uint16_t)(8 + resp_dns_len));
    out[40] = 0; out[41] = 0; // UDP checksum 0
    uint8_t *rdns = out + 42;
    memcpy(rdns, dns, question_end);
    rdns[2] = (uint8_t)(0x84 | (dns[2] & 0x01)); // QR=1, AA=1, copy RD
    rdns[3] = 0x80; // RA=1, RCODE=0
    ba_net_word_set(rdns + 4, 1); // QDCOUNT=1
    ba_net_word_set(rdns + 6, is_a ? 1 : 0); // ANCOUNT=1 for A, 0 for AAAA (NODATA)
    ba_net_word_set(rdns + 8, 0);
    ba_net_word_set(rdns + 10, 0);
    if (is_a) {
        uint8_t *ans = rdns + question_end;
        ans[0] = 0xc0; ans[1] = 0x0c; // pointer to QNAME
        ba_net_word_set(ans + 2, 1);  // TYPE A
        ba_net_word_set(ans + 4, 1);  // CLASS IN
        ans[6] = 0; ans[7] = 0; ans[8] = 0; ans[9] = 60; // TTL 60s
        ba_net_word_set(ans + 10, 4); // RDLENGTH 4
        memcpy(ans + 12, matched_ip, 4);
    }
    n->pending_len = total_len;
    return true;
}

static void ba_net_recompute_l3_l4_cksum(uint8_t *frame, size_t size) {
    if (size < 34 || frame[14] != 0x45) return;
    uint16_t ip_len = ba_net_word(frame + 16);
    if (ip_len < 20 || (size_t)(14 + ip_len) > size) return;
    // IPv4 header checksum
    frame[24] = 0; frame[25] = 0;
    uint32_t sum = 0;
    for (unsigned i = 14; i < 34; i += 2) sum += ba_net_word(frame + i);
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    ba_net_word_set(frame + 24, (uint16_t)(~sum));

    uint8_t proto = frame[23];
    uint16_t l4_len = (uint16_t)(ip_len - 20);
    if (proto == 17 && l4_len >= 8) {
        // UDP checksum 0 is valid in IPv4
        frame[40] = 0; frame[41] = 0;
    } else if (proto == 6 && l4_len >= 20) {
        frame[50] = 0; frame[51] = 0;
        uint32_t tsum = 0;
        tsum += ba_net_word(frame + 26) + ba_net_word(frame + 28); // src IP
        tsum += ba_net_word(frame + 30) + ba_net_word(frame + 32); // dst IP
        tsum += 6u + (uint32_t)l4_len;
        const uint8_t *l4 = frame + 34;
        for (uint16_t i = 0; i + 1 < l4_len; i += 2) {
            tsum += ba_net_word(l4 + i);
        }
        if (l4_len & 1u) {
            tsum += (uint32_t)l4[l4_len - 1] << 8;
        }
        while (tsum >> 16) tsum = (tsum & 0xffffu) + (tsum >> 16);
        ba_net_word_set(frame + 50, (uint16_t)(~tsum));
    }
}

static void ba_guest_net_connect_relay(ba_guest_net *n) {
    if (n->relay_tried) return;
    n->relay_tried = true;
    n->relay_fd = -1;
    n->has_self_ip = false;
    const char *sip = getenv("BLOODAINER_SELF_IP");
    if (sip && sip[0] != '\0') {
        unsigned a = 0, b = 0, c = 0, d = 0;
        if (sscanf(sip, "%u.%u.%u.%u", &a, &b, &c, &d) == 4 &&
            a <= 255 && b <= 255 && c <= 255 && d <= 255) {
            n->self_ip[0] = (uint8_t)a;
            n->self_ip[1] = (uint8_t)b;
            n->self_ip[2] = (uint8_t)c;
            n->self_ip[3] = (uint8_t)d;
            n->has_self_ip = true;
        }
    }
    const char *path = getenv("BLOODAINER_NET_SOCK");
    if (!path || path[0] == '\0' || strlen(path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) return;
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, path, sizeof(addr.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    (void)fcntl(fd, F_SETFD, FD_CLOEXEC);
    n->relay_fd = fd;
    if (getenv("BLOODAINER_NET_DEBUG")) {
        fprintf(stderr, "[net-debug] relay connected sock=%s fd=%d has_self_ip=%d\n", path, fd, n->has_self_ip);
    }
}

static bool ba_guest_net_try_relay_tx(ba_guest_net *n, const uint8_t *frame, size_t size) {
    if (size < 34 || size > BA_NET_FRAME) return false;
    bool is_10_89 = (ba_net_word(frame + 12) == 0x0800 && frame[14] == 0x45 &&
                     frame[30] == 10 && frame[31] == 89);
    if (!is_10_89) return false;
    ba_guest_net_connect_relay(n);
    if (n->relay_fd < 0) return false;
    uint8_t pkt[2 + BA_NET_FRAME];
    pkt[0] = (uint8_t)(size >> 8);
    pkt[1] = (uint8_t)(size & 0xff);
    memcpy(pkt + 2, frame, size);
    if (n->has_self_ip) {
        memcpy(pkt + 2 + 26, n->self_ip, 4);
        ba_net_recompute_l3_l4_cksum(pkt + 2, size);
    }
    ssize_t sent = send(n->relay_fd, pkt, size + 2, MSG_NOSIGNAL);
    if (getenv("BLOODAINER_NET_DEBUG")) {
        fprintf(stderr, "[net-debug] relay tx dst=%u.%u.%u.%u proto=%u len=%zu sent=%zd\n",
                pkt[2 + 30], pkt[2 + 31], pkt[2 + 32], pkt[2 + 33], pkt[2 + 23], size, sent);
    }
    return sent == (ssize_t)(size + 2);
}

static void ba_guest_net_tx(ba_guest_net *n, const uint8_t *frame, size_t size) {
    if (getenv("BLOODAINER_NET_DEBUG") && size >= 14) {
        fprintf(stderr, "[net-debug] tx eth=0x%04x len=%zu\n", ba_net_word(frame + 12), size);
    }
    if (ba_guest_net_try_dns_reply(n, frame, size)) {
        return;
    }
    if (ba_guest_net_try_relay_tx(n, frame, size)) {
        return;
    }
    int cls = ba_guest_net_classify(frame, size, n->host_port, n->tcp_port, n->published_port);
    if (getenv("BLOODAINER_NET_DEBUG") && size >= 54 && ba_net_word(frame + 12) == 0x0800 && frame[23] == 6) {
        size_t ihl = (size_t)(frame[14] & 0x0f) * 4u;
        if (14 + ihl + 14 <= size) {
            fprintf(stderr, "[net-debug] tx-tcp dst=%u.%u.%u.%u sport=%u dport=%u flags=0x%02x len=%zu cls=%d\n",
                    frame[30], frame[31], frame[32], frame[33],
                    ba_net_word(frame + 14 + ihl), ba_net_word(frame + 14 + ihl + 2),
                    frame[14 + ihl + 13], size, cls);
        }
    }
    switch (cls) {
        case 1:
            if (n->backend_fd >= 0) {
                if (send(n->backend_fd, frame, size, 0) == (ssize_t)size) return;
                break;
            }
            if (!n->pending_len &&
                ba_net_build_arp_reply(frame, size, n->pending, sizeof(n->pending)) == 42) {
                n->pending_len = 42;
                return;
            }
            break;
        case 2: {
            const uint16_t port = ba_net_word(frame + 34);
            size_t len = ba_net_word(frame + 38) - 8u;
            if ((!n->guest_port || n->guest_port == port) &&
                send(n->fd, frame + 42, len, 0) == (ssize_t)len) {
                n->guest_port = port;
                return;
            }
            break;
        }
        case 3:
            if (send(n->backend_fd, frame, size, 0) == (ssize_t)size) return;
            break;
        default: break;
    }
    n->drops++;
}

static void ba_guest_net_receive(ba_guest_net *n) {
    if (n->pending_len) return;
    if (!n->relay_tried) ba_guest_net_connect_relay(n);
    if (n->relay_fd >= 0) {
        uint8_t hdr[2];
        ssize_t hr = recv(n->relay_fd, hdr, 2, MSG_PEEK);
        if (hr == 2) {
            uint16_t flen = ba_net_word(hdr);
            if (flen > 0 && flen <= sizeof(n->pending)) {
                ssize_t tr = recv(n->relay_fd, hdr, 2, 0);
                if (tr == 2) {
                    ssize_t br = recv(n->relay_fd, n->pending, flen, MSG_WAITALL);
                    if (br == (ssize_t)flen) {
                        if (getenv("BLOODAINER_NET_DEBUG") && flen >= 34) {
                            fprintf(stderr, "[net-debug] relay rx src=%u.%u.%u.%u dst=%u.%u.%u.%u proto=%u len=%u\n",
                                    n->pending[26], n->pending[27], n->pending[28], n->pending[29],
                                    n->pending[30], n->pending[31], n->pending[32], n->pending[33],
                                    n->pending[23], flen);
                        }
                        if (n->has_self_ip && flen >= 34 && ba_net_word(n->pending + 12) == 0x0800 && n->pending[14] == 0x45) {
                            if (memcmp(n->pending + 30, n->self_ip, 4) != 0) {
                                return; // not addressed to this guest
                            }
                            static const uint8_t guest_mac[6] = {0x02, 0x42, 0xba, 0x00, 0x00, 0x02};
                            static const uint8_t gw_mac[6] = {0x02, 0x42, 0xba, 0x00, 0x00, 0x01};
                            static const uint8_t guest_ip[4] = {10, 0, 2, 15};
                            memcpy(n->pending, guest_mac, 6);
                            memcpy(n->pending + 6, gw_mac, 6);
                            memcpy(n->pending + 30, guest_ip, 4);
                            ba_net_recompute_l3_l4_cksum(n->pending, flen);
                            if (getenv("BLOODAINER_NET_DEBUG")) {
                                fprintf(stderr, "[net-debug] rx rewritten dst=%u.%u.%u.%u sport=%u dport=%u flags=0x%02x cksum=0x%04x ipck=0x%04x\n",
                                        n->pending[30], n->pending[31], n->pending[32], n->pending[33],
                                        ba_net_word(n->pending + 34), ba_net_word(n->pending + 36),
                                        n->pending[47], ba_net_word(n->pending + 50), ba_net_word(n->pending + 24));
                            }
                        }
                        n->pending_len = flen;
                        return;
                    }
                }
            }
        }
    }
    if (n->backend_fd >= 0) {
        ssize_t nbytes = recv(n->backend_fd, n->pending, sizeof(n->pending), 0);
        if (nbytes > 0) {
            n->pending_len = (size_t)nbytes;
            return;
        }
    }
    if (!n->guest_port) return;
    uint8_t *frame = n->pending;
    struct iovec iov = {.iov_base = frame + 42, .iov_len = sizeof(n->pending) - 42};
    struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1};
    ssize_t len = recvmsg(n->fd, &msg, 0);
    if (len < 0) return;
    if (msg.msg_flags & MSG_TRUNC) {
        n->drops++;
        return;
    }
    static const uint8_t header[] = {
        2,0x42,0xba,0,0,2, 2,0x42,0xba,0,0,1, 8,0,
        0x45,0,0,0, 0,0,0x40,0, 64,17,0,0, 10,0,2,2, 10,0,2,15,
        0,0,0,0,0,0,0,0
    };
    memcpy(frame, header, sizeof(header));
    ba_net_word_set(frame + 16, 28 + len);
    uint32_t sum = 0;
    for (unsigned i = 14; i < 34; i += 2) sum += ba_net_word(frame + i);
    sum = (sum & 0xffffu) + (sum >> 16);
    ba_net_word_set(frame + 24, ~(uint16_t)sum);
    ba_net_word_set(frame + 34, n->host_port);
    ba_net_word_set(frame + 36, n->guest_port);
    ba_net_word_set(frame + 38, 8 + len);
    n->pending_len = 42 + len;
}

// Validate the complete chain before any write or host I/O.
static int ba_guest_net_queue(ba_guest_net *n, unsigned queue, uint8_t *ram,
                              uint64_t base, uint64_t size) {
    ba_report_queue *q = &n->queues[queue];
    if (!q->ready || (n->status & 15) != 15 || (n->status & 0xc0)) return 0;
    const uint32_t count = q->count;
    if (!count || count > BA_REPORT_QUEUE_CAP || (count & (count - 1)) ||
        (q->desc & 15) || (q->avail & 1) || (q->used & 3)) return -1;
    const ba_report_range rings[] = {
        {q->desc, q->desc + count * 16},
        {q->avail, q->avail + 4 + count * 2},
        {q->used, q->used + 4 + count * 8}
    };
    for (unsigned i = 0; i < 3; ++i) {
        if (rings[i].end < rings[i].start ||
            !ba_report_within(rings[i].start, rings[i].end - rings[i].start, base, size)) return -1;
        for (unsigned j = 0; j < i; ++j)
            if (ba_report_overlap(rings[i], rings[j])) return -1;
    }
    const uint8_t *descs = ram + (q->desc - base);
    const uint8_t *avail = ram + (q->avail - base);
    uint8_t *used = ram + (q->used - base);
    const uint16_t available = (uint16_t)(ba_report_get16(avail + 2) - q->completed);
    if (available > count) return -1;
    for (unsigned entry = 0; entry < available && (queue || n->pending_len); ++entry) {
        uint8_t bytes[BA_NET_HEADER + BA_NET_FRAME] = {0};
        ba_report_range chain[BA_REPORT_QUEUE_CAP];
        const uint16_t head = ba_report_get16(avail + 4 + 2 * (q->completed % count));
        uint16_t index = head;
        unsigned parts = 0;
        uint64_t length = 0;
        bool visited[BA_REPORT_QUEUE_CAP] = {0};
        for (;;) {
            if (index >= count || visited[index]) return -1;
            visited[index] = true;
            const uint8_t *d = descs + 16 * index;
            const uint64_t address = ba_report_load(d, 8);
            const uint32_t len = (uint32_t)ba_report_load(d + 8, 4);
            const uint16_t flags = ba_report_get16(d + 12);
            if ((flags & ~1u) != (queue ? 0u : 2u) ||
                !ba_report_within(address, len, base, size)) return -1;
            ba_report_range part = {address, address + len};
            if (!queue) {
                for (unsigned j = 0; j < 3; ++j)
                    if (ba_report_overlap(part, rings[j])) return -1;
                for (unsigned j = 0; j < parts; ++j)
                    if (ba_report_overlap(part, chain[j])) return -1;
            }
            chain[parts++] = part;
            length += len;
            if (!(flags & 1)) break;
            index = ba_report_get16(d + 14);
        }
        uint32_t written = 0;
        if (queue && length >= BA_NET_HEADER && length <= sizeof(bytes)) {
            size_t off = 0;
            for (unsigned i = 0; i < parts; ++i) {
                size_t len = chain[i].end - chain[i].start;
                memcpy(bytes + off, ram + (chain[i].start - base), len);
                off += len;
            }
            if (bytes[0] == 0 && bytes[1] == 0)
                ba_guest_net_tx(n, bytes + BA_NET_HEADER, length - BA_NET_HEADER);
            else n->drops++;
            n->tx++;
        } else if (!queue && length >= BA_NET_HEADER + n->pending_len) {
            bytes[10] = 1;
            memcpy(bytes + BA_NET_HEADER, n->pending, n->pending_len);
            written = BA_NET_HEADER + (uint32_t)n->pending_len;
            size_t off = 0;
            for (unsigned i = 0; i < parts && off < written; ++i) {
                size_t len = chain[i].end - chain[i].start;
                if (len > written - off) len = written - off;
                memcpy(ram + (chain[i].start - base), bytes + off, len);
                off += len;
            }
            n->rx++;
            n->pending_len = 0;
        } else {
            n->drops++;
        }
        uint8_t *element = used + 4 + 8 * (q->completed % count);
        ba_report_store(element, head, 4);
        ba_report_store(element + 4, written, 4);
        atomic_thread_fence(memory_order_release);
        ba_report_store(used + 2, ++q->completed, 2);
        if (!(ba_report_get16(avail) & 1)) n->interrupt = 1;
    }
    return 0;
}

static int ba_guest_net_service(ba_guest_net *n, uint8_t *ram, uint64_t base, uint64_t size) {
    ba_guest_net_receive(n);
    if (ba_guest_net_queue(n, 0, ram, base, size) ||
        ba_guest_net_queue(n, 1, ram, base, size) ||
        ba_guest_net_queue(n, 0, ram, base, size)) return -1;
    return hv_gic_set_spi(51, n->interrupt != 0) == HV_SUCCESS ? 0 : -1;
}
#endif
