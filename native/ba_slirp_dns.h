// Bounded UDP address-query bridge to the asynchronous macOS system resolver.
#ifndef BA_SLIRP_DNS_H
#define BA_SLIRP_DNS_H
#include <dns_sd.h>

typedef struct {
    DNSServiceRef ref;
    uint8_t reply[512];
    size_t length;
    unsigned answers;
    int64_t deadline;
    bool done;
} ba_slirp_dns;

static uint16_t dns_word(const uint8_t *p) {
    return ((uint16_t)p[0] << 8) | p[1];
}

static void dns_put(uint8_t *p, uint16_t word) {
    p[0] = word >> 8;
    p[1] = word;
}

static void dns_answer(DNSServiceRef ref, DNSServiceFlags flags, uint32_t index,
                       DNSServiceErrorType error, const char *name,
                       const struct sockaddr *addr, uint32_t ttl, void *context) {
    (void)ref; (void)index; (void)name;
    ba_slirp_dns *q = context;
    if (error || !addr) {
        if (!q->answers) q->reply[45] |= error == kDNSServiceErr_NoSuchRecord ? 3 : 2;
        q->done = true;
        return;
    }
    size_t size = addr->sa_family == AF_INET ? 4 : addr->sa_family == AF_INET6 ? 16 : 0;
    if (size && (flags & kDNSServiceFlagsAdd) && q->length + 12 + size <= sizeof(q->reply)) {
        uint8_t *rr = q->reply + q->length;
        dns_put(rr, 0xc00c);
        dns_put(rr + 2, size == 4 ? 1 : 28);
        dns_put(rr + 4, 1);
        dns_put(rr + 6, ttl >> 16);
        dns_put(rr + 8, ttl);
        dns_put(rr + 10, size);
        memcpy(rr + 12, size == 4 ? (const void *)&((const struct sockaddr_in *)addr)->sin_addr
                                  : (const void *)&((const struct sockaddr_in6 *)addr)->sin6_addr, size);
        q->length += 12 + size;
        q->answers++;
    }
    q->done = !(flags & kDNSServiceFlagsMoreComing);
}

static bool dns_start(ba_slirp_dns *q, const uint8_t *frame, size_t length, int64_t now) {
    if (q->ref || length < 59 || length > 512 || dns_word(frame + 46) != 1 ||
        (dns_word(frame + 44) & 0xf800)) return false;
    char host[256];
    size_t p = 54, out = 0;
    while (p < length && frame[p]) {
        unsigned label = frame[p++];
        if (label > 63 || p + label >= length || out + label + 1 >= sizeof(host)) return false;
        for (unsigned i = 0; i < label; i++) {
            uint8_t c = frame[p++];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_')) return false;
            host[out++] = (char)c;
        }
        host[out++] = '.';
    }
    if (!out || p + 5 > length || dns_word(frame + p + 3) != 1) return false;
    host[out] = 0;
    uint16_t type = dns_word(frame + p + 1);
    if (type != 1 && type != 28) return false;
    q->length = p + 5;
    memcpy(q->reply, frame, q->length);
    static const uint8_t gateway_mac[] = {0x52,0x55,10,0,2,2};
    memcpy(q->reply, frame + 6, 6);
    memcpy(q->reply + 6, gateway_mac, 6);
    memcpy(q->reply + 26, frame + 30, 4);
    memcpy(q->reply + 30, frame + 26, 4);
    dns_put(q->reply + 34, 53);
    dns_put(q->reply + 36, dns_word(frame + 34));
    dns_put(q->reply + 40, 0); // IPv4 UDP checksum optional.
    q->reply[44] |= 0x80;
    q->reply[45] = 0x80;
    memset(q->reply + 48, 0, 6);
    q->answers = 0;
    q->done = false;
    q->deadline = now + 3000000000LL;
    return DNSServiceGetAddrInfo(&q->ref, kDNSServiceFlagsTimeout, 0,
             type == 1 ? kDNSServiceProtocol_IPv4 : kDNSServiceProtocol_IPv6,
             host, dns_answer, q) == kDNSServiceErr_NoError;
}

static size_t dns_finish(ba_slirp_dns *q, bool failed) {
    DNSServiceRefDeallocate(q->ref);
    q->ref = NULL;
    if (failed && !q->answers) q->reply[45] |= 2;
    q->reply[22] = 64;
    dns_put(q->reply + 48, q->answers);
    dns_put(q->reply + 16, q->length - 14);
    dns_put(q->reply + 38, q->length - 34);
    dns_put(q->reply + 24, 0);
    uint32_t sum = 0;
    for (unsigned i = 14; i < 34; i += 2) sum += dns_word(q->reply + i);
    sum = (sum & 0xffff) + (sum >> 16);
    dns_put(q->reply + 24, (uint16_t)~sum);
    return q->length;
}
#endif
