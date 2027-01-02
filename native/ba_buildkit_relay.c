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
    BA_SESSION_MAX_VAL = 256,
    BA_GRPC_LPM_HEADER_LEN = 5,
    BA_H2_FRAME_HEADER_LEN = 9,
    BA_H2_FRAME_TYPE_DATA = 0x00,
    BA_H2_FRAME_TYPE_HEADERS = 0x01,
    BA_H2_FRAME_TYPE_RST_STREAM = 0x03,
    BA_H2_FRAME_TYPE_SETTINGS = 0x04,
    BA_H2_FRAME_TYPE_PING = 0x06,
    BA_H2_FRAME_TYPE_GOAWAY = 0x07,
    BA_H2_FRAME_TYPE_WINDOW_UPDATE = 0x08,
    BA_H2_FRAME_TYPE_CONTINUATION = 0x09,
    BA_H2_FLAG_END_STREAM = 0x01,
    BA_H2_FLAG_ACK = 0x01,
    BA_H2_FLAG_END_HEADERS = 0x04,
    BA_H2_FLAG_PADDED = 0x08,
    BA_H2_FLAG_PRIORITY = 0x20,
    BA_H2_MAX_HDR_BLOCK = 16384,
    BA_BYTESMSG_MAX_PAYLOAD = BA_RELAY_BUF_SIZE,
    BA_SESSION_MAX_CHUNK = 16000,
    BA_SESSION_MAX_FRAME = BA_SESSION_MAX_CHUNK + 32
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

static int hpack_write_int7(uint8_t *out, size_t cap, size_t *pos, size_t value) {
    /* RFC 7541 Section 5.1 integer encoding with 7-bit prefix (H=0). */
    if (value < 127) {
        if (*pos + 1 > cap) return -1;
        out[(*pos)++] = (uint8_t)value;
        return 0;
    }
    if (*pos + 1 > cap) return -1;
    out[(*pos)++] = 0x7Fu;
    value -= 127;
    while (value >= 128) {
        if (*pos + 1 > cap) return -1;
        out[(*pos)++] = (uint8_t)((value & 0x7Fu) | 0x80u);
        value >>= 7;
    }
    if (*pos + 1 > cap) return -1;
    out[(*pos)++] = (uint8_t)value;
    return 0;
}

static int hpack_write_literal(uint8_t *out, size_t cap, size_t *pos,
                               const char *name, const char *value) {
    size_t nlen = strlen(name);
    size_t vlen = strlen(value);
    if (nlen >= BA_SESSION_MAX_KEY || vlen >= BA_SESSION_MAX_VAL) return -1;
    /* RFC 7541 literal without indexing (0x00). */
    if (*pos + 1 > cap) return -1;
    out[(*pos)++] = 0x00;
    if (hpack_write_int7(out, cap, pos, nlen) != 0) return -1;
    if (*pos + nlen > cap) return -1;
    memcpy(out + *pos, name, nlen);
    *pos += nlen;
    if (hpack_write_int7(out, cap, pos, vlen) != 0) return -1;
    if (*pos + vlen > cap) return -1;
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

static size_t varint_encoded_len(uint64_t v) {
    size_t n = 1;
    while (v >= 0x80u) {
        v >>= 7;
        n++;
    }
    return n;
}

/* Encode protobuf BytesMessage { bytes data = 1; } (tag 0x0A + varint len + data).
 * Returns bytes written, or -1 on invalid input, oversize payload, or overflow. */
int ba_buildkit_bytesmsg_encode(const uint8_t *data, size_t data_len, uint8_t *out, size_t cap) {
    if (!out) return -1;
    if (data_len > 0 && !data) return -1;
    if (data_len > (size_t)BA_BYTESMSG_MAX_PAYLOAD) return -1;

    size_t vlen = varint_encoded_len((uint64_t)data_len);
    size_t hdr_len = 1 + vlen;
    if (cap < hdr_len || data_len > cap - hdr_len) return -1;

    size_t pos = 0;
    out[pos++] = 0x0A; /* field 1, wire type 2 (length-delimited) */
    uint64_t v = (uint64_t)data_len;
    while (v >= 0x80u) {
        out[pos++] = (uint8_t)((v & 0x7Fu) | 0x80u);
        v >>= 7;
    }
    out[pos++] = (uint8_t)v;
    if (data_len > 0) {
        memcpy(out + pos, data, data_len);
        pos += data_len;
    }
    return (int)pos;
}

/* Decode protobuf BytesMessage { bytes data = 1; } from [in, in + in_len).
 * Sets *data_out and *data_len_out (pointing into in; no heap allocation).
 * Accepts proto3 omitted empty message (in_len == 0) and explicit 0x0A 0x00.
 * Returns bytes consumed, or -1 on truncation, bad tag, overflow, or oversize. */
int ba_buildkit_bytesmsg_decode(const uint8_t *in, size_t in_len,
                                const uint8_t **data_out, size_t *data_len_out) {
    if (!data_out || !data_len_out || !in) return -1;
    if (in_len == 0) {
        *data_out = in;
        *data_len_out = 0;
        return 0;
    }
    if (in[0] != 0x0A) return -1;

    uint64_t val = 0;
    size_t shift = 0;
    size_t pos = 1;
    int done = 0;
    while (pos < in_len) {
        uint8_t b = in[pos++];
        if (shift >= 64 || (shift == 63 && (b & 0x7Fu) > 1u)) return -1;
        /* Reject overlong (non-canonical) varint: trailing 0x00 continuation byte. */
        if (shift > 0 && b == 0) return -1;
        val |= ((uint64_t)(b & 0x7Fu)) << shift;
        if ((b & 0x80u) == 0) {
            done = 1;
            break;
        }
        shift += 7;
    }
    if (!done) return -1;
    if (val > (uint64_t)BA_BYTESMSG_MAX_PAYLOAD) return -1;
    if (val > (uint64_t)(in_len - pos)) return -1;

    *data_out = in + pos;
    *data_len_out = (size_t)val;
    return (int)(pos + (size_t)val);
}

/* Translate a protobuf Exporter message type field (field 1, string type = 1)
 * using ba_buildkit_exporter_translate(). Writes the translated message into
 * [out, out + cap). Returns bytes written on success, or -1 on malformed or
 * unsupported exporter. */
int ba_buildkit_exporter_translate_pb(const uint8_t *in, size_t in_len,
                                      uint8_t *out, size_t cap) {
    if (!in || in_len < 2 || !out) return -1;
    if (in[0] != 0x0A) return -1;
    const uint8_t *name_ptr = NULL;
    size_t name_len = 0;
    int consumed = ba_buildkit_bytesmsg_decode(in, in_len, &name_ptr, &name_len);
    if (consumed < 0 || name_len == 0 || name_len >= 64) return -1;

    char name_buf[64];
    memcpy(name_buf, name_ptr, name_len);
    name_buf[name_len] = '\0';
    const char *mapped = ba_buildkit_exporter_translate(name_buf);
    if (!mapped) return -1;

    size_t mapped_len = strlen(mapped);
    int head_n = ba_buildkit_bytesmsg_encode((const uint8_t *)mapped, mapped_len, out, cap);
    if (head_n < 0) return -1;

    size_t rest_len = in_len - (size_t)consumed;
    if (rest_len > cap - (size_t)head_n) return -1;
    if (rest_len > 0) {
        memcpy(out + head_n, in + consumed, rest_len);
    }
    return (int)((size_t)head_n + rest_len);
}

/* Encode a 5-byte gRPC Length-Prefixed-Message ([compressed=0][u32 BE len]) + payload.
 * Returns bytes written, or -1 on invalid input, oversize payload, or overflow. */
int ba_buildkit_grpc_lpm_encode(const uint8_t *msg, size_t msg_len, uint8_t *out, size_t cap) {
    if (!out) return -1;
    if (msg_len > 0 && !msg) return -1;
    if (msg_len > (size_t)BA_BYTESMSG_MAX_PAYLOAD) return -1;
    if (cap < (size_t)BA_GRPC_LPM_HEADER_LEN || msg_len > cap - (size_t)BA_GRPC_LPM_HEADER_LEN) {
        return -1;
    }

    out[0] = 0x00; /* uncompressed */
    out[1] = (uint8_t)((msg_len >> 24) & 0xFFu);
    out[2] = (uint8_t)((msg_len >> 16) & 0xFFu);
    out[3] = (uint8_t)((msg_len >> 8) & 0xFFu);
    out[4] = (uint8_t)(msg_len & 0xFFu);
    if (msg_len > 0) {
        memcpy(out + BA_GRPC_LPM_HEADER_LEN, msg, msg_len);
    }
    return (int)((size_t)BA_GRPC_LPM_HEADER_LEN + msg_len);
}

/* Decode a 5-byte gRPC Length-Prefixed-Message header + payload.
 * Rejects compressed flag != 0, oversized lengths, and truncated input.
 * Returns bytes consumed, or -1 on error. */
int ba_buildkit_grpc_lpm_decode(const uint8_t *in, size_t in_len,
                                const uint8_t **msg_out, size_t *msg_len_out) {
    if (!in || !msg_out || !msg_len_out || in_len < (size_t)BA_GRPC_LPM_HEADER_LEN) return -1;
    if (in[0] != 0x00) return -1;

    uint32_t msg_len = ((uint32_t)in[1] << 24) |
                       ((uint32_t)in[2] << 16) |
                       ((uint32_t)in[3] << 8) |
                       (uint32_t)in[4];
    if (msg_len > (uint32_t)BA_BYTESMSG_MAX_PAYLOAD) return -1;
    if ((size_t)msg_len > in_len - (size_t)BA_GRPC_LPM_HEADER_LEN) return -1;

    *msg_out = in + BA_GRPC_LPM_HEADER_LEN;
    *msg_len_out = (size_t)msg_len;
    return (int)((size_t)BA_GRPC_LPM_HEADER_LEN + (size_t)msg_len);
}

/* Encode an HTTP/2 DATA frame (9-byte header + payload).
 * Validates non-zero 31-bit stream ID and END_STREAM-only flags.
 * Returns bytes written, or -1 on error. */
int ba_buildkit_h2_data_encode(uint32_t stream_id, uint8_t flags,
                               const uint8_t *payload, size_t payload_len,
                               uint8_t *out, size_t cap) {
    if (!out) return -1;
    if (stream_id == 0 || stream_id > 0x7FFFFFFFu) return -1;
    if ((flags & ~BA_H2_FLAG_END_STREAM) != 0) return -1;
    if (payload_len > 0 && !payload) return -1;
    if (payload_len > (size_t)BA_BYTESMSG_MAX_PAYLOAD || payload_len > 0xFFFFFFu) return -1;
    if (cap < (size_t)BA_H2_FRAME_HEADER_LEN || payload_len > cap - (size_t)BA_H2_FRAME_HEADER_LEN) {
        return -1;
    }

    out[0] = (uint8_t)((payload_len >> 16) & 0xFFu);
    out[1] = (uint8_t)((payload_len >> 8) & 0xFFu);
    out[2] = (uint8_t)(payload_len & 0xFFu);
    out[3] = (uint8_t)BA_H2_FRAME_TYPE_DATA;
    out[4] = flags;
    out[5] = (uint8_t)((stream_id >> 24) & 0x7Fu);
    out[6] = (uint8_t)((stream_id >> 16) & 0xFFu);
    out[7] = (uint8_t)((stream_id >> 8) & 0xFFu);
    out[8] = (uint8_t)(stream_id & 0xFFu);
    if (payload_len > 0) {
        memcpy(out + BA_H2_FRAME_HEADER_LEN, payload, payload_len);
    }
    return (int)((size_t)BA_H2_FRAME_HEADER_LEN + payload_len);
}

/* Decode an HTTP/2 DATA frame (9-byte header + payload).
 * Rejects non-DATA frames, unknown/unsupported flags, stream ID 0, oversize, and truncation.
 * Returns bytes consumed, or -1 on error. */
int ba_buildkit_h2_data_decode(const uint8_t *in, size_t in_len,
                               uint32_t *stream_id_out, uint8_t *flags_out,
                               const uint8_t **payload_out, size_t *payload_len_out) {
    if (!in || !stream_id_out || !flags_out || !payload_out || !payload_len_out) return -1;
    if (in_len < (size_t)BA_H2_FRAME_HEADER_LEN) return -1;

    uint32_t len = ((uint32_t)in[0] << 16) |
                   ((uint32_t)in[1] << 8) |
                   (uint32_t)in[2];
    uint8_t type = in[3];
    uint8_t flags = in[4];
    uint32_t stream_id = (((uint32_t)in[5] & 0x7Fu) << 24) |
                         ((uint32_t)in[6] << 16) |
                         ((uint32_t)in[7] << 8) |
                         (uint32_t)in[8];

    if (type != (uint8_t)BA_H2_FRAME_TYPE_DATA) return -1;
    if ((flags & ~BA_H2_FLAG_END_STREAM) != 0) return -1;
    if (stream_id == 0) return -1;
    if (len > (uint32_t)BA_BYTESMSG_MAX_PAYLOAD) return -1;
    if ((size_t)len > in_len - (size_t)BA_H2_FRAME_HEADER_LEN) return -1;

    *stream_id_out = stream_id;
    *flags_out = flags;
    *payload_out = in + BA_H2_FRAME_HEADER_LEN;
    *payload_len_out = (size_t)len;
    return (int)((size_t)BA_H2_FRAME_HEADER_LEN + (size_t)len);
}

/* Wrap raw Control/Session bytes into HTTP/2 DATA(gRPC LPM(BytesMessage)).
 * Zero heap allocation. Returns bytes written, or -1 on error. */
int ba_buildkit_session_frame_encode(uint32_t stream_id, uint8_t flags,
                                     const uint8_t *data, size_t data_len,
                                     uint8_t *out, size_t cap) {
    if (!out) return -1;
    if (stream_id == 0 || stream_id > 0x7FFFFFFFu) return -1;
    if ((flags & ~BA_H2_FLAG_END_STREAM) != 0) return -1;
    if (data_len > 0 && !data) return -1;

    const size_t prefix = (size_t)BA_H2_FRAME_HEADER_LEN + (size_t)BA_GRPC_LPM_HEADER_LEN;
    if (cap < prefix) return -1;

    int bm_len = ba_buildkit_bytesmsg_encode(data, data_len, out + prefix, cap - prefix);
    if (bm_len < 0) return -1;

    size_t lpm_total = (size_t)BA_GRPC_LPM_HEADER_LEN + (size_t)bm_len;
    if (lpm_total > (size_t)BA_BYTESMSG_MAX_PAYLOAD || lpm_total > 0xFFFFFFu) return -1;

    uint8_t *lpm = out + BA_H2_FRAME_HEADER_LEN;
    lpm[0] = 0x00; /* uncompressed */
    lpm[1] = (uint8_t)(((size_t)bm_len >> 24) & 0xFFu);
    lpm[2] = (uint8_t)(((size_t)bm_len >> 16) & 0xFFu);
    lpm[3] = (uint8_t)(((size_t)bm_len >> 8) & 0xFFu);
    lpm[4] = (uint8_t)((size_t)bm_len & 0xFFu);

    out[0] = (uint8_t)((lpm_total >> 16) & 0xFFu);
    out[1] = (uint8_t)((lpm_total >> 8) & 0xFFu);
    out[2] = (uint8_t)(lpm_total & 0xFFu);
    out[3] = (uint8_t)BA_H2_FRAME_TYPE_DATA;
    out[4] = flags;
    out[5] = (uint8_t)((stream_id >> 24) & 0x7Fu);
    out[6] = (uint8_t)((stream_id >> 16) & 0xFFu);
    out[7] = (uint8_t)((stream_id >> 8) & 0xFFu);
    out[8] = (uint8_t)(stream_id & 0xFFu);

    return (int)((size_t)BA_H2_FRAME_HEADER_LEN + lpm_total);
}

/* Unwrap HTTP/2 DATA(gRPC LPM(BytesMessage)) into raw Control/Session bytes.
 * Enforces exact 1:1 framing (no trailing bytes in LPM or BytesMessage).
 * Returns total HTTP/2 frame bytes consumed, or -1 on error. */
int ba_buildkit_session_frame_decode(const uint8_t *in, size_t in_len,
                                     uint32_t *stream_id_out, uint8_t *flags_out,
                                     const uint8_t **data_out, size_t *data_len_out) {
    const uint8_t *h2_payload = NULL;
    size_t h2_payload_len = 0;
    int h2_consumed = ba_buildkit_h2_data_decode(in, in_len, stream_id_out, flags_out,
                                                 &h2_payload, &h2_payload_len);
    if (h2_consumed < 0) return -1;

    const uint8_t *lpm_msg = NULL;
    size_t lpm_msg_len = 0;
    int lpm_consumed = ba_buildkit_grpc_lpm_decode(h2_payload, h2_payload_len,
                                                   &lpm_msg, &lpm_msg_len);
    if (lpm_consumed < 0 || (size_t)lpm_consumed != h2_payload_len) return -1;

    int bm_consumed = ba_buildkit_bytesmsg_decode(lpm_msg, lpm_msg_len, data_out, data_len_out);
    if (bm_consumed < 0 || (size_t)bm_consumed != lpm_msg_len) return -1;

    return h2_consumed;
}

typedef struct {
    uint8_t buf[BA_RELAY_BUF_SIZE];
    size_t head;
    size_t tail;
    size_t used;
} ba_ring_t;

typedef struct {
    uint8_t g_rx[BA_RELAY_BUF_SIZE];
    size_t g_rx_len;
    uint8_t g_lpm[BA_RELAY_BUF_SIZE];
    size_t g_lpm_len;
    uint8_t g_hdr_buf[BA_H2_MAX_HDR_BLOCK];
    size_t g_hdr_len;
    int g_hdr_active;
    int g_hdr_end_stream;
    int g_hdr_overflow;
    int grpc_status_seen;
    int grpc_status;
    int c_end_stream_sent;
    int g_end_stream_seen;
    int bridge_err;
    uint64_t c_frames_encoded;
    uint64_t g_frames_decoded;
} ba_session_bridge_t;

typedef struct {
    int client_fd;
    int guest_fd;
    int idle_timeout_ms;
    ba_ring_t c2g;
    ba_ring_t g2c;
    ba_session_bridge_t *bridge;
} ba_relay_session_t;

static pthread_mutex_t g_relay_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_active_relays = 0;
static int g_last_grpc_status_seen = 0;
static int g_last_grpc_status = 0;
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

static void h2_encode_settings_ack(uint8_t out[9]) {
    memset(out, 0, 9);
    out[3] = (uint8_t)BA_H2_FRAME_TYPE_SETTINGS;
    out[4] = (uint8_t)BA_H2_FLAG_ACK;
}

static void h2_encode_ping_ack(const uint8_t payload[8], uint8_t out[17]) {
    memset(out, 0, 9);
    out[2] = 8;
    out[3] = (uint8_t)BA_H2_FRAME_TYPE_PING;
    out[4] = (uint8_t)BA_H2_FLAG_ACK;
    memcpy(out + 9, payload, 8);
}

static void h2_encode_window_update(uint32_t stream_id, uint32_t inc, uint8_t out[13]) {
    memset(out, 0, 13);
    out[2] = 4;
    out[3] = (uint8_t)BA_H2_FRAME_TYPE_WINDOW_UPDATE;
    out[5] = (uint8_t)((stream_id >> 24) & 0x7Fu);
    out[6] = (uint8_t)((stream_id >> 16) & 0xFFu);
    out[7] = (uint8_t)((stream_id >> 8) & 0xFFu);
    out[8] = (uint8_t)(stream_id & 0xFFu);
    out[9] = (uint8_t)((inc >> 24) & 0x7Fu);
    out[10] = (uint8_t)((inc >> 16) & 0xFFu);
    out[11] = (uint8_t)((inc >> 8) & 0xFFu);
    out[12] = (uint8_t)(inc & 0xFFu);
}

static int hpack_read_int(const uint8_t *buf, size_t len, size_t *pos,
                          uint8_t prefix_bits, uint64_t *val_out) {
    if (!buf || !pos || !val_out || *pos >= len) return -1;
    if (prefix_bits < 1 || prefix_bits > 8) return -1;
    uint8_t mask = (prefix_bits == 8) ? 0xFFu : (uint8_t)((1u << prefix_bits) - 1u);
    uint64_t val = (uint64_t)(buf[(*pos)++] & mask);
    if (val < (uint64_t)mask) {
        *val_out = val;
        return 0;
    }
    uint64_t mult = 0;
    while (*pos < len) {
        uint8_t b = buf[(*pos)++];
        if (mult >= 63) return -1;
        uint64_t add = (uint64_t)(b & 0x7Fu);
        if (add > ((UINT64_MAX - val) >> mult)) return -1;
        val += add << mult;
        if ((b & 0x80u) == 0) {
            *val_out = val;
            return 0;
        }
        mult += 7;
    }
    return -1;
}

static int hpack_read_str(const uint8_t *buf, size_t len, size_t *pos,
                          const uint8_t **str_out, size_t *str_len_out, int *is_huff_out) {
    if (!buf || !pos || !str_out || !str_len_out || !is_huff_out || *pos >= len) return -1;
    int is_huff = (buf[*pos] & 0x80u) != 0 ? 1 : 0;
    uint64_t slen = 0;
    if (hpack_read_int(buf, len, pos, 7, &slen) != 0) return -1;
    if (slen > (uint64_t)(len - *pos)) return -1;
    *str_out = buf + *pos;
    *str_len_out = (size_t)slen;
    *is_huff_out = is_huff;
    *pos += (size_t)slen;
    return 0;
}

static int parse_grpc_status_value(const uint8_t *val, size_t vlen, int is_huff, int *status_out) {
    /* Fail closed on Huffman-encoded values because we cannot confirm status == 0 without decoding. */
    if (is_huff || !val || vlen == 0 || vlen > 10 || !status_out) return -1;
    uint64_t v = 0;
    for (size_t i = 0; i < vlen; i++) {
        if (val[i] < '0' || val[i] > '9') return -1;
        v = v * 10u + (uint64_t)(val[i] - '0');
        if (v > (uint64_t)0x7FFFFFFFu) return -1;
    }
    *status_out = (int)v;
    return 0;
}

/* Inspect an HPACK-encoded HEADERS/CONTINUATION block for a grpc-status trailer.
 * Zero heap allocation, strictly bounded. Sets *found_out = 1 when grpc-status is
 * present, with *status_out set to the parsed non-negative code or -2 if invalid.
 * Returns 0 on valid HPACK traversal, -1 on truncated/malformed HPACK block. */
int ba_buildkit_hpack_find_grpc_status(const uint8_t *block, size_t block_len,
                                       int *found_out, int *status_out) {
    if (!found_out || !status_out) return -1;
    *found_out = 0;
    *status_out = 0;
    if (block_len == 0) return 0;
    if (!block) return -1;

    size_t pos = 0;
    while (pos < block_len) {
        uint8_t b = block[pos];
        if ((b & 0x80u) != 0) {
            /* Indexed Header Field (RFC 7541 Section 6.1). */
            uint64_t idx = 0;
            if (hpack_read_int(block, block_len, &pos, 7, &idx) != 0 || idx == 0) return -1;
        } else if ((b & 0xE0u) == 0x20u) {
            /* Dynamic Table Size Update (RFC 7541 Section 6.3). */
            uint64_t sz = 0;
            if (hpack_read_int(block, block_len, &pos, 5, &sz) != 0) return -1;
        } else {
            /* Literal Header Field (Incremental 6-bit, Without/Never 4-bit). */
            uint8_t pbits = ((b & 0xC0u) == 0x40u) ? 6 : 4;
            uint64_t idx = 0;
            if (hpack_read_int(block, block_len, &pos, pbits, &idx) != 0) return -1;

            const uint8_t *name = NULL;
            size_t name_len = 0;
            int name_huff = 0;
            if (idx == 0) {
                if (hpack_read_str(block, block_len, &pos, &name, &name_len, &name_huff) != 0) {
                    return -1;
                }
            }

            const uint8_t *val = NULL;
            size_t val_len = 0;
            int val_huff = 0;
            if (hpack_read_str(block, block_len, &pos, &val, &val_len, &val_huff) != 0) {
                return -1;
            }

            if (idx == 0 && !name_huff && name_len == 11 &&
                ascii_casecmp_n((const char *)name, "grpc-status", 11) == 0) {
                int parsed = 0;
                *found_out = 1;
                if (parse_grpc_status_value(val, val_len, val_huff, &parsed) != 0) {
                    *status_out = -2;
                } else if (*status_out == 0) {
                    *status_out = parsed;
                }
            }
        }
    }
    return 0;
}

static void bridge_hdr_append(ba_session_bridge_t *b, const uint8_t *frag, size_t frag_len) {
    if (b->g_hdr_overflow || frag_len == 0) return;
    if (frag_len > (size_t)BA_H2_MAX_HDR_BLOCK - b->g_hdr_len) {
        b->g_hdr_overflow = 1;
        return;
    }
    memcpy(b->g_hdr_buf + b->g_hdr_len, frag, frag_len);
    b->g_hdr_len += frag_len;
}

static int bridge_hdr_finish(ba_session_bridge_t *b) {
    int end_stream = b->g_hdr_end_stream;
    int overflow = b->g_hdr_overflow;
    size_t hlen = b->g_hdr_len;
    b->g_hdr_active = 0;
    b->g_hdr_end_stream = 0;
    b->g_hdr_overflow = 0;
    b->g_hdr_len = 0;

    if (overflow) {
        b->bridge_err = 1;
        b->g_end_stream_seen = 1;
        return -1;
    }

    int found = 0;
    int status = 0;
    if (ba_buildkit_hpack_find_grpc_status(b->g_hdr_buf, hlen, &found, &status) != 0) {
        b->bridge_err = 1;
        b->g_end_stream_seen = 1;
        return -1;
    }
    if (found) {
        b->grpc_status_seen = 1;
        if (b->grpc_status == 0) {
            b->grpc_status = status;
        }
        if (status != 0) {
            b->bridge_err = 1;
            b->g_end_stream_seen = 1;
            return -1;
        }
    }
    if (end_stream) {
        b->g_end_stream_seen = 1;
    }
    return 0;
}

/* Drain complete gRPC LPM(BytesMessage) payloads from b->g_lpm into s->g2c.
 * Returns 1 if progress was made, 0 if waiting for data/backpressure, -1 on error. */
static int bridge_drain_lpm(ba_relay_session_t *s) {
    ba_session_bridge_t *b = s->bridge;
    int progress = 0;

    while (b->g_lpm_len >= (size_t)BA_GRPC_LPM_HEADER_LEN) {
        if (b->g_lpm[0] != 0x00) {
            b->bridge_err = 1;
            return -1;
        }
        uint32_t msg_len = ((uint32_t)b->g_lpm[1] << 24) |
                           ((uint32_t)b->g_lpm[2] << 16) |
                           ((uint32_t)b->g_lpm[3] << 8) |
                           (uint32_t)b->g_lpm[4];
        if (msg_len > (uint32_t)BA_BYTESMSG_MAX_PAYLOAD) {
            b->bridge_err = 1;
            return -1;
        }
        size_t need = (size_t)BA_GRPC_LPM_HEADER_LEN + (size_t)msg_len;
        if (need > BA_RELAY_BUF_SIZE) {
            b->bridge_err = 1;
            return -1;
        }
        if (b->g_lpm_len < need) break;

        const uint8_t *lpm_msg = NULL;
        size_t lpm_msg_len = 0;
        int lpm_consumed = ba_buildkit_grpc_lpm_decode(b->g_lpm, b->g_lpm_len,
                                                       &lpm_msg, &lpm_msg_len);
        if (lpm_consumed < 0) {
            b->bridge_err = 1;
            return -1;
        }

        const uint8_t *data_ptr = NULL;
        size_t data_len = 0;
        int bm_consumed = ba_buildkit_bytesmsg_decode(lpm_msg, lpm_msg_len,
                                                      &data_ptr, &data_len);
        if (bm_consumed < 0 || (size_t)bm_consumed != lpm_msg_len) {
            b->bridge_err = 1;
            return -1;
        }

        if (data_len > ring_free(&s->g2c)) break;
        if (data_len > 0) {
            (void)ring_push(&s->g2c, data_ptr, data_len);
        }

        size_t rem = b->g_lpm_len - (size_t)lpm_consumed;
        if (rem > 0) {
            memmove(b->g_lpm, b->g_lpm + lpm_consumed, rem);
        }
        b->g_lpm_len = rem;
        b->g_frames_decoded++;
        progress = 1;
    }
    return progress;
}

/* Parse HTTP/2 frames from buildkitd on b->g_rx, handling control frames and
 * unwrapping DATA(gRPC LPM(BytesMessage)) into raw HTTP/2 bytes on s->g2c.
 * Returns 1 if progress was made, 0 if waiting/backpressure, -1 on protocol error. */
static int bridge_pump_guest(ba_relay_session_t *s) {
    ba_session_bridge_t *b = s->bridge;
    int progress = 0;

    int dr = bridge_drain_lpm(s);
    if (dr < 0) return -1;
    if (dr > 0) progress = 1;

    while (b->g_rx_len >= (size_t)BA_H2_FRAME_HEADER_LEN) {
        uint32_t flen = ((uint32_t)b->g_rx[0] << 16) |
                        ((uint32_t)b->g_rx[1] << 8) |
                        (uint32_t)b->g_rx[2];
        uint8_t ftype = b->g_rx[3];
        uint8_t fflags = b->g_rx[4];
        uint32_t sid = (((uint32_t)b->g_rx[5] & 0x7Fu) << 24) |
                       ((uint32_t)b->g_rx[6] << 16) |
                       ((uint32_t)b->g_rx[7] << 8) |
                       (uint32_t)b->g_rx[8];
        if (flen > (uint32_t)BA_BYTESMSG_MAX_PAYLOAD) {
            b->bridge_err = 1;
            return -1;
        }
        size_t total = (size_t)BA_H2_FRAME_HEADER_LEN + (size_t)flen;
        if (total > BA_RELAY_BUF_SIZE) {
            b->bridge_err = 1;
            return -1;
        }
        if (b->g_rx_len < total) break;

        if (ftype == (uint8_t)BA_H2_FRAME_TYPE_SETTINGS) {
            if ((fflags & (uint8_t)BA_H2_FLAG_ACK) == 0) {
                if (ring_free(&s->c2g) < 9) break;
                uint8_t ack[9];
                h2_encode_settings_ack(ack);
                (void)ring_push(&s->c2g, ack, sizeof(ack));
            }
        } else if (ftype == (uint8_t)BA_H2_FRAME_TYPE_PING) {
            if (flen != 8) {
                b->bridge_err = 1;
                return -1;
            }
            if ((fflags & (uint8_t)BA_H2_FLAG_ACK) == 0) {
                if (ring_free(&s->c2g) < 17) break;
                uint8_t ack[17];
                h2_encode_ping_ack(b->g_rx + BA_H2_FRAME_HEADER_LEN, ack);
                (void)ring_push(&s->c2g, ack, sizeof(ack));
            }
        } else if (ftype == (uint8_t)BA_H2_FRAME_TYPE_GOAWAY) {
            b->g_end_stream_seen = 1;
        } else if (ftype == (uint8_t)BA_H2_FRAME_TYPE_RST_STREAM) {
            if (sid == 1) b->g_end_stream_seen = 1;
        } else if (ftype == (uint8_t)BA_H2_FRAME_TYPE_WINDOW_UPDATE) {
            if (flen != 4) {
                b->bridge_err = 1;
                return -1;
            }
        } else if (ftype == (uint8_t)BA_H2_FRAME_TYPE_HEADERS) {
            if (sid == 1) {
                const uint8_t *frag = b->g_rx + BA_H2_FRAME_HEADER_LEN;
                size_t frag_len = (size_t)flen;
                if ((fflags & (uint8_t)BA_H2_FLAG_PADDED) != 0) {
                    if (frag_len < 1) {
                        b->bridge_err = 1;
                        return -1;
                    }
                    size_t pad_len = frag[0];
                    frag++;
                    frag_len--;
                    if (pad_len > frag_len) {
                        b->bridge_err = 1;
                        return -1;
                    }
                    frag_len -= pad_len;
                }
                if ((fflags & (uint8_t)BA_H2_FLAG_PRIORITY) != 0) {
                    if (frag_len < 5) {
                        b->bridge_err = 1;
                        return -1;
                    }
                    frag += 5;
                    frag_len -= 5;
                }
                b->g_hdr_len = 0;
                b->g_hdr_overflow = 0;
                b->g_hdr_end_stream = (fflags & (uint8_t)BA_H2_FLAG_END_STREAM) != 0 ? 1 : 0;
                b->g_hdr_active = 1;
                bridge_hdr_append(b, frag, frag_len);
                if ((fflags & (uint8_t)BA_H2_FLAG_END_HEADERS) != 0) {
                    if (bridge_hdr_finish(b) < 0) return -1;
                }
            }
        } else if (ftype == (uint8_t)BA_H2_FRAME_TYPE_CONTINUATION) {
            if (sid == 1 && b->g_hdr_active) {
                bridge_hdr_append(b, b->g_rx + BA_H2_FRAME_HEADER_LEN, (size_t)flen);
                if ((fflags & (uint8_t)BA_H2_FLAG_END_HEADERS) != 0) {
                    if (bridge_hdr_finish(b) < 0) return -1;
                }
            }
        } else if (ftype == (uint8_t)BA_H2_FRAME_TYPE_DATA) {
            if (sid != 1) {
                b->bridge_err = 1;
                return -1;
            }
            /* Fast path: complete single LPM(BytesMessage) inside DATA frame. */
            const uint8_t *fast_ptr = NULL;
            size_t fast_len = 0;
            uint32_t dec_sid = 0;
            uint8_t dec_flags = 0;
            int fast_ok = (b->g_lpm_len == 0) &&
                          (ba_buildkit_session_frame_decode(b->g_rx, total, &dec_sid, &dec_flags,
                                                            &fast_ptr, &fast_len) == (int)total);
            if (fast_ok) {
                if (fast_len > ring_free(&s->g2c)) break;
                if (flen > 0 && ring_free(&s->c2g) < 26) break;
                if (fast_len > 0) {
                    (void)ring_push(&s->g2c, fast_ptr, fast_len);
                }
                if (flen > 0) {
                    uint8_t wu0[13], wu1[13];
                    h2_encode_window_update(0, flen, wu0);
                    h2_encode_window_update(1, flen, wu1);
                    (void)ring_push(&s->c2g, wu0, sizeof(wu0));
                    (void)ring_push(&s->c2g, wu1, sizeof(wu1));
                }
                b->g_frames_decoded++;
                if ((dec_flags & (uint8_t)BA_H2_FLAG_END_STREAM) != 0) {
                    b->g_end_stream_seen = 1;
                }
            } else {
                const uint8_t *dpay = NULL;
                size_t dlen = 0;
                int h2_n = ba_buildkit_h2_data_decode(b->g_rx, total, &dec_sid, &dec_flags,
                                                      &dpay, &dlen);
                if (h2_n < 0) {
                    b->bridge_err = 1;
                    return -1;
                }
                if (dlen > BA_RELAY_BUF_SIZE - b->g_lpm_len) break;
                if (dlen > 0 && ring_free(&s->c2g) < 26) break;
                if (dlen > 0) {
                    memcpy(b->g_lpm + b->g_lpm_len, dpay, dlen);
                    b->g_lpm_len += dlen;
                    uint8_t wu0[13], wu1[13];
                    h2_encode_window_update(0, (uint32_t)dlen, wu0);
                    h2_encode_window_update(1, (uint32_t)dlen, wu1);
                    (void)ring_push(&s->c2g, wu0, sizeof(wu0));
                    (void)ring_push(&s->c2g, wu1, sizeof(wu1));
                }
                if ((dec_flags & (uint8_t)BA_H2_FLAG_END_STREAM) != 0) {
                    b->g_end_stream_seen = 1;
                }
            }
        }
        /* RFC 7540 Section 4.1: unknown extension frame types are ignored. */

        size_t rem = b->g_rx_len - total;
        if (rem > 0) {
            memmove(b->g_rx, b->g_rx + total, rem);
        }
        b->g_rx_len = rem;
        progress = 1;

        dr = bridge_drain_lpm(s);
        if (dr < 0) return -1;
    }

    return progress;
}

static ssize_t bridge_recv_client(ba_relay_session_t *s) {
    uint8_t raw[BA_SESSION_MAX_CHUNK];
    uint8_t frame[BA_SESSION_MAX_FRAME];
    ssize_t n;
    do { n = recv(s->client_fd, raw, sizeof(raw), 0); } while (n < 0 && errno == EINTR);
    if (n <= 0) return n;

    int flen = ba_buildkit_session_frame_encode(1, 0x00, raw, (size_t)n, frame, sizeof(frame));
    if (flen <= 0 || (size_t)flen > ring_free(&s->c2g)) {
        s->bridge->bridge_err = 1;
        errno = EPROTO;
        return -1;
    }
    (void)ring_push(&s->c2g, frame, (size_t)flen);
    s->bridge->c_frames_encoded++;
    return n;
}

static void *relay_thread(void *arg) {
    ba_relay_session_t *s = (ba_relay_session_t *)arg;
    ba_session_bridge_t *b = s->bridge;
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

        if (b) {
            int pr = bridge_pump_guest(s);
            if (pr < 0) {
                exit_reason = (b->grpc_status_seen && b->grpc_status != 0)
                    ? "grpc_status_err"
                    : "bridge_proto_err";
                break;
            }
            if (pr > 0) last_activity = now_ms();
            if (client_eof && !b->c_end_stream_sent && ring_free(&s->c2g) >= 16) {
                uint8_t eos[32];
                int elen = ba_buildkit_session_frame_encode(1, (uint8_t)BA_H2_FLAG_END_STREAM,
                                                            NULL, 0, eos, sizeof(eos));
                if (elen > 0) {
                    (void)ring_push(&s->c2g, eos, (size_t)elen);
                    b->c_end_stream_sent = 1;
                    b->c_frames_encoded++;
                }
            }
            if (b->g_end_stream_seen) {
                guest_eof = 1;
            }
        }

        struct pollfd pfds[2];
        pfds[0].fd = s->client_fd;
        pfds[0].events = 0;
        pfds[0].revents = 0;
        pfds[1].fd = s->guest_fd;
        pfds[1].events = 0;
        pfds[1].revents = 0;

        if (b) {
            if (!client_eof && ring_free(&s->c2g) >= (size_t)BA_SESSION_MAX_FRAME) {
                pfds[0].events |= POLLIN;
            }
            if (ring_used(&s->g2c) > 0) pfds[0].events |= POLLOUT;
            if (!guest_eof && b->g_rx_len < BA_RELAY_BUF_SIZE) {
                pfds[1].events |= POLLIN;
            }
            if (ring_used(&s->c2g) > 0) pfds[1].events |= POLLOUT;

            if (client_eof && b->c_end_stream_sent && guest_eof &&
                b->g_lpm_len == 0 && ring_used(&s->c2g) == 0 && ring_used(&s->g2c) == 0) {
                break;
            }
        } else {
            if (!client_eof && ring_free(&s->c2g) > 0) pfds[0].events |= POLLIN;
            if (ring_used(&s->g2c) > 0) pfds[0].events |= POLLOUT;
            if (!guest_eof && ring_free(&s->g2c) > 0) pfds[1].events |= POLLIN;
            if (ring_used(&s->c2g) > 0) pfds[1].events |= POLLOUT;

            if (client_eof && guest_eof && ring_used(&s->c2g) == 0 && ring_used(&s->g2c) == 0) {
                break;
            }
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
            if (!client_eof && (!b || ring_free(&s->c2g) >= (size_t)BA_SESSION_MAX_FRAME) &&
                (b || ring_free(&s->c2g) > 0)) {
                ssize_t n = b ? bridge_recv_client(s) : ring_recv(&s->c2g, s->client_fd);
                if (n > 0) {
                    last_activity = now_ms();
                } else if (n == 0) {
                    client_eof = 1;
                } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                    if (b && b->bridge_err) exit_reason = "bridge_encode_err";
                    break;
                }
            } else if (pfds[0].revents & POLLHUP) {
                client_eof = 1;
            }
        }
        if (pfds[0].revents & POLLERR) break;

        if (pfds[1].revents & (POLLIN | POLLHUP)) {
            if (b) {
                if (!guest_eof && b->g_rx_len < BA_RELAY_BUF_SIZE) {
                    ssize_t n;
                    do {
                        n = recv(s->guest_fd, b->g_rx + b->g_rx_len,
                                 BA_RELAY_BUF_SIZE - b->g_rx_len, 0);
                    } while (n < 0 && errno == EINTR);
                    if (n > 0) {
                        b->g_rx_len += (size_t)n;
                        last_activity = now_ms();
                        if (bridge_pump_guest(s) < 0) {
                            exit_reason = (b->grpc_status_seen && b->grpc_status != 0)
                                ? "grpc_status_err"
                                : "bridge_proto_err";
                            break;
                        }
                        if (b->g_end_stream_seen) guest_eof = 1;
                    } else if (n == 0) {
                        guest_eof = 1;
                    } else if (errno != EAGAIN && errno != EWOULDBLOCK) {
                        break;
                    }
                } else if (pfds[1].revents & POLLHUP) {
                    guest_eof = 1;
                }
            } else {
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

        if (client_eof && (!b || b->c_end_stream_sent) && ring_used(&s->c2g) == 0 && !guest_shutdown_wr) {
            (void)shutdown(s->guest_fd, SHUT_WR);
            guest_shutdown_wr = 1;
        }
        if (guest_eof && (!b || b->g_lpm_len == 0) && ring_used(&s->g2c) == 0 && !client_shutdown_wr) {
            (void)shutdown(s->client_fd, SHUT_WR);
            client_shutdown_wr = 1;
        }
    }

done:
    if (b) {
        fprintf(stderr,
                "BUILDKIT_RELAY done reason=%s session_bridge=1 c2g=%llu g2c=%llu c_frames=%llu g_frames=%llu client_eof=%d guest_eof=%d grpc_status_seen=%d grpc_status=%d\n",
                exit_reason, (unsigned long long)c2g_bytes, (unsigned long long)g2c_bytes,
                (unsigned long long)b->c_frames_encoded, (unsigned long long)b->g_frames_decoded,
                client_eof, guest_eof, b->grpc_status_seen, b->grpc_status);
        int seen = b->grpc_status_seen;
        int gst = b->grpc_status;
        free(b);
        close(s->client_fd);
        close(s->guest_fd);
        free(s);
        pthread_mutex_lock(&g_relay_mu);
        if (g_active_relays > 0) g_active_relays--;
        g_last_grpc_status_seen = seen;
        g_last_grpc_status = gst;
        pthread_mutex_unlock(&g_relay_mu);
        return NULL;
    } else {
        fprintf(stderr, "BUILDKIT_RELAY done reason=%s c2g=%llu g2c=%llu client_eof=%d guest_eof=%d\n",
                exit_reason, (unsigned long long)c2g_bytes, (unsigned long long)g2c_bytes,
                client_eof, guest_eof);
    }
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

    const char *session_bridge = getenv("BLOODAINER_BUILDKIT_SESSION_BRIDGE");
    const int is_session_req = (head && head_len >= 13 && memcmp(head, "POST /session", 13) == 0);
    const int use_session_bridge = (session_bridge && session_bridge[0] == '1' && is_session_req);
    ba_session_meta_t meta;
    uint8_t h2buf[4096];
    int h2len = 0;
    if (use_session_bridge) {
        /* Validate and encode BEFORE connecting to the guest or sending 101,
         * so a rejected POST /session never emits a bogus 101 before the
         * caller writes an HTTP error response on the same socket. */
        if (ba_buildkit_parse_session_headers(head, (size_t)head_len, &meta) != 0) {
            return -7;
        }
        h2len = ba_buildkit_encode_control_session_h2(&meta, h2buf, sizeof(h2buf));
        if (h2len <= 0) {
            return -7;
        }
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
    if (use_session_bridge) {
        s->bridge = (ba_session_bridge_t *)calloc(1, sizeof(*s->bridge));
        if (!s->bridge) {
            close(dup_client);
            close(guest_fd);
            free(s);
            pthread_mutex_lock(&g_relay_mu);
            if (g_active_relays > 0) g_active_relays--;
            pthread_mutex_unlock(&g_relay_mu);
            return -6;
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
        free(s->bridge);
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

int32_t ba_buildkit_relay_last_grpc_status(void) {
    pthread_mutex_lock(&g_relay_mu);
    int st = g_last_grpc_status_seen ? g_last_grpc_status : -1;
    pthread_mutex_unlock(&g_relay_mu);
    return (int32_t)st;
}
