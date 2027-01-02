"""Contract tests for BuildKit POST /session bridge and moby exporter translation."""

from __future__ import annotations

import os
import pathlib
import shutil
import socket
import subprocess
import tempfile
import unittest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
RELAY_C = REPO_ROOT / "native" / "ba_buildkit_relay.c"
BUILDKIT_BLOOD = REPO_ROOT / "buildkit_upgrade.blood"

C_HARNESS = r"""
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

enum {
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

extern int ba_buildkit_parse_session_headers(const uint8_t *head, size_t head_len, ba_session_meta_t *meta);
extern int ba_buildkit_encode_control_session_h2(const ba_session_meta_t *meta, uint8_t *out, size_t cap);
extern const char *ba_buildkit_exporter_translate(const char *exporter);
extern int ba_buildkit_exporter_translate_pb(const uint8_t *in, size_t in_len, uint8_t *out, size_t cap);
extern int ba_buildkit_can_publish_export(int complete, int canceled, uint64_t byte_count);
extern int ba_buildkit_bytesmsg_encode(const uint8_t *data, size_t data_len, uint8_t *out, size_t cap);
extern int ba_buildkit_bytesmsg_decode(const uint8_t *in, size_t in_len, const uint8_t **data_out, size_t *data_len_out);
extern int ba_buildkit_grpc_lpm_encode(const uint8_t *msg, size_t msg_len, uint8_t *out, size_t cap);
extern int ba_buildkit_grpc_lpm_decode(const uint8_t *in, size_t in_len, const uint8_t **msg_out, size_t *msg_len_out);
extern int ba_buildkit_h2_data_encode(uint32_t stream_id, uint8_t flags, const uint8_t *payload, size_t payload_len, uint8_t *out, size_t cap);
extern int ba_buildkit_h2_data_decode(const uint8_t *in, size_t in_len, uint32_t *stream_id_out, uint8_t *flags_out, const uint8_t **payload_out, size_t *payload_len_out);
extern int ba_buildkit_session_frame_encode(uint32_t stream_id, uint8_t flags, const uint8_t *data, size_t data_len, uint8_t *out, size_t cap);
extern int ba_buildkit_session_frame_decode(const uint8_t *in, size_t in_len, uint32_t *stream_id_out, uint8_t *flags_out, const uint8_t **data_out, size_t *data_len_out);
extern int ba_buildkit_hpack_find_grpc_status(const uint8_t *block, size_t block_len, int *found_out, int *status_out);
extern int32_t ba_buildkit_relay_start(int32_t client_fd, const uint8_t *head, uint64_t head_len);
extern void ba_buildkit_relay_stop_all(void);
extern int32_t ba_buildkit_relay_active(void);
extern int32_t ba_buildkit_relay_last_grpc_status(void);

static int contains_bytes(const uint8_t *hay, size_t hlen, const char *needle) {
    size_t nlen = strlen(needle);
    if (nlen > hlen) return 0;
    for (size_t i = 0; i + nlen <= hlen; i++) {
        if (memcmp(hay + i, needle, nlen) == 0) return 1;
    }
    return 0;
}

static void test_parse_and_encode(void) {
    const char *head =
        "POST /session HTTP/1.1\r\n"
        "Connection: Upgrade\r\n"
        "Upgrade: h2c\r\n"
        "X-Docker-Expose-Session-Uuid: sess-001\r\n"
        "X-Docker-Expose-Session-Name: buildx-client\r\n"
        "X-Docker-Expose-Session-Sharedkey: SUPER_SECRET_KEY_VALUE\r\n"
        "X-Docker-Expose-Session-Grpc-Method: /moby.filesync.v1.FileSync/DiffCopy\r\n"
        "X-Docker-Expose-Session-Grpc-Method: /moby.buildkit.secrets.v1.Secrets/GetSecret\r\n"
        "\r\n";
    ba_session_meta_t meta;
    assert(ba_buildkit_parse_session_headers((const uint8_t *)head, strlen(head), &meta) == 0);
    assert(meta.has_uuid == 1);
    assert(meta.count == 5);
    assert(strcmp(meta.items[0].key, "x-docker-expose-session-uuid") == 0);
    assert(strcmp(meta.items[0].val, "sess-001") == 0);

    /* Missing UUID must fail. */
    const char *no_uuid =
        "POST /session HTTP/1.1\r\n"
        "X-Docker-Expose-Session-Name: buildx\r\n"
        "\r\n";
    assert(ba_buildkit_parse_session_headers((const uint8_t *)no_uuid, strlen(no_uuid), &meta) == -1);

    /* Re-parse valid head and encode H2 Control/Session opening sequence. */
    assert(ba_buildkit_parse_session_headers((const uint8_t *)head, strlen(head), &meta) == 0);
    uint8_t h2[4096];
    int n = ba_buildkit_encode_control_session_h2(&meta, h2, sizeof(h2));
    assert(n > 33);
    assert(memcmp(h2, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0);
    /* SETTINGS frame: len=0, type=4, flags=0, stream=0 */
    assert(h2[24] == 0 && h2[25] == 0 && h2[26] == 0 && h2[27] == 0x04 && h2[28] == 0);
    /* HEADERS frame: type=1, flags=END_HEADERS(4), stream=1 */
    assert(h2[36] == 0x01 && h2[37] == 0x04 && h2[41] == 0x01);
    assert(contains_bytes(h2, (size_t)n, "/moby.buildkit.v1.Control/Session"));
    assert(contains_bytes(h2, (size_t)n, "x-docker-expose-session-uuid"));
    assert(contains_bytes(h2, (size_t)n, "sess-001"));
    assert(contains_bytes(h2, (size_t)n, "application/grpc"));

    /* Overflow must return -1. */
    assert(ba_buildkit_encode_control_session_h2(&meta, h2, 16) == -1);

    /* RFC 7541 multi-byte HPACK integer encoding (value length >= 127). */
    char long_val[161];
    memset(long_val, 'x', 160);
    long_val[160] = '\0';
    char long_head[512];
    snprintf(long_head, sizeof(long_head),
             "POST /session HTTP/1.1\r\n"
             "Connection: Upgrade\r\n"
             "Upgrade: h2c\r\n"
             "X-Docker-Expose-Session-Uuid: long-val-uuid\r\n"
             "X-Docker-Expose-Session-Name: %s\r\n"
             "\r\n", long_val);
    assert(ba_buildkit_parse_session_headers((const uint8_t *)long_head, strlen(long_head), &meta) == 0);
    int ln = ba_buildkit_encode_control_session_h2(&meta, h2, sizeof(h2));
    assert(ln > 160);
    assert(contains_bytes(h2, (size_t)ln, long_val));
}

static void test_exporter_and_publish_guard(void) {
    assert(strcmp(ba_buildkit_exporter_translate("moby"), "oci") == 0);
    assert(strcmp(ba_buildkit_exporter_translate("oci"), "oci") == 0);
    assert(strcmp(ba_buildkit_exporter_translate("docker"), "docker") == 0);
    assert(strcmp(ba_buildkit_exporter_translate("tar"), "tar") == 0);
    assert(strcmp(ba_buildkit_exporter_translate("local"), "local") == 0);
    assert(ba_buildkit_exporter_translate("unknown") == NULL);

    assert(ba_buildkit_can_publish_export(1, 0, 512) == 1);
    assert(ba_buildkit_can_publish_export(0, 0, 512) == 0);
    assert(ba_buildkit_can_publish_export(1, 1, 512) == 0);
    assert(ba_buildkit_can_publish_export(1, 0, 0) == 0);

    /* Protobuf Exporter message translation (field 1 = type, trailing field preserved). */
    const uint8_t pb_moby[] = {0x0A, 0x04, 'm', 'o', 'b', 'y', 0x12, 0x02, 'a', 'b'};
    uint8_t pb_out[64];
    int pn = ba_buildkit_exporter_translate_pb(pb_moby, sizeof(pb_moby), pb_out, sizeof(pb_out));
    assert(pn == 9);
    const uint8_t pb_expect[] = {0x0A, 0x03, 'o', 'c', 'i', 0x12, 0x02, 'a', 'b'};
    assert(memcmp(pb_out, pb_expect, sizeof(pb_expect)) == 0);

    const uint8_t pb_oci[] = {0x0A, 0x03, 'o', 'c', 'i'};
    pn = ba_buildkit_exporter_translate_pb(pb_oci, sizeof(pb_oci), pb_out, sizeof(pb_out));
    assert(pn == 5 && memcmp(pb_out, pb_oci, 5) == 0);

    const uint8_t pb_bad[] = {0x0A, 0x07, 'u', 'n', 'k', 'n', 'o', 'w', 'n'};
    assert(ba_buildkit_exporter_translate_pb(pb_bad, sizeof(pb_bad), pb_out, sizeof(pb_out)) == -1);
    const uint8_t pb_tag[] = {0x12, 0x03, 'o', 'c', 'i'};
    assert(ba_buildkit_exporter_translate_pb(pb_tag, sizeof(pb_tag), pb_out, sizeof(pb_out)) == -1);
}

static ssize_t recv_exact(int fd, uint8_t *buf, size_t n) {
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, buf + got, n - got, 0);
        if (r <= 0) return -1;
        got += (size_t)r;
    }
    return (ssize_t)got;
}

static int recv_h2_frame(int fd, uint8_t *type_out, uint8_t *flags_out,
                         uint32_t *sid_out, uint8_t *payload, size_t cap, size_t *len_out) {
    uint8_t hdr[9];
    if (recv_exact(fd, hdr, 9) != 9) return -1;
    uint32_t len = ((uint32_t)hdr[0] << 16) | ((uint32_t)hdr[1] << 8) | (uint32_t)hdr[2];
    if (len > cap) return -1;
    if (len > 0 && recv_exact(fd, payload, len) != (ssize_t)len) return -1;
    *type_out = hdr[3];
    *flags_out = hdr[4];
    *sid_out = (((uint32_t)hdr[5] & 0x7Fu) << 24) | ((uint32_t)hdr[6] << 16) |
               ((uint32_t)hdr[7] << 8) | (uint32_t)hdr[8];
    *len_out = (size_t)len;
    return 0;
}

static void test_relay_session_bridge(const char *sock_path) {
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(srv >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    assert(strlen(sock_path) < sizeof(addr.sun_path));
    strcpy(addr.sun_path, sock_path);
    assert(bind(srv, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(srv, 1) == 0);

    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    setenv("BLOODAINER_BUILDKIT_GUEST_SOCK", sock_path, 1);
    setenv("BLOODAINER_BUILDKIT_SESSION_BRIDGE", "1", 1);

    const char *head =
        "POST /session HTTP/1.1\r\n"
        "Connection: Upgrade\r\n"
        "Upgrade: h2c\r\n"
        "X-Docker-Expose-Session-Uuid: live-uuid-42\r\n"
        "X-Docker-Expose-Session-Sharedkey: DO_NOT_LOG_THIS_SECRET\r\n"
        "\r\n";
    int32_t rc = ba_buildkit_relay_start(sv[0], (const uint8_t *)head, strlen(head));
    assert(rc == 0);
    close(sv[0]);

    int guest = accept(srv, NULL, NULL);
    assert(guest >= 0);

    char resp[256];
    ssize_t rn = recv(sv[1], resp, sizeof(resp) - 1, 0);
    assert(rn > 0);
    resp[rn] = '\0';
    assert(strstr(resp, "HTTP/1.1 101 Switching Protocols") != NULL);

    /* 1. Guest receives HTTP/2 client preface + SETTINGS + HEADERS for Control/Session. */
    uint8_t preface[24];
    assert(recv_exact(guest, preface, 24) == 24);
    assert(memcmp(preface, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0);

    uint8_t ftype = 0, fflags = 0, fpay[4096];
    uint32_t fsid = 0;
    size_t flen = 0;
    assert(recv_h2_frame(guest, &ftype, &fflags, &fsid, fpay, sizeof(fpay), &flen) == 0);
    assert(ftype == 0x04 && fflags == 0x00 && fsid == 0 && flen == 0);

    assert(recv_h2_frame(guest, &ftype, &fflags, &fsid, fpay, sizeof(fpay), &flen) == 0);
    assert(ftype == 0x01 && fflags == 0x04 && fsid == 1);
    assert(contains_bytes(fpay, flen, "/moby.buildkit.v1.Control/Session"));
    assert(contains_bytes(fpay, flen, "live-uuid-42"));

    /* 2. Guest sends server SETTINGS + PING + HEADERS(:status 200). Relay must ACK
     *    SETTINGS and PING on guest and NOT leak them to client. */
    const uint8_t srv_settings[] = {0, 0, 6, 0x04, 0x00, 0, 0, 0, 0, 0x00, 0x05, 0x00, 0x00, 0x40, 0x00};
    const uint8_t srv_ping[] = {0, 0, 8, 0x06, 0x00, 0, 0, 0, 0, 'B', 'K', 'P', 'I', 'N', 'G', '0', '1'};
    const uint8_t srv_hdrs[] = {0, 0, 1, 0x01, 0x04, 0, 0, 0, 1, 0x88};
    assert(send(guest, srv_settings, sizeof(srv_settings), 0) == (ssize_t)sizeof(srv_settings));
    assert(send(guest, srv_ping, sizeof(srv_ping), 0) == (ssize_t)sizeof(srv_ping));
    assert(send(guest, srv_hdrs, sizeof(srv_hdrs), 0) == (ssize_t)sizeof(srv_hdrs));

    assert(recv_h2_frame(guest, &ftype, &fflags, &fsid, fpay, sizeof(fpay), &flen) == 0);
    assert(ftype == 0x04 && fflags == 0x01 && fsid == 0 && flen == 0);

    assert(recv_h2_frame(guest, &ftype, &fflags, &fsid, fpay, sizeof(fpay), &flen) == 0);
    assert(ftype == 0x06 && fflags == 0x01 && fsid == 0 && flen == 8);
    assert(memcmp(fpay, "BKPING01", 8) == 0);

    /* 3. Client sends raw bytes -> guest receives DATA(gRPC LPM(BytesMessage)). */
    const uint8_t client_raw[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x01\x02\xfe\xff";
    const size_t client_raw_len = sizeof(client_raw) - 1;
    assert(send(sv[1], client_raw, client_raw_len, 0) == (ssize_t)client_raw_len);

    uint8_t raw_h2[4096];
    assert(recv_h2_frame(guest, &ftype, &fflags, &fsid, fpay, sizeof(fpay), &flen) == 0);
    assert(ftype == 0x00 && fflags == 0x00 && fsid == 1);
    assert(9 + flen <= sizeof(raw_h2));
    raw_h2[0] = (uint8_t)((flen >> 16) & 0xFFu);
    raw_h2[1] = (uint8_t)((flen >> 8) & 0xFFu);
    raw_h2[2] = (uint8_t)(flen & 0xFFu);
    raw_h2[3] = ftype; raw_h2[4] = fflags;
    raw_h2[5] = 0; raw_h2[6] = 0; raw_h2[7] = 0; raw_h2[8] = 1;
    memcpy(raw_h2 + 9, fpay, flen);
    const uint8_t *dec_ptr = NULL;
    size_t dec_len = 0;
    uint32_t dec_sid = 0;
    uint8_t dec_flags = 0;
    assert(ba_buildkit_session_frame_decode(raw_h2, 9 + flen, &dec_sid, &dec_flags, &dec_ptr, &dec_len) == (int)(9 + flen));
    assert(dec_sid == 1 && dec_flags == 0x00 && dec_len == client_raw_len);
    assert(memcmp(dec_ptr, client_raw, client_raw_len) == 0);

    /* 4. Guest sends reply DATA(LPM(BytesMessage)) (fast path) AND a split reply across
     *    two DATA frames. Client must receive exact raw bytes with zero leaked control frames. */
    const uint8_t reply1[] = "FIRST-REPLY";
    const uint8_t reply2[] = "SECOND-SPLIT-REPLY";
    uint8_t gf1[128], gf2[128], gf2_a[64], gf2_b[64];
    int gf1_n = ba_buildkit_session_frame_encode(1, 0x00, reply1, sizeof(reply1) - 1, gf1, sizeof(gf1));
    int gf2_n = ba_buildkit_session_frame_encode(1, 0x00, reply2, sizeof(reply2) - 1, gf2, sizeof(gf2));
    assert(gf1_n > 0 && gf2_n > 14);
    assert(send(guest, gf1, (size_t)gf1_n, 0) == gf1_n);

    /* Split gf2's payload into two DATA frames (first 7 bytes, then the rest). */
    size_t gf2_pay_len = (size_t)gf2_n - 9;
    int a_n = ba_buildkit_h2_data_encode(1, 0x00, gf2 + 9, 7, gf2_a, sizeof(gf2_a));
    int b_n = ba_buildkit_h2_data_encode(1, 0x00, gf2 + 9 + 7, gf2_pay_len - 7, gf2_b, sizeof(gf2_b));
    assert(a_n > 0 && b_n > 0);
    assert(send(guest, gf2_a, (size_t)a_n, 0) == a_n);
    assert(send(guest, gf2_b, (size_t)b_n, 0) == b_n);

    uint8_t got_client[128];
    const size_t expect_len = (sizeof(reply1) - 1) + (sizeof(reply2) - 1);
    assert(recv_exact(sv[1], got_client, expect_len) == (ssize_t)expect_len);
    assert(memcmp(got_client, reply1, sizeof(reply1) - 1) == 0);
    assert(memcmp(got_client + (sizeof(reply1) - 1), reply2, sizeof(reply2) - 1) == 0);

    /* Guest must receive WINDOW_UPDATE frames for the consumed DATA payload. */
    assert(recv_h2_frame(guest, &ftype, &fflags, &fsid, fpay, sizeof(fpay), &flen) == 0);
    assert(ftype == 0x08 && fsid == 0 && flen == 4);
    assert(recv_h2_frame(guest, &ftype, &fflags, &fsid, fpay, sizeof(fpay), &flen) == 0);
    assert(ftype == 0x08 && fsid == 1 && flen == 4);

    /* 5. Client half-close -> relay sends END_STREAM DATA frame on stream 1. */
    assert(shutdown(sv[1], SHUT_WR) == 0);
    for (int i = 0; i < 8; i++) {
        assert(recv_h2_frame(guest, &ftype, &fflags, &fsid, fpay, sizeof(fpay), &flen) == 0);
        if (ftype == 0x00) {
            assert(fsid == 1 && (fflags & 0x01) != 0);
            break;
        }
    }
    assert(ftype == 0x00 && fsid == 1 && (fflags & 0x01) != 0);

    /* 6. Guest sends GOAWAY -> relay shuts down cleanly. */
    const uint8_t goaway[] = {0, 0, 8, 0x07, 0x00, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0};
    assert(send(guest, goaway, sizeof(goaway), 0) == (ssize_t)sizeof(goaway));

    close(guest);
    close(sv[1]);
    close(srv);
    for (int i = 0; i < 200 && ba_buildkit_relay_active() > 0; i++) usleep(10000);
    assert(ba_buildkit_relay_active() == 0);
}

static size_t build_hpack_literal(uint8_t *out, uint8_t prefix, const char *name, const char *val) {
    size_t nlen = strlen(name);
    size_t vlen = strlen(val);
    size_t pos = 0;
    out[pos++] = prefix;
    out[pos++] = (uint8_t)nlen;
    memcpy(out + pos, name, nlen);
    pos += nlen;
    out[pos++] = (uint8_t)vlen;
    memcpy(out + pos, val, vlen);
    pos += vlen;
    return pos;
}

static void send_h2_frame(int fd, uint8_t type, uint8_t flags, uint32_t sid,
                          const uint8_t *payload, size_t len) {
    uint8_t hdr[9] = {
        (uint8_t)((len >> 16) & 0xFFu),
        (uint8_t)((len >> 8) & 0xFFu),
        (uint8_t)(len & 0xFFu),
        type,
        flags,
        (uint8_t)((sid >> 24) & 0x7Fu),
        (uint8_t)((sid >> 16) & 0xFFu),
        (uint8_t)((sid >> 8) & 0xFFu),
        (uint8_t)(sid & 0xFFu)
    };
    assert(send(fd, hdr, 9, 0) == 9);
    if (len > 0) {
        assert(send(fd, payload, len, 0) == (ssize_t)len);
    }
}

static void test_hpack_grpc_status_parser(void) {
    uint8_t buf[256];
    int found = 0, status = 0;

    /* 1. grpc-status: 0 with without-indexing (0x00), incremental (0x40), never-indexed (0x10). */
    const uint8_t prefixes[] = {0x00, 0x40, 0x10};
    for (size_t i = 0; i < 3; i++) {
        size_t n = build_hpack_literal(buf, prefixes[i], "grpc-status", "0");
        assert(ba_buildkit_hpack_find_grpc_status(buf, n, &found, &status) == 0);
        assert(found == 1 && status == 0);
    }

    /* 2. Non-zero grpc-status with dynamic table size update + indexed header + case-insensitive name. */
    size_t off = 0;
    buf[off++] = 0x20; /* Dynamic table size update = 0 */
    buf[off++] = 0x88; /* Indexed :status: 200 */
    off += build_hpack_literal(buf + off, 0x00, "content-type", "application/grpc");
    off += build_hpack_literal(buf + off, 0x00, "GRPC-STATUS", "13");
    assert(ba_buildkit_hpack_find_grpc_status(buf, off, &found, &status) == 0);
    assert(found == 1 && status == 13);

    /* 3. Malformed non-numeric grpc-status fails closed (-2). */
    size_t bad_n = build_hpack_literal(buf, 0x00, "grpc-status", "abc");
    assert(ba_buildkit_hpack_find_grpc_status(buf, bad_n, &found, &status) == 0);
    assert(found == 1 && status == -2);

    /* 4. Huffman-encoded grpc-status value fails closed (-2). */
    const uint8_t huff_val[] = {0x00, 0x0B, 'g','r','p','c','-','s','t','a','t','u','s', 0x81, 0x00};
    assert(ba_buildkit_hpack_find_grpc_status(huff_val, sizeof(huff_val), &found, &status) == 0);
    assert(found == 1 && status == -2);

    /* 5. grpc-status: 0 followed by grpc-status: 7 preserves non-zero status 7. */
    off = build_hpack_literal(buf, 0x00, "grpc-status", "0");
    off += build_hpack_literal(buf + off, 0x00, "grpc-status", "7");
    assert(ba_buildkit_hpack_find_grpc_status(buf, off, &found, &status) == 0);
    assert(found == 1 && status == 7);

    /* 6. Absent grpc-status -> found == 0. */
    const uint8_t only_status[] = {0x88};
    assert(ba_buildkit_hpack_find_grpc_status(only_status, sizeof(only_status), &found, &status) == 0);
    assert(found == 0 && status == 0);

    /* 7. Truncated HPACK block -> -1. */
    const uint8_t trunc[] = {0x00, 0x0B, 'g', 'r', 'p', 'c'};
    assert(ba_buildkit_hpack_find_grpc_status(trunc, sizeof(trunc), &found, &status) == -1);
}

static void run_relay_trailer_case(const char *sock_path, int use_continuation,
                                   int use_pad_prio, const char *status_str,
                                   int expected_status) {
    unlink(sock_path);
    int srv = socket(AF_UNIX, SOCK_STREAM, 0);
    assert(srv >= 0);
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    strcpy(addr.sun_path, sock_path);
    assert(bind(srv, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    assert(listen(srv, 1) == 0);

    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    setenv("BLOODAINER_BUILDKIT_GUEST_SOCK", sock_path, 1);
    setenv("BLOODAINER_BUILDKIT_SESSION_BRIDGE", "1", 1);

    const char *head =
        "POST /session HTTP/1.1\r\n"
        "Connection: Upgrade\r\n"
        "Upgrade: h2c\r\n"
        "X-Docker-Expose-Session-Uuid: trailer-test-uuid\r\n"
        "\r\n";
    assert(ba_buildkit_relay_start(sv[0], (const uint8_t *)head, strlen(head)) == 0);
    close(sv[0]);

    int guest = accept(srv, NULL, NULL);
    assert(guest >= 0);

    char resp[256];
    assert(recv(sv[1], resp, sizeof(resp) - 1, 0) > 0);

    /* Consume client preface + SETTINGS + HEADERS. */
    uint8_t preface[24], ftype = 0, fflags = 0, fpay[4096];
    uint32_t fsid = 0;
    size_t flen = 0;
    assert(recv_exact(guest, preface, 24) == 24);
    assert(recv_h2_frame(guest, &ftype, &fflags, &fsid, fpay, sizeof(fpay), &flen) == 0);
    assert(recv_h2_frame(guest, &ftype, &fflags, &fsid, fpay, sizeof(fpay), &flen) == 0);

    /* Initial response HEADERS (:status: 200). */
    const uint8_t resp_hdr[] = {0x88};
    send_h2_frame(guest, 0x01, 0x04, 1, resp_hdr, sizeof(resp_hdr));

    /* Trailer HEADERS (and optional CONTINUATION) carrying grpc-status. */
    uint8_t block[128];
    size_t blen = build_hpack_literal(block, 0x00, "grpc-status", status_str);
    if (use_continuation) {
        size_t split = 6;
        if (use_pad_prio) {
            uint8_t padded[160];
            size_t poff = 0;
            padded[poff++] = 2; /* pad_len */
            padded[poff++] = 0; padded[poff++] = 0; padded[poff++] = 0; padded[poff++] = 0; padded[poff++] = 15; /* priority */
            memcpy(padded + poff, block, split);
            poff += split;
            padded[poff++] = 0; padded[poff++] = 0; /* padding */
            send_h2_frame(guest, 0x01, 0x01 | 0x08 | 0x20, 1, padded, poff);
        } else {
            send_h2_frame(guest, 0x01, 0x01, 1, block, split);
        }
        send_h2_frame(guest, 0x09, 0x04, 1, block + split, blen - split);
    } else {
        send_h2_frame(guest, 0x01, 0x01 | 0x04, 1, block, blen);
    }

    /* Half-close client side so grpc-status: 0 finishes promptly. */
    shutdown(sv[1], SHUT_WR);
    for (int i = 0; i < 300 && ba_buildkit_relay_active() > 0; i++) usleep(10000);
    assert(ba_buildkit_relay_active() == 0);
    assert(ba_buildkit_relay_last_grpc_status() == expected_status);

    close(guest);
    close(sv[1]);
    close(srv);
    unlink(sock_path);
}

static void test_relay_grpc_status_trailers(const char *sock_path) {
    char tpath[256];
    snprintf(tpath, sizeof(tpath), "%s.t", sock_path);
    run_relay_trailer_case(tpath, 0, 0, "0", 0);
    run_relay_trailer_case(tpath, 0, 0, "13", 13);
    run_relay_trailer_case(tpath, 1, 0, "2", 2);
    run_relay_trailer_case(tpath, 1, 1, "0", 0);
    ba_buildkit_relay_stop_all();
}

static void test_bytesmsg_framing_roundtrip(void) {
    uint8_t buf[70000];
    const uint8_t *out_ptr = NULL;
    size_t out_len = 0;
    uint32_t sid = 0;
    uint8_t flags = 0;

    /* 1. Empty payload round-trip (flags=0 and flags=END_STREAM). */
    int n = ba_buildkit_session_frame_encode(1, 0x00, NULL, 0, buf, sizeof(buf));
    assert(n == 9 + 5 + 2);
    int c = ba_buildkit_session_frame_decode(buf, (size_t)n, &sid, &flags, &out_ptr, &out_len);
    assert(c == n && sid == 1 && flags == 0x00 && out_len == 0);

    n = ba_buildkit_session_frame_encode(3, 0x01, NULL, 0, buf, sizeof(buf));
    assert(n == 9 + 5 + 2);
    c = ba_buildkit_session_frame_decode(buf, (size_t)n, &sid, &flags, &out_ptr, &out_len);
    assert(c == n && sid == 3 && flags == 0x01 && out_len == 0);

    /* Proto3 omitted empty BytesMessage (in_len == 0) is also valid. */
    uint8_t dummy = 0;
    assert(ba_buildkit_bytesmsg_decode(&dummy, 0, &out_ptr, &out_len) == 0 && out_len == 0);

    /* 2. Binary payload containing NUL and all high bytes 0x80..0xff (len = 256 -> 2-byte varint). */
    uint8_t bin[256];
    for (size_t i = 0; i < sizeof(bin); i++) bin[i] = (uint8_t)i;
    n = ba_buildkit_session_frame_encode(5, 0x00, bin, sizeof(bin), buf, sizeof(buf));
    assert(n == 9 + 5 + 1 + 2 + 256);
    c = ba_buildkit_session_frame_decode(buf, (size_t)n, &sid, &flags, &out_ptr, &out_len);
    assert(c == n && sid == 5 && flags == 0x00 && out_len == sizeof(bin));
    assert(memcmp(out_ptr, bin, sizeof(bin)) == 0);

    /* 3. Multi-chunk boundary (16384-byte payload -> 3-byte varint) + concatenated frames. */
    uint8_t big[16384];
    for (size_t i = 0; i < sizeof(big); i++) big[i] = (uint8_t)((i * 37u) & 0xFFu);
    int n1 = ba_buildkit_session_frame_encode(1, 0x00, bin, 128, buf, sizeof(buf));
    assert(n1 > 0);
    int n2 = ba_buildkit_session_frame_encode(1, 0x01, big, sizeof(big), buf + n1, sizeof(buf) - (size_t)n1);
    assert(n2 > 0);
    size_t total = (size_t)(n1 + n2);

    size_t off = 0;
    int c1 = ba_buildkit_session_frame_decode(buf + off, total - off, &sid, &flags, &out_ptr, &out_len);
    assert(c1 == n1 && sid == 1 && flags == 0x00 && out_len == 128 && memcmp(out_ptr, bin, 128) == 0);
    off += (size_t)c1;
    int c2 = ba_buildkit_session_frame_decode(buf + off, total - off, &sid, &flags, &out_ptr, &out_len);
    assert(c2 == n2 && sid == 1 && flags == 0x01 && out_len == sizeof(big) && memcmp(out_ptr, big, sizeof(big)) == 0);
    off += (size_t)c2;
    assert(off == total);

    /* 4. Layer-by-layer round-trip check. */
    uint8_t bm[64], lpm[64], h2[96];
    const uint8_t sample[] = {0x00, 'h', 'i', 0x00, 0x80, 0xfe, 0xff};
    int bm_n = ba_buildkit_bytesmsg_encode(sample, sizeof(sample), bm, sizeof(bm));
    assert(bm_n == 2 + (int)sizeof(sample));
    int lpm_n = ba_buildkit_grpc_lpm_encode(bm, (size_t)bm_n, lpm, sizeof(lpm));
    assert(lpm_n == 5 + bm_n);
    int h2_n = ba_buildkit_h2_data_encode(7, 0x01, lpm, (size_t)lpm_n, h2, sizeof(h2));
    assert(h2_n == 9 + lpm_n);
    assert(ba_buildkit_session_frame_decode(h2, (size_t)h2_n, &sid, &flags, &out_ptr, &out_len) == h2_n);
    assert(sid == 7 && flags == 0x01 && out_len == sizeof(sample) && memcmp(out_ptr, sample, sizeof(sample)) == 0);
}

static void test_bytesmsg_framing_refusals(void) {
    uint8_t out[128];
    const uint8_t *ptr = NULL;
    size_t len = 0;
    uint32_t sid = 0;
    uint8_t flags = 0;

    /* Truncated varint. */
    const uint8_t trunc_v1[] = {0x0A, 0x80};
    assert(ba_buildkit_bytesmsg_decode(trunc_v1, sizeof(trunc_v1), &ptr, &len) == -1);
    const uint8_t trunc_v2[] = {0x0A, 0xFF, 0xFF};
    assert(ba_buildkit_bytesmsg_decode(trunc_v2, sizeof(trunc_v2), &ptr, &len) == -1);

    /* Varint uint64 overflow (> 10 bytes / bit 64 set). */
    const uint8_t ovf_v[] = {0x0A, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02};
    assert(ba_buildkit_bytesmsg_decode(ovf_v, sizeof(ovf_v), &ptr, &len) == -1);

    /* Overlong (non-canonical) varint encodings. */
    const uint8_t overlong_0[] = {0x0A, 0x80, 0x00};
    assert(ba_buildkit_bytesmsg_decode(overlong_0, sizeof(overlong_0), &ptr, &len) == -1);
    const uint8_t overlong_1[] = {0x0A, 0x81, 0x00, 'x'};
    assert(ba_buildkit_bytesmsg_decode(overlong_1, sizeof(overlong_1), &ptr, &len) == -1);
    const uint8_t overlong_2[] = {0x0A, 0x80, 0x80, 0x00};
    assert(ba_buildkit_bytesmsg_decode(overlong_2, sizeof(overlong_2), &ptr, &len) == -1);

    /* Oversized BytesMessage length (65537 = 0x10001). */
    const uint8_t big_v[] = {0x0A, 0x81, 0x80, 0x04};
    assert(ba_buildkit_bytesmsg_decode(big_v, sizeof(big_v), &ptr, &len) == -1);

    /* Wrong protobuf field tag. */
    const uint8_t bad_tag[] = {0x12, 0x00};
    assert(ba_buildkit_bytesmsg_decode(bad_tag, sizeof(bad_tag), &ptr, &len) == -1);

    /* Truncated BytesMessage payload. */
    const uint8_t trunc_bm[] = {0x0A, 0x04, 'a', 'b'};
    assert(ba_buildkit_bytesmsg_decode(trunc_bm, sizeof(trunc_bm), &ptr, &len) == -1);

    /* gRPC LPM compressed flag != 0. */
    const uint8_t comp_lpm[] = {0x01, 0x00, 0x00, 0x00, 0x02, 0x0A, 0x00};
    assert(ba_buildkit_grpc_lpm_decode(comp_lpm, sizeof(comp_lpm), &ptr, &len) == -1);
    const uint8_t comp_lpm2[] = {0xFF, 0x00, 0x00, 0x00, 0x00};
    assert(ba_buildkit_grpc_lpm_decode(comp_lpm2, sizeof(comp_lpm2), &ptr, &len) == -1);

    /* gRPC LPM oversized length prefix (65537). */
    const uint8_t big_lpm[] = {0x00, 0x00, 0x01, 0x00, 0x01};
    assert(ba_buildkit_grpc_lpm_decode(big_lpm, sizeof(big_lpm), &ptr, &len) == -1);

    /* gRPC LPM truncated header / payload. */
    assert(ba_buildkit_grpc_lpm_decode(big_lpm, 4, &ptr, &len) == -1);
    const uint8_t trunc_lpm[] = {0x00, 0x00, 0x00, 0x00, 0x05, 'a', 'b'};
    assert(ba_buildkit_grpc_lpm_decode(trunc_lpm, sizeof(trunc_lpm), &ptr, &len) == -1);

    /* HTTP/2 DATA invalid stream ID 0 (encode & decode) and reserved high bit on encode. */
    assert(ba_buildkit_h2_data_encode(0, 0x00, NULL, 0, out, sizeof(out)) == -1);
    assert(ba_buildkit_h2_data_encode(0x80000001u, 0x00, NULL, 0, out, sizeof(out)) == -1);
    const uint8_t sid0_frame[] = {0, 0, 0, 0x00, 0x00, 0, 0, 0, 0};
    assert(ba_buildkit_h2_data_decode(sid0_frame, sizeof(sid0_frame), &sid, &flags, &ptr, &len) == -1);

    /* HTTP/2 non-DATA frame type and unsupported PADDED flag. */
    const uint8_t settings_frame[] = {0, 0, 0, 0x04, 0x00, 0, 0, 0, 1};
    assert(ba_buildkit_h2_data_decode(settings_frame, sizeof(settings_frame), &sid, &flags, &ptr, &len) == -1);
    const uint8_t padded_frame[] = {0, 0, 0, 0x00, 0x08, 0, 0, 0, 1};
    assert(ba_buildkit_h2_data_decode(padded_frame, sizeof(padded_frame), &sid, &flags, &ptr, &len) == -1);
    assert(ba_buildkit_h2_data_encode(1, 0x08, NULL, 0, out, sizeof(out)) == -1);

    /* HTTP/2 DATA oversized length (65537 = 0x010001) and truncated frame. */
    const uint8_t big_h2[] = {0x01, 0x00, 0x01, 0x00, 0x00, 0, 0, 0, 1};
    assert(ba_buildkit_h2_data_decode(big_h2, sizeof(big_h2), &sid, &flags, &ptr, &len) == -1);
    const uint8_t trunc_h2[] = {0, 0, 4, 0x00, 0x00, 0, 0, 0, 1, 'x'};
    assert(ba_buildkit_h2_data_decode(trunc_h2, sizeof(trunc_h2), &sid, &flags, &ptr, &len) == -1);

    /* Trailing junk inside LPM payload must be rejected by session_frame_decode. */
    const uint8_t junk_bm[] = {0x0A, 0x00, 0xFF};
    uint8_t lpm_junk[16], h2_junk[32];
    int lj = ba_buildkit_grpc_lpm_encode(junk_bm, sizeof(junk_bm), lpm_junk, sizeof(lpm_junk));
    assert(lj > 0);
    int hj = ba_buildkit_h2_data_encode(1, 0x00, lpm_junk, (size_t)lj, h2_junk, sizeof(h2_junk));
    assert(hj > 0);
    assert(ba_buildkit_session_frame_decode(h2_junk, (size_t)hj, &sid, &flags, &ptr, &len) == -1);

    /* Buffer capacity overflow and oversize encode rejections. */
    assert(ba_buildkit_session_frame_encode(1, 0x00, (const uint8_t *)"abc", 3, out, 10) == -1);
    assert(ba_buildkit_bytesmsg_encode((const uint8_t *)"a", 65537, out, sizeof(out)) == -1);
    assert(ba_buildkit_grpc_lpm_encode((const uint8_t *)"a", 65537, out, sizeof(out)) == -1);
    assert(ba_buildkit_h2_data_encode(1, 0x00, (const uint8_t *)"a", 65537, out, sizeof(out)) == -1);
}

static void test_relay_session_reject_before_101(const char *sock_path) {
    int sv[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);

    setenv("BLOODAINER_BUILDKIT_GUEST_SOCK", sock_path, 1);
    setenv("BLOODAINER_BUILDKIT_SESSION_BRIDGE", "1", 1);

    const char *bad_head =
        "POST /session HTTP/1.1\r\n"
        "Connection: Upgrade\r\n"
        "Upgrade: h2c\r\n"
        "\r\n";
    int32_t rc = ba_buildkit_relay_start(sv[0], (const uint8_t *)bad_head, strlen(bad_head));
    assert(rc == -7);
    close(sv[0]);

    /* Client must see EOF with zero bytes (no bogus 101 Switching Protocols). */
    char resp[64];
    ssize_t rn = recv(sv[1], resp, sizeof(resp), 0);
    assert(rn == 0);
    close(sv[1]);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    test_parse_and_encode();
    test_exporter_and_publish_guard();
    test_bytesmsg_framing_roundtrip();
    test_bytesmsg_framing_refusals();
    test_hpack_grpc_status_parser();
    test_relay_session_reject_before_101(argv[1]);
    test_relay_session_bridge(argv[1]);
    test_relay_grpc_status_trailers(argv[1]);
    printf("OK\n");
    return 0;
}
"""


class Contract(unittest.TestCase):
    def test_session_export_run(self) -> None:
        self.assertTrue(RELAY_C.is_file(), f"missing {RELAY_C}")
        self.assertTrue(BUILDKIT_BLOOD.is_file(), f"missing {BUILDKIT_BLOOD}")

        blood_src = BUILDKIT_BLOOD.read_text(encoding="utf-8")
        for sym in (
            "pub fn buildkit_session_uuid(",
            "pub fn buildkit_translate_exporter(",
            "pub fn buildkit_can_publish_export(",
        ):
            self.assertIn(sym, blood_src)

        cc = shutil.which("cc") or shutil.which("clang")
        self.assertIsNotNone(cc, "C compiler (cc/clang) is required")

        tmpdir = tempfile.mkdtemp(prefix="bloodainer-build-test-")
        os.chmod(tmpdir, 0o700)
        try:
            harness_c = os.path.join(tmpdir, "harness.c")
            harness_bin = os.path.join(tmpdir, "harness")
            sock_path = os.path.join(tmpdir, "guest.sock")
            with open(harness_c, "w", encoding="utf-8") as fh:
                fh.write(C_HARNESS)

            build = subprocess.run(
                [cc, "-Wall", "-Wextra", "-O2", "-pthread", harness_c, str(RELAY_C), "-o", harness_bin],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(build.returncode, 0, f"C build failed:\n{build.stderr}")

            run = subprocess.run(
                [harness_bin, sock_path],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(run.returncode, 0, f"C harness failed:\nstdout={run.stdout}\nstderr={run.stderr}")
            self.assertIn("OK", run.stdout)
            self.assertIn("grpc_status_seen=1 grpc_status=0", run.stderr)
            self.assertIn("reason=grpc_status_err", run.stderr)
            self.assertIn("grpc_status_seen=1 grpc_status=13", run.stderr)
            self.assertIn("grpc_status_seen=1 grpc_status=2", run.stderr)
            self.assertNotIn("DO_NOT_LOG_THIS_SECRET", run.stderr)
            self.assertNotIn("SUPER_SECRET_KEY_VALUE", run.stderr)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
