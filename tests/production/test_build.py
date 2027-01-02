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
extern int ba_buildkit_can_publish_export(int complete, int canceled, uint64_t byte_count);
extern int32_t ba_buildkit_relay_start(int32_t client_fd, const uint8_t *head, uint64_t head_len);
extern void ba_buildkit_relay_stop_all(void);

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

    uint8_t got[4096];
    ssize_t gn = recv(guest, got, sizeof(got), 0);
    assert(gn > 33);
    assert(memcmp(got, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24) == 0);
    assert(contains_bytes(got, (size_t)gn, "/moby.buildkit.v1.Control/Session"));
    assert(contains_bytes(got, (size_t)gn, "live-uuid-42"));

    ba_buildkit_relay_stop_all();
    close(guest);
    close(sv[1]);
    close(srv);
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
    test_relay_session_reject_before_101(argv[1]);
    test_relay_session_bridge(argv[1]);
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
            self.assertNotIn("DO_NOT_LOG_THIS_SECRET", run.stderr)
            self.assertNotIn("SUPER_SECRET_KEY_VALUE", run.stderr)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
