// Anonymous registry TLS transport and bounded gzip DiffID hashing.
#include <CommonCrypto/CommonDigest.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <zlib.h>

static int curl_spawn(pid_t *pid, int output, int input, char *const argv[]) {
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    int rc = posix_spawn_file_actions_init(&actions);
    if (rc) return rc;
    rc = posix_spawnattr_init(&attr);
    if (rc) {
        posix_spawn_file_actions_destroy(&actions);
        return rc;
    }
    rc = posix_spawnattr_setflags(&attr, POSIX_SPAWN_CLOEXEC_DEFAULT);
    if (!rc) rc = posix_spawn_file_actions_adddup2(&actions, output, STDOUT_FILENO);
    if (!rc) rc = posix_spawn_file_actions_adddup2(&actions, input, STDIN_FILENO);
    if (!rc) rc = posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
    char *const env[] = {"PATH=/usr/bin:/bin", NULL};
    if (!rc) rc = posix_spawn(pid, "/usr/bin/curl", &actions, &attr, argv, env);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    return rc;
}

int64_t ba_image_get(const char *url, const char *token, int32_t manifest,
                     uint8_t *out, uint64_t cap) {
    if (cap == 0 || cap > 8 * 1024 * 1024 + 1024 || strlen(token) > 4096) return -EINVAL;
    // The only initial endpoints belong to Docker Hub. curl drops Authorization on cross-host
    // redirects. Manifest and token requests prohibit redirects entirely.
    const char registry[] = "https://registry-1.docker.io/v2/";
    const char auth[] = "https://auth.docker.io/token?";
    if (strncmp(url, registry, sizeof(registry) - 1) && strncmp(url, auth, sizeof(auth) - 1)) {
        return -EINVAL;
    }
    int output[2], input[2];
    if (pipe(output)) return -errno;
    if (pipe(input)) {
        int rc = -errno;
        close(output[0]);
        close(output[1]);
        return rc;
    }
    char header[4128], max_size[24];
    int count = snprintf(header, sizeof(header), "Authorization: Bearer %s\n", token);
    snprintf(max_size, sizeof(max_size), "%llu", (unsigned long long)cap);
    char *argv[40];
    size_t n = 0;
#define ARG(value) argv[n++] = (char *)(value)
    ARG("/usr/bin/curl"); ARG("-q"); ARG("--silent"); ARG("--fail");
    ARG("--globoff"); ARG("--proto"); ARG("=https"); ARG("--proto-redir"); ARG("=https");
    ARG("--tlsv1.2"); ARG("--connect-timeout"); ARG("10"); ARG("--max-time"); ARG("35");
    ARG("--max-filesize"); ARG(max_size);
    if (*token) { ARG("--header"); ARG("@-"); }
    if (manifest) {
        ARG("--header");
        ARG("Accept: application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json");
        ARG("--write-out"); ARG("%header{docker-content-digest}");
    } else if (*token) {
        ARG("--location"); ARG("--max-redirs"); ARG("4");
    }
    ARG("--url"); ARG(url);
    argv[n] = NULL;
#undef ARG
    // Fill a private small pipe before starting curl. The fixed cap fits POSIX pipe capacity
    // on macOS, which is at least 16 KiB. Keeping its read end open avoids SIGPIPE.
    int error = 0;
    if (*token && write(input[1], header, (size_t)count) != count) error = EIO;
    close(input[1]);
    pid_t pid = 0;
    if (!error) error = curl_spawn(&pid, output[1], input[0], argv);
    close(input[0]);
    close(output[1]);
    if (error) {
        close(output[0]);
        return -error;
    }

    size_t size = 0;
    uint8_t extra;
    while (1) {
        void *dest = size == cap ? &extra : out + size;
        ssize_t got = read(output[0], dest, size == cap ? 1 : (size_t)cap - size);
        if (got < 0 && errno == EINTR) continue;
        if (got < 0 || (size == cap && got > 0)) {
            error = got < 0 ? errno : EFBIG;
            kill(pid, SIGKILL);
            break;
        }
        if (!got) break;
        size += (size_t)got;
    }
    close(output[0]);
    int status;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    if (error) return -error;
    if (waited < 0 || !WIFEXITED(status) || WEXITSTATUS(status)) return -EIO;
    return (int64_t)size;
}

int64_t ba_image_gzip_digest(const uint8_t *data, uint64_t len,
                             uint8_t *out, uint64_t capacity) {
    if (!len || len > UINT32_MAX || capacity < 65) return -EINVAL;
    const uint64_t maximum = 64 * 1024 * 1024;
    unsigned char chunk[32768], digest[CC_SHA256_DIGEST_LENGTH];
    z_stream stream = {0};
    if (inflateInit2(&stream, MAX_WBITS + 16) != Z_OK) return -EIO;
    stream.next_in = (unsigned char *)data;
    stream.avail_in = (uInt)len;
    CC_SHA256_CTX sha;
    CC_SHA256_Init(&sha);
    uint64_t total = 0;
    int rc;
    do {
        stream.next_out = chunk;
        stream.avail_out = sizeof(chunk);
        rc = inflate(&stream, Z_NO_FLUSH);
        size_t produced = sizeof(chunk) - stream.avail_out;
        if (produced > maximum - total) {
            inflateEnd(&stream);
            return -EFBIG;
        }
        if (produced) CC_SHA256_Update(&sha, chunk, (CC_LONG)produced);
        total += produced;
    } while (rc == Z_OK);
    // This initial path accepts exactly one gzip member and no trailing data.
    int valid = rc == Z_STREAM_END && stream.avail_in == 0;
    inflateEnd(&stream);
    if (!valid) return -EINVAL;
    CC_SHA256_Final(digest, &sha);
    const char hex[] = "0123456789abcdef";
    for (unsigned i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i) {
        out[2 * i] = hex[digest[i] >> 4];
        out[2 * i + 1] = hex[digest[i] & 15];
    }
    out[64] = 0;
    return (int64_t)total;
}
