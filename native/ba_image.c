// macOS bindings for descriptor-relative reads, SHA-256, and exclusive layout publication.
#include <sys/stat.h>
#include <CommonCrypto/CommonDigest.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int32_t ba_image_context(const char *path) {
    int fd = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    return fd < 0 ? -errno : fd;
}

int32_t ba_image_close(int32_t fd) { return close(fd); }

// Enforce byte-exact path components even on a case-insensitive host filesystem.
static int exact_name(int dir, const char *name) {
    int scan = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (scan < 0) return -errno;
    DIR *entries = fdopendir(scan);
    if (!entries) {
        int rc = -errno;
        close(scan);
        return rc;
    }
    int rc = -ENOENT;
    for (unsigned i = 0; i < 65536; ++i) {
        errno = 0;
        struct dirent *entry = readdir(entries);
        if (!entry) {
            if (errno) rc = -errno;
            break;
        }
        if (!strcmp(entry->d_name, name)) {
            rc = 0;
            break;
        }
        if (i == 65535) rc = -E2BIG;
    }
    closedir(entries);
    return rc;
}

// ENOENT (-2) is distinct for absent optional ignore files; other errors fail closed.
static int64_t read_relative(int32_t root, const char *path, uint8_t *out, uint64_t max,
                             uint64_t *executable, int single_link) {
    char local[1024];
    if (!*path || strlen(path) >= sizeof(local)) return -EINVAL;
    strcpy(local, path);
    int dir = dup(root);
    if (dir < 0) return -errno;
    char *name = local;
    for (;;) {
        char *slash = strchr(name, '/');
        if (slash) *slash = 0;
        if (!*name || !strcmp(name, ".") || !strcmp(name, "..")) {
            close(dir);
            return -EINVAL;
        }
        int exact = exact_name(dir, name);
        if (exact) {
            close(dir);
            return exact;
        }
        int flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
        int fd = openat(dir, name, flags | (slash ? O_DIRECTORY : 0));
        int error = errno;
        close(dir);
        if (fd < 0) return -error;
        if (!slash) {
            dir = fd;
            break;
        }
        dir = fd;
        name = slash + 1;
    }
    struct stat before, after;
    int64_t rc = -EINVAL;
    if (fstat(dir, &before) || !S_ISREG(before.st_mode) || (single_link && before.st_nlink != 1) ||
        before.st_size < 0 || (uint64_t)before.st_size > max) goto done;
    size_t total = (size_t)before.st_size;
    size_t offset = 0;
    while (offset < total) {
        ssize_t n = read(dir, out + offset, total - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        offset += (size_t)n;
    }
    if (fstat(dir, &after) || before.st_size != after.st_size || (single_link && after.st_nlink != 1) ||
        before.st_mtimespec.tv_sec != after.st_mtimespec.tv_sec ||
        before.st_mtimespec.tv_nsec != after.st_mtimespec.tv_nsec ||
        before.st_ctimespec.tv_sec != after.st_ctimespec.tv_sec ||
        before.st_ctimespec.tv_nsec != after.st_ctimespec.tv_nsec) goto done;
    *executable = (before.st_mode & 0111) != 0;
    rc = (int64_t)total;
done:
    close(dir);
    return rc;
}

int64_t ba_image_read(int32_t root, const char *path, uint8_t *out, uint64_t max,
                      uint64_t *executable) {
    return read_relative(root, path, out, max, executable, 1);
}

int64_t ba_image_cache_read(int32_t root, const char *name, uint8_t *out, uint64_t max) {
    uint64_t executable;
    return read_relative(root, name, out, max, &executable, 0);
}

static void hex_digest(const unsigned char *digest, char *hex) {
    const char digits[] = "0123456789abcdef";
    for (unsigned i = 0; i < CC_SHA256_DIGEST_LENGTH; ++i) {
        hex[2 * i] = digits[digest[i] >> 4];
        hex[2 * i + 1] = digits[digest[i] & 15];
    }
    hex[64] = 0;
}

int32_t ba_image_hash(const uint8_t *data, uint64_t size, uint8_t *out, uint64_t out_len) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    if (out_len < 65 || size > UINT32_MAX || !CC_SHA256(data, (CC_LONG)size, digest)) return -EINVAL;
    hex_digest(digest, (char *)out);
    return 0;
}

static int write_verified(int dir, const char *name, const uint8_t *data, size_t size) {
    int fd = openat(dir, name, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -errno;
    int rc = -EIO;
    size_t offset = 0;
    while (offset < size) {
        ssize_t n = write(fd, data + offset, size - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        offset += (size_t)n;
    }
    struct stat st;
    if (fsync(fd) || fstat(fd, &st) || (uint64_t)st.st_size != size ||
        lseek(fd, 0, SEEK_SET) < 0) goto done;
    CC_SHA256_CTX sha;
    unsigned char buf[32768], digest[CC_SHA256_DIGEST_LENGTH];
    char actual[65], expected[65];
    CC_SHA256_Init(&sha);
    offset = 0;
    while (offset < size) {
        size_t remaining = size - offset;
        ssize_t n = read(fd, buf, remaining < sizeof(buf) ? remaining : sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        CC_SHA256_Update(&sha, buf, (CC_LONG)n);
        offset += (size_t)n;
    }
    CC_SHA256_Final(digest, &sha);
    hex_digest(digest, actual);
    ba_image_hash(data, size, (uint8_t *)expected, sizeof(expected));
    if (strcmp(actual, expected)) goto done;
    rc = 0;
done:
    if (close(fd) && !rc) rc = -errno;
    return rc;
}

static int write_blob(int dir, const uint8_t *data, size_t size, char *name) {
    int rc = ba_image_hash(data, size, (uint8_t *)name, 65);
    if (rc) return rc;
    return write_verified(dir, name, data, size);
}

static int attach_cached_layer(int cache, int sha, const char *name) {
    int fd = openat(cache, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0) return -errno;
    struct stat entry, linked;
    int rc = -EIO;
    if (fstat(fd, &entry) || !S_ISREG(entry.st_mode) || entry.st_size < 1 ||
        entry.st_size > 8 * 1024 * 1024) goto done;
    CC_SHA256_CTX digest;
    CC_SHA256_Init(&digest);
    uint64_t total = 0;
    for (;;) {
        unsigned char chunk[32768];
        ssize_t got = read(fd, chunk, sizeof(chunk));
        if (got < 0 && errno == EINTR) continue;
        if (got < 0) goto done;
        if (!got) break;
        total += (uint64_t)got;
        if (total > (uint64_t)entry.st_size) goto done;
        CC_SHA256_Update(&digest, chunk, (CC_LONG)got);
    }
    unsigned char hash[CC_SHA256_DIGEST_LENGTH];
    char actual[65];
    CC_SHA256_Final(hash, &digest);
    hex_digest(hash, actual);
    if (total != (uint64_t)entry.st_size || strcmp(name, actual)) goto done;
    if (linkat(cache, name, sha, name, 0) && errno != EEXIST) {
        rc = -errno;
        goto done;
    }
    if (fstatat(sha, name, &linked, AT_SYMLINK_NOFOLLOW) || linked.st_dev != entry.st_dev ||
        linked.st_ino != entry.st_ino || linked.st_size != entry.st_size ||
        linked.st_mtimespec.tv_sec != entry.st_mtimespec.tv_sec ||
        linked.st_mtimespec.tv_nsec != entry.st_mtimespec.tv_nsec) goto done;
    rc = 0;
done:
    close(fd);
    return rc;
}

static int publish_layout(const char *path, int cache,
                         const uint8_t *layer, uint64_t layer_len,
                         const uint8_t *config, uint64_t config_len,
                         const uint8_t *manifest, uint64_t manifest_len,
                         const uint8_t *index, uint64_t index_len) {
    const uint8_t layout[] = "{\"imageLayoutVersion\":\"1.0.0\"}\n";
    char output[4096];
    if (!*path || strlen(path) >= sizeof(output) || layer_len > 32 * 1024 * 1024 ||
        config_len > 256 * 1024 || manifest_len > 8192 || index_len > 8192) return -EINVAL;
    strcpy(output, path);
    char *target = output;
    const char *parent = ".";
    char *slash = strrchr(output, '/');
    if (slash) {
        *slash = 0;
        target = slash + 1;
        parent = slash == output ? "/" : output;
    }
    if (!*target || !strcmp(target, ".") || !strcmp(target, "..")) return -EINVAL;
    int base = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (base < 0) return -errno;
    char temp[64];
    snprintf(temp, sizeof(temp), ".ba-image-%08x%08x", arc4random(), arc4random());
    if (mkdirat(base, temp, 0700)) {
        int rc = -errno;
        close(base);
        return rc;
    }
    int stage = openat(base, temp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int blobs = -1, sha = -1, rc = -EIO;

    if (stage < 0 || mkdirat(stage, "blobs", 0700)) goto done;
    blobs = openat(stage, "blobs", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (blobs < 0 || mkdirat(blobs, "sha256", 0700)) goto done;
    sha = openat(blobs, "sha256", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sha < 0) goto done;
    char name[65];
    if (cache >= 0) {
        if (layer_len % 64 || layer_len > 2048) goto done;
        for (size_t cursor = 0; cursor < layer_len; cursor += 64) {
            for (unsigned i = 0; i < 64; ++i) {
                char ch = (char)layer[cursor + i];
                if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f'))) goto done;
                name[i] = ch;
            }
            name[64] = 0;
            rc = attach_cached_layer(cache, sha, name);
            if (rc) goto done;
        }
        rc = -EIO;
    } else if (layer_len && write_blob(sha, layer, layer_len, name)) goto done;
    if (write_blob(sha, config, config_len, name) ||
        write_blob(sha, manifest, manifest_len, name) ||
        write_verified(stage, "oci-layout", layout, sizeof(layout) - 1) ||
        write_verified(stage, "index.json", index, index_len)) goto done;
    rc = renameatx_np(base, temp, base, target, RENAME_EXCL) ? -errno : 0;
done:
    if (rc) {
        if (sha >= 0) {
            int scan = openat(sha, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (scan >= 0) {
                DIR *entries = fdopendir(scan);
                if (entries) {
                    struct dirent *entry;
                    while ((entry = readdir(entries))) {
                        if (entry->d_name[0] != '.') unlinkat(sha, entry->d_name, 0);
                    }
                    closedir(entries);
                } else {
                    close(scan);
                }
            }
        }
        if (blobs >= 0) unlinkat(blobs, "sha256", AT_REMOVEDIR);
        if (stage >= 0) {
            unlinkat(stage, "blobs", AT_REMOVEDIR);
            unlinkat(stage, "oci-layout", 0);
            unlinkat(stage, "index.json", 0);
        }
        unlinkat(base, temp, AT_REMOVEDIR);
    }
    if (sha >= 0) close(sha);
    if (blobs >= 0) close(blobs);
    if (stage >= 0) close(stage);
    close(base);
    return rc;
}

int32_t ba_image_publish(const char *path,
                         const uint8_t *layer, uint64_t layer_len,
                         const uint8_t *config, uint64_t config_len,
                         const uint8_t *manifest, uint64_t manifest_len,
                         const uint8_t *index, uint64_t index_len) {
    return publish_layout(path, -1, layer, layer_len, config, config_len, manifest, manifest_len,
                          index, index_len);
}

int32_t ba_image_publish_pull(const char *path, int32_t cache,
                              const uint8_t *layers, uint64_t layers_len,
                              const uint8_t *config, uint64_t config_len,
                              const uint8_t *manifest, uint64_t manifest_len,
                              const uint8_t *index, uint64_t index_len) {
    return publish_layout(path, cache, layers, layers_len, config, config_len, manifest, manifest_len,
                          index, index_len);
}

// Cache access uses one private, caller-owned directory. Only verified layer blobs use it.
#include <sys/file.h>

int32_t ba_image_cache(const char *path) {
    int fd = ba_image_context(path);
    if (fd < 0) return fd;
    struct stat st;
    if (fstat(fd, &st) || st.st_uid != geteuid() || (st.st_mode & 077)) {
        close(fd);
        return -EPERM;
    }
    return fd;
}

static int cache_capacity(int dir, uint64_t incoming) {
    const uint64_t limit = 128 * 1024 * 1024;
    int scan = openat(dir, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (scan < 0) return -errno;
    DIR *entries = fdopendir(scan);
    if (!entries) {
        int rc = -errno;
        close(scan);
        return rc;
    }
    int rc = 0;
    unsigned count = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(entries);
        if (!entry) {
            if (errno) rc = -errno;
            break;
        }
        if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, "..")) continue;
        struct stat st;
        if (++count >= 4096 ||
            fstatat(dir, entry->d_name, &st, AT_SYMLINK_NOFOLLOW) || !S_ISREG(st.st_mode) ||
            st.st_size < 0 || (uint64_t)st.st_size > limit - incoming) {
            rc = -ENOSPC;
            break;
        }
        incoming += (uint64_t)st.st_size;
    }
    closedir(entries);
    return rc;
}

int32_t ba_image_cache_store(int32_t dir, const uint8_t *data, uint64_t size) {
    char name[65], temp[64];
    if (size > 8 * 1024 * 1024 || ba_image_hash(data, size, (uint8_t *)name, sizeof(name))) {
        return -EINVAL;
    }
    if (flock(dir, LOCK_EX)) return -errno;
    struct stat st;
    int rc = 0;
    if (!fstatat(dir, name, &st, AT_SYMLINK_NOFOLLOW)) goto done;
    if (errno != ENOENT) {
        rc = -errno;
        goto done;
    }
    rc = cache_capacity(dir, size);
    if (rc) goto done;
    snprintf(temp, sizeof(temp), ".layer-%08x%08x", arc4random(), arc4random());
    rc = write_verified(dir, temp, data, size);
    if (!rc) {
        if (renameatx_np(dir, temp, dir, name, RENAME_EXCL)) {
            rc = -errno;
            unlinkat(dir, temp, 0);
        }
    } else if (rc != -EEXIST) {
        unlinkat(dir, temp, 0);
    }
done:
    flock(dir, LOCK_UN);
    return rc;
}

// Unlinked immutable-by-construction transport for verified layer bytes.
#include <zlib.h>

int32_t ba_storage_stage(void) {
    char path[] = "/tmp/bloodainer-layer.XXXXXXXX";
    int fd = mkstemp(path);
    if (fd < 0) return -1;
    if (unlink(path) || fcntl(fd, F_SETFD, FD_CLOEXEC) || ftruncate(fd, 512ull * 1024 * 1024)) {
        close(fd);
        return -1;
    }
    return fd;
}

int32_t ba_storage_read(int32_t fd, uint64_t off, uint8_t *out, uint64_t size) {
    return pread(fd, out, size, off) == (ssize_t)size ? 0 : -1;
}

int64_t ba_storage_stage_layer(int32_t root, int32_t stage, uint64_t off,
                               const char *digest, const char *diffid, uint64_t size, uint32_t gzip) {
    if (strlen(digest) != 64 || strlen(diffid) != 64 || !size || size > 128ull * 1024 * 1024 ||
        off >= 256ull * 1024 * 1024) return -1;
    for (const char *p = digest; *p; p++) {
        if (!strchr("0123456789abcdef", *p)) return -1;
    }
    int blobs = openat(root, "blobs", O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
    if (blobs < 0) return -1;
    int sha = openat(blobs, "sha256", O_RDONLY | O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC);
    close(blobs);
    if (sha < 0) return -1;
    int fd = openat(sha, digest, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    close(sha);
    if (fd < 0) return -1;
    int64_t result = -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size != (off_t)size) goto done;
    CC_SHA256_CTX input, output;
    CC_SHA256_Init(&input);
    CC_SHA256_Init(&output);
    z_stream stream = {0};
    if (gzip && inflateInit2(&stream, 15 + 16) != Z_OK) goto done;
    uint8_t in[65536], out[65536], sum[32];
    uint64_t remaining = size, written = 0;
    bool finished = false;
    while (remaining && !finished) {
        size_t want = remaining < sizeof(in) ? remaining : sizeof(in);
        ssize_t got = read(fd, in, want);
        if (got < 0 && errno == EINTR) continue;
        if (got <= 0) goto inflate_done;
        remaining -= (uint64_t)got;
        CC_SHA256_Update(&input, in, (CC_LONG)got);
        stream.avail_in = (unsigned)got;
        stream.next_in = in;
        do {
            uint8_t *chunk = in;
            size_t count = (size_t)got;
            if (gzip) {
                stream.next_out = out;
                stream.avail_out = sizeof(out);
                int code = inflate(&stream, Z_NO_FLUSH);
                if (code != Z_OK && code != Z_STREAM_END) goto inflate_done;
                finished = code == Z_STREAM_END;
                chunk = out;
                count = sizeof(out) - stream.avail_out;
            }
            if (count > 256ull * 1024 * 1024 - off - written ||
                (count && pwrite(stage, chunk, count, off + written) != (ssize_t)count)) goto inflate_done;
            CC_SHA256_Update(&output, chunk, (CC_LONG)count);
            written += count;
        } while (gzip && !finished && (stream.avail_in || !stream.avail_out));
    }
    if (remaining || (gzip && (!finished || stream.avail_in)) || read(fd, in, 1) != 0 ||
        written < 1024 || written % 512) goto inflate_done;
    char hex[65];
    CC_SHA256_Final(sum, &input);
    hex_digest(sum, hex);
    if (strcmp(hex, digest)) goto inflate_done;
    CC_SHA256_Final(sum, &output);
    hex_digest(sum, hex);
    if (strcmp(hex, diffid)) goto inflate_done;
    result = (int64_t)written;
inflate_done:
    if (gzip) inflateEnd(&stream);
done:
    close(fd);
    return result;
}

// ============================================================================
// Wave 5: Bounded Docker/OCI tar load & export with CommonCrypto SHA-256
// ============================================================================

#define BA_TAR_MAX_ENTRIES 128
#define BA_TAR_MAX_TOTAL (64ull * 1024 * 1024)
#define BA_MAX_REPO_TAGS 16
#define BA_MAX_LAYERS 64

typedef struct {
    char name[256];
    const uint8_t *data;
    uint64_t size;
} ba_tar_entry_t;

static bool ba_is_safe_tar_name(const char *name) {
    if (!name || !*name || strlen(name) >= 256) return false;
    if (name[0] == '/' || strchr(name, '\\')) return false;
    const char *p = name;
    while (*p) {
        if (p[0] == '.' && p[1] == '.' && (p[2] == '/' || p[2] == '\0')) return false;
        const char *slash = strchr(p, '/');
        if (!slash) break;
        p = slash + 1;
    }
    return true;
}

static bool ba_parse_octal(const uint8_t *field, size_t len, uint64_t *out) {
    uint64_t val = 0;
    size_t i = 0;
    while (i < len && (field[i] == ' ' || field[i] == '\0')) i++;
    if (i == len) {
        *out = 0;
        return true;
    }
    for (; i < len && field[i] != ' ' && field[i] != '\0'; i++) {
        if (field[i] < '0' || field[i] > '7') return false;
        if (val > (UINT64_MAX >> 3)) return false;
        val = (val << 3) | (uint64_t)(field[i] - '0');
    }
    *out = val;
    return true;
}

static bool ba_verify_tar_checksum(const uint8_t *hdr) {
    uint64_t stored = 0;
    if (!ba_parse_octal(hdr + 148, 8, &stored)) return false;
    uint64_t sum = 0;
    for (size_t i = 0; i < 512; i++) {
        sum += (i >= 148 && i < 156) ? ' ' : hdr[i];
    }
    return sum == stored;
}

static bool ba_is_zero_block(const uint8_t *blk) {
    for (size_t i = 0; i < 512; i++) {
        if (blk[i] != 0) return false;
    }
    return true;
}

static bool ba_is_hex64(const char *s) {
    if (!s || strlen(s) != 64) return false;
    for (int i = 0; i < 64; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    }
    return true;
}

static const ba_tar_entry_t *ba_find_entry(const ba_tar_entry_t *entries, size_t count, const char *name) {
    for (size_t i = 0; i < count; i++) {
        if (strcmp(entries[i].name, name) == 0) return &entries[i];
    }
    return NULL;
}

// Simple bounded JSON string value finder: finds `"key":"<value>"` after `start`.
static const char *ba_json_find_str(const char *json, const char *key, char *out, size_t out_len) {
    char needle[128];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) return NULL;
    const char *p = strstr(json, needle);
    if (!p) return NULL;
    p += n;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return NULL;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != '"') return NULL;
    p++;
    size_t j = 0;
    while (*p && *p != '"' && j + 1 < out_len) {
        if (*p == '\\' && p[1]) {
            p++;
        }
        out[j++] = *p++;
    }
    if (*p != '"') return NULL;
    out[j] = '\0';
    return p + 1;
}

// Simple bounded JSON u64 finder: finds `"key":<digits>` after `json`.
static bool ba_json_find_u64(const char *json, const char *key, uint64_t *out) {
    char needle[128];
    int n = snprintf(needle, sizeof(needle), "\"%s\"", key);
    if (n <= 0 || (size_t)n >= sizeof(needle)) return false;
    const char *p = strstr(json, needle);
    if (!p) return false;
    p += n;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p != ':') return false;
    p++;
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (*p < '0' || *p > '9') return false;
    uint64_t val = 0;
    while (*p >= '0' && *p <= '9') {
        val = val * 10 + (uint64_t)(*p - '0');
        p++;
    }
    *out = val;
    return true;
}

static int ba_verify_blob_digest(const uint8_t *data, uint64_t size, const char *expected_hex) {
    char actual[65];
    if (ba_image_hash(data, size, (uint8_t *)actual, sizeof(actual)) != 0) return -EINVAL;
    return strcmp(actual, expected_hex) == 0 ? 0 : -EIO;
}

static char *ba_dup_str(const uint8_t *data, uint64_t size) {
    char *s = (char *)malloc((size_t)size + 1);
    if (!s) return NULL;
    if (size > 0) memcpy(s, data, (size_t)size);
    s[size] = '\0';
    return s;
}

static int ba_cleanup_stage_dir(int base, const char *temp, int stage, int blobs, int sha) {
    if (sha >= 0) {
        int scan = openat(sha, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (scan >= 0) {
            DIR *entries = fdopendir(scan);
            if (entries) {
                struct dirent *entry;
                while ((entry = readdir(entries))) {
                    if (strcmp(entry->d_name, ".") != 0 && strcmp(entry->d_name, "..") != 0) {
                        unlinkat(sha, entry->d_name, 0);
                    }
                }
                closedir(entries);
            } else {
                close(scan);
            }
        }
    }
    if (blobs >= 0) unlinkat(blobs, "sha256", AT_REMOVEDIR);
    if (stage >= 0) {
        unlinkat(stage, "blobs", AT_REMOVEDIR);
        unlinkat(stage, "oci-layout", 0);
        unlinkat(stage, "index.json", 0);
    }
    if (temp) unlinkat(base, temp, AT_REMOVEDIR);
    return 0;
}

static int ba_publish_oci_blobs(const char *image_root, const char *manifest_hex,
                                const uint8_t *layout, uint64_t layout_len,
                                const uint8_t *index, uint64_t index_len,
                                const ba_tar_entry_t *blobs_to_write, size_t blob_count) {
    if (!ba_is_hex64(manifest_hex)) return -EINVAL;
    if (mkdir(image_root, 0700) != 0 && errno != EEXIST) return -errno;
    int base = open(image_root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (base < 0) return -errno;

    char temp[64];
    snprintf(temp, sizeof(temp), ".ba-load-%08x%08x", arc4random(), arc4random());
    if (mkdirat(base, temp, 0700) != 0) {
        int rc = -errno;
        close(base);
        return rc;
    }
    int stage = openat(base, temp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int blobs = -1, sha = -1, rc = -EIO;
    if (stage < 0 || mkdirat(stage, "blobs", 0700) != 0) goto done;
    blobs = openat(stage, "blobs", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (blobs < 0 || mkdirat(blobs, "sha256", 0700) != 0) goto done;
    sha = openat(blobs, "sha256", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sha < 0) goto done;

    for (size_t i = 0; i < blob_count; i++) {
        if (!ba_is_hex64(blobs_to_write[i].name)) {
            rc = -EINVAL;
            goto done;
        }
        int wrc = write_verified(sha, blobs_to_write[i].name, blobs_to_write[i].data, (size_t)blobs_to_write[i].size);
        if (wrc != 0 && wrc != -EEXIST) {
            rc = wrc;
            goto done;
        }
    }
    if (write_verified(stage, "oci-layout", layout, (size_t)layout_len) != 0 ||
        write_verified(stage, "index.json", index, (size_t)index_len) != 0) {
        rc = -EIO;
        goto done;
    }
    if (renameatx_np(base, temp, base, manifest_hex, RENAME_EXCL) != 0) {
        if (errno == EEXIST) {
            // Identical content-addressed manifest already present; discard staging.
            ba_cleanup_stage_dir(base, temp, stage, blobs, sha);
            rc = 0;
            goto closed;
        }
        rc = -errno;
        goto done;
    }
    rc = 0;
done:
    if (rc != 0) {
        ba_cleanup_stage_dir(base, temp, stage, blobs, sha);
    }
closed:
    if (sha >= 0) close(sha);
    if (blobs >= 0) close(blobs);
    if (stage >= 0) close(stage);
    close(base);
    return rc;
}

int32_t ba_image_load_tar(const uint8_t *tar, uint64_t tar_len, const char *image_root,
                          uint8_t *out_digest, uint64_t out_digest_len,
                          uint8_t *out_tag, uint64_t out_tag_len,
                          uint64_t *out_size) {
    if (!tar || !image_root || out_digest_len < 72 || out_tag_len < 2 || !out_size) return -EINVAL;
    if (tar_len < 1024 || tar_len > BA_TAR_MAX_TOTAL || (tar_len % 512) != 0) return -EINVAL;

    ba_tar_entry_t entries[BA_TAR_MAX_ENTRIES];
    size_t entry_count = 0;
    uint64_t pos = 0;
    bool saw_eof = false;

    while (pos + 512 <= tar_len) {
        const uint8_t *hdr = tar + pos;
        if (ba_is_zero_block(hdr)) {
            saw_eof = true;
            break;
        }
        if (!ba_verify_tar_checksum(hdr)) return -EINVAL;
        uint8_t type = hdr[156];
        // Reject symlinks ('2'), hardlinks ('1'), char/block devs ('3','4'), fifos ('6')
        if (type == '1' || type == '2' || type == '3' || type == '4' || type == '6') {
            return -EINVAL;
        }
        char full_name[256];
        char name_part[101];
        char prefix_part[156];
        memcpy(name_part, hdr, 100);
        name_part[100] = '\0';
        memcpy(prefix_part, hdr + 345, 155);
        prefix_part[155] = '\0';
        int name_len;
        if (prefix_part[0]) {
            name_len = snprintf(full_name, sizeof(full_name), "%s/%s", prefix_part, name_part);
        } else {
            name_len = snprintf(full_name, sizeof(full_name), "%s", name_part);
        }
        if (name_len <= 0 || (size_t)name_len >= sizeof(full_name)) return -EINVAL;
        if (!ba_is_safe_tar_name(full_name)) return -EINVAL;

        uint64_t fsize = 0;
        if (!ba_parse_octal(hdr + 124, 12, &fsize)) return -EINVAL;
        if (fsize > BA_TAR_MAX_TOTAL) return -EINVAL;
        uint64_t data_pos = pos + 512;
        uint64_t padded = (fsize + 511) & ~511ull;
        if (data_pos + padded > tar_len) return -EINVAL;

        // Only collect regular files ('0' or '\0')
        if (type == '0' || type == '\0') {
            if (entry_count >= BA_TAR_MAX_ENTRIES) return -ENOSPC;
            snprintf(entries[entry_count].name, sizeof(entries[entry_count].name), "%s", full_name);
            entries[entry_count].data = tar + data_pos;
            entries[entry_count].size = fsize;
            entry_count++;
        }
        pos = data_pos + padded;
    }
    if (!saw_eof || entry_count == 0) return -EINVAL;

    const ba_tar_entry_t *oci_layout_e = ba_find_entry(entries, entry_count, "oci-layout");
    const ba_tar_entry_t *index_e = ba_find_entry(entries, entry_count, "index.json");
    const ba_tar_entry_t *docker_man_e = ba_find_entry(entries, entry_count, "manifest.json");

    char tag_buf[256] = {0};
    char manifest_hex[65] = {0};
    uint64_t total_size = 0;
    ba_tar_entry_t publish_blobs[BA_TAR_MAX_ENTRIES];
    size_t publish_count = 0;
    uint8_t *gen_layout = NULL;
    uint64_t gen_layout_len = 0;
    uint8_t *gen_index = NULL;
    uint64_t gen_index_len = 0;
    uint8_t *gen_manifest = NULL;
    uint64_t gen_manifest_len = 0;
    int rc = -EINVAL;

    if (oci_layout_e && index_e) {
        char *idx_str = ba_dup_str(index_e->data, index_e->size);
        if (!idx_str) return -ENOMEM;

        // Prefer linux/arm64 manifest if multiple exist
        const char *search_from = idx_str;
        const char *arm_pos = strstr(idx_str, "\"arm64\"");
        if (arm_pos && arm_pos > idx_str) {
            // Walk back slightly to enclosing object start
            const char *back = arm_pos;
            while (back > idx_str && *back != '{') back--;
            if (*back == '{') search_from = back;
        }
        char man_digest_str[128] = {0};
        if (!ba_json_find_str(search_from, "digest", man_digest_str, sizeof(man_digest_str))) {
            // Fallback to start of index.json
            if (!ba_json_find_str(idx_str, "digest", man_digest_str, sizeof(man_digest_str))) {
                free(idx_str);
                return -EINVAL;
            }
        }
        ba_json_find_str(search_from, "org.opencontainers.image.ref.name", tag_buf, sizeof(tag_buf));
        free(idx_str);

        if (strncmp(man_digest_str, "sha256:", 7) != 0 || !ba_is_hex64(man_digest_str + 7)) {
            return -EINVAL;
        }
        memcpy(manifest_hex, man_digest_str + 7, 65);

        char blob_path[128];
        snprintf(blob_path, sizeof(blob_path), "blobs/sha256/%s", manifest_hex);
        const ba_tar_entry_t *man_blob = ba_find_entry(entries, entry_count, blob_path);
        if (!man_blob || ba_verify_blob_digest(man_blob->data, man_blob->size, manifest_hex) != 0) {
            return -EINVAL;
        }
        snprintf(publish_blobs[publish_count].name, 65, "%s", manifest_hex);
        publish_blobs[publish_count].data = man_blob->data;
        publish_blobs[publish_count].size = man_blob->size;
        publish_count++;

        // Verify every referenced sha256 blob in the manifest
        char *man_str = ba_dup_str(man_blob->data, man_blob->size);
        if (!man_str) return -ENOMEM;
        const char *cursor = man_str;
        while ((cursor = strstr(cursor, "\"sha256:"))) {
            cursor += 8;
            if (strlen(cursor) < 64) {
                free(man_str);
                return -EINVAL;
            }
            char bhex[65];
            memcpy(bhex, cursor, 64);
            bhex[64] = '\0';
            cursor += 64;
            if (!ba_is_hex64(bhex)) {
                free(man_str);
                return -EINVAL;
            }
            snprintf(blob_path, sizeof(blob_path), "blobs/sha256/%s", bhex);
            const ba_tar_entry_t *be = ba_find_entry(entries, entry_count, blob_path);
            if (!be || ba_verify_blob_digest(be->data, be->size, bhex) != 0) {
                free(man_str);
                return -EINVAL;
            }
            total_size += be->size;
            // Avoid duplicates in publish list
            bool exists = false;
            for (size_t k = 0; k < publish_count; k++) {
                if (strcmp(publish_blobs[k].name, bhex) == 0) {
                    exists = true;
                    break;
                }
            }
            if (!exists && publish_count < BA_TAR_MAX_ENTRIES) {
                snprintf(publish_blobs[publish_count].name, 65, "%s", bhex);
                publish_blobs[publish_count].data = be->data;
                publish_blobs[publish_count].size = be->size;
                publish_count++;
            }
        }
        free(man_str);

        rc = ba_publish_oci_blobs(image_root, manifest_hex,
                                  oci_layout_e->data, oci_layout_e->size,
                                  index_e->data, index_e->size,
                                  publish_blobs, publish_count);
    } else if (docker_man_e) {
        char *mstr = ba_dup_str(docker_man_e->data, docker_man_e->size);
        if (!mstr) return -ENOMEM;

        char cfg_name[256] = {0};
        if (!ba_json_find_str(mstr, "Config", cfg_name, sizeof(cfg_name))) {
            free(mstr);
            return -EINVAL;
        }
        // Extract all RepoTags entries (up to BA_MAX_REPO_TAGS)
        char repo_tags[BA_MAX_REPO_TAGS][256];
        size_t tag_count = 0;
        const char *rt = strstr(mstr, "\"RepoTags\"");
        if (rt) {
            const char *arr = strchr(rt + 10, '[');
            if (arr) {
                const char *tp = arr + 1;
                const char *endb = strchr(tp, ']');
                while (*tp && (!endb || tp < endb) && tag_count < BA_MAX_REPO_TAGS) {
                    const char *q1 = strchr(tp, '"');
                    if (!q1 || (endb && q1 > endb)) break;
                    const char *q2 = strchr(q1 + 1, '"');
                    if (!q2 || (endb && q2 > endb)) break;
                    size_t tlen = (size_t)(q2 - q1 - 1);
                    if (tlen > 0 && tlen < 256) {
                        memcpy(repo_tags[tag_count], q1 + 1, tlen);
                        repo_tags[tag_count][tlen] = '\0';
                        tag_count++;
                    }
                    tp = q2 + 1;
                }
            }
        }
        if (tag_count > 0) {
            snprintf(tag_buf, sizeof(tag_buf), "%s", repo_tags[0]);
        }
        // Extract Layers array entries (up to BA_MAX_LAYERS)
        char layer_names[BA_MAX_LAYERS][256];
        size_t layer_count = 0;
        const char *lp = strstr(mstr, "\"Layers\"");
        if (lp) {
            lp = strchr(lp + 8, '[');
            if (lp) {
                lp++;
                while (*lp && *lp != ']' && layer_count < BA_MAX_LAYERS) {
                    const char *q1 = strchr(lp, '"');
                    const char *endb = strchr(lp, ']');
                    if (!q1 || (endb && q1 > endb)) break;
                    const char *q2 = strchr(q1 + 1, '"');
                    if (!q2) break;
                    size_t llen = (size_t)(q2 - q1 - 1);
                    if (llen > 0 && llen < 256) {
                        memcpy(layer_names[layer_count], q1 + 1, llen);
                        layer_names[layer_count][llen] = '\0';
                        layer_count++;
                    }
                    lp = q2 + 1;
                }
            }
        }
        free(mstr);

        const ba_tar_entry_t *cfg_e = ba_find_entry(entries, entry_count, cfg_name);
        if (!cfg_e) return -EINVAL;
        char cfg_hex[65];
        if (ba_image_hash(cfg_e->data, cfg_e->size, (uint8_t *)cfg_hex, sizeof(cfg_hex)) != 0) {
            return -EINVAL;
        }
        // If Config is named `<64hex>.json`, strictly verify it matches actual SHA-256
        const char *dot = strrchr(cfg_name, '.');
        const char *base_cfg = strrchr(cfg_name, '/');
        base_cfg = base_cfg ? base_cfg + 1 : cfg_name;
        if (dot && (size_t)(dot - base_cfg) == 64) {
            char expected_cfg[65];
            memcpy(expected_cfg, base_cfg, 64);
            expected_cfg[64] = '\0';
            if (ba_is_hex64(expected_cfg) && strcmp(cfg_hex, expected_cfg) != 0) {
                return -EINVAL;
            }
        }
        snprintf(publish_blobs[publish_count].name, 65, "%s", cfg_hex);
        publish_blobs[publish_count].data = cfg_e->data;
        publish_blobs[publish_count].size = cfg_e->size;
        publish_count++;
        total_size += cfg_e->size;

        // Build OCI manifest layers JSON and verify each layer exists.
        // Preserve gzip-compressed layers (.tar.gz / magic 0x1f 0x8b) intact and verify raw blob SHA-256.
        char *layers_json = (char *)malloc(16384);
        if (!layers_json) return -ENOMEM;
        size_t lpos = 0;
        layers_json[0] = '\0';
        for (size_t i = 0; i < layer_count; i++) {
            const ba_tar_entry_t *le = ba_find_entry(entries, entry_count, layer_names[i]);
            if (!le) {
                free(layers_json);
                return -EINVAL;
            }
            char lhex[65];
            if (ba_image_hash(le->data, le->size, (uint8_t *)lhex, sizeof(lhex)) != 0) {
                free(layers_json);
                return -EINVAL;
            }
            total_size += le->size;
            if (publish_count < BA_TAR_MAX_ENTRIES) {
                snprintf(publish_blobs[publish_count].name, 65, "%s", lhex);
                publish_blobs[publish_count].data = le->data;
                publish_blobs[publish_count].size = le->size;
                publish_count++;
            }
            bool is_gzip = (le->size >= 2 && le->data[0] == 0x1f && le->data[1] == 0x8b);
            const char *mtype = is_gzip
                ? "application/vnd.oci.image.layer.v1.tar+gzip"
                : "application/vnd.oci.image.layer.v1.tar";
            int w = snprintf(layers_json + lpos, 16384 - lpos,
                             "%s{\"mediaType\":\"%s\",\"digest\":\"sha256:%s\",\"size\":%llu}",
                             i > 0 ? "," : "", mtype, lhex, (unsigned long long)le->size);
            if (w <= 0 || (size_t)w >= 16384 - lpos) {
                free(layers_json);
                return -ENOSPC;
            }
            lpos += (size_t)w;
        }

        gen_manifest = (uint8_t *)malloc(20480);
        gen_index = (uint8_t *)malloc(8192);
        if (!gen_manifest || !gen_index) {
            free(layers_json);
            free(gen_manifest);
            free(gen_index);
            return -ENOMEM;
        }
        int mw = snprintf((char *)gen_manifest, 20480,
                          "{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"config\":{\"mediaType\":\"application/vnd.oci.image.config.v1+json\",\"digest\":\"sha256:%s\",\"size\":%llu},\"layers\":[%s]}",
                          cfg_hex, (unsigned long long)cfg_e->size, layers_json);
        free(layers_json);
        if (mw <= 0 || mw >= 20480) {
            free(gen_manifest);
            free(gen_index);
            return -ENOSPC;
        }
        gen_manifest_len = (uint64_t)mw;
        if (ba_image_hash(gen_manifest, gen_manifest_len, (uint8_t *)manifest_hex, sizeof(manifest_hex)) != 0) {
            free(gen_manifest);
            free(gen_index);
            return -EINVAL;
        }
        snprintf(publish_blobs[publish_count].name, 65, "%s", manifest_hex);
        publish_blobs[publish_count].data = gen_manifest;
        publish_blobs[publish_count].size = gen_manifest_len;
        publish_count++;

        const char *layout_lit = "{\"imageLayoutVersion\":\"1.0.0\"}\n";
        gen_layout = (uint8_t *)layout_lit;
        gen_layout_len = strlen(layout_lit);
        // Emit one OCI index manifest descriptor per RepoTag
        size_t ipos = 0;
        int ihdr = snprintf((char *)gen_index, 8192,
                            "{\"schemaVersion\":2,\"mediaType\":\"application/vnd.oci.image.index.v1+json\",\"manifests\":[");
        if (ihdr <= 0 || ihdr >= 8192) {
            free(gen_manifest);
            free(gen_index);
            return -ENOSPC;
        }
        ipos = (size_t)ihdr;
        size_t emit_tags = tag_count > 0 ? tag_count : 1;
        for (size_t ti = 0; ti < emit_tags; ti++) {
            const char *tstr = tag_count > 0 ? repo_tags[ti] : "localhost/loaded:latest";
            int iw = snprintf((char *)gen_index + ipos, 8192 - ipos,
                              "%s{\"mediaType\":\"application/vnd.oci.image.manifest.v1+json\",\"digest\":\"sha256:%s\",\"size\":%llu,\"platform\":{\"os\":\"linux\",\"architecture\":\"arm64\"},\"annotations\":{\"org.opencontainers.image.ref.name\":\"%s\"}}",
                              ti > 0 ? "," : "", manifest_hex, (unsigned long long)gen_manifest_len, tstr);
            if (iw <= 0 || (size_t)iw >= 8192 - ipos) {
                free(gen_manifest);
                free(gen_index);
                return -ENOSPC;
            }
            ipos += (size_t)iw;
        }
        int itrl = snprintf((char *)gen_index + ipos, 8192 - ipos, "]}");
        if (itrl <= 0 || (size_t)itrl >= 8192 - ipos) {
            free(gen_manifest);
            free(gen_index);
            return -ENOSPC;
        }
        gen_index_len = (uint64_t)(ipos + (size_t)itrl);

        rc = ba_publish_oci_blobs(image_root, manifest_hex,
                                  gen_layout, gen_layout_len,
                                  gen_index, gen_index_len,
                                  publish_blobs, publish_count);
        free(gen_manifest);
        free(gen_index);
    } else {
        return -EINVAL;
    }

    if (rc != 0) return rc;
    snprintf((char *)out_digest, out_digest_len, "sha256:%s", manifest_hex);
    snprintf((char *)out_tag, out_tag_len, "%s", tag_buf[0] ? tag_buf : "localhost/loaded:latest");
    *out_size = total_size;
    return 0;
}

static int ba_append_tar_file(uint8_t *out, uint64_t cap, uint64_t *pos,
                              const char *name, const uint8_t *data, uint64_t size) {
    uint64_t padded = (size + 511) & ~511ull;
    if (*pos + 512 + padded > cap) return -ENOSPC;
    uint8_t *hdr = out + *pos;
    memset(hdr, 0, 512);
    snprintf((char *)hdr, 100, "%s", name);
    snprintf((char *)hdr + 100, 8, "%07o", 0600);
    snprintf((char *)hdr + 108, 8, "%07o", 0);
    snprintf((char *)hdr + 116, 8, "%07o", 0);
    snprintf((char *)hdr + 124, 12, "%011llo", (unsigned long long)size);
    snprintf((char *)hdr + 136, 12, "%011o", 0);
    memset(hdr + 148, ' ', 8);
    hdr[156] = '0';
    memcpy(hdr + 257, "ustar", 5);
    hdr[262] = '0';
    hdr[263] = '0';
    uint64_t sum = 0;
    for (int i = 0; i < 512; i++) sum += hdr[i];
    snprintf((char *)hdr + 148, 8, "%06o", (unsigned)sum);
    hdr[154] = '\0';
    hdr[155] = ' ';
    *pos += 512;
    if (size > 0) {
        memcpy(out + *pos, data, (size_t)size);
        if (padded > size) memset(out + *pos + size, 0, (size_t)(padded - size));
        *pos += padded;
    }
    return 0;
}

static int ba_export_fd_to_tar(int dir, const char *rel_name, const char *tar_name,
                               uint8_t *out, uint64_t cap, uint64_t *pos) {
    int fd = openat(dir, rel_name, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || (uint64_t)st.st_size > BA_TAR_MAX_TOTAL) {
        close(fd);
        return -EINVAL;
    }
    size_t sz = (size_t)st.st_size;
    uint8_t *buf = sz > 0 ? (uint8_t *)malloc(sz) : NULL;
    if (sz > 0 && !buf) {
        close(fd);
        return -ENOMEM;
    }
    size_t off = 0;
    while (off < sz) {
        ssize_t n = read(fd, buf + off, sz - off);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) {
            free(buf);
            close(fd);
            return -EIO;
        }
        off += (size_t)n;
    }
    close(fd);
    int rc = ba_append_tar_file(out, cap, pos, tar_name, buf, (uint64_t)sz);
    free(buf);
    return rc;
}

int64_t ba_image_export_tar(const char *layout_path, uint8_t *out, uint64_t out_cap) {
    if (!layout_path || !out || out_cap < 2048) return -EINVAL;
    int root = open(layout_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root < 0) return -errno;
    uint64_t pos = 0;
    int rc = ba_export_fd_to_tar(root, "oci-layout", "oci-layout", out, out_cap, &pos);
    if (rc == 0) rc = ba_export_fd_to_tar(root, "index.json", "index.json", out, out_cap, &pos);
    if (rc == 0) {
        int blobs = openat(root, "blobs", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (blobs >= 0) {
            int sha = openat(blobs, "sha256", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (sha >= 0) {
                int scan = openat(sha, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
                if (scan >= 0) {
                    DIR *d = fdopendir(scan);
                    if (d) {
                        struct dirent *e;
                        while (rc == 0 && (e = readdir(d))) {
                            if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
                            if (!ba_is_hex64(e->d_name)) continue;
                            char tname[128];
                            snprintf(tname, sizeof(tname), "blobs/sha256/%s", e->d_name);
                            rc = ba_export_fd_to_tar(sha, e->d_name, tname, out, out_cap, &pos);
                        }
                        closedir(d);
                    } else {
                        close(scan);
                    }
                }
                close(sha);
            }
            close(blobs);
        }
    }
    close(root);
    if (rc != 0) return rc;
    if (pos + 1024 > out_cap) return -ENOSPC;
    memset(out + pos, 0, 1024);
    pos += 1024;
    return (int64_t)pos;
}
