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
