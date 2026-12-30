// macOS bindings for descriptor-relative reads, SHA-256, and exclusive layout publication.
#include <sys/stat.h>
#include <CommonCrypto/CommonDigest.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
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
int64_t ba_image_read(int32_t root, const char *path, uint8_t *out, uint64_t max,
                      uint64_t *executable) {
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
    if (fstat(dir, &before) || !S_ISREG(before.st_mode) || before.st_nlink != 1 ||
        before.st_size < 0 || (uint64_t)before.st_size > max) goto done;
    size_t total = (size_t)before.st_size;
    size_t offset = 0;
    while (offset < total) {
        ssize_t n = read(dir, out + offset, total - offset);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        offset += (size_t)n;
    }
    if (fstat(dir, &after) || before.st_size != after.st_size || after.st_nlink != 1 ||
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

int32_t ba_image_publish(const char *path,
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
    char layer_name[65] = "", config_name[65] = "", manifest_name[65] = "";
    if (stage < 0 || mkdirat(stage, "blobs", 0700)) goto done;
    blobs = openat(stage, "blobs", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (blobs < 0 || mkdirat(blobs, "sha256", 0700)) goto done;
    sha = openat(blobs, "sha256", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (sha < 0) goto done;
    if (layer_len && write_blob(sha, layer, layer_len, layer_name)) goto done;
    if (write_blob(sha, config, config_len, config_name) ||
        write_blob(sha, manifest, manifest_len, manifest_name) ||
        write_verified(stage, "oci-layout", layout, sizeof(layout) - 1) ||
        write_verified(stage, "index.json", index, index_len)) goto done;
    rc = renameatx_np(base, temp, base, target, RENAME_EXCL) ? -errno : 0;
done:
    if (rc) {
        if (sha >= 0) {
            if (*layer_name) unlinkat(sha, layer_name, 0);
            if (*config_name) unlinkat(sha, config_name, 0);
            if (*manifest_name) unlinkat(sha, manifest_name, 0);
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
