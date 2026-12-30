#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

enum { BLOCK = 512, IO_SIZE = 16384, MAX_WIRE = 48 * 1024 * 1024,
       MAX_UNPACKED = 48 * 1024 * 1024, MAX_FILE = 8 * 1024 * 1024,
       MAX_ENTRIES = 4096, MAX_PATH = 100 };

static ssize_t socket_read(int fd, void *dst, size_t size, int flags) {
    ssize_t n;
    do { n = recv(fd, dst, size, flags); } while (n < 0 && errno == EINTR);
    return n;
}

int32_t ba_api_head(int32_t fd, uint8_t *out, uint64_t cap) {
    size_t used = 0;
    while (used < cap) {
        ssize_t n = socket_read(fd, out + used, (size_t)cap - used, MSG_PEEK);
        if (n <= 0) return used || n < 0 ? -1 : 0;
        size_t consume = (size_t)n;
        int complete = 0;
        for (size_t i = used > 3 ? used - 3 : 0; i + 4 <= used + (size_t)n; ++i) {
            if (!memcmp(out + i, "\r\n\r\n", 4)) {
                consume = i + 4 - used;
                complete = 1;
                break;
            }
        }
        while (consume) {
            ssize_t got = socket_read(fd, out + used, consume, 0);
            if (got <= 0) return -1;
            used += (size_t)got;
            consume -= (size_t)got;
        }
        if (complete) return (int32_t)used;
    }
    return -1;
}

static int write_bytes(int fd, const void *data, size_t size) {
    const unsigned char *src = data;
    while (size) {
        ssize_t n = write(fd, src, size);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return -1;
        src += n;
        size -= (size_t)n;
    }
    return 0;
}

static int copy_wire(int fd, int out, uint64_t len) {
    uint8_t buf[IO_SIZE];
    while (len) {
        size_t request = len < sizeof(buf) ? (size_t)len : sizeof(buf);
        ssize_t n = socket_read(fd, buf, request, 0);
        if (n <= 0 || write_bytes(out, buf, (size_t)n)) return -1;
        len -= (uint64_t)n;
    }
    return 0;
}

static int wire_line(int fd, char *line, size_t limit) {
    for (size_t n = 0; n < limit; ++n) {
        char ch;
        if (socket_read(fd, &ch, 1, 0) != 1) return -1;
        if (ch == '\n') {
            if (n == 0 || line[n - 1] != '\r') return -1;
            line[n - 1] = 0;
            return 0;
        }
        if (ch == 0) return -1;
        line[n] = ch;
    }
    return -1;
}

static int stage_wire(int fd, int out, int64_t length) {
    if (length >= 0) {
        if (length > MAX_WIRE) return -2;
        return copy_wire(fd, out, (uint64_t)length);
    }
    uint64_t total = 0;
    for (unsigned chunks = 0; chunks < 65536; ++chunks) {
        char line[32];
        if (wire_line(fd, line, sizeof(line)) || !line[0]) return -1;
        uint64_t n = 0;
        for (char *p = line; *p; ++p) {
            int d = *p >= '0' && *p <= '9' ? *p - '0' :
                *p >= 'a' && *p <= 'f' ? *p - 'a' + 10 :
                *p >= 'A' && *p <= 'F' ? *p - 'A' + 10 : -1;
            if (d < 0) return -1;
            n = n * 16 + (unsigned)d;
            if (n > MAX_WIRE - total) return -2;
        }
        if (n == 0) return wire_line(fd, line, sizeof(line)) || line[0] ? -1 : 0;
        if (copy_wire(fd, out, n) || wire_line(fd, line, sizeof(line)) || line[0]) return -1;
        total += n;
    }
    return -2;
}

static int archive_octal(const uint8_t *p, size_t n, uint64_t limit, uint64_t *value) {
    uint64_t result = 0;
    size_t i = 0;
    while (i < n && p[i] == ' ') ++i;
    for (; i < n && p[i] >= '0' && p[i] <= '7'; ++i) {
        result = result * 8 + (unsigned)(p[i] - '0');
        if (result > limit) return -1;
    }
    for (; i < n; ++i) if (p[i] != 0 && p[i] != ' ') return -1;
    *value = result;
    return 0;
}

static int valid_component(const char *s) {
    if (!*s || !strcmp(s, ".") || !strcmp(s, "..") || !strncmp(s, ".wh.", 4)) return 0;
    for (; *s; ++s) {
        unsigned char ch = (unsigned char)*s;
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.')) return 0;
    }
    return 1;
}

static int archive_path(const uint8_t *h, int directory, char path[MAX_PATH + 1]) {
    if (h[345] != 0) return -1;
    size_t n = strnlen((const char *)h, 100);
    memcpy(path, h, n);
    path[n] = 0;
    if (!strncmp(path, "./", 2)) {
        memmove(path, path + 2, n - 1);
        n -= 2;
    }
    if (directory && n && path[n - 1] == '/') path[--n] = 0;
    if (directory && (!n || !strcmp(path, "."))) { path[0] = 0; return 0; }
    return n ? 0 : -1;
}

static int archive_open(int root, char *path, int directory, int executable) {
    int parent = dup(root);
    if (parent < 0) return -1;
    char *component = path;
    for (;;) {
        char *slash = strchr(component, '/');
        if (slash) *slash = 0;
        if (!valid_component(component)) { close(parent); return -1; }
        if (!slash && !directory) {
            int out = openat(parent, component, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
                             executable ? 0700 : 0600);
            close(parent);
            return out;
        }
        if (mkdirat(parent, component, 0700) && errno != EEXIST) {
            close(parent);
            return -1;
        }
        int next = openat(parent, component, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(parent);
        if (next < 0 || !slash) return next;
        parent = next;
        component = slash + 1;
    }
}

struct archive_reader {
    gzFile file;
    int (*read)(gzFile, void *, unsigned);
    int (*eof)(gzFile);
};

static int archive_read(struct archive_reader *stream, uint8_t *data, unsigned n, uint64_t *budget) {
    if (n > *budget || stream->read(stream->file, data, n) != (int)n) return -1;
    *budget -= n;
    return 0;
}

static int archive_end(struct archive_reader *stream, uint64_t budget) {
    uint8_t buf[BLOCK];
    if (archive_read(stream, buf, BLOCK, &budget)) return -1;
    for (;;) {
        for (size_t i = 0; i < BLOCK; ++i) if (buf[i]) return -1;
        int n = stream->read(stream->file, buf, BLOCK);
        if (n == 0) return stream->eof(stream->file) ? 0 : -1;
        if (n != BLOCK || budget < BLOCK) return -1;
        budget -= BLOCK;
    }
}

static int extract_archive(struct archive_reader *stream, int root) {
    uint64_t budget = MAX_UNPACKED;
    for (unsigned entries = 0; entries < MAX_ENTRIES; ++entries) {
        uint8_t h[BLOCK], buf[IO_SIZE];
        if (archive_read(stream, h, BLOCK, &budget)) return -1;
        unsigned sum = 0;
        for (size_t i = 0; i < BLOCK; ++i) sum += h[i];
        if (!sum) return archive_end(stream, budget);
        sum = 0;
        for (size_t i = 0; i < BLOCK; ++i) sum += i >= 148 && i < 156 ? 32 : h[i];
        uint64_t checksum, size, mode;
        if (memcmp(h + 257, "ustar", 5) ||
            archive_octal(h + 148, 8, UINT32_MAX, &checksum) || checksum != sum ||
            archive_octal(h + 124, 12, MAX_FILE, &size) ||
            archive_octal(h + 100, 8, 07777, &mode)) return -1;
        int directory = h[156] == '5';
        if ((!directory && h[156] && h[156] != '0') || (directory && size)) return -1;
        char path[MAX_PATH + 1];
        if (archive_path(h, directory, path)) return -1;
        if (directory && !path[0]) continue;
        int out = archive_open(root, path, directory, (mode & 0111) != 0);
        if (out < 0) return -1;
        int failed = 0;
        while (size) {
            unsigned n = size < sizeof(buf) ? (unsigned)size : sizeof(buf);
            unsigned with_padding = (n + BLOCK - 1) / BLOCK * BLOCK;
            if (archive_read(stream, buf, with_padding, &budget) || write_bytes(out, buf, n)) {
                failed = 1;
                break;
            }
            size -= n;
        }
        if (close(out) || failed) return -1;
    }
    return -1;
}

int32_t ba_api_cleanup(const char *path) {
    char *paths[] = { (char *)path, NULL };
    FTS *tree = fts_open(paths, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
    if (!tree) return -1;
    int rc = 0;
    for (;;) {
        errno = 0;
        FTSENT *entry = fts_read(tree);
        if (!entry) {
            if (errno) rc = -1;
            break;
        }
        if (entry->fts_info == FTS_D) continue;
        if (entry->fts_info == FTS_DP ? rmdir(entry->fts_accpath) : unlink(entry->fts_accpath)) rc = -1;
    }
    if (fts_close(tree)) rc = -1;
    return rc;
}

int32_t ba_api_private_dir(const char *path) {
    if (mkdir(path, 0700) && errno != EEXIST) return -1;
    struct stat st;
    if (lstat(path, &st) || !S_ISDIR(st.st_mode) || st.st_uid != geteuid() || (st.st_mode & 077)) return -1;
    return 0;
}

int32_t ba_api_prepare(const char *root, uint8_t *out, uint64_t cap) {
    char temp[PATH_MAX];
    int n = snprintf(temp, sizeof(temp), "%s/.upload-XXXXXX", root);
    if (n < 0 || (size_t)n >= sizeof(temp) || (uint64_t)n >= cap) return -3;
    if (ba_api_private_dir(root) || !mkdtemp(temp)) return -3;
    memcpy(out, temp, (size_t)n + 1);
    return n;
}

int32_t ba_api_stage(int32_t fd, int64_t length, const char *root, uint8_t *out, uint64_t cap) {
    char temp[PATH_MAX];
    int n = ba_api_prepare(root, (uint8_t *)temp, sizeof(temp));
    if (n < 0) return n;
    if ((uint64_t)n >= cap) {
        ba_api_cleanup(temp);
        return -3;
    }
    int parent = open(temp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int wire = -1, context = -1, rc = -3;
    if (parent < 0 || mkdirat(parent, "context", 0700)) goto done;
    context = openat(parent, "context", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    wire = openat(parent, "wire", O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (context < 0 || wire < 0 || unlinkat(parent, "wire", 0)) goto done;
    rc = stage_wire(fd, wire, length);
    if (rc) goto done;
    rc = -3;
    if (lseek(wire, 0, SEEK_SET) < 0) goto done;
    struct archive_reader stream = { .file = gzdopen(wire, "rb"), .read = gzread, .eof = gzeof };
    if (!stream.file) goto done;
    wire = -1;
    rc = extract_archive(&stream, context);
    if (gzclose(stream.file) != Z_OK && !rc) rc = -1;
    if (!rc) memcpy(out, temp, (size_t)n + 1);
done:
    if (wire >= 0) close(wire);
    if (context >= 0) close(context);
    if (parent >= 0) close(parent);
    if (rc) ba_api_cleanup(temp);
    return rc ? rc : n;
}

int32_t ba_api_lock(const char *path) {
    char lock[PATH_MAX];
    int n = snprintf(lock, sizeof(lock), "%s.lock", path);
    if (n < 0 || (size_t)n >= sizeof(lock)) return -1;
    int fd = open(lock, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != geteuid() ||
        st.st_nlink != 1 || (st.st_mode & 077) || flock(fd, LOCK_EX | LOCK_NB)) {
        close(fd);
        return -1;
    }
    return fd;
}

int32_t ba_api_remove_stale_socket(const char *path) {
    struct stat st;
    if (lstat(path, &st)) return errno == ENOENT ? 0 : -1;
    if (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid()) return -1;
    return unlink(path);
}

int32_t ba_api_commit_layout(const char *source, const char *destination) {
    char parent[PATH_MAX];
    size_t n = strlen(destination);
    if (n >= sizeof(parent)) return -1;
    memcpy(parent, destination, n + 1);
    char *slash = strrchr(parent, '/');
    if (!slash || slash == parent) return -1;
    *slash = 0;
    int dir = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) return -1;
    int rc;
    if (renameatx_np(AT_FDCWD, source, dir, slash + 1, RENAME_EXCL)) {
        rc = errno == EEXIST ? 1 : -1;
    } else {
        rc = fsync(dir);
    }
    close(dir);
    return rc;
}
