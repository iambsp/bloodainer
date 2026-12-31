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

static int ba_glob_match(const char *pat, const char *str) {
    while (*pat && *str) {
        if (*pat == '*') {
            while (*pat == '*') ++pat;
            if (!*pat) return 1;
            while (*str) {
                if (ba_glob_match(pat, str)) return 1;
                ++str;
            }
            return 0;
        }
        if (*pat == '?' || *pat == *str) {
            ++pat;
            ++str;
        } else {
            return 0;
        }
    }
    while (*pat == '*') ++pat;
    return *pat == 0 && *str == 0;
}

static int ba_safe_relpath(const char *rel) {
    if (!rel || !rel[0]) return 0;
    if (rel[0] == '/' || strchr(rel, '\\')) return 0;
    size_t len = strlen(rel);
    if (len >= MAX_PATH) return 0;
    const char *p = rel;
    while (*p) {
        const char *seg = p;
        while (*p && *p != '/') ++p;
        size_t slen = (size_t)(p - seg);
        if (slen == 0 || (slen == 1 && seg[0] == '.') ||
            (slen == 2 && seg[0] == '.' && seg[1] == '.')) return 0;
        if (*p == '/') ++p;
    }
    return 1;
}

struct ba_ignore_rules {
    char *lines[512];
    int negate[512];
    size_t count;
};

static void ba_load_ignore(const char *root, struct ba_ignore_rules *rules) {
    memset(rules, 0, sizeof(*rules));
    const char *names[2] = { ".dockerignore", ".containerignore" };
    char path[PATH_MAX];
    int fd = -1;
    for (int i = 0; i < 2; ++i) {
        int n = snprintf(path, sizeof(path), "%s/%s", root, names[i]);
        if (n <= 0 || (size_t)n >= sizeof(path)) continue;
        fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd >= 0) break;
    }
    if (fd < 0) return;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_size > 65536) {
        close(fd);
        return;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = malloc(sz + 1);
    if (!buf) { close(fd); return; }
    size_t got = 0;
    while (got < sz) {
        ssize_t r = read(fd, buf + got, sz - got);
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = 0;
    char *save = NULL;
    for (char *line = strtok_r(buf, "\r\n", &save); line && rules->count < 512;
         line = strtok_r(NULL, "\r\n", &save)) {
        while (*line == ' ' || *line == '\t') ++line;
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == ' ' || line[l - 1] == '\t')) line[--l] = 0;
        if (!l || line[0] == '#') continue;
        int neg = 0;
        if (line[0] == '!') { neg = 1; ++line; --l; }
        while (l > 1 && line[0] == '.' && line[1] == '/') { line += 2; l -= 2; }
        while (l > 0 && line[0] == '/') { ++line; --l; }
        while (l > 1 && line[l - 1] == '/') line[--l] = 0;
        if (!l) continue;
        rules->lines[rules->count] = strdup(line);
        rules->negate[rules->count] = neg;
        rules->count++;
    }
    free(buf);
}

static void ba_free_ignore(struct ba_ignore_rules *rules) {
    for (size_t i = 0; i < rules->count; ++i) free(rules->lines[i]);
    rules->count = 0;
}

static int ba_is_ignored(const struct ba_ignore_rules *rules, const char *rel) {
    int ignored = 0;
    for (size_t i = 0; i < rules->count; ++i) {
        const char *pat = rules->lines[i];
        size_t plen = strlen(pat);
        int match = ba_glob_match(pat, rel);
        if (!match && strncmp(rel, pat, plen) == 0 && rel[plen] == '/') {
            match = 1;
        }
        if (!match) {
            const char *base = strrchr(rel, '/');
            base = base ? base + 1 : rel;
            if (!strchr(pat, '/') && ba_glob_match(pat, base)) match = 1;
        }
        if (match) ignored = rules->negate[i] ? 0 : 1;
    }
    return ignored;
}

static void ba_tar_checksum(uint8_t hdr[BLOCK]) {
    memset(hdr + 148, ' ', 8);
    unsigned sum = 0;
    for (size_t i = 0; i < BLOCK; ++i) sum += hdr[i];
    snprintf((char *)hdr + 148, 8, "%06o", sum);
    hdr[155] = ' ';
}

static int ba_write_tar_header(int out, const char *name, uint32_t mode,
                               uint64_t size, char typeflag) {
    uint8_t hdr[BLOCK];
    memset(hdr, 0, sizeof(hdr));
    size_t nlen = strlen(name);
    if (nlen >= MAX_PATH) return -1;
    memcpy(hdr, name, nlen);
    snprintf((char *)hdr + 100, 8, "%07o", mode & 07777u);
    snprintf((char *)hdr + 108, 8, "%07o", 0u);
    snprintf((char *)hdr + 116, 8, "%07o", 0u);
    snprintf((char *)hdr + 124, 12, "%011llo", (unsigned long long)size);
    snprintf((char *)hdr + 136, 12, "%011llo", 0ULL);
    hdr[156] = (uint8_t)typeflag;
    memcpy(hdr + 257, "ustar", 5);
    hdr[263] = '0';
    hdr[264] = '0';
    ba_tar_checksum(hdr);
    return write_bytes(out, hdr, BLOCK);
}

/*
 * Pack a build context directory into a bounded POSIX ustar tar file.
 * Return codes:
 *   0  success
 *  -1  invalid/unreadable context directory
 *  -2  cannot create output tar file
 *  -3  symlink encountered (not followed)
 *  -4  unsupported file type (FIFO/socket/device)
 *  -5  unsafe or overlong relative path (>= 100 bytes)
 *  -6  single file exceeds MAX_FILE (8 MiB)
 *  -7  archive exceeds MAX_WIRE (48 MiB)
 *  -8  too many entries (> MAX_ENTRIES = 4096)
 *  -9  I/O error writing tar
 */
int32_t ba_pack_build_context_file(const char *root, const char *out_path) {
    if (!root || !root[0] || !out_path || !out_path[0]) return -1;
    int root_fd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (root_fd < 0) return -1;
    close(root_fd);

    char root_real[PATH_MAX];
    if (!realpath(root, root_real)) return -1;
    size_t root_len = strlen(root_real);

    int out = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (out < 0) return -2;

    struct ba_ignore_rules rules;
    ba_load_ignore(root_real, &rules);

    char *argv[2] = { root_real, NULL };
    FTS *fts = fts_open(argv, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
    if (!fts) {
        ba_free_ignore(&rules);
        close(out);
        return -1;
    }

    int32_t rc = 0;
    uint64_t total_wire = 0;
    size_t entries = 0;
    uint8_t buf[IO_SIZE];
    uint8_t zero[BLOCK];
    memset(zero, 0, sizeof(zero));

    FTSENT *ent;
    while ((ent = fts_read(fts)) != NULL) {
        if (ent->fts_level == 0) continue;
        if (ent->fts_info == FTS_DP) continue;
        if (ent->fts_info == FTS_ERR || ent->fts_info == FTS_DNR || ent->fts_info == FTS_NS) {
            rc = -1;
            break;
        }
        const char *full = ent->fts_path;
        if (strncmp(full, root_real, root_len) != 0 || full[root_len] != '/') {
            rc = -5;
            break;
        }
        const char *rel = full + root_len + 1;
        if (strcmp(rel, ".dockerignore") == 0 || strcmp(rel, ".containerignore") == 0) continue;
        if (ba_is_ignored(&rules, rel)) {
            if (ent->fts_info == FTS_D) fts_set(fts, ent, FTS_SKIP);
            continue;
        }
        if (ent->fts_info == FTS_SL || ent->fts_info == FTS_SLNONE) {
            rc = -3;
            break;
        }
        if (ent->fts_info != FTS_D && ent->fts_info != FTS_F) {
            rc = -4;
            break;
        }
        if (!ba_safe_relpath(rel)) {
            rc = -5;
            break;
        }
        if (++entries > MAX_ENTRIES) {
            rc = -8;
            break;
        }
        if (ent->fts_info == FTS_D) {
            if (total_wire + BLOCK > MAX_WIRE) { rc = -7; break; }
            if (ba_write_tar_header(out, rel, 0755, 0, '5')) { rc = -9; break; }
            total_wire += BLOCK;
            continue;
        }
        int fd = open(full, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) { rc = -3; break; }
        struct stat st;
        if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
            close(fd);
            rc = -4;
            break;
        }
        uint64_t fsize = (uint64_t)st.st_size;
        if (fsize > MAX_FILE) {
            close(fd);
            rc = -6;
            break;
        }
        uint64_t pad = (BLOCK - (fsize % BLOCK)) % BLOCK;
        if (total_wire + BLOCK + fsize + pad > MAX_WIRE) {
            close(fd);
            rc = -7;
            break;
        }
        uint32_t mode = (uint32_t)(st.st_mode & 0777u);
        if (ba_write_tar_header(out, rel, mode, fsize, '0')) {
            close(fd);
            rc = -9;
            break;
        }
        uint64_t rem = fsize;
        while (rem > 0) {
            size_t want = rem < sizeof(buf) ? (size_t)rem : sizeof(buf);
            ssize_t got = read(fd, buf, want);
            if (got <= 0 || write_bytes(out, buf, (size_t)got)) {
                close(fd);
                rc = -9;
                goto done;
            }
            rem -= (uint64_t)got;
        }
        close(fd);
        if (pad && write_bytes(out, zero, (size_t)pad)) {
            rc = -9;
            break;
        }
        total_wire += BLOCK + fsize + pad;
    }

    if (rc == 0) {
        if (write_bytes(out, zero, BLOCK) || write_bytes(out, zero, BLOCK)) rc = -9;
    }

done:
    fts_close(fts);
    ba_free_ignore(&rules);
    close(out);
    if (rc != 0) unlink(out_path);
    return rc;
}
