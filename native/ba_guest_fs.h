// Live single-vCPU user-mode virtio-fs backend. Included by ba_shim.c.
// Provides opt-in host-to-guest directory sharing with directory-relative openat/fstatat/
// unlinkat/renameat operations, O_NOFOLLOW, read-only enforcement, UID/GID mapping,
// symlink-within-scope checks, strict cache invalidation (FOPEN_DIRECT_IO), and clean FD teardown.
#ifndef BA_GUEST_FS_H
#define BA_GUEST_FS_H

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

#define BA_FS_QUEUE_MAX     128u
#define BA_FS_MAX_NODES     4096u
#define BA_FS_MAX_HANDLES   256u
#define BA_FS_MAX_WRITE     (128u * 1024u)
#define BA_FS_TAG_LEN       36u
#define BA_FS_FEATURES      (1ull << 32) // VIRTIO_F_VERSION_1

// FUSE protocol constants (Linux virtio-fs ABI)
#define FUSE_KERNEL_VERSION       7u
#define FUSE_KERNEL_MINOR_VERSION 31u
#define FUSE_ROOT_ID              1ull

#define FUSE_LOOKUP       1u
#define FUSE_FORGET       2u
#define FUSE_GETATTR      3u
#define FUSE_SETATTR      4u
#define FUSE_READLINK     5u
#define FUSE_SYMLINK      6u
#define FUSE_MKDIR        9u
#define FUSE_UNLINK       10u
#define FUSE_RMDIR        11u
#define FUSE_RENAME       12u
#define FUSE_OPEN         14u
#define FUSE_READ         15u
#define FUSE_WRITE        16u
#define FUSE_STATFS       17u
#define FUSE_RELEASE      18u
#define FUSE_FSYNC        20u
#define FUSE_FLUSH        25u
#define FUSE_INIT         26u
#define FUSE_OPENDIR      27u
#define FUSE_READDIR      28u
#define FUSE_RELEASEDIR   29u
#define FUSE_FSYNCDIR     30u
#define FUSE_ACCESS       34u
#define FUSE_CREATE       35u
#define FUSE_DESTROY      38u
#define FUSE_BATCH_FORGET 42u
#define FUSE_RENAME2      45u

#define FOPEN_DIRECT_IO   (1u << 0)

#define FATTR_MODE        (1u << 0)
#define FATTR_UID         (1u << 1)
#define FATTR_GID         (1u << 2)
#define FATTR_SIZE        (1u << 3)
#define FATTR_ATIME       (1u << 4)
#define FATTR_MTIME       (1u << 5)
#define FATTR_ATIME_NOW   (1u << 7)
#define FATTR_MTIME_NOW   (1u << 8)

typedef struct {
    uint32_t len;
    uint32_t opcode;
    uint64_t unique;
    uint64_t nodeid;
    uint32_t uid;
    uint32_t gid;
    uint32_t pid;
    uint32_t padding;
} ba_fuse_in_header_t;

typedef struct {
    uint32_t len;
    int32_t  error;
    uint64_t unique;
} ba_fuse_out_header_t;

typedef struct {
    uint64_t ino;
    uint64_t size;
    uint64_t blocks;
    uint64_t atime;
    uint64_t mtime;
    uint64_t ctime;
    uint32_t atimensec;
    uint32_t mtimensec;
    uint32_t ctimensec;
    uint32_t mode;
    uint32_t nlink;
    uint32_t uid;
    uint32_t gid;
    uint32_t rdev;
    uint32_t blksize;
    uint32_t flags;
} ba_fuse_attr_t;

typedef struct {
    uint64_t nodeid;
    uint64_t generation;
    uint64_t entry_valid;
    uint64_t attr_valid;
    uint32_t entry_valid_nsec;
    uint32_t attr_valid_nsec;
    ba_fuse_attr_t attr;
} ba_fuse_entry_out_t;

typedef struct {
    uint64_t attr_valid;
    uint32_t attr_valid_nsec;
    uint32_t dummy;
    ba_fuse_attr_t attr;
} ba_fuse_attr_out_t;

typedef struct {
    uint32_t major;
    uint32_t minor;
    uint32_t max_readahead;
    uint32_t flags;
} ba_fuse_init_in_t;

typedef struct {
    uint32_t major;
    uint32_t minor;
    uint32_t max_readahead;
    uint32_t flags;
    uint16_t max_background;
    uint16_t congestion_threshold;
    uint32_t max_write;
    uint32_t time_gran;
    uint16_t max_pages;
    uint16_t map_alignment;
    uint32_t unused[8];
} ba_fuse_init_out_t;

typedef struct {
    uint64_t fh;
    uint32_t open_flags;
    uint32_t padding;
} ba_fuse_open_out_t;

typedef struct {
    uint64_t blocks;
    uint64_t bfree;
    uint64_t bavail;
    uint64_t files;
    uint64_t ffree;
    uint32_t bsize;
    uint32_t namelen;
    uint32_t frsize;
    uint32_t padding;
    uint32_t spare[6];
} ba_fuse_kstatfs_t;

typedef struct {
    uint64_t ino;
    uint64_t off;
    uint32_t namelen;
    uint32_t type;
} ba_fuse_dirent_t;

typedef struct {
    bool     used;
    uint64_t nodeid;
    uint64_t parent_id;
    uint64_t nlookup;
    dev_t    dev;
    ino_t    ino;
    char     name[256];
} ba_fs_node_t;

typedef struct {
    bool     used;
    bool     is_dir;
    int      fd;
    DIR     *dir;
    uint64_t nodeid;
} ba_fs_handle_t;

typedef struct {
    int             root_fd;
    dev_t           root_dev;
    gid_t           root_gid;
    bool            case_insensitive;
    bool            read_only;
    uid_t           host_uid;
    gid_t           host_gid;
    uint32_t        guest_uid;
    uint32_t        guest_gid;
    char            tag[BA_FS_TAG_LEN];
    uint64_t        next_nodeid;
    uint32_t        open_fds;
    ba_fs_node_t   *nodes;
    ba_fs_handle_t  handles[BA_FS_MAX_HANDLES];
} ba_fs_ctx_t;

static bool ba_fs_valid_name(const char *name) {
    if (!name || name[0] == '\0') return false;
    if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) return false;
    for (const char *p = name; *p; p++) {
        if (*p == '/' || *p == '\\') return false;
    }
    return true;
}

static bool ba_fs_allowlisted_root(const char *path) {
    if (!path || path[0] != '/') return false;
    if (strstr(path, "..") != NULL || strchr(path, '\\') != NULL) return false;
    if (strncmp(path, "/Users/", 7) == 0) {
        const char *slash = strchr(path + 7, '/');
        return slash != NULL && slash[1] != '\0';
    }
    if (strncmp(path, "/tmp/", 5) == 0 && path[5] != '\0') return true;
    if (strncmp(path, "/private/tmp/", 13) == 0 && path[13] != '\0') return true;
    if (strncmp(path, "/var/folders/", 13) == 0 && path[13] != '\0') return true;
    if (strncmp(path, "/private/var/folders/", 21) == 0 && path[21] != '\0') return true;
    return false;
}

static bool ba_fs_symlink_in_scope(uint32_t parent_depth, const char *target) {
    if (!target || target[0] == '\0' || target[0] == '/' || strchr(target, '\\')) return false;
    uint32_t depth = parent_depth;
    const char *p = target;
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != '/') p++;
        size_t len = (size_t)(p - start);
        if (len == 1 && start[0] == '.') continue;
        if (len == 2 && start[0] == '.' && start[1] == '.') {
            if (depth == 0) return false;
            depth--;
        } else {
            depth++;
        }
    }
    return true;
}

static int ba_fs_ctx_open(ba_fs_ctx_t *ctx, const char *root_path, const char *tag,
                          bool read_only, uint32_t guest_uid, uint32_t guest_gid) {
    memset(ctx, 0, sizeof(*ctx));
    ctx->root_fd = -1;
    if (!ba_fs_allowlisted_root(root_path)) return -1;
    int fd = open(root_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISDIR(st.st_mode)) {
        close(fd);
        return -1;
    }
    ba_fs_node_t *nodes = (ba_fs_node_t *)calloc(BA_FS_MAX_NODES, sizeof(ba_fs_node_t));
    if (!nodes) {
        close(fd);
        return -1;
    }
    ctx->root_fd = fd;
    ctx->root_dev = st.st_dev;
    ctx->root_gid = st.st_gid;
#ifdef _PC_CASE_SENSITIVE
    long cs = fpathconf(fd, _PC_CASE_SENSITIVE);
    ctx->case_insensitive = (cs == 0);
#else
    ctx->case_insensitive = false;
#endif
    ctx->read_only = read_only;
    ctx->host_uid = geteuid();
    ctx->host_gid = getegid();
    ctx->guest_uid = guest_uid;
    ctx->guest_gid = guest_gid;
    ctx->next_nodeid = 2;
    ctx->nodes = nodes;
    ctx->open_fds = 1;
    const char *t = (tag && tag[0]) ? tag : "project";
    strncpy(ctx->tag, t, BA_FS_TAG_LEN - 1);

    nodes[0].used = true;
    nodes[0].nodeid = FUSE_ROOT_ID;
    nodes[0].parent_id = FUSE_ROOT_ID;
    nodes[0].nlookup = 1;
    nodes[0].dev = st.st_dev;
    nodes[0].ino = st.st_ino;
    return 0;
}

static void ba_fs_ctx_close(ba_fs_ctx_t *ctx) {
    if (!ctx) return;
    for (uint32_t i = 0; i < BA_FS_MAX_HANDLES; i++) {
        if (!ctx->handles[i].used) continue;
        if (ctx->handles[i].is_dir && ctx->handles[i].dir) {
            closedir(ctx->handles[i].dir);
        } else if (ctx->handles[i].fd >= 0) {
            close(ctx->handles[i].fd);
        }
        ctx->handles[i].used = false;
        ctx->handles[i].dir = NULL;
        ctx->handles[i].fd = -1;
    }
    if (ctx->root_fd >= 0) {
        close(ctx->root_fd);
        ctx->root_fd = -1;
    }
    free(ctx->nodes);
    ctx->nodes = NULL;
    ctx->open_fds = 0;
}

static uint32_t ba_fs_read_config(const ba_fs_ctx_t *ctx, uint64_t off, unsigned width) {
    uint8_t cfg[40];
    memset(cfg, 0, sizeof(cfg));
    memcpy(cfg, ctx->tag, BA_FS_TAG_LEN);
    uint32_t nqueues = 1;
    memcpy(cfg + 36, &nqueues, 4);
    uint32_t result = 0;
    for (unsigned i = 0; i < width && i < 4; i++) {
        uint64_t pos = off - 0x100 + i;
        if (pos < sizeof(cfg)) result |= ((uint32_t)cfg[pos]) << (8 * i);
    }
    return result;
}

static ba_fs_node_t *ba_fs_find_node(ba_fs_ctx_t *ctx, uint64_t nodeid) {
    for (uint32_t i = 0; i < BA_FS_MAX_NODES; i++) {
        if (ctx->nodes[i].used && ctx->nodes[i].nodeid == nodeid) return &ctx->nodes[i];
    }
    return NULL;
}

static ba_fs_node_t *ba_fs_get_or_add_node(ba_fs_ctx_t *ctx, uint64_t parent_id,
                                           const char *name, const struct stat *st) {
    for (uint32_t i = 0; i < BA_FS_MAX_NODES; i++) {
        ba_fs_node_t *n = &ctx->nodes[i];
        if (n->used && n->parent_id == parent_id && strcmp(n->name, name) == 0 &&
            n->dev == st->st_dev && n->ino == st->st_ino) {
            n->nlookup++;
            return n;
        }
    }
    ba_fs_node_t *slot = NULL;
    for (uint32_t i = 1; i < BA_FS_MAX_NODES; i++) {
        if (!ctx->nodes[i].used) { slot = &ctx->nodes[i]; break; }
    }
    if (!slot) return NULL;
    memset(slot, 0, sizeof(*slot));
    slot->used = true;
    slot->nodeid = ctx->next_nodeid++;
    slot->parent_id = parent_id;
    slot->nlookup = 1;
    slot->dev = st->st_dev;
    slot->ino = st->st_ino;
    strncpy(slot->name, name, sizeof(slot->name) - 1);
    return slot;
}

static void ba_fs_forget_node(ba_fs_ctx_t *ctx, uint64_t nodeid, uint64_t nlookup) {
    if (nodeid == FUSE_ROOT_ID) return;
    ba_fs_node_t *n = ba_fs_find_node(ctx, nodeid);
    if (!n) return;
    if (n->nlookup <= nlookup) n->used = false;
    else n->nlookup -= nlookup;
}

// Opens a node's parent directory (returning a dup'd fd or newly opened dirfd)
// and outputs its basename and depth from root. Caller must close(*dirfd_out).
static int ba_fs_open_parent(ba_fs_ctx_t *ctx, uint64_t nodeid, int *dirfd_out,
                             const char **name_out, uint32_t *depth_out) {
    if (nodeid == FUSE_ROOT_ID) {
        int fd = dup(ctx->root_fd);
        if (fd < 0) return -errno;
        *dirfd_out = fd;
        *name_out = ".";
        if (depth_out) *depth_out = 0;
        return 0;
    }
    const char *parts[64];
    uint32_t count = 0;
    uint64_t cur = nodeid;
    while (cur != FUSE_ROOT_ID) {
        ba_fs_node_t *n = ba_fs_find_node(ctx, cur);
        if (!n || count >= 64) return -ENOENT;
        parts[count++] = n->name;
        cur = n->parent_id;
    }
    int dirfd = dup(ctx->root_fd);
    if (dirfd < 0) return -errno;
    for (uint32_t i = count; i > 1; i--) {
        int next = openat(dirfd, parts[i - 1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(dirfd);
        if (next < 0) return -errno;
        dirfd = next;
    }
    *dirfd_out = dirfd;
    *name_out = parts[0];
    if (depth_out) *depth_out = count - 1;
    return 0;
}

static int ba_fs_open_dir_node(ba_fs_ctx_t *ctx, uint64_t nodeid, uint32_t *depth_out) {
    if (nodeid == FUSE_ROOT_ID) {
        if (depth_out) *depth_out = 0;
        return dup(ctx->root_fd);
    }
    int pfd = -1;
    const char *name = NULL;
    uint32_t pdepth = 0;
    int rc = ba_fs_open_parent(ctx, nodeid, &pfd, &name, &pdepth);
    if (rc < 0) { errno = -rc; return -1; }
    int fd = openat(pfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int saved = errno;
    close(pfd);
    if (fd < 0) { errno = saved; return -1; }
    if (depth_out) *depth_out = pdepth + 1;
    return fd;
}

static void ba_fs_fill_attr(const ba_fs_ctx_t *ctx, const struct stat *st, ba_fuse_attr_t *out) {
    memset(out, 0, sizeof(*out));
    out->ino = (uint64_t)st->st_ino;
    out->size = (uint64_t)st->st_size;
    out->blocks = (uint64_t)st->st_blocks;
    out->atime = (uint64_t)st->st_atimespec.tv_sec;
    out->atimensec = (uint32_t)st->st_atimespec.tv_nsec;
    out->mtime = (uint64_t)st->st_mtimespec.tv_sec;
    out->mtimensec = (uint32_t)st->st_mtimespec.tv_nsec;
    out->ctime = (uint64_t)st->st_ctimespec.tv_sec;
    out->ctimensec = (uint32_t)st->st_ctimespec.tv_nsec;
    out->mode = (uint32_t)st->st_mode;
    out->nlink = (uint32_t)st->st_nlink;
    out->uid = (st->st_uid == ctx->host_uid) ? ctx->guest_uid : (uint32_t)st->st_uid;
    out->gid = (st->st_gid == ctx->host_gid || st->st_gid == ctx->root_gid) ? ctx->guest_gid : (uint32_t)st->st_gid;
    out->rdev = (uint32_t)st->st_rdev;
    out->blksize = 4096;
}

static int ba_fs_alloc_handle(ba_fs_ctx_t *ctx, int fd, DIR *dir, bool is_dir,
                              uint64_t nodeid, uint64_t *fh_out) {
    for (uint32_t i = 0; i < BA_FS_MAX_HANDLES; i++) {
        if (!ctx->handles[i].used) {
            ctx->handles[i].used = true;
            ctx->handles[i].is_dir = is_dir;
            ctx->handles[i].fd = fd;
            ctx->handles[i].dir = dir;
            ctx->handles[i].nodeid = nodeid;
            ctx->open_fds++;
            *fh_out = (uint64_t)(i + 1);
            return 0;
        }
    }
    return -EMFILE;
}

static ba_fs_handle_t *ba_fs_get_handle(ba_fs_ctx_t *ctx, uint64_t fh) {
    if (fh == 0 || fh > BA_FS_MAX_HANDLES) return NULL;
    ba_fs_handle_t *h = &ctx->handles[fh - 1];
    return h->used ? h : NULL;
}

static void ba_fs_free_handle(ba_fs_ctx_t *ctx, uint64_t fh) {
    ba_fs_handle_t *h = ba_fs_get_handle(ctx, fh);
    if (!h) return;
    if (h->is_dir && h->dir) closedir(h->dir);
    else if (h->fd >= 0) close(h->fd);
    h->used = false;
    h->dir = NULL;
    h->fd = -1;
    if (ctx->open_fds > 0) ctx->open_fds--;
}

// Dispatches one FUSE request buffer into a response buffer.
// Returns total response bytes written (including ba_fuse_out_header_t).
static uint32_t ba_fs_handle_request(ba_fs_ctx_t *ctx, const uint8_t *req, uint32_t req_len,
                                     uint8_t *resp, uint32_t resp_cap) {
    if (req_len < sizeof(ba_fuse_in_header_t) || resp_cap < sizeof(ba_fuse_out_header_t)) {
        return 0;
    }
    ba_fuse_in_header_t in;
    memcpy(&in, req, sizeof(in));
    const uint8_t *body = req + sizeof(in);
    uint32_t body_len = req_len - sizeof(in);
    uint8_t *out_body = resp + sizeof(ba_fuse_out_header_t);
    uint32_t out_cap = resp_cap - sizeof(ba_fuse_out_header_t);
    int32_t err = 0;
    uint32_t out_len = 0;

    switch (in.opcode) {
    case FUSE_INIT: {
        if (body_len < sizeof(ba_fuse_init_in_t) || out_cap < sizeof(ba_fuse_init_out_t)) {
            err = -EINVAL;
            break;
        }
        ba_fuse_init_in_t init_in;
        memcpy(&init_in, body, sizeof(init_in));
        ba_fuse_init_out_t init_out;
        memset(&init_out, 0, sizeof(init_out));
        init_out.major = FUSE_KERNEL_VERSION;
        init_out.minor = init_in.minor < FUSE_KERNEL_MINOR_VERSION
                             ? init_in.minor : FUSE_KERNEL_MINOR_VERSION;
        init_out.max_readahead = init_in.max_readahead;
        init_out.max_background = 16;
        init_out.congestion_threshold = 12;
        init_out.max_write = BA_FS_MAX_WRITE;
        init_out.time_gran = 1;
        init_out.max_pages = BA_FS_MAX_WRITE / 4096;
        memcpy(out_body, &init_out, sizeof(init_out));
        out_len = sizeof(init_out);
        break;
    }
    case FUSE_DESTROY:
        break;
    case FUSE_FORGET: {
        if (body_len >= 8) {
            uint64_t nlookup = 0;
            memcpy(&nlookup, body, 8);
            ba_fs_forget_node(ctx, in.nodeid, nlookup);
        }
        return 0; // FORGET expects no reply
    }
    case FUSE_BATCH_FORGET: {
        if (body_len >= 8) {
            uint32_t count = 0;
            memcpy(&count, body, 4);
            for (uint32_t i = 0; i < count && 8 + (i + 1) * 16 <= body_len; i++) {
                uint64_t nid = 0, nlk = 0;
                memcpy(&nid, body + 8 + i * 16, 8);
                memcpy(&nlk, body + 8 + i * 16 + 8, 8);
                ba_fs_forget_node(ctx, nid, nlk);
            }
        }
        return 0;
    }
    case FUSE_LOOKUP: {
        if (out_cap < sizeof(ba_fuse_entry_out_t) || body_len == 0) { err = -EINVAL; break; }
        char name[256];
        size_t nlen = strnlen((const char *)body, body_len < 255 ? body_len : 255);
        memcpy(name, body, nlen);
        name[nlen] = '\0';
        if (!ba_fs_valid_name(name)) { err = -EINVAL; break; }
        int dfd = ba_fs_open_dir_node(ctx, in.nodeid, NULL);
        if (dfd < 0) { err = -errno; break; }
        struct stat st;
        int rc = fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW);
        int saved = errno;
        close(dfd);
        if (rc != 0) { err = -saved; break; }
        if (st.st_dev != ctx->root_dev) { err = -EXDEV; break; }
        ba_fs_node_t *node = ba_fs_get_or_add_node(ctx, in.nodeid, name, &st);
        if (!node) { err = -ENOMEM; break; }
        ba_fuse_entry_out_t eo;
        memset(&eo, 0, sizeof(eo));
        eo.nodeid = node->nodeid;
        eo.generation = 1;
        eo.entry_valid = 0; // strict live cache invalidation
        eo.attr_valid = 0;
        ba_fs_fill_attr(ctx, &st, &eo.attr);
        memcpy(out_body, &eo, sizeof(eo));
        out_len = sizeof(eo);
        break;
    }
    case FUSE_GETATTR: {
        if (out_cap < sizeof(ba_fuse_attr_out_t)) { err = -EINVAL; break; }
        int pfd = -1;
        const char *name = NULL;
        int rc = ba_fs_open_parent(ctx, in.nodeid, &pfd, &name, NULL);
        if (rc < 0) { err = rc; break; }
        struct stat st;
        int sr = fstatat(pfd, name, &st, AT_SYMLINK_NOFOLLOW);
        int saved = errno;
        close(pfd);
        if (sr != 0) { err = -saved; break; }
        ba_fuse_attr_out_t ao;
        memset(&ao, 0, sizeof(ao));
        ao.attr_valid = 0;
        ba_fs_fill_attr(ctx, &st, &ao.attr);
        memcpy(out_body, &ao, sizeof(ao));
        out_len = sizeof(ao);
        break;
    }
    case FUSE_SETATTR: {
        if (ctx->read_only) { err = -EROFS; break; }
        if (body_len < 88 || out_cap < sizeof(ba_fuse_attr_out_t)) { err = -EINVAL; break; }
        uint32_t valid = 0, mode = 0;
        uint64_t size = 0;
        memcpy(&valid, body + 0, 4);
        memcpy(&size, body + 24, 8);
        memcpy(&mode, body + 56, 4);
        int pfd = -1;
        const char *name = NULL;
        int rc = ba_fs_open_parent(ctx, in.nodeid, &pfd, &name, NULL);
        if (rc < 0) { err = rc; break; }
        if (valid & FATTR_MODE) {
            if (fchmodat(pfd, name, (mode_t)(mode & 07777), 0) != 0) {
                err = -errno;
                close(pfd);
                break;
            }
        }
        if (valid & FATTR_SIZE) {
            int fd = openat(pfd, name, O_WRONLY | O_NOFOLLOW | O_CLOEXEC);
            if (fd < 0) { err = -errno; close(pfd); break; }
            if (ftruncate(fd, (off_t)size) != 0) err = -errno;
            close(fd);
            if (err) { close(pfd); break; }
        }
        struct stat st;
        int sr = fstatat(pfd, name, &st, AT_SYMLINK_NOFOLLOW);
        int saved = errno;
        close(pfd);
        if (sr != 0) { err = -saved; break; }
        ba_fuse_attr_out_t ao;
        memset(&ao, 0, sizeof(ao));
        ba_fs_fill_attr(ctx, &st, &ao.attr);
        memcpy(out_body, &ao, sizeof(ao));
        out_len = sizeof(ao);
        break;
    }
    case FUSE_OPEN: {
        if (body_len < 8 || out_cap < sizeof(ba_fuse_open_out_t)) { err = -EINVAL; break; }
        uint32_t flags = 0;
        memcpy(&flags, body, 4);
        if (ctx->read_only && (flags & (O_WRONLY | O_RDWR | O_TRUNC | O_CREAT | O_APPEND))) {
            err = -EROFS;
            break;
        }
        int pfd = -1;
        const char *name = NULL;
        int rc = ba_fs_open_parent(ctx, in.nodeid, &pfd, &name, NULL);
        if (rc < 0) { err = rc; break; }
        int host_flags = (int)(flags & (O_ACCMODE | O_APPEND | O_TRUNC)) | O_NOFOLLOW | O_CLOEXEC;
        int fd = openat(pfd, name, host_flags);
        int saved = errno;
        close(pfd);
        if (fd < 0) { err = -saved; break; }
        uint64_t fh = 0;
        rc = ba_fs_alloc_handle(ctx, fd, NULL, false, in.nodeid, &fh);
        if (rc < 0) { close(fd); err = rc; break; }
        ba_fuse_open_out_t oo;
        oo.fh = fh;
        oo.open_flags = FOPEN_DIRECT_IO; // live host/guest coherence
        oo.padding = 0;
        memcpy(out_body, &oo, sizeof(oo));
        out_len = sizeof(oo);
        break;
    }
    case FUSE_CREATE: {
        if (ctx->read_only) { err = -EROFS; break; }
        if (body_len < 17 || out_cap < sizeof(ba_fuse_entry_out_t) + sizeof(ba_fuse_open_out_t)) {
            err = -EINVAL;
            break;
        }
        uint32_t flags = 0, mode = 0;
        memcpy(&flags, body, 4);
        memcpy(&mode, body + 4, 4);
        const char *raw_name = (const char *)(body + 16);
        char name[256];
        size_t maxn = (body_len - 16) < 255 ? (body_len - 16) : 255;
        size_t nlen = strnlen(raw_name, maxn);
        memcpy(name, raw_name, nlen);
        name[nlen] = '\0';
        if (!ba_fs_valid_name(name)) { err = -EINVAL; break; }
        int dfd = ba_fs_open_dir_node(ctx, in.nodeid, NULL);
        if (dfd < 0) { err = -errno; break; }
        int host_flags = (int)(flags & (O_ACCMODE | O_APPEND | O_TRUNC | O_EXCL)) |
                         O_CREAT | O_NOFOLLOW | O_CLOEXEC;
        int fd = openat(dfd, name, host_flags, (mode_t)(mode & 0777));
        if (fd < 0) { err = -errno; close(dfd); break; }
        struct stat st;
        int sr = fstat(fd, &st);
        close(dfd);
        if (sr != 0) { err = -errno; close(fd); break; }
        ba_fs_node_t *node = ba_fs_get_or_add_node(ctx, in.nodeid, name, &st);
        if (!node) { close(fd); err = -ENOMEM; break; }
        uint64_t fh = 0;
        int rc = ba_fs_alloc_handle(ctx, fd, NULL, false, node->nodeid, &fh);
        if (rc < 0) { close(fd); err = rc; break; }
        ba_fuse_entry_out_t eo;
        memset(&eo, 0, sizeof(eo));
        eo.nodeid = node->nodeid;
        eo.generation = 1;
        ba_fs_fill_attr(ctx, &st, &eo.attr);
        ba_fuse_open_out_t oo = { .fh = fh, .open_flags = FOPEN_DIRECT_IO, .padding = 0 };
        memcpy(out_body, &eo, sizeof(eo));
        memcpy(out_body + sizeof(eo), &oo, sizeof(oo));
        out_len = sizeof(eo) + sizeof(oo);
        break;
    }
    case FUSE_READ: {
        if (body_len < 24) { err = -EINVAL; break; }
        uint64_t fh = 0, offset = 0;
        uint32_t size = 0;
        memcpy(&fh, body, 8);
        memcpy(&offset, body + 8, 8);
        memcpy(&size, body + 16, 4);
        ba_fs_handle_t *h = ba_fs_get_handle(ctx, fh);
        if (!h || h->is_dir) { err = -EBADF; break; }
        if (size > out_cap) size = out_cap;
        ssize_t n = pread(h->fd, out_body, size, (off_t)offset);
        if (n < 0) { err = -errno; break; }
        out_len = (uint32_t)n;
        break;
    }
    case FUSE_WRITE: {
        if (ctx->read_only) { err = -EROFS; break; }
        if (body_len < 40 || out_cap < 8) { err = -EINVAL; break; }
        uint64_t fh = 0, offset = 0;
        uint32_t size = 0;
        memcpy(&fh, body, 8);
        memcpy(&offset, body + 8, 8);
        memcpy(&size, body + 16, 4);
        if (40 + size > body_len) { err = -EINVAL; break; }
        ba_fs_handle_t *h = ba_fs_get_handle(ctx, fh);
        if (!h || h->is_dir) { err = -EBADF; break; }
        ssize_t n = pwrite(h->fd, body + 40, size, (off_t)offset);
        if (n < 0) { err = -errno; break; }
        uint32_t written = (uint32_t)n;
        uint32_t pad = 0;
        memcpy(out_body, &written, 4);
        memcpy(out_body + 4, &pad, 4);
        out_len = 8;
        break;
    }
    case FUSE_RELEASE:
    case FUSE_RELEASEDIR: {
        if (body_len >= 8) {
            uint64_t fh = 0;
            memcpy(&fh, body, 8);
            ba_fs_free_handle(ctx, fh);
        }
        break;
    }
    case FUSE_FLUSH:
        break;
    case FUSE_FSYNC:
    case FUSE_FSYNCDIR: {
        if (body_len >= 8) {
            uint64_t fh = 0;
            memcpy(&fh, body, 8);
            ba_fs_handle_t *h = ba_fs_get_handle(ctx, fh);
            if (h) {
                int fd = h->is_dir ? dirfd(h->dir) : h->fd;
                if (fd >= 0 && fsync(fd) != 0) err = -errno;
            }
        }
        break;
    }
    case FUSE_OPENDIR: {
        if (out_cap < sizeof(ba_fuse_open_out_t)) { err = -EINVAL; break; }
        int fd = ba_fs_open_dir_node(ctx, in.nodeid, NULL);
        if (fd < 0) { err = -errno; break; }
        DIR *dir = fdopendir(fd);
        if (!dir) { err = -errno; close(fd); break; }
        uint64_t fh = 0;
        int rc = ba_fs_alloc_handle(ctx, -1, dir, true, in.nodeid, &fh);
        if (rc < 0) { closedir(dir); err = rc; break; }
        ba_fuse_open_out_t oo = { .fh = fh, .open_flags = 0, .padding = 0 };
        memcpy(out_body, &oo, sizeof(oo));
        out_len = sizeof(oo);
        break;
    }
    case FUSE_READDIR: {
        if (body_len < 24) { err = -EINVAL; break; }
        uint64_t fh = 0, off = 0;
        uint32_t size = 0;
        memcpy(&fh, body, 8);
        memcpy(&off, body + 8, 8);
        memcpy(&size, body + 16, 4);
        ba_fs_handle_t *h = ba_fs_get_handle(ctx, fh);
        if (!h || !h->is_dir || !h->dir) { err = -EBADF; break; }
        if (size > out_cap) size = out_cap;
        rewinddir(h->dir);
        uint64_t idx = 0;
        struct dirent *de;
        while ((de = readdir(h->dir)) != NULL) {
            if (idx++ < off) continue;
            uint32_t nlen = (uint32_t)strlen(de->d_name);
            uint32_t ent_size = (uint32_t)((sizeof(ba_fuse_dirent_t) + nlen + 7u) & ~7u);
            if (out_len + ent_size > size) break;
            ba_fuse_dirent_t fdent;
            fdent.ino = (uint64_t)de->d_ino;
            fdent.off = idx;
            fdent.namelen = nlen;
            fdent.type = (uint32_t)de->d_type;
            memcpy(out_body + out_len, &fdent, sizeof(fdent));
            memcpy(out_body + out_len + sizeof(fdent), de->d_name, nlen);
            if (ent_size > sizeof(fdent) + nlen) {
                memset(out_body + out_len + sizeof(fdent) + nlen, 0,
                       ent_size - sizeof(fdent) - nlen);
            }
            out_len += ent_size;
        }
        break;
    }
    case FUSE_MKDIR: {
        if (ctx->read_only) { err = -EROFS; break; }
        if (body_len < 9 || out_cap < sizeof(ba_fuse_entry_out_t)) { err = -EINVAL; break; }
        uint32_t mode = 0;
        memcpy(&mode, body, 4);
        const char *raw_name = (const char *)(body + 8);
        char name[256];
        size_t nlen = strnlen(raw_name, (body_len - 8) < 255 ? (body_len - 8) : 255);
        memcpy(name, raw_name, nlen);
        name[nlen] = '\0';
        if (!ba_fs_valid_name(name)) { err = -EINVAL; break; }
        int dfd = ba_fs_open_dir_node(ctx, in.nodeid, NULL);
        if (dfd < 0) { err = -errno; break; }
        if (mkdirat(dfd, name, (mode_t)(mode & 0777)) != 0) {
            err = -errno;
            close(dfd);
            break;
        }
        struct stat st;
        int sr = fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW);
        close(dfd);
        if (sr != 0) { err = -errno; break; }
        ba_fs_node_t *node = ba_fs_get_or_add_node(ctx, in.nodeid, name, &st);
        if (!node) { err = -ENOMEM; break; }
        ba_fuse_entry_out_t eo;
        memset(&eo, 0, sizeof(eo));
        eo.nodeid = node->nodeid;
        eo.generation = 1;
        ba_fs_fill_attr(ctx, &st, &eo.attr);
        memcpy(out_body, &eo, sizeof(eo));
        out_len = sizeof(eo);
        break;
    }
    case FUSE_UNLINK:
    case FUSE_RMDIR: {
        if (ctx->read_only) { err = -EROFS; break; }
        if (body_len == 0) { err = -EINVAL; break; }
        char name[256];
        size_t nlen = strnlen((const char *)body, body_len < 255 ? body_len : 255);
        memcpy(name, body, nlen);
        name[nlen] = '\0';
        if (!ba_fs_valid_name(name)) { err = -EINVAL; break; }
        int dfd = ba_fs_open_dir_node(ctx, in.nodeid, NULL);
        if (dfd < 0) { err = -errno; break; }
        int flags = (in.opcode == FUSE_RMDIR) ? AT_REMOVEDIR : 0;
        if (unlinkat(dfd, name, flags) != 0) err = -errno;
        close(dfd);
        break;
    }
    case FUSE_RENAME:
    case FUSE_RENAME2: {
        if (ctx->read_only) { err = -EROFS; break; }
        uint32_t hdr_sz = (in.opcode == FUSE_RENAME2) ? 16u : 8u;
        if (body_len <= hdr_sz + 1) { err = -EINVAL; break; }
        uint64_t newdir = 0;
        memcpy(&newdir, body, 8);
        const char *old_name = (const char *)(body + hdr_sz);
        size_t olen = strnlen(old_name, body_len - hdr_sz);
        if (hdr_sz + olen + 1 >= body_len) { err = -EINVAL; break; }
        const char *new_name = old_name + olen + 1;
        if (!ba_fs_valid_name(old_name) || !ba_fs_valid_name(new_name)) { err = -EINVAL; break; }
        int ofd = ba_fs_open_dir_node(ctx, in.nodeid, NULL);
        if (ofd < 0) { err = -errno; break; }
        int nfd = ba_fs_open_dir_node(ctx, newdir, NULL);
        if (nfd < 0) { err = -errno; close(ofd); break; }
        if (renameat(ofd, old_name, nfd, new_name) != 0) err = -errno;
        close(ofd);
        close(nfd);
        break;
    }
    case FUSE_SYMLINK: {
        if (ctx->read_only) { err = -EROFS; break; }
        if (body_len < 3 || out_cap < sizeof(ba_fuse_entry_out_t)) { err = -EINVAL; break; }
        const char *name = (const char *)body;
        size_t nlen = strnlen(name, body_len);
        if (nlen + 1 >= body_len) { err = -EINVAL; break; }
        const char *target = name + nlen + 1;
        if (!ba_fs_valid_name(name)) { err = -EINVAL; break; }
        uint32_t depth = 0;
        int dfd = ba_fs_open_dir_node(ctx, in.nodeid, &depth);
        if (dfd < 0) { err = -errno; break; }
        if (!ba_fs_symlink_in_scope(depth, target)) {
            close(dfd);
            err = -EPERM;
            break;
        }
        if (symlinkat(target, dfd, name) != 0) {
            err = -errno;
            close(dfd);
            break;
        }
        struct stat st;
        int sr = fstatat(dfd, name, &st, AT_SYMLINK_NOFOLLOW);
        close(dfd);
        if (sr != 0) { err = -errno; break; }
        ba_fs_node_t *node = ba_fs_get_or_add_node(ctx, in.nodeid, name, &st);
        if (!node) { err = -ENOMEM; break; }
        ba_fuse_entry_out_t eo;
        memset(&eo, 0, sizeof(eo));
        eo.nodeid = node->nodeid;
        eo.generation = 1;
        ba_fs_fill_attr(ctx, &st, &eo.attr);
        memcpy(out_body, &eo, sizeof(eo));
        out_len = sizeof(eo);
        break;
    }
    case FUSE_READLINK: {
        int pfd = -1;
        const char *name = NULL;
        int rc = ba_fs_open_parent(ctx, in.nodeid, &pfd, &name, NULL);
        if (rc < 0) { err = rc; break; }
        ssize_t n = readlinkat(pfd, name, (char *)out_body, out_cap);
        int saved = errno;
        close(pfd);
        if (n < 0) { err = -saved; break; }
        out_len = (uint32_t)n;
        break;
    }
    case FUSE_ACCESS:
        break;
    case FUSE_STATFS: {
        if (out_cap < sizeof(ba_fuse_kstatfs_t)) { err = -EINVAL; break; }
        struct statvfs sv;
        if (fstatvfs(ctx->root_fd, &sv) != 0) { err = -errno; break; }
        ba_fuse_kstatfs_t ks;
        memset(&ks, 0, sizeof(ks));
        ks.blocks = (uint64_t)sv.f_blocks;
        ks.bfree = (uint64_t)sv.f_bfree;
        ks.bavail = (uint64_t)sv.f_bavail;
        ks.files = (uint64_t)sv.f_files;
        ks.ffree = (uint64_t)sv.f_ffree;
        ks.bsize = (uint32_t)sv.f_bsize;
        ks.namelen = (uint32_t)sv.f_namemax;
        ks.frsize = (uint32_t)sv.f_frsize;
        memcpy(out_body, &ks, sizeof(ks));
        out_len = sizeof(ks);
        break;
    }
    default:
        err = -ENOSYS;
        break;
    }

    ba_fuse_out_header_t out_hdr;
    out_hdr.len = (uint32_t)sizeof(out_hdr) + out_len;
    out_hdr.error = err;
    out_hdr.unique = in.unique;
    memcpy(resp, &out_hdr, sizeof(out_hdr));
    return out_hdr.len;
}

#ifdef BA_FS_WITH_VIRTIO
#define BA_FS_IO_BUF (256u * 1024u)

typedef struct {
    uint32_t queue_num;
    uint32_t queue_ready;
    uint64_t desc_addr;
    uint64_t driver_addr;
    uint64_t device_addr;
    uint16_t last_avail;
} ba_fs_queue_t;

typedef struct {
    ba_fs_ctx_t    fs;
    ba_fs_queue_t  queues[2];
    uint8_t       *req_buf;
    uint8_t       *resp_buf;
} ba_fs_mmio_t;

static int ba_fs_mmio_open(ba_fs_mmio_t *m, const char *root_path, const char *tag,
                           bool read_only, uint32_t guest_uid, uint32_t guest_gid) {
    memset(m, 0, sizeof(*m));
    if (ba_fs_ctx_open(&m->fs, root_path, tag, read_only, guest_uid, guest_gid) != 0) {
        return -1;
    }
    m->req_buf = (uint8_t *)malloc(BA_FS_IO_BUF);
    m->resp_buf = (uint8_t *)malloc(BA_FS_IO_BUF);
    if (!m->req_buf || !m->resp_buf) {
        free(m->req_buf);
        free(m->resp_buf);
        m->req_buf = m->resp_buf = NULL;
        ba_fs_ctx_close(&m->fs);
        return -1;
    }
    return 0;
}

static void ba_fs_mmio_close(ba_fs_mmio_t *m) {
    if (!m) return;
    free(m->req_buf);
    free(m->resp_buf);
    m->req_buf = m->resp_buf = NULL;
    ba_fs_ctx_close(&m->fs);
}

static uint32_t ba_fs_mmio_read(const ba_fs_mmio_t *m, const ba_virtio_dev_t *v,
                                uint64_t off, unsigned width) {
    if (off >= 0x100) return ba_fs_read_config(&m->fs, off, width);
    if (off == 0x034) return (v->queue_sel < 2) ? BA_FS_QUEUE_MAX : 0;
    if (off == 0x044) return (v->queue_sel < 2) ? m->queues[v->queue_sel].queue_ready : 0;
    return ba_virtio_read(v, off);
}

static void ba_fs_mmio_write(ba_fs_mmio_t *m, ba_virtio_dev_t *v, uint64_t off, uint32_t val) {
    if (off == 0x070 && val == 0) {
        memset(m->queues, 0, sizeof(m->queues));
        ba_virtio_write(v, off, val);
        v->queue_sel = 0;
        v->interrupt_status = 0;
        return;
    }
    if (v->queue_sel < 2) {
        ba_fs_queue_t *q = &m->queues[v->queue_sel];
        switch (off) {
        case 0x038: q->queue_num = val; return;
        case 0x044: q->queue_ready = val; return;
        case 0x080: q->desc_addr = (q->desc_addr & ~0xFFFFFFFFull) | val; return;
        case 0x084: q->desc_addr = (q->desc_addr & 0xFFFFFFFFull) | ((uint64_t)val << 32); return;
        case 0x090: q->driver_addr = (q->driver_addr & ~0xFFFFFFFFull) | val; return;
        case 0x094: q->driver_addr = (q->driver_addr & 0xFFFFFFFFull) | ((uint64_t)val << 32); return;
        case 0x0A0: q->device_addr = (q->device_addr & ~0xFFFFFFFFull) | val; return;
        case 0x0A4: q->device_addr = (q->device_addr & 0xFFFFFFFFull) | ((uint64_t)val << 32); return;
        default: break;
        }
    }
    ba_virtio_write(v, off, val);
    if (off == 0x070 && (val & 8) &&
        ((v->driver_features & ~v->device_features) || !(v->driver_features & (1ull << 32)))) {
        v->status &= ~8u;
    }
}

static int ba_fs_mmio_notify(ba_fs_mmio_t *m, uint8_t *ram, uint64_t ram_base,
                             size_t ram_sz, uint32_t qidx) {
    if (qidx >= 2) return -1;
    ba_fs_queue_t *q = &m->queues[qidx];
    unsigned n = q->queue_num;
    if (!q->queue_ready || !n || n > BA_FS_QUEUE_MAX || (n & (n - 1)) ||
        (q->desc_addr % 16) || (q->driver_addr % 2) || (q->device_addr % 4)) {
        return -1;
    }
    uint8_t *descs = ba_gpa_to_hva(ram, ram_base, ram_sz, q->desc_addr, n * 16);
    uint8_t *avail = ba_gpa_to_hva(ram, ram_base, ram_sz, q->driver_addr, 4 + n * 2);
    uint8_t *used  = ba_gpa_to_hva(ram, ram_base, ram_sz, q->device_addr, 4 + n * 8);
    if (!descs || !avail || !used) return -1;

    uint16_t latest = 0;
    memcpy(&latest, avail + 2, sizeof(latest));
    atomic_thread_fence(memory_order_acquire);
    uint16_t ready = (uint16_t)(latest - q->last_avail);
    if (ready > n) return -1;
    if (ready == 0) return 0;

    while (q->last_avail != latest) {
        uint16_t head = 0;
        memcpy(&head, avail + 4 + 2 * (q->last_avail % n), sizeof(head));
        ba_virtq_desc_t chain[BA_FS_QUEUE_MAX];
        unsigned next = head, count = 0;
        for (;;) {
            if (next >= n || count == n) return -1;
            memcpy(&chain[count], descs + next * 16, 16);
            if (chain[count].flags & ~(VIRTQ_DESC_F_NEXT | VIRTQ_DESC_F_WRITE)) return -1;
            count++;
            if (!(chain[count - 1].flags & VIRTQ_DESC_F_NEXT)) break;
            next = chain[count - 1].next;
        }
        uint32_t req_len = 0;
        uint32_t out_cap = 0;
        for (unsigned i = 0; i < count; i++) {
            uint8_t *p = ba_gpa_to_hva(ram, ram_base, ram_sz, chain[i].addr, chain[i].len);
            if (!p) return -1;
            if (chain[i].flags & VIRTQ_DESC_F_WRITE) {
                out_cap += chain[i].len;
            } else {
                if (req_len + chain[i].len > BA_FS_IO_BUF) return -1;
                memcpy(m->req_buf + req_len, p, chain[i].len);
                req_len += chain[i].len;
            }
        }
        if (out_cap > BA_FS_IO_BUF) out_cap = BA_FS_IO_BUF;
        uint32_t resp_len = ba_fs_handle_request(&m->fs, m->req_buf, req_len, m->resp_buf, out_cap);
        uint32_t written = 0;
        if (resp_len > 0) {
            uint32_t rem = resp_len, off_r = 0;
            for (unsigned i = 0; i < count && rem > 0; i++) {
                if (!(chain[i].flags & VIRTQ_DESC_F_WRITE)) continue;
                uint8_t *p = ba_gpa_to_hva(ram, ram_base, ram_sz, chain[i].addr, chain[i].len);
                uint32_t chunk = chain[i].len < rem ? chain[i].len : rem;
                memcpy(p, m->resp_buf + off_r, chunk);
                off_r += chunk;
                rem -= chunk;
                written += chunk;
            }
        }
        uint32_t completion[2] = { head, written };
        memcpy(used + 4 + 8 * (q->last_avail % n), completion, sizeof(completion));
        q->last_avail++;
        atomic_thread_fence(memory_order_release);
        memcpy(used + 2, &q->last_avail, sizeof(q->last_avail));
    }
    return 1;
}
#endif // BA_FS_WITH_VIRTIO

#endif // BA_GUEST_FS_H
