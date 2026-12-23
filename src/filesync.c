/* Master -> slave file/directory replication over a dedicated TCP channel.
 *
 * Connection model
 * ----------------
 * A slave dials the master once on startup, sends its HFS_VIEW (the sha/size/
 * mode/uid/gid of every file it currently holds), then keeps the connection
 * open and only reads. The master pushes every change over that same socket;
 * no master->slave connect is ever needed. If the connection drops the slave
 * retries with exponential backoff and re-sends its view, which also repairs
 * any updates missed while it was offline (including deletions).
 *
 * Threading / IO
 * --------------
 * One dedicated thread (fs_thread) owns the listen socket, the inotify fd and
 * every peer socket. All of them are nonblocking and driven by one readiness
 * loop: reads drain until EAGAIN, writes are staged one frame at a time and
 * flushed on POLLOUT. The listen socket MUST be O_NONBLOCK (see
 * hadc_filesync_init) or accept_peers() would block in accept4() once the
 * pending queue is empty.
 *
 * Buffered writes / dedupe
 * ------------------------
 * Outgoing changes are queued per connection, keyed by path. A newer update
 * for a path replaces the pending one (and a delete cancels a pending file,
 * and vice versa), so only the newest version is ever staged. If the queue
 * would exceed HFS_PENDING_MAX_BYTES/ITEMS the slave is disconnected; on
 * reconnect its view triggers a fresh diff, so nothing is lost permanently.
 *
 * Wire protocol (HFS1)
 * --------------------
 * Length-prefixed frames: 12-byte hfs_hdr_t (magic, type, flags, reserved,
 * len) plus `len` payload bytes. BEGIN(meta JSON) -> CHUNK[] (4-byte BE
 * offset + bytes) -> END transfers one file, META(meta JSON) applies only
 * mode/owner/timestamps when the content is unchanged, DELETE(path JSON) removes one,
 * VIEW([meta,...]) reports a slave's state, DONE ends a batch. The receiver
 * verifies sha256 and only touches paths rooted in `sync.paths`.
 */

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <jansson.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "ha-dhcpc/config.h"
#include "ha-dhcpc/log.h"
#include "internal.h"

#define HFS_MAGIC 0x48465331u /* "HFS1" */
#define HFS_BEGIN 1
#define HFS_CHUNK 2
#define HFS_END   3
#define HFS_DONE  4
#define HFS_VIEW  5
#define HFS_DELETE 6
#define HFS_META  7
#define HFS_MAX_FRAME 65536
#define HFS_MAX_FILE (16u * 1024u * 1024u)
#define HFS_MAX_FILES 256
/* Two slots per cluster member: one inbound (master) and one outbound
 * (slave). The pool is sized at init and on config change, and clamped so a
 * malformed member count cannot exhaust memory. */
#define HFS_CONN_PER_NODE 2
#define HFS_MAX_CONN 64
/* Per-connection pending buffer: one max-size file plus headroom. Exceeding
 * it disconnects that slave rather than growing memory without bound. */
#define HFS_PENDING_MAX_BYTES (2u * HFS_MAX_FILE)
#define HFS_PENDING_MAX_ITEMS HFS_MAX_FILES
#define HFS_RECONNECT_MIN_MS 250
#define HFS_RECONNECT_MAX_MS 30000

/* Notify bits that mean "a synced file changed". IN_MOVED_FROM is a delete
 * for our purposes (file moved out of a watched dir); IN_ATTRIB carries
 * chmod/chown, which we now replicate; IN_CREATE lets us notice new files and
 * subdirectories. IN_MODIFY is deliberately excluded: it fires mid-write and
 * CLOSE_WRITE is the authoritative end-of-write. */
#define HFS_IN_MASK (IN_CLOSE_WRITE | IN_MOVED_TO | IN_ATTRIB | IN_CREATE | \
                     IN_DELETE | IN_MOVED_FROM)

/* Bound on recursive watch installation, so a pathological tree (or a bind
 * mount loop) cannot recurse forever. */
#define HFS_WATCH_MAX_DEPTH 64

typedef struct {
    uint32_t magic;
    uint8_t type;
    uint8_t flags;
    uint16_t reserved;
    uint32_t len;
} hfs_hdr_t;

/* Metadata tuple shared by the local snapshot, peer views and transfers. */
typedef struct {
    char path[HADC_PATH_MAX];
    char sha[HADC_CONF_SHA_HEX];
    uint32_t size;
    uint32_t mode; /* st_mode & 07777: permission + setuid/setgid/sticky */
    uint32_t uid;
    uint32_t gid;
    int64_t mtime_ns; /* nanoseconds since epoch */
    int64_t atime_ns;
} hfs_meta_t;

typedef enum { HFS_UP_FILE, HFS_UP_DELETE, HFS_UP_VIEW, HFS_UP_META } hfs_up_kind_t;

/* One pending outgoing change. `data` is the file bytes (FILE), the view JSON
 * (VIEW) or NULL (DELETE). Freed when its last frame has been staged. */
typedef struct hfs_update {
    hfs_up_kind_t kind;
    hfs_meta_t meta;
    uint8_t *data;
    size_t len;
    struct hfs_update *next;
} hfs_update_t;

typedef struct {
    char temp[HADC_PATH_MAX];
    char target[HADC_PATH_MAX];
    char sha[HADC_CONF_SHA_HEX];
    size_t size;
    uint8_t *data;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    int64_t mtime_ns;
    int64_t atime_ns;
    bool active;
} recv_file_t;

typedef struct {
    int fd;
    bool outbound;   /* we dialed the master (slave side) */
    bool connecting; /* waiting for POLLOUT + SO_ERROR */
    struct in_addr peer_addr;

    /* inbound frame state */
    hfs_hdr_t hdr;
    uint8_t *payload;
    size_t got;
    bool have_hdr;
    recv_file_t file;

    /* peer view (master side, filled by HFS_VIEW); allocated on demand so
     * idle slots do not each carry a 256-entry array */
    hfs_meta_t *view;
    size_t n_view;

    /* outbound buffered-write state */
    hfs_update_t *pending;
    size_t pending_items;
    size_t pending_bytes;
    uint8_t out[HFS_MAX_FRAME + sizeof(hfs_hdr_t)];
    uint8_t *out_ext;      /* grow-only buffer for frames larger than out[] */
    size_t out_ext_cap;
    uint8_t *out_buf;      /* out or out_ext, whichever holds the staged frame */
    size_t out_len;
    size_t out_off;
    bool out_active;
    hfs_update_t *cur;
    size_t cur_off;
    bool cur_began;
    bool need_done;
} fs_conn_t;

typedef struct {
    hadc_ctx_t *ctx;
    int listen_fd;
    int inotify_fd;
    bool started;
    volatile sig_atomic_t stop;
    pthread_t thread;

    /* pool sized to 2 * conf.n_members; see fs_resize_conns() */
    fs_conn_t *conns;
    size_t n_conns;
    struct pollfd *pfds;
    int *conn_idx;

    /* reusable scan buffers: no ~280 KB stack arrays in the worker */
    hfs_meta_t *local;  /* master's last known local snapshot */
    size_t n_local;
    hfs_meta_t *scratch; /* current scan, reused every pass */
} filesync_t;

static filesync_t g_fs;

/* Slave reconnect schedule, shared across conn slots. */
static uint64_t g_retry_at_ms;
static unsigned g_retry_backoff_ms = HFS_RECONNECT_MIN_MS;

/* Last periodic reconciliation pass; inotify is best effort and can lose or
 * miss events (unwatched subdirectories, queue overflow), so the configured
 * interval is a safety net that re-scans and re-diffs the whole tree. */
static uint64_t g_last_scan_ms;
/* A full watch table would otherwise log on every rescan: warn once. */
static bool g_watch_limit_warned;

static void conn_close(fs_conn_t *c);
static void fs_diff_into_conn(fs_conn_t *c);

static uint64_t now_ms(void)
{
    return (uint64_t)hadc_now_ms();
}

static bool is_master(const hadc_ctx_t *ctx)
{
    return ctx && (hadc_role_claims_master(ctx->role));
}

static struct in_addr self_sync(const hadc_ctx_t *ctx)
{
    struct in_addr zero = {0};
    for (size_t i = 0; i < ctx->conf.n_members; i++)
        if (!strcmp(ctx->conf.members[i].id, ctx->conf.self))
            return ctx->conf.members[i].sync_address;
    return zero;
}

static const hadc_member_t *member_by_id(const hadc_ctx_t *ctx, const char *id)
{
    if (!id || !*id)
        return NULL;
    for (size_t i = 0; i < ctx->conf.n_members; i++)
        if (!strcmp(ctx->conf.members[i].id, id))
            return &ctx->conf.members[i];
    return NULL;
}

static bool is_configured_peer(const hadc_ctx_t *ctx, struct in_addr addr)
{
    if (!ctx)
        return false;
    for (size_t i = 0; i < ctx->conf.n_members; i++)
        if (strcmp(ctx->conf.members[i].id, ctx->conf.self) &&
            ctx->conf.members[i].sync_address.s_addr == addr.s_addr)
            return true;
    return false;
}

/* Only paths rooted in the config may be written or removed by a peer. */
static bool path_allowed(const hadc_ctx_t *ctx, const char *path)
{
    if (!ctx || !path || path[0] != '/' || strlen(path) >= HADC_PATH_MAX)
        return false;
    for (const char *p = path; *p; p++)
        if (!strncmp(p, "../", 3) || !strcmp(p, "..") ||
            !strncmp(p, "/../", 4) || !strcmp(p, "/.."))
            return false;
    for (size_t i = 0; i < ctx->conf.filesync.n_paths; i++) {
        const char *cfg = ctx->conf.filesync.paths[i];
        size_t len = strlen(cfg);
        if (!strcmp(cfg, path))
            return true;
        if (len && !strncmp(cfg, path, len) &&
            (cfg[len - 1] == '/' || path[len] == '/'))
            return true;
    }
    return false;
}

/* Open one configured sync root, creating it (and missing parents) when it does
 * not exist yet. The root comes from our own config, but it is still walked one
 * component at a time with O_NOFOLLOW so a symlinked component cannot redirect
 * the tree; a peer-controlled path below it is never followed either. Returns
 * the directory fd or -1. */
static int open_sync_root(const char *root)
{
    char path[HADC_PATH_MAX];
    snprintf(path, sizeof(path), "%s", root);
    int fd = open("/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    const char *rel = path;
    while (*rel) {
        const char *e = strchr(rel, '/');
        size_t clen = e ? (size_t)(e - rel) : strlen(rel);
        if (clen == 0) {
            rel = e ? e + 1 : rel + clen;
            continue;
        }
        char comp[256];
        if (clen >= sizeof(comp)) {
            close(fd);
            return -1;
        }
        memcpy(comp, rel, clen);
        comp[clen] = '\0';
        int nfd = openat(fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (nfd < 0 && errno == ENOENT) {
            if (mkdirat(fd, comp, 0755) == 0 || errno == EEXIST)
                nfd = openat(fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        }
        close(fd);
        fd = nfd;
        if (fd < 0)
            return -1;
        rel = e ? e + 1 : rel + clen;
    }
    return fd;
}

/* Open the directory containing `target` inside one of the configured sync
 * roots, creating missing components (including the root itself) without
 * following symlinks. The lexical path_allowed() check cannot stop a symlinked
 * directory from redirecting a peer write outside the tree; walking with
 * openat(O_NOFOLLOW) can. On success returns the directory fd and stores the
 * final component in `name`; the caller closes it. */
static int open_target_dir(const hadc_ctx_t *ctx, const char *target,
                           char *name, size_t namesz)
{
    char dir[HADC_PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", target);
    char *slash = strrchr(dir, '/');
    if (!slash || !slash[1] || strlen(slash + 1) >= namesz)
        return -1;
    snprintf(name, namesz, "%s", slash + 1);
    *slash = '\0';
    if (!dir[0])
        snprintf(dir, sizeof(dir), "/");

    for (size_t i = 0; i < ctx->conf.filesync.n_paths; i++) {
        const char *root = ctx->conf.filesync.paths[i];
        size_t rl = strlen(root);
        while (rl > 1 && root[rl - 1] == '/')
            rl--;
        if (rl == 0 || strncmp(dir, root, rl) != 0)
            continue;
        if (dir[rl] != '\0' && dir[rl] != '/')
            continue;
        int fd = open_sync_root(root);
        if (fd < 0)
            continue;
        const char *rel = dir + rl;
        while (*rel == '/')
            rel++;
        while (*rel && fd >= 0) {
            const char *e = strchr(rel, '/');
            size_t clen = e ? (size_t)(e - rel) : strlen(rel);
            if (clen == 0) {
                rel = e ? e + 1 : rel + clen;
                continue;
            }
            char comp[256];
            if (clen >= sizeof(comp)) {
                close(fd);
                fd = -1;
                break;
            }
            memcpy(comp, rel, clen);
            comp[clen] = '\0';
            int nfd = openat(fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (nfd < 0 && errno == ENOENT) {
                if (mkdirat(fd, comp, 0755) == 0 || errno == EEXIST)
                    nfd = openat(fd, comp, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            }
            close(fd);
            fd = nfd;
            rel = e ? e + 1 : rel + clen;
        }
        if (fd >= 0)
            return fd;
    }
    return -1;
}

/* Content-only comparison: a difference here requires a full file transfer.
 * Metadata-only differences can go out as a single small META frame. */
static bool content_equal(const hfs_meta_t *a, const hfs_meta_t *b)
{
    return a->size == b->size && !strcmp(a->sha, b->sha);
}

/* Attribute tuple: both the change test and the hash cache key. */
static bool attrs_equal(const hfs_meta_t *a, const hfs_meta_t *b)
{
    return a->size == b->size && a->mode == b->mode && a->uid == b->uid &&
           a->gid == b->gid && a->mtime_ns == b->mtime_ns &&
           a->atime_ns == b->atime_ns;
}

static bool meta_equal(const hfs_meta_t *a, const hfs_meta_t *b)
{
    return content_equal(a, b) && attrs_equal(a, b);
}

static size_t meta_index(const hfs_meta_t *list, size_t n, const char *path)
{
    for (size_t i = 0; i < n; i++)
        if (!strcmp(list[i].path, path))
            return i;
    return n;
}

/* Read a file without perturbing its atime when the OS lets us (root/file
 * owner). Otherwise a periodic hash would keep moving atime forward and
 * trigger a metadata-only push of every file on the next change. */
static int open_for_hash(const char *path)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOATIME);
    if (fd < 0 && errno == EPERM)
        fd = open(path, O_RDONLY | O_CLOEXEC);
    return fd;
}

static bool read_all(int fd, uint8_t *buf, size_t len)
{
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        if (n == 0)
            return false;
        off += (size_t)n;
    }
    return true;
}

/* Fill one metadata tuple. If the attribute tuple matches a cached entry,
 * reuse its digest without reading the file — an idle scan of a large tree
 * then allocates nothing. A same-mtime content rewrite is the accepted rare
 * miss. Otherwise hash the bytes, checking fstat before/after so the digest
 * and attributes describe the same version of the file. */
static bool stat_meta(const char *path, hfs_meta_t *m,
                      const hfs_meta_t *cache, size_t n_cache)
{
    struct stat st;
    if (stat(path, &st) < 0 || !S_ISREG(st.st_mode) ||
        (uint64_t)st.st_size > HFS_MAX_FILE)
        return false;
    hfs_meta_t probe;
    probe.size = (uint32_t)st.st_size;
    probe.mode = (uint32_t)(st.st_mode & 07777);
    probe.uid = (uint32_t)st.st_uid;
    probe.gid = (uint32_t)st.st_gid;
    probe.mtime_ns = (int64_t)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
    probe.atime_ns = (int64_t)st.st_atim.tv_sec * 1000000000LL + st.st_atim.tv_nsec;
    size_t j = cache ? meta_index(cache, n_cache, path) : n_cache;
    if (j < n_cache && attrs_equal(&probe, &cache[j])) {
        *m = cache[j];
        snprintf(m->path, sizeof(m->path), "%s", path);
        return true;
    }

    for (int attempt = 0; attempt < 3; attempt++) {
        int fd = open_for_hash(path);
        if (fd < 0)
            return false;
        struct stat before, after;
        if (fstat(fd, &before) < 0 || !S_ISREG(before.st_mode) ||
            (uint64_t)before.st_size > HFS_MAX_FILE) {
            close(fd);
            return false;
        }
        uint8_t *data = malloc(before.st_size ? (size_t)before.st_size : 1);
        if (!data) {
            close(fd);
            return false;
        }
        bool ok = read_all(fd, data, (size_t)before.st_size);
        if (!ok || fstat(fd, &after) < 0) {
            free(data);
            close(fd);
            return false;
        }
        close(fd);
        bool stable = after.st_size == before.st_size &&
            after.st_mtim.tv_sec == before.st_mtim.tv_sec &&
            after.st_mtim.tv_nsec == before.st_mtim.tv_nsec &&
            after.st_mode == before.st_mode &&
            after.st_uid == before.st_uid &&
            after.st_gid == before.st_gid;
        if (!stable) {
            /* The file changed while being read: the bytes in `data` and the
             * attributes in `after` (notably st_size) describe different
             * versions, so hashing after.st_size could read past the buffer.
             * Give up this pass; the next scan retries. */
            free(data);
            continue;
        }
        bool hashed = hadc_config_sha256_bytes(data, (size_t)after.st_size, m->sha) == 0;
        free(data);
        if (!hashed)
            return false;
        snprintf(m->path, sizeof(m->path), "%s", path);
        m->size = (uint32_t)after.st_size;
        m->mode = (uint32_t)(after.st_mode & 07777);
        m->uid = (uint32_t)after.st_uid;
        m->gid = (uint32_t)after.st_gid;
        m->mtime_ns = (int64_t)after.st_mtim.tv_sec * 1000000000LL + after.st_mtim.tv_nsec;
        m->atime_ns = (int64_t)after.st_atim.tv_sec * 1000000000LL + after.st_atim.tv_nsec;
        return true;
    }
    return false;
}

static size_t collect_path(const char *base, bool recursive,
                           hfs_meta_t *out, size_t cap, size_t *n,
                           const hfs_meta_t *cache, size_t n_cache)
{
    struct stat st;
    if (lstat(base, &st) < 0)
        return 0;
    if (S_ISREG(st.st_mode)) {
        hfs_meta_t m;
        if (*n < cap && stat_meta(base, &m, cache, n_cache))
            out[(*n)++] = m;
        return 0;
    }
    if (!S_ISDIR(st.st_mode))
        return 0;
    DIR *d = opendir(base);
    if (!d)
        return 0;
    const struct dirent *de;
    while ((de = readdir(d)) != NULL && *n < cap) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        char child[HADC_PATH_MAX];
        int w = snprintf(child, sizeof(child), "%s%s%s", base,
                         base[strlen(base) - 1] == '/' ? "" : "/", de->d_name);
        if (w < 0 || (size_t)w >= sizeof(child))
            continue;
        struct stat cs;
        if (lstat(child, &cs) < 0)
            continue;
        if (S_ISDIR(cs.st_mode)) {
            if (recursive)
                collect_path(child, true, out, cap, n, cache, n_cache);
        } else if (S_ISREG(cs.st_mode)) {
            collect_path(child, recursive, out, cap, n, cache, n_cache);
        }
    }
    closedir(d);
    return 0;
}

/* Snapshot every configured path into a metadata array (sha + permissions +
 * timestamps). */
static size_t collect_files(hfs_meta_t *out, size_t cap)
{
    hadc_ctx_t *ctx = g_fs.ctx;
    size_t n = 0;
    if (!ctx)
        return 0;
    for (size_t i = 0; i < ctx->conf.filesync.n_paths && n < cap; i++) {
        const char *p = ctx->conf.filesync.paths[i];
        collect_path(p, p[strlen(p) - 1] == '/', out, cap, &n,
                     g_fs.local, g_fs.n_local);
    }
    return n;
}

static json_t *meta_to_json(const hfs_meta_t *m)
{
    return json_pack("{s:s,s:s,s:I,s:I,s:I,s:I,s:I,s:I}", "path", m->path,
                     "sha", m->sha, "size", (json_int_t)m->size,
                     "mode", (json_int_t)m->mode, "uid", (json_int_t)m->uid,
                     "gid", (json_int_t)m->gid, "mtime", (json_int_t)m->mtime_ns,
                     "atime", (json_int_t)m->atime_ns);
}

static bool json_to_meta(json_t *o, hfs_meta_t *m)
{
    if (!json_is_object(o))
        return false;
    const char *path = json_string_value(json_object_get(o, "path"));
    const char *sha = json_string_value(json_object_get(o, "sha"));
    json_int_t size = json_integer_value(json_object_get(o, "size"));
    json_int_t mode = json_integer_value(json_object_get(o, "mode"));
    json_int_t uid = json_integer_value(json_object_get(o, "uid"));
    json_int_t gid = json_integer_value(json_object_get(o, "gid"));
    json_int_t mtime = json_integer_value(json_object_get(o, "mtime"));
    json_int_t atime = json_integer_value(json_object_get(o, "atime"));
    if (!path || path[0] != '/' || strlen(path) >= HADC_PATH_MAX || !sha ||
        strlen(sha) >= sizeof(m->sha) || size < 0 || size > (json_int_t)HFS_MAX_FILE ||
        mode < 0 || mode > 07777 || uid < 0 || uid > UINT32_MAX ||
        gid < 0 || gid > UINT32_MAX || mtime < 0 || atime < 0)
        return false;
    snprintf(m->path, sizeof(m->path), "%s", path);
    snprintf(m->sha, sizeof(m->sha), "%s", sha);
    m->size = (uint32_t)size;
    m->mode = (uint32_t)mode;
    m->uid = (uint32_t)uid;
    m->gid = (uint32_t)gid;
    m->mtime_ns = (int64_t)mtime;
    m->atime_ns = (int64_t)atime;
    return true;
}

/* ---------- buffered, nonblocking writes with per-path dedupe ---------- */

static bool fs_stage_frame(fs_conn_t *c, uint8_t type, const void *payload, uint32_t len)
{
    size_t total = sizeof(hfs_hdr_t) + len;
    uint8_t *dst = c->out;
    if (total > sizeof(c->out)) {
        /* A full VIEW of long paths can exceed the per-slot inline buffer.
         * Grow an extension instead of silently dropping the frame (which
         * would send zero bytes and then close the connection forever). */
        if (c->out_ext_cap < total) {
            uint8_t *p = realloc(c->out_ext, total);
            if (!p)
                return false;
            c->out_ext = p;
            c->out_ext_cap = total;
        }
        dst = c->out_ext;
    }
    hfs_hdr_t h = { .magic = HFS_MAGIC, .type = type, .len = len };
    memcpy(dst, &h, sizeof(h));
    if (len)
        memcpy(dst + sizeof(h), payload, len);
    c->out_buf = dst;
    c->out_len = total;
    c->out_off = 0;
    c->out_active = true;
    return true;
}

/* Queue an update. A previous pending update for the same path is dropped,
 * so a rapid sequence of changes collapses to the newest state. `take`
 * transfers ownership of `data` to the queue, avoiding a second large copy.
 * Returns false when a cap would be exceeded; the caller then disconnects. */
static bool conn_enqueue_ex(fs_conn_t *c, hfs_up_kind_t kind, const hfs_meta_t *m,
                            uint8_t *data, size_t len, bool take)
{
    for (hfs_update_t **pp = &c->pending; *pp; pp = &(*pp)->next) {
        if (!strcmp((*pp)->meta.path, m->path)) {
            hfs_update_t *old = *pp;
            if (old->kind == HFS_UP_FILE && kind == HFS_UP_META) {
                old->meta = *m; /* keep the pending bytes, refresh BEGIN meta */
                if (take)
                    free(data);
                return true;
            }
            *pp = old->next;
            c->pending_items--;
            c->pending_bytes -= old->len;
            free(old->data);
            free(old);
            break;
        }
    }
    if (c->pending_items >= HFS_PENDING_MAX_ITEMS ||
        len > HFS_PENDING_MAX_BYTES - c->pending_bytes) {
        if (take)
            free(data);
        return false;
    }
    hfs_update_t *u = calloc(1, sizeof(*u));
    if (!u) {
        if (take)
            free(data);
        return false;
    }
    u->kind = kind;
    u->meta = *m;
    if (len) {
        if (take) {
            u->data = data;
        } else {
            u->data = malloc(len);
            if (!u->data) {
                free(u);
                return false;
            }
            memcpy(u->data, data, len);
        }
    }
    u->len = len;
    u->next = c->pending;
    c->pending = u;
    c->pending_items++;
    c->pending_bytes += len;
    return true;
}

static bool conn_enqueue(fs_conn_t *c, hfs_up_kind_t kind, const hfs_meta_t *m,
                         const uint8_t *data, size_t len)
{
    return conn_enqueue_ex(c, kind, m, (uint8_t *)data, len, false);
}

/* Hand a freshly read file buffer straight to the queue without copying. */
static bool conn_enqueue_owned(fs_conn_t *c, const hfs_meta_t *m,
                               uint8_t *data, size_t len)
{
    return conn_enqueue_ex(c, HFS_UP_FILE, m, data, len, true);
}

/* Stage the next frame for a connection. One file's BEGIN/CHUNK...END (or a
 * single DELETE/VIEW frame) is kept in `out` at a time, bounding memory. */
static bool fs_stage(fs_conn_t *c)
{
    if (c->out_active)
        return true;

    if (!c->cur) {
        if (!c->pending) {
            if (c->need_done) {
                fs_stage_frame(c, HFS_DONE, NULL, 0);
                c->need_done = false;
                return true;
            }
            return false;
        }
        c->cur = c->pending;
        c->pending = c->cur->next;
        c->pending_items--;
        c->pending_bytes -= c->cur->len;
        c->cur_off = 0;
        c->cur_began = false;
    }

    hfs_update_t *u = c->cur;
    char *meta = NULL;
    if (u->kind == HFS_UP_VIEW) {
        uint32_t ulen = (uint32_t)u->len;
        bool staged = fs_stage_frame(c, HFS_VIEW, u->data, ulen);
        c->cur = NULL;
        free(u->data);
        free(u);
        if (!staged) {
            hadc_warn("filesync: cannot stage view frame (%u bytes)", (unsigned)ulen);
            conn_close(c);
            return false;
        }
        return true;
    }
    if (u->kind == HFS_UP_META) {
        json_t *o = meta_to_json(&u->meta);
        meta = o ? json_dumps(o, JSON_COMPACT) : NULL;
        if (o)
            json_decref(o);
        bool staged = meta != NULL;
        if (staged) {
            fs_stage_frame(c, HFS_META, meta, (uint32_t)strlen(meta));
            free(meta);
            c->need_done = true;
        }
        c->cur = NULL;
        free(u);
        return staged;
    }
    if (u->kind == HFS_UP_DELETE) {
        json_t *o = json_pack("{s:s}", "path", u->meta.path);
        meta = o ? json_dumps(o, JSON_COMPACT) : NULL;
        if (o)
            json_decref(o);
        if (!meta) {
            c->cur = NULL;
            free(u);
            return false;
        }
        fs_stage_frame(c, HFS_DELETE, meta, (uint32_t)strlen(meta));
        free(meta);
        c->cur = NULL;
        free(u);
        c->need_done = true;
        return true;
    }
    if (!c->cur_began) {
        json_t *o = meta_to_json(&u->meta);
        meta = o ? json_dumps(o, JSON_COMPACT) : NULL;
        if (o)
            json_decref(o);
        if (!meta) {
            c->cur = NULL;
            free(u->data);
            free(u);
            return false;
        }
        fs_stage_frame(c, HFS_BEGIN, meta, (uint32_t)strlen(meta));
        free(meta);
        c->cur_began = true;
    } else if (c->cur_off < u->meta.size) {
        uint8_t buf[HFS_MAX_FRAME];
        size_t chunk = u->meta.size - c->cur_off;
        if (chunk > HFS_MAX_FRAME - 4)
            chunk = HFS_MAX_FRAME - 4;
        uint32_t o32 = htonl((uint32_t)c->cur_off);
        memcpy(buf, &o32, 4);
        memcpy(buf + 4, u->data + c->cur_off, chunk);
        fs_stage_frame(c, HFS_CHUNK, buf, (uint32_t)(4 + chunk));
        c->cur_off += chunk;
    } else {
        fs_stage_frame(c, HFS_END, NULL, 0);
        c->cur = NULL;
        free(u->data);
        free(u);
    }
    c->need_done = true;
    return true;
}

static void conn_write(fs_conn_t *c)
{
    while (!g_fs.stop) {
        if (!fs_stage(c))
            return;
        ssize_t n = send(c->fd, c->out_buf + c->out_off, c->out_len - c->out_off,
                         MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return;
            conn_close(c);
            return;
        }
        if (n == 0) {
            conn_close(c);
            return;
        }
        c->out_off += (size_t)n;
        if (c->out_off < c->out_len)
            return; /* partial frame: wait for the next POLLOUT */
        c->out_active = false;
    }
}

/* ---------- receiver ---------- */

static void conn_reset_frame(fs_conn_t *c)
{
    free(c->payload);
    c->payload = NULL;
    c->got = 0;
    c->have_hdr = false;
}

static void conn_close(fs_conn_t *c)
{
    if (c->fd >= 0)
        close(c->fd);
    conn_reset_frame(c);
    free(c->file.data);
    free(c->view);
    free(c->out_ext);
    for (hfs_update_t *u = c->pending; u; ) {
        hfs_update_t *next = u->next;
        free(u->data);
        free(u);
        u = next;
    }
    if (c->cur) {
        free(c->cur->data);
        free(c->cur);
    }
    bool outbound = c->outbound;
    memset(c, 0, sizeof(*c));
    c->fd = -1;
    if (outbound) {
        g_retry_at_ms = now_ms() + g_retry_backoff_ms;
        g_retry_backoff_ms *= 2;
        if (g_retry_backoff_ms > HFS_RECONNECT_MAX_MS)
            g_retry_backoff_ms = HFS_RECONNECT_MAX_MS;
    }
}

/* Apply owner, permissions and timestamps through an open descriptor, so a
 * path swap between check and use cannot redirect the changes. fchown goes
 * first because it clears setuid/setgid; times go last because writes set
 * mtime. */
static void apply_metadata_fd(int fd, const char *target, uint32_t mode,
                              uint32_t uid, uint32_t gid,
                              int64_t mtime_ns, int64_t atime_ns)
{
    if (fchown(fd, (uid_t)uid, (gid_t)gid) != 0)
        hadc_warn("filesync: chown %s failed: %s", target, strerror(errno));
    if (fchmod(fd, mode & 07777) != 0)
        hadc_warn("filesync: chmod %s failed: %s", target, strerror(errno));
    struct timespec ts[2];
    ts[0].tv_sec = (time_t)(atime_ns / 1000000000LL);
    ts[0].tv_nsec = (long)(atime_ns % 1000000000LL);
    ts[1].tv_sec = (time_t)(mtime_ns / 1000000000LL);
    ts[1].tv_nsec = (long)(mtime_ns % 1000000000LL);
    if (futimens(fd, ts) != 0)
        hadc_warn("filesync: utimensat %s failed: %s", target, strerror(errno));
    struct stat st;
    if (fstat(fd, &st) == 0) {
        int64_t got_mtime = (int64_t)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
        if ((st.st_mode & 07777) != (mode & 07777) || st.st_uid != (uid_t)uid ||
            st.st_gid != (gid_t)gid || got_mtime != mtime_ns)
            hadc_warn("filesync: attribute verify mismatch for %s", target);
    }
}

/* Metadata-only frame: apply to the existing file, again via fd. */
static void apply_metadata(const char *target, uint32_t mode, uint32_t uid,
                           uint32_t gid, int64_t mtime_ns, int64_t atime_ns)
{
    char base[HADC_PATH_MAX];
    int dfd = open_target_dir(g_fs.ctx, target, base, sizeof(base));
    if (dfd < 0) {
        hadc_warn("filesync: refusing metadata for %s: outside sync roots or symlinked path",
                  target);
        return;
    }
    int fd = openat(dfd, base, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        hadc_warn("filesync: open %s for metadata: %s", target, strerror(errno));
        close(dfd);
        return;
    }
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode))
        apply_metadata_fd(fd, target, mode, uid, gid, mtime_ns, atime_ns);
    close(fd);
    close(dfd);
}

/* Verify digest, write to a temp file, fsync, then rename over the target.
 * Metadata is applied only after the rename succeeds. */
static void apply_received_file(recv_file_t *f)
{
    char sha[HADC_CONF_SHA_HEX];
    if (hadc_config_sha256_bytes(f->data, f->size, sha) != 0 || strcmp(sha, f->sha)) {
        hadc_warn("filesync: digest mismatch for %s", f->target);
        return;
    }
    char base[HADC_PATH_MAX];
    int dfd = open_target_dir(g_fs.ctx, f->target, base, sizeof(base));
    if (dfd < 0) {
        hadc_warn("filesync: refusing %s: outside sync roots or symlinked path", f->target);
        return;
    }
    char tmpname[HADC_PATH_MAX];
    snprintf(tmpname, sizeof(tmpname), "%s.hadc.tmp", base);
    int fd = openat(dfd, tmpname, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        hadc_warn("filesync: open %s: %s", f->temp, strerror(errno));
        close(dfd);
        return;
    }
    bool failed = false;
    int saved_errno = 0;
    for (size_t off = 0; off < f->size; ) {
        errno = 0;
        ssize_t n = write(fd, f->data + off, f->size - off);
        if (n <= 0) {
            saved_errno = errno;
            failed = true;
            break;
        }
        off += (size_t)n;
    }
    if (!failed)
        apply_metadata_fd(fd, f->temp, f->mode, f->uid, f->gid,
                          f->mtime_ns, f->atime_ns);
    if (!failed && fsync(fd) != 0) {
        saved_errno = errno;
        failed = true;
    }
    if (close(fd) != 0 && !failed) {
        saved_errno = errno;
        failed = true;
    }
    if (failed) {
        hadc_warn("filesync: write %s failed: %s", f->temp, strerror(saved_errno));
        unlinkat(dfd, tmpname, 0);
        close(dfd);
        return;
    }
    if (renameat(dfd, tmpname, dfd, base) != 0) {
        hadc_warn("filesync: rename %s: %s", f->target, strerror(errno));
        unlinkat(dfd, tmpname, 0);
        close(dfd);
        return;
    }
    close(dfd);
    hadc_info("filesync: applied %s (%u bytes)", f->target, f->size);
    hadc_notify_sync(g_fs.ctx, f->target);
}

static bool conn_parse_meta(const uint8_t *payload, uint32_t len, hfs_meta_t *m)
{
    json_error_t jerr;
    json_t *o = payload ? json_loadb((const char *)payload, len, 0, &jerr) : NULL;
    bool ok = o && json_to_meta(o, m);
    if (o)
        json_decref(o);
    return ok;
}

/* Handle one decoded frame. `payload` is borrowed from conn_read. */
static void conn_frame(fs_conn_t *c, const hfs_hdr_t *h, const uint8_t *payload)
{
    if (h->type == HFS_BEGIN) {
        hfs_meta_t m;
        free(c->file.data);
        memset(&c->file, 0, sizeof(c->file));
        if (!conn_parse_meta(payload, h->len, &m) ||
            !path_allowed(g_fs.ctx, m.path))
            return;
        snprintf(c->file.target, sizeof(c->file.target), "%s", m.path);
        snprintf(c->file.temp, sizeof(c->file.temp), "%s.hadc.tmp", m.path);
        snprintf(c->file.sha, sizeof(c->file.sha), "%s", m.sha);
        c->file.size = m.size;
        c->file.mode = m.mode;
        c->file.uid = m.uid;
        c->file.gid = m.gid;
        c->file.mtime_ns = m.mtime_ns;
        c->file.atime_ns = m.atime_ns;
        c->file.data = malloc(m.size ? m.size : 1);
        c->file.active = c->file.data != NULL;
    } else if (h->type == HFS_CHUNK && c->file.active && h->len >= 4) {
        uint32_t off = 0;
        memcpy(&off, payload, 4);
        off = ntohl(off);
        size_t n = h->len - 4;
        if (off <= c->file.size && n <= c->file.size - off)
            memcpy(c->file.data + off, payload + 4, n);
    } else if (h->type == HFS_END && c->file.active) {
        apply_received_file(&c->file);
        free(c->file.data);
        memset(&c->file, 0, sizeof(c->file));
    } else if (h->type == HFS_DELETE) {
        /* A delete frame carries only the path, not the full meta tuple. */
        json_error_t jerr;
        json_t *o = payload ? json_loadb((const char *)payload, h->len, 0, &jerr) : NULL;
        const char *path = o ? json_string_value(json_object_get(o, "path")) : NULL;
        if (path && path_allowed(g_fs.ctx, path)) {
            char base[HADC_PATH_MAX];
            int dfd = open_target_dir(g_fs.ctx, path, base, sizeof(base));
            int rc = dfd >= 0 ? unlinkat(dfd, base, 0) : -1;
            int saved = errno;
            if (dfd >= 0)
                close(dfd);
            if (rc == 0 || (dfd >= 0 && saved == ENOENT)) {
                hadc_info("filesync: deleted %s", path);
                hadc_notify_sync(g_fs.ctx, path);
            } else {
                hadc_warn("filesync: unlink %s failed: %s", path,
                          dfd >= 0 ? strerror(saved) : "path escapes sync roots");
            }
        }
        if (o)
            json_decref(o);
    } else if (h->type == HFS_META) {
        /* Content is already in sync: only mode/owner/times need updating. */
        hfs_meta_t m;
        if (!conn_parse_meta(payload, h->len, &m) ||
            !path_allowed(g_fs.ctx, m.path))
            return;
        struct stat st;
        if (stat(m.path, &st) < 0 || !S_ISREG(st.st_mode)) {
            hadc_dbg("filesync: metadata for missing %s ignored", m.path);
            return;
        }
        apply_metadata(m.path, m.mode, m.uid, m.gid, m.mtime_ns, m.atime_ns);
        hadc_notify_sync(g_fs.ctx, m.path);
    } else if (h->type == HFS_VIEW) {
        json_error_t jerr;
        json_t *arr = payload ? json_loadb((const char *)payload, h->len, 0, &jerr) : NULL;
        if (arr && json_is_array(arr)) {
            if (!c->view) {
                c->view = calloc(HFS_MAX_FILES, sizeof(*c->view));
                if (!c->view) {
                    json_decref(arr);
                    conn_close(c);
                    return;
                }
            }
            size_t idx;
            json_t *item;
            c->n_view = 0;
            json_array_foreach(arr, idx, item) {
                if (c->n_view < HFS_MAX_FILES &&
                    json_to_meta(item, &c->view[c->n_view]))
                    c->n_view++;
            }
            if (g_fs.ctx && is_master(g_fs.ctx))
                fs_diff_into_conn(c);
        }
        if (arr)
            json_decref(arr);
    }
}

static void conn_read(fs_conn_t *c)
{
    while (!g_fs.stop) {
        if (!c->have_hdr) {
            size_t want = sizeof(c->hdr) - c->got;
            ssize_t n = recv(c->fd, (char *)&c->hdr + c->got, want, MSG_DONTWAIT);
            if (n == 0) { conn_close(c); return; }
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                conn_close(c); return;
            }
            c->got += (size_t)n;
            if (c->got < sizeof(c->hdr))
                continue;
            c->got = 0;
            if (c->hdr.magic != HFS_MAGIC || c->hdr.len > HFS_MAX_FRAME) {
                conn_close(c); return;
            }
            c->payload = c->hdr.len ? malloc(c->hdr.len) : NULL;
            if (c->hdr.len && !c->payload) { conn_close(c); return; }
            if (c->hdr.type == HFS_DONE) {
                conn_reset_frame(c); /* batch marker: keep the connection */
                continue;
            }
            c->have_hdr = true;
        } else {
            if (c->hdr.len == 0) {
                conn_frame(c, &c->hdr, NULL);
                conn_reset_frame(c);
                continue;
            }
            size_t want = c->hdr.len - c->got;
            ssize_t n = recv(c->fd, c->payload + c->got, want, MSG_DONTWAIT);
            if (n == 0) { conn_close(c); return; }
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                conn_close(c); return;
            }
            c->got += (size_t)n;
            if (c->got < c->hdr.len)
                continue;
            uint8_t *payload = c->payload;
            c->payload = NULL;
            conn_frame(c, &c->hdr, payload);
            free(payload);
            conn_reset_frame(c);
        }
    }
}

/* ---------- change detection and diffing ---------- */

static void fs_queue_to_all(const hfs_meta_t *m, hfs_up_kind_t kind,
                            const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < g_fs.n_conns; i++) {
        fs_conn_t *c = &g_fs.conns[i];
        if (c->fd < 0 || c->outbound || c->connecting)
            continue;
        if (!conn_enqueue(c, kind, m, data, len)) {
            hadc_warn("filesync: peer buffer overflow, disconnecting");
            conn_close(c);
        }
    }
}

/* Queue one file's full contents to a single peer. Returns false if the peer
 * was disconnected for overflow. */
static bool fs_queue_file(fs_conn_t *c, const hfs_meta_t *m)
{
    uint8_t *data = malloc(m->size ? m->size : 1);
    if (!data)
        return true;
    int fd = open_for_hash(m->path);
    if (fd < 0 || !read_all(fd, data, m->size)) {
        if (fd >= 0) close(fd);
        free(data);
        return true;
    }
    close(fd);
    /* The queue takes ownership: one 16 MB buffer, not buffer + copy. */
    bool ok = conn_enqueue_owned(c, m, data, m->size);
    if (!ok) {
        hadc_warn("filesync: peer buffer overflow, disconnecting");
        conn_close(c);
    }
    return ok;
}

static void fs_queue_file_to_all(const hfs_meta_t *m)
{
    for (size_t i = 0; i < g_fs.n_conns; i++) {
        fs_conn_t *c = &g_fs.conns[i];
        if (c->fd >= 0 && !c->outbound && !c->connecting)
            fs_queue_file(c, m);
    }
}

/* A metadata-only change goes out as one small frame when the peer is known
 * to hold the same content; otherwise fall back to the full file. */
static bool fs_queue_meta(fs_conn_t *c, const hfs_meta_t *m)
{
    size_t j = meta_index(c->view, c->n_view, m->path);
    if (j >= c->n_view || !content_equal(&c->view[j], m))
        return fs_queue_file(c, m);
    if (!conn_enqueue(c, HFS_UP_META, m, NULL, 0)) {
        hadc_warn("filesync: peer buffer overflow, disconnecting");
        conn_close(c);
        return false;
    }
    return true;
}

static void fs_queue_meta_to_all(const hfs_meta_t *m)
{
    for (size_t i = 0; i < g_fs.n_conns; i++) {
        fs_conn_t *c = &g_fs.conns[i];
        if (c->fd >= 0 && !c->outbound && !c->connecting)
            fs_queue_meta(c, m);
    }
}

/* Compare the master's current files with a slave's reported view and queue
 * only the differences — including deletes for files the slave still has. */
static void fs_diff_into_conn(fs_conn_t *c)
{
    hfs_meta_t *now = g_fs.scratch;
    size_t n = collect_files(now, HFS_MAX_FILES);
    for (size_t i = 0; i < n; i++) {
        size_t j = meta_index(c->view, c->n_view, now[i].path);
        if (j == c->n_view || !content_equal(&now[i], &c->view[j])) {
            if (!fs_queue_file(c, &now[i]))
                return; /* overflow disconnected this peer */
        } else if (!meta_equal(&now[i], &c->view[j])) {
            if (!fs_queue_meta(c, &now[i]))
                return;
        }
    }
    for (size_t i = 0; i < c->n_view; i++) {
        if (meta_index(now, n, c->view[i].path) == n &&
            !conn_enqueue(c, HFS_UP_DELETE, &c->view[i], NULL, 0)) {
            hadc_warn("filesync: peer buffer overflow, disconnecting");
            conn_close(c);
            return;
        }
    }
}

/* Master-side local change: diff against the previous snapshot and push the
 * deltas to every connected slave. */
static void fs_on_local_change(void)
{
    hfs_meta_t *now = g_fs.scratch;
    size_t n = collect_files(now, HFS_MAX_FILES);
    for (size_t i = 0; i < n; i++) {
        size_t j = meta_index(g_fs.local, g_fs.n_local, now[i].path);
        if (j == g_fs.n_local || !content_equal(&now[i], &g_fs.local[j])) {
            fs_queue_file_to_all(&now[i]);
        } else if (!meta_equal(&now[i], &g_fs.local[j])) {
            fs_queue_meta_to_all(&now[i]);
        }
    }
    for (size_t i = 0; i < g_fs.n_local; i++) {
        if (meta_index(now, n, g_fs.local[i].path) == n)
            fs_queue_to_all(&g_fs.local[i], HFS_UP_DELETE, NULL, 0);
    }
    memcpy(g_fs.local, now, n * sizeof(g_fs.local[0]));
    g_fs.n_local = n;
}

/* ---------- slave dial / master accept ---------- */

/* Start a nonblocking connect to the master. Returns false only when the
 * attempt failed immediately (caller then schedules a retry with backoff). */
static bool fs_dial_master(void)
{
    hadc_ctx_t *ctx = g_fs.ctx;
    if (!ctx || !ctx->conf.filesync.enabled || is_master(ctx) ||
        ctx->conf.n_members < 2)
        return false;
    const char *id = ctx->conf.designated_master[0] ? ctx->conf.designated_master
                                                    : ctx->conf.seed_master;
    const hadc_member_t *m = member_by_id(ctx, id);
    if (!m || m->sync_address.s_addr == 0)
        return false;
    size_t slot = g_fs.n_conns;
    for (size_t i = 0; i < g_fs.n_conns; i++)
        if (g_fs.conns[i].fd < 0) {
            slot = i;
            break;
        }
    if (slot == g_fs.n_conns)
        return false;

    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return false;
    struct sockaddr_in sa = { .sin_family = AF_INET,
                              .sin_port = htons(ctx->conf.filesync.port),
                              .sin_addr = m->sync_address };
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc < 0 && errno != EINPROGRESS) {
        close(fd);
        return false;
    }
    fs_conn_t *c = &g_fs.conns[slot];
    memset(c, 0, sizeof(*c));
    c->fd = fd;
    c->outbound = true;
    c->connecting = rc < 0;
    c->peer_addr = m->sync_address;
    return true;
}

/* Called once the nonblocking connect completes successfully. */
static void fs_send_view(fs_conn_t *c)
{
    hfs_meta_t *files = g_fs.scratch;
    size_t n = collect_files(files, HFS_MAX_FILES);
    json_t *arr = json_array();
    if (!arr)
        return;
    for (size_t i = 0; i < n; i++) {
        json_t *o = meta_to_json(&files[i]);
        if (o)
            json_array_append_new(arr, o);
    }
    char *text = json_dumps(arr, JSON_COMPACT);
    json_decref(arr);
    if (!text)
        return;
    hfs_meta_t key;
    memset(&key, 0, sizeof(key));
    strcpy(key.path, "/"); /* unique key for the one-shot VIEW frame */
    if (!conn_enqueue(c, HFS_UP_VIEW, &key, (const uint8_t *)text, strlen(text))) {
        hadc_warn("filesync: view buffer overflow, disconnecting");
        free(text);
        conn_close(c);
        return;
    }
    free(text);
}

static void accept_peers(int lfd)
{
    for (;;) {
        struct sockaddr_in from = {0};
        socklen_t flen = sizeof(from);
        int cfd = accept4(lfd, (struct sockaddr *)&from, &flen,
                          SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR)
                continue;
            return; /* EAGAIN or error */
        }
        size_t slot = g_fs.n_conns;
        for (size_t i = 0; i < g_fs.n_conns; i++)
            if (g_fs.conns[i].fd < 0) { slot = i; break; }
        if (!is_configured_peer(g_fs.ctx, from.sin_addr) || slot == g_fs.n_conns) {
            close(cfd);
            continue;
        }
        fs_conn_t *c = &g_fs.conns[slot];
        memset(c, 0, sizeof(*c));
        c->fd = cfd;
        c->peer_addr = from.sin_addr;
    }
}

/* Install inotify watches for one configured path. A regular file is watched
 * through its parent directory; a directory is watched together with every
 * subdirectory, recursively, because replication is recursive for paths with a
 * trailing '/' (e.g. /etc/kea/leases/ lives below /etc/kea/). inotify_add_watch
 * is idempotent per inode, so re-running this after a rescan only fills gaps
 * left by newly created or recreated directories. */
static void watch_add(int ino, const char *path)
{
    if (inotify_add_watch(ino, path, HFS_IN_MASK) >= 0)
        return;
    if (errno == ENOSPC && !g_watch_limit_warned) {
        g_watch_limit_warned = true;
        hadc_warn("filesync: inotify watch limit reached; falling back to the "
                  "periodic reconcile (raise fs.inotify.max_user_watches)");
        return;
    }
    hadc_dbg("filesync: cannot watch %s: %s", path, strerror(errno));
}

static void watch_tree(int ino, const char *path, int depth)
{
    struct stat st;
    if (path == NULL || path[0] == '\0')
        return;
    if (lstat(path, &st) < 0)
        return;
    if (!S_ISDIR(st.st_mode)) {
        char dir[HADC_PATH_MAX];
        snprintf(dir, sizeof(dir), "%s", path);
        char *slash = strrchr(dir, '/');
        if (slash && slash != dir)
            *slash = '\0';
        else
            snprintf(dir, sizeof(dir), "/");
        watch_add(ino, dir);
        return;
    }
    watch_add(ino, path);
    if (depth >= HFS_WATCH_MAX_DEPTH)
        return;
    DIR *d = opendir(path);
    if (!d)
        return;
    const struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        char child[HADC_PATH_MAX];
        int w = snprintf(child, sizeof(child), "%s%s%s", path,
                         path[strlen(path) - 1] == '/' ? "" : "/", de->d_name);
        if (w < 0 || (size_t)w >= sizeof(child))
            continue;
        struct stat cs;
        if (lstat(child, &cs) == 0 && S_ISDIR(cs.st_mode))
            watch_tree(ino, child, depth + 1);
    }
    closedir(d);
}

static void fs_add_watches(void)
{
    if (!g_fs.ctx || g_fs.inotify_fd < 0)
        return;
    for (size_t i = 0; i < g_fs.ctx->conf.filesync.n_paths; i++)
        watch_tree(g_fs.inotify_fd, g_fs.ctx->conf.filesync.paths[i], 0);
}

/* Drain inotify events. Any change triggers a full re-scan of the configured
 * paths; the diff against the previous snapshot yields both new/changed files
 * and deletions, so event names are not needed here. */
static void read_inotify(int fd)
{
    char buf[8192] __attribute__((aligned(8)));
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0)
            return;
        bool changed = false, new_dir = false;
        for (char *p = buf; p + sizeof(struct inotify_event) <= buf + n; ) {
            const struct inotify_event *ev = (const struct inotify_event *)p;
            if (ev->mask & (HFS_IN_MASK | IN_Q_OVERFLOW))
                changed = true;
            /* Only a newly appearing directory can need a new watch; files in
             * an already watched directory are covered. */
            if ((ev->mask & IN_ISDIR) && (ev->mask & (IN_CREATE | IN_MOVED_TO)))
                new_dir = true;
            p += sizeof(struct inotify_event) + ev->len;
        }
        if (changed && g_fs.ctx && is_master(g_fs.ctx)) {
            if (new_dir)
                fs_add_watches();
            fs_on_local_change();
        }
    }
}

/* Size the connection pool to 2 * cluster members, at init and whenever a
 * config reload changes the member count. Existing connections are carried
 * over; dropped slots are closed. Poll arrays are resized with the pool. */
static int fs_resize_conns(void)
{
    hadc_ctx_t *ctx = g_fs.ctx;
    size_t want = ctx ? ctx->conf.n_members * HFS_CONN_PER_NODE : 0;
    if (want < 2)
        want = 2;
    if (want > HFS_MAX_CONN)
        want = HFS_MAX_CONN;
    if (g_fs.conns && want == g_fs.n_conns)
        return 0;

    fs_conn_t *next = calloc(want, sizeof(*next));
    struct pollfd *pfds = calloc(2 + want, sizeof(*pfds));
    int *idx = calloc(2 + want, sizeof(*idx));
    if (!next || !pfds || !idx) {
        free(next);
        free(pfds);
        free(idx);
        return -1;
    }
    for (size_t i = 0; i < want; i++)
        next[i].fd = -1;
    /* A null pool implies no live slots, regardless of the stale count. */
    if (!g_fs.conns)
        g_fs.n_conns = 0;
    size_t keep = want < g_fs.n_conns ? want : g_fs.n_conns;
    for (size_t i = 0; i < keep; i++)
        next[i] = g_fs.conns[i];
    for (size_t i = keep; i < g_fs.n_conns && g_fs.conns[i].fd >= 0; i++)
        conn_close(&g_fs.conns[i]);
    free(g_fs.conns);
    free(g_fs.pfds);
    free(g_fs.conn_idx);
    g_fs.conns = next;
    g_fs.n_conns = want;
    g_fs.pfds = pfds;
    g_fs.conn_idx = idx;
    return 0;
}

/* ---------- event loop ---------- */

/* Safety net independent of inotify: reconcile the whole tree every
 * sync.interval_s so missed events cannot leave slaves stale. Reads g_fs.ctx
 * on each pass so a reloaded interval is honored without a thread restart. */
static void fs_reconcile_tick(uint64_t now)
{
    const hadc_ctx_t *ctx = g_fs.ctx;
    if (!ctx || !ctx->conf.filesync.interval_s)
        return;
    if (now - g_last_scan_ms < (uint64_t)ctx->conf.filesync.interval_s * 1000)
        return;
    g_last_scan_ms = now;
    if (is_master(ctx)) {
        fs_add_watches();
        fs_on_local_change();
    }
}

static void *fs_thread(void *arg)
{
    (void)arg;
    const hadc_ctx_t *ctx = g_fs.ctx;
    g_last_scan_ms = now_ms();
    while (!g_fs.stop) {
        if (ctx && fs_resize_conns() != 0)
            hadc_warn("filesync: cannot resize connection pool");
        struct pollfd *pfds = g_fs.pfds;
        int *conn_idx = g_fs.conn_idx;
        size_t np = 0;
        pfds[np].fd = g_fs.listen_fd;
        pfds[np].events = POLLIN;
        conn_idx[np++] = -1;
        if (g_fs.inotify_fd >= 0) {
            pfds[np].fd = g_fs.inotify_fd;
            pfds[np].events = POLLIN;
            conn_idx[np++] = -1;
        }
        for (size_t i = 0; i < g_fs.n_conns; i++) {
            const fs_conn_t *c = &g_fs.conns[i];
            if (c->fd < 0)
                continue;
            short ev = POLLIN;
            if (c->connecting || c->out_active || c->pending || c->cur)
                ev |= POLLOUT;
            pfds[np].fd = c->fd;
            pfds[np].events = ev;
            conn_idx[np++] = (int)i;
        }

        if (ctx && !is_master(ctx) && ctx->conf.filesync.enabled &&
            now_ms() >= g_retry_at_ms) {
            bool have = false;
            for (size_t i = 0; i < g_fs.n_conns; i++)
                if (g_fs.conns[i].outbound && g_fs.conns[i].fd >= 0)
                    have = true;
            if (!have) {
                if (fs_dial_master()) {
                    g_retry_at_ms = now_ms() + HFS_RECONNECT_MIN_MS;
                } else {
                    g_retry_at_ms = now_ms() + g_retry_backoff_ms;
                    g_retry_backoff_ms *= 2;
                    if (g_retry_backoff_ms > HFS_RECONNECT_MAX_MS)
                        g_retry_backoff_ms = HFS_RECONNECT_MAX_MS;
                }
            }
        }

        int n = poll(pfds, (nfds_t)np, 1000);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        /* Safety net independent of inotify: reconcile the whole tree every
         * sync.interval_s so missed events cannot leave slaves stale. */
        fs_reconcile_tick(now_ms());
        for (size_t k = 0; k < (size_t)np; k++) {
            int ci = conn_idx[k];
            if (ci < 0) {
                if (pfds[k].fd == g_fs.listen_fd && (pfds[k].revents & POLLIN))
                    accept_peers(g_fs.listen_fd);
                else if (pfds[k].fd == g_fs.inotify_fd && (pfds[k].revents & POLLIN))
                    read_inotify(g_fs.inotify_fd);
                continue;
            }
            fs_conn_t *c = &g_fs.conns[ci];
            if (c->fd < 0)
                continue;
            if (c->connecting && (pfds[k].revents & POLLOUT)) {
                int perr = 0;
                socklen_t plen = sizeof(perr);
                if (getsockopt(c->fd, SOL_SOCKET, SO_ERROR, &perr, &plen) < 0 || perr != 0) {
                    conn_close(c);
                    continue;
                }
                c->connecting = false;
                g_retry_backoff_ms = HFS_RECONNECT_MIN_MS;
                fs_send_view(c);
            }
            if (pfds[k].revents & POLLOUT)
                conn_write(c);
            if (pfds[k].revents & POLLIN)
                conn_read(c);
        }
    }
    for (size_t i = 0; i < g_fs.n_conns; i++)
        if (g_fs.conns[i].fd >= 0)
            conn_close(&g_fs.conns[i]);
    return NULL;
}

/* ---------- lifecycle ---------- */

void hadc_filesync_on_role(hadc_ctx_t *ctx, hadc_role_t role)
{
    (void)ctx;
    (void)role;
    /* Pushing is now driven by inotify on the master and by the slave's VIEW
     * on connect; no role-time work is needed here. */
}

int hadc_filesync_init(hadc_ctx_t *ctx)
{
    if (!ctx || !ctx->conf.filesync.enabled || ctx->conf.filesync.port == 0)
        return 0;
    g_fs.ctx = ctx;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = { .sin_family = AF_INET,
                              .sin_port = htons(ctx->conf.filesync.port),
                              .sin_addr = self_sync(ctx) };
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(fd, 8) < 0) {
        hadc_warn("filesync: bind/listen %u failed: %s", ctx->conf.filesync.port, strerror(errno));
        close(fd);
        return -1;
    }
    /* accept_peers() drains until EAGAIN; the listen fd must be nonblocking. */
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0)
        fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    g_fs.listen_fd = fd;
    g_fs.local = calloc(HFS_MAX_FILES, sizeof(*g_fs.local));
    g_fs.scratch = calloc(HFS_MAX_FILES, sizeof(*g_fs.scratch));
    if (!g_fs.local || !g_fs.scratch || fs_resize_conns() != 0) {
        hadc_warn("filesync: cannot allocate worker buffers");
        free(g_fs.local); g_fs.local = NULL;
        free(g_fs.scratch); g_fs.scratch = NULL;
        close(fd);
        g_fs.listen_fd = -1;
        return -1;
    }

    int ino = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    g_fs.inotify_fd = ino;
    if (ino >= 0)
        fs_add_watches();
    g_fs.stop = 0;
    g_fs.n_local = collect_files(g_fs.local, HFS_MAX_FILES);
    if (pthread_create(&g_fs.thread, NULL, fs_thread, NULL) != 0) {
        hadc_warn("filesync: cannot start worker thread");
        close(fd);
        g_fs.listen_fd = -1;
        if (ino >= 0) {
            close(ino);
            g_fs.inotify_fd = -1;
        }
        free(g_fs.conns); g_fs.conns = NULL; g_fs.n_conns = 0;
        free(g_fs.pfds); g_fs.pfds = NULL;
        free(g_fs.conn_idx); g_fs.conn_idx = NULL;
        free(g_fs.local); g_fs.local = NULL;
        free(g_fs.scratch); g_fs.scratch = NULL;
        return -1;
    }
    g_fs.started = true;
    hadc_info("filesync: thread listening on %u, %zu path(s)", ctx->conf.filesync.port,
              ctx->conf.filesync.n_paths);
    return 0;
}

void hadc_filesync_shutdown(void)
{
    if (!g_fs.started)
        return;
    g_fs.stop = 1;
    pthread_join(g_fs.thread, NULL);
    if (g_fs.listen_fd >= 0) {
        close(g_fs.listen_fd);
        g_fs.listen_fd = -1;
    }
    if (g_fs.inotify_fd >= 0) {
        close(g_fs.inotify_fd);
        g_fs.inotify_fd = -1;
    }
    for (size_t i = 0; i < g_fs.n_conns; i++) {
        if (g_fs.conns[i].fd >= 0)
            conn_close(&g_fs.conns[i]);
        free(g_fs.conns[i].view);
    }
    free(g_fs.conns); g_fs.conns = NULL; g_fs.n_conns = 0;
    free(g_fs.pfds); g_fs.pfds = NULL;
    free(g_fs.conn_idx); g_fs.conn_idx = NULL;
    free(g_fs.local); g_fs.local = NULL;
    free(g_fs.scratch); g_fs.scratch = NULL;
    g_fs.started = false;
}
