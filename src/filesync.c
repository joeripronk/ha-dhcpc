/* Master -> slave file/directory replication over a dedicated TCP channel.
 *
 * Threading / IO model
 * --------------------
 * One dedicated thread (fs_thread) owns every descriptor used here: the
 * listening socket, the inotify fd and all accepted sockets. Nothing is
 * registered with the main loop and no task queue is involved. Every fd is
 * nonblocking and driven by a single poll(), so a slow or stalled peer can
 * never block the daemon: recv() drains until EAGAIN and accept4() drains
 * until EAGAIN. The listening socket MUST be created with O_NONBLOCK (see
 * hadc_filesync_init); otherwise accept_peers() loops in a blocking accept4()
 * instead of returning to poll() once the pending queue is empty.
 *
 * Wire protocol (HFS1)
 * --------------------
 * A stream of length-prefixed frames: a 12-byte hfs_hdr_t (magic, type, flags,
 * reserved, len) followed by `len` payload bytes. One file is transferred as
 * BEGIN(meta JSON: path/sha/size/mode) -> CHUNK[] (4-byte big-endian offset +
 * bytes) -> END, and a session finishes with DONE. The receiver verifies the
 * SHA-256 and only writes paths rooted in `sync.paths`, rejecting any ".."
 * traversal before the prefix check.
 *
 * A master pushes on a dirty flag (config/role change) or every
 * `sync.interval_s`; unchanged files are skipped via a path+SHA cache. Slaves
 * accept connections only from configured peers. Paths are configured under
 * `sync:`; a trailing '/' requests a recursive directory transfer. */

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
#include <unistd.h>

#include "ha-dhcpc/config.h"
#include "ha-dhcpc/log.h"
#include "internal.h"

#define HFS_MAGIC 0x48465331u /* "HFS1" */
#define HFS_BEGIN 1
#define HFS_CHUNK 2
#define HFS_END   3
#define HFS_DONE  4
#define HFS_MAX_FRAME 65536
#define HFS_MAX_FILE (16u * 1024u * 1024u)
/* Bounds keep the single-threaded event loop responsive and cap how much
 * memory an untrusted frame (HFS_MAX_FRAME) or file (HFS_MAX_FILE) may make
 * the receiver allocate. */
#define HFS_MAX_FILES 256
#define HFS_MAX_CONN 8

/* Fixed 12-byte frame header. `magic` rejects stray bytes on a reused
 * connection; `len` is bounded by HFS_MAX_FRAME on receive. */
typedef struct {
    uint32_t magic;
    uint8_t type;
    uint8_t flags;
    uint16_t reserved;
    uint32_t len;
} hfs_hdr_t;

/* In-progress receive for one file. `temp` is written first and renamed to
 * `target` only after the digest verifies, so a partial transfer never
 * replaces a live config file. */
typedef struct {
    char temp[HADC_PATH_MAX];
    char target[HADC_PATH_MAX];
    char sha[HADC_CONF_SHA_HEX];
    size_t size;
    uint8_t *data;
    mode_t mode;
    bool active;
} recv_file_t;

/* Per-connection read state. A frame is read in two stages (header, then
 * payload); `payload` is owned here until it is handed to conn_frame(), which
 * borrows it for the duration of the call. */
typedef struct {
    int fd;
    hfs_hdr_t hdr;
    uint8_t *payload;
    size_t got;
    bool have_hdr;
    recv_file_t file;
} fs_conn_t;

/* All state is confined to the filesync thread except `dirty` (set by the
 * role hook from the main thread) and `stop` (set by shutdown). */
typedef struct {
    hadc_ctx_t *ctx;
    int listen_fd;
    int inotify_fd;
    bool started;
    bool dirty; /* written by the main thread's role hook, read by our thread */
    uint64_t last_push_ms;
    pthread_t thread;
    volatile sig_atomic_t stop;
    fs_conn_t conns[HFS_MAX_CONN];
} filesync_t;

static filesync_t g_fs;

static uint64_t now_ms(void)
{
    return (uint64_t)hadc_now_ms();
}

static struct in_addr self_sync(const hadc_ctx_t *ctx)
{
    struct in_addr zero = {0};
    for (size_t i = 0; i < ctx->conf.n_members; i++)
        if (!strcmp(ctx->conf.members[i].id, ctx->conf.self))
            return ctx->conf.members[i].sync_address;
    return zero;
}

/* Create every parent directory of `path` (whose final component is a file). */
static int mkdir_p(const char *path)
{
    char tmp[HADC_PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = '\0';
        if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
            return -1;
        *p = '/';
    }
    if (mkdir(tmp, 0755) < 0 && errno != EEXIST)
        return -1;
    return 0;
}

static bool is_master(const hadc_ctx_t *ctx)
{
    return ctx->role == HADC_ROLE_MASTER || ctx->role == HADC_ROLE_PROMOTING;
}

/* Only paths named in the config may be written by a peer. Exact matches and
 * descendants of a configured directory (including one with a trailing '/')
 * are accepted; any ".." component is rejected before the prefix check so a
 * peer cannot escape the configured roots. */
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

/* ---------- sender (master) ---------- */

/* Last SHA sent per path, used to skip re-sending unchanged files. This is a
 * direct-mapped cache: a free slot is preferred, otherwise a slot keyed by
 * time is recycled so a long-lived master eventually evicts stale entries. */
typedef struct { char sha[65]; bool valid; } sent_sha_t;
#define HFS_SHA_CACHE_MAX 512
static sent_sha_t g_sent_sha[HFS_SHA_CACHE_MAX];
static char g_sha_paths[HFS_SHA_CACHE_MAX][HADC_PATH_MAX];

static bool sha_cached(const char *path, const char *sha)
{
    for (size_t i = 0; i < HFS_SHA_CACHE_MAX; i++)
        if (g_sent_sha[i].valid && !strcmp(g_sha_paths[i], path))
            return !strcmp(g_sent_sha[i].sha, sha);
    return false;
}

static void sha_remember(const char *path, const char *sha)
{
    size_t slot = HFS_SHA_CACHE_MAX;
    for (size_t i = 0; i < HFS_SHA_CACHE_MAX; i++)
        if (!g_sent_sha[i].valid || !strcmp(g_sha_paths[i], path)) {
            slot = i;
            break;
        }
    if (slot == HFS_SHA_CACHE_MAX)
        slot = (size_t)(now_ms() % HFS_SHA_CACHE_MAX);
    snprintf(g_sha_paths[slot], HADC_PATH_MAX, "%s", path);
    snprintf(g_sent_sha[slot].sha, sizeof(g_sent_sha[slot].sha), "%s", sha);
    g_sent_sha[slot].valid = true;
}

static int send_all(int fd, const void *buf, size_t len)
{
    const char *p = buf;
    while (len) {
        ssize_t n = send(fd, p, len, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (n == 0)
            return -1;
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

static int send_frame(int fd, uint8_t type, const void *payload, uint32_t len)
{
    hfs_hdr_t h = { .magic = HFS_MAGIC, .type = type, .len = len };
    if (send_all(fd, &h, sizeof(h)) < 0)
        return -1;
    if (len && send_all(fd, payload, len) < 0)
        return -1;
    return 0;
}

static int send_one_file(int fd, const char *path, const char *sha,
                         const uint8_t *data, size_t size, mode_t mode)
{
    json_t *o = json_pack("{s:s,s:s,s:i,s:i}", "path", path, "sha", sha,
                          "size", (int)size, "mode", (int)(mode & 0777));
    if (!o)
        return -1;
    char *meta = json_dumps(o, JSON_COMPACT);
    json_decref(o);
    if (!meta)
        return -1;
    int rc = send_frame(fd, HFS_BEGIN, meta, (uint32_t)strlen(meta));
    free(meta);
    if (rc < 0)
        return -1;
    for (size_t off = 0; off < size; ) {
        size_t chunk = size - off;
        if (chunk > HFS_MAX_FRAME - 4)
            chunk = HFS_MAX_FRAME - 4;
        uint8_t buf[HFS_MAX_FRAME];
        uint32_t o32 = htonl((uint32_t)off);
        memcpy(buf, &o32, 4);
        memcpy(buf + 4, data + off, chunk);
        if (send_frame(fd, HFS_CHUNK, buf, (uint32_t)(4 + chunk)) < 0)
            return -1;
        off += chunk;
    }
    return send_frame(fd, HFS_END, NULL, 0);
}

/* Send `base` (a file or directory) to the peer. `sent` counts files already
 * pushed in this session and is capped at `limit`; when `recursive` is true,
 * subdirectories are walked too. Returns -1 only on a socket write failure so
 * the caller can abort the whole session; missing/unreadable files are simply
 * skipped. */
static int send_tree(int fd, const char *base, size_t *sent, size_t limit, bool recursive)
{
    struct stat st;
    if (stat(base, &st) < 0)
        return 0;
    if (S_ISREG(st.st_mode)) {
        if (*sent >= limit)
            return 0;
        FILE *f = fopen(base, "rb");
        if (!f)
            return 0;
        fseek(f, 0, SEEK_END);
        long flen = ftell(f);
        fseek(f, 0, SEEK_SET);
        if (flen < 0 || (size_t)flen > HFS_MAX_FILE) {
            fclose(f);
            return 0;
        }
        size_t len = (size_t)flen;
        uint8_t *data = malloc(len ? len : 1);
        if (!data) {
            fclose(f);
            return 0;
        }
        if (len && fread(data, 1, len, f) != len) {
            free(data);
            fclose(f);
            return 0;
        }
        fclose(f);
        char sha[HADC_CONF_SHA_HEX];
        if (hadc_config_sha256_bytes(data, len, sha) != 0) {
            free(data);
            return 0;
        }
        if (!sha_cached(base, sha)) {
            if (send_one_file(fd, base, sha, data, len, st.st_mode) < 0) {
                free(data);
                return -1;
            }
            sha_remember(base, sha);
        }
        free(data);
        (*sent)++;
        return 0;
    }
    if (!S_ISDIR(st.st_mode))
        return 0;

    char dir[HADC_PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", base);
    DIR *d = opendir(dir);
    if (!d)
        return 0;
    struct dirent *de;
    while ((de = readdir(d)) != NULL && *sent < limit) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, ".."))
            continue;
        char child[HADC_PATH_MAX];
        int n = snprintf(child, sizeof(child), "%s%s%s", dir,
                         dir[strlen(dir) - 1] == '/' ? "" : "/", de->d_name);
        if (n < 0 || (size_t)n >= sizeof(child))
            continue;
        struct stat cs;
        if (lstat(child, &cs) < 0)
            continue;
        int rc = 0;
        if (S_ISDIR(cs.st_mode) && recursive)
            rc = send_tree(fd, child, sent, limit, true);
        else if (S_ISREG(cs.st_mode))
            rc = send_tree(fd, child, sent, limit, recursive);
        if (rc < 0) {
            closedir(d);
            return -1; /* propagate a write failure out of the recursion */
        }
    }
    closedir(d);
    return 0;
}

static void push_to_peer(const char *addr)
{
    hadc_ctx_t *ctx = g_fs.ctx;
    if (!ctx || !is_master(ctx))
        return;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return;
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(ctx->conf.filesync.port) };
    if (inet_pton(AF_INET, addr, &sa.sin_addr) != 1) {
        close(fd);
        return;
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct timeval tv = { .tv_sec = 5, .tv_usec = 0 };
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0)
        fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (rc < 0 && errno != EINPROGRESS) {
        hadc_dbg("filesync: connect %s:%u failed: %s", addr, ctx->conf.filesync.port, strerror(errno));
        close(fd);
        return;
    }
    if (rc < 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        int pr = poll(&pfd, 1, 5000);
        int perr = 0;
        socklen_t plen = sizeof(perr);
        if (pr <= 0 || getsockopt(fd, SOL_SOCKET, SO_ERROR, &perr, &plen) < 0 || perr != 0) {
            hadc_dbg("filesync: connect %s:%u failed/timed out", addr, ctx->conf.filesync.port);
            close(fd);
            return;
        }
    }
    if (fl >= 0)
        fcntl(fd, F_SETFL, fl);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    size_t sent = 0;
    for (size_t i = 0; i < ctx->conf.filesync.n_paths && sent < HFS_MAX_FILES; i++) {
        const char *p = ctx->conf.filesync.paths[i];
        send_tree(fd, p, &sent, HFS_MAX_FILES, p[strlen(p) - 1] == '/');
    }
    send_frame(fd, HFS_DONE, NULL, 0);
    close(fd);
    hadc_dbg("filesync: pushed %zu file(s) to %s", sent, addr);
}

static void push_snapshot(void)
{
    hadc_ctx_t *ctx = g_fs.ctx;
    if (!ctx || !is_master(ctx) || !ctx->conf.filesync.enabled)
        return;
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        const hadc_member_t *m = &ctx->conf.members[i];
        if (!strcmp(m->id, ctx->conf.self))
            continue;
        char addr[INET_ADDRSTRLEN];
        if (inet_ntop(AF_INET, &m->sync_address, addr, sizeof(addr)))
            push_to_peer(addr);
    }
    __atomic_store_n(&g_fs.dirty, false, __ATOMIC_RELEASE);
    g_fs.last_push_ms = now_ms();
}

/* ---------- receiver (slave), driven by nonblocking reads on our thread ---------- */

/* Commit a fully received file: verify its digest, write to a temporary file
 * in the target directory, fsync, then rename over the target so readers never
 * observe a partially written config. The notify hook is fired only after a
 * successful rename. */
static void apply_received_file(hadc_ctx_t *ctx, recv_file_t *f)
{
    char sha[HADC_CONF_SHA_HEX];
    if (hadc_config_sha256_bytes(f->data, f->size, sha) != 0 || strcmp(sha, f->sha)) {
        hadc_warn("filesync: digest mismatch for %s", f->target);
        return;
    }
    char dir[HADC_PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", f->target);
    char *slash = strrchr(dir, '/');
    if (slash)
        *slash = '\0';
    else
        snprintf(dir, sizeof(dir), ".");
    if (mkdir_p(dir) != 0) {
        hadc_warn("filesync: cannot create dir %s: %s", dir, strerror(errno));
        return;
    }
    int fd = open(f->temp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) {
        hadc_warn("filesync: open %s: %s", f->temp, strerror(errno));
        return;
    }
    /* A single write() may be short for large files; loop until all bytes are
     * out before fsync'ing. */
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
        unlink(f->temp);
        return;
    }
    if (rename(f->temp, f->target) != 0) {
        hadc_warn("filesync: rename %s: %s", f->target, strerror(errno));
        unlink(f->temp);
        return;
    }
    chmod(f->target, f->mode & 0777);
    hadc_info("filesync: applied %s (%zu bytes)", f->target, f->size);
    hadc_notify_sync(ctx, f->target);
}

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
    memset(c, 0, sizeof(*c));
    c->fd = -1;
}

/* Handle one decoded frame. `payload` is borrowed (owned by conn_read) and is
 * never stored past this call. Only BEGIN opens a receive file, CHUNK appends
 * to it and END commits it; DONE is handled by conn_read, which closes the
 * connection. */
static void conn_frame(fs_conn_t *c, const hfs_hdr_t *h, const uint8_t *payload)
{
    if (h->type == HFS_BEGIN) {
        free(c->file.data);
        memset(&c->file, 0, sizeof(c->file));
        json_error_t jerr;
        json_t *o = payload ? json_loadb((const char *)payload, h->len, 0, &jerr) : NULL;
        if (o) {
            const char *path = json_string_value(json_object_get(o, "path"));
            const char *sha = json_string_value(json_object_get(o, "sha"));
            json_int_t size = json_integer_value(json_object_get(o, "size"));
            json_int_t mode = json_integer_value(json_object_get(o, "mode"));
            if (path && sha && size >= 0 && size <= (json_int_t)HFS_MAX_FILE &&
                path_allowed(g_fs.ctx, path)) {
                snprintf(c->file.target, sizeof(c->file.target), "%s", path);
                snprintf(c->file.temp, sizeof(c->file.temp), "%s.hadc.tmp", path);
                snprintf(c->file.sha, sizeof(c->file.sha), "%s", sha);
                c->file.size = (size_t)size;
                c->file.mode = (mode_t)mode;
                c->file.data = malloc(c->file.size ? c->file.size : 1);
                c->file.active = c->file.data != NULL;
            }
            json_decref(o);
        }
    } else if (h->type == HFS_CHUNK && c->file.active && h->len >= 4) {
        uint32_t off = 0;
        memcpy(&off, payload, 4);
        off = ntohl(off);
        size_t n = h->len - 4;
        if ((size_t)off + n <= c->file.size)
            memcpy(c->file.data + off, payload + 4, n);
    } else if (h->type == HFS_END && c->file.active) {
        apply_received_file(g_fs.ctx, &c->file);
        free(c->file.data);
        memset(&c->file, 0, sizeof(c->file));
    }
}

/* Drain all readable frames from a nonblocking connection. Header and payload
 * are read separately so a frame split across TCP segments is reassembled;
 * EAGAIN returns control to poll(), EOF/error closes the connection. */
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
                conn_close(c);
                return;
            }
            c->got += (size_t)n;
            if (c->got < sizeof(c->hdr))
                continue;
            c->got = 0;
            if (c->hdr.magic != HFS_MAGIC || c->hdr.len > HFS_MAX_FRAME) {
                conn_close(c);
                return;
            }
            c->payload = c->hdr.len ? malloc(c->hdr.len) : NULL;
            if (c->hdr.len && !c->payload) {
                conn_close(c);
                return;
            }
            c->have_hdr = true;
        } else {
            if (c->hdr.len == 0) {
                /* DONE has an empty payload; honour it here or the connection
                 * would linger until the peer closes its end. */
                bool done = c->hdr.type == HFS_DONE;
                conn_frame(c, &c->hdr, NULL);
                conn_reset_frame(c);
                if (done) { conn_close(c); return; }
                continue;
            }
            size_t want = c->hdr.len - c->got;
            ssize_t n = recv(c->fd, c->payload + c->got, want, MSG_DONTWAIT);
            if (n == 0) { conn_close(c); return; }
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) return;
                conn_close(c);
                return;
            }
            c->got += (size_t)n;
            if (c->got < c->hdr.len)
                continue;
            uint8_t *payload = c->payload;
            c->payload = NULL; /* conn_frame does not own it */
            conn_frame(c, &c->hdr, payload);
            free(payload);
            conn_reset_frame(c);
            if (c->hdr.type == HFS_DONE) { conn_close(c); return; }
        }
    }
}

/* Drain the pending-accept queue. The listening fd is nonblocking, so the
 * final accept4() returns EAGAIN and control goes back to poll(). Slaves drop
 * connections from addresses not listed as peers; masters accept any source
 * because they only ever push. */
static void accept_peers(int lfd)
{
    for (;;) {
        struct sockaddr_in from;
        socklen_t flen = sizeof(from);
        int cfd = accept4(lfd, (struct sockaddr *)&from, &flen, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            return; /* EAGAIN or error */
        }
        bool peer = false;
        if (g_fs.ctx && !is_master(g_fs.ctx)) {
            for (size_t i = 0; i < g_fs.ctx->conf.n_members; i++)
                if (g_fs.ctx->conf.members[i].sync_address.s_addr == from.sin_addr.s_addr) {
                    peer = true;
                    break;
                }
        }
        size_t slot = HFS_MAX_CONN;
        for (size_t i = 0; i < HFS_MAX_CONN; i++)
            if (g_fs.conns[i].fd < 0) { slot = i; break; }
        if (!peer || slot == HFS_MAX_CONN) {
            close(cfd);
            continue;
        }
        memset(&g_fs.conns[slot], 0, sizeof(g_fs.conns[slot]));
        g_fs.conns[slot].fd = cfd;
    }
}

/* Drain inotify events. Any content-changing event raises the dirty flag that
 * makes the master push a fresh snapshot on its next pass. */
static void read_inotify(int fd)
{
    char buf[8192] __attribute__((aligned(8)));
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n <= 0)
            return;
        for (char *p = buf; p + sizeof(struct inotify_event) <= buf + n; ) {
            struct inotify_event *ev = (struct inotify_event *)p;
            if (ev->mask & (IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE |
                            IN_DELETE | IN_MODIFY))
                __atomic_store_n(&g_fs.dirty, true, __ATOMIC_RELEASE);
            p += sizeof(struct inotify_event) + ev->len;
        }
    }
}

/* The single event loop: poll the listen/inotify fds, drain any ready peer
 * connections, then service pending pushes. The poll timeout is shortened to
 * the next scheduled push (capped at 1 s) so an idle master with a long
 * `sync.interval_s` does not wake every second; a dirty flag wakes it at once. */
static void *fs_thread(void *arg)
{
    (void)arg;
    hadc_ctx_t *ctx = g_fs.ctx;
    while (!g_fs.stop) {
        struct pollfd pfds[2] = {
            { .fd = g_fs.listen_fd, .events = POLLIN },
            { .fd = g_fs.inotify_fd, .events = POLLIN }
        };
        int nfds = g_fs.inotify_fd >= 0 ? 2 : 1;
        int timeout = 1000;
        if (ctx && ctx->conf.filesync.enabled && is_master(ctx)) {
            uint64_t interval = (uint64_t)ctx->conf.filesync.interval_s * 1000u;
            uint64_t elapsed = now_ms() - g_fs.last_push_ms;
            if (__atomic_load_n(&g_fs.dirty, __ATOMIC_ACQUIRE))
                timeout = 0; /* push on the next pass without waiting */
            else if (elapsed < interval && interval - elapsed < 1000u)
                timeout = (int)(interval - elapsed);
        }
        int n = poll(pfds, (nfds_t)nfds, timeout);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (n > 0) {
            if (pfds[0].revents & POLLIN)
                accept_peers(g_fs.listen_fd);
            if (nfds == 2 && pfds[1].revents & POLLIN)
                read_inotify(g_fs.inotify_fd);
        }
        for (size_t i = 0; i < HFS_MAX_CONN; i++)
            if (g_fs.conns[i].fd >= 0)
                conn_read(&g_fs.conns[i]);
        if (ctx && ctx->conf.filesync.enabled && is_master(ctx)) {
            uint64_t interval = (uint64_t)ctx->conf.filesync.interval_s * 1000u;
            if (__atomic_load_n(&g_fs.dirty, __ATOMIC_ACQUIRE) ||
                now_ms() - g_fs.last_push_ms >= interval)
                push_snapshot();
        }
    }
    for (size_t i = 0; i < HFS_MAX_CONN; i++)
        if (g_fs.conns[i].fd >= 0)
            conn_close(&g_fs.conns[i]);
    return NULL;
}

/* ---------- lifecycle ---------- */

/* Role changes mark state dirty so the new master immediately pushes its
 * snapshot to peers instead of waiting for the periodic interval. */
void hadc_filesync_on_role(hadc_ctx_t *ctx, hadc_role_t role)
{
    (void)ctx;
    (void)role;
    if (g_fs.started)
        __atomic_store_n(&g_fs.dirty, true, __ATOMIC_RELEASE);
}

/* Start the filesync thread if replication is enabled. Creates the listening
 * socket (nonblocking, required by accept_peers), the inotify watches and the
 * worker thread. Returns 0 when disabled or on success, -1 on setup failure. */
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
    /* accept_peers() drains pending connections until accept4() returns EAGAIN,
     * so the listening socket must be nonblocking or that loop blocks forever. */
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0)
        fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    g_fs.listen_fd = fd;
    for (size_t i = 0; i < HFS_MAX_CONN; i++)
        g_fs.conns[i].fd = -1;

    int ino = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ino >= 0) {
        for (size_t i = 0; i < ctx->conf.filesync.n_paths; i++) {
            const char *p = ctx->conf.filesync.paths[i];
            char dir[HADC_PATH_MAX];
            struct stat st;
            if (!stat(p, &st) && S_ISREG(st.st_mode)) {
                snprintf(dir, sizeof(dir), "%s", p);
                char *slash = strrchr(dir, '/');
                if (slash)
                    *slash = '\0';
                else
                    snprintf(dir, sizeof(dir), ".");
            } else {
                snprintf(dir, sizeof(dir), "%s", p);
            }
            if (inotify_add_watch(ino, dir, IN_CLOSE_WRITE | IN_MOVED_TO |
                                  IN_CREATE | IN_DELETE | IN_MODIFY) < 0)
                hadc_dbg("filesync: cannot watch %s: %s", dir, strerror(errno));
        }
    }
    g_fs.inotify_fd = ino;
    g_fs.stop = 0;
    g_fs.last_push_ms = now_ms();
    if (pthread_create(&g_fs.thread, NULL, fs_thread, NULL) != 0) {
        hadc_warn("filesync: cannot start worker thread");
        close(fd);
        g_fs.listen_fd = -1;
        if (ino >= 0) {
            close(ino);
            g_fs.inotify_fd = -1;
        }
        return -1;
    }
    g_fs.started = true;
    hadc_info("filesync: thread listening on %u, %zu path(s)", ctx->conf.filesync.port,
              ctx->conf.filesync.n_paths);
    return 0;
}

/* Stop the worker and release all descriptors it owns. Joining the thread
 * guarantees no callback runs after this returns. */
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
    g_fs.started = false;
}
