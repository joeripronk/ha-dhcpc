/* Dedicated filesync thread test: thread start/stop, per-path write dedupe,
 * buffer overflow, VIEW diffing, delete frames and metadata application. */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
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

void hadc_log(hadc_log_level_t level, const char *fmt, ...) { (void)level; (void)fmt; }
void hadc_log_set_level(hadc_log_level_t level) { (void)level; }
bool hadc_log_enabled(hadc_log_level_t level) { (void)level; return false; }
long long hadc_now_ms(void) { return 1; }
void hadc_cluster_lock(void) {}
void hadc_cluster_unlock(void) {}
void hadc_notify_sync(hadc_ctx_t *ctx, const char *path) { (void)ctx; (void)path; }

/* Deterministic stand-in for sha256 so tests can distinguish file contents. */
int hadc_config_sha256_bytes(const void *d, size_t n, char out[HADC_CONF_SHA_HEX])
{
    uint64_t a = 1469598103934665603ULL;
    uint64_t b = 1099511628211ULL;
    for (size_t i = 0; i < n; i++) {
        a = (a ^ ((const unsigned char *)d)[i]) * 1099511628211ULL;
        b = (b + ((const unsigned char *)d)[i]) * 11400714819323198485ULL;
    }
    snprintf(out, HADC_CONF_SHA_HEX, "%016llx%016llx%016llx%016llx",
             (unsigned long long)a, (unsigned long long)b,
             (unsigned long long)(a ^ b), (unsigned long long)(a + b));
    return 0;
}

#include "../src/filesync.c"

static int failures;

#define CHECK(cond) do { if (!(cond)) { \
    printf("filesync_test: FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); failures++; \
} } while (0)

/* Build a frame in a heap buffer; caller frees. */
static uint8_t *make_frame(uint8_t type, const void *payload, uint32_t len, size_t *out_len)
{
    size_t total = sizeof(hfs_hdr_t) + len;
    uint8_t *buf = malloc(total);
    hfs_hdr_t h = { .magic = HFS_MAGIC, .type = type, .len = len };
    memcpy(buf, &h, sizeof(h));
    if (len)
        memcpy(buf + sizeof(h), payload, len);
    *out_len = total;
    return buf;
}

static void feed_frame(fs_conn_t *c, uint8_t type, const void *payload, uint32_t len)
{
    size_t n;
    uint8_t *buf = make_frame(type, payload, len, &n);
    const uint8_t *p = buf;
    hfs_hdr_t h;
    memcpy(&h, p, sizeof(h));
    conn_frame(c, &h, len ? p + sizeof(h) : NULL);
    free(buf);
}

static void test_thread(void)
{
    hadc_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    g_fs.ctx = &ctx; /* filesync disabled: no peer pushes */

    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(lfd >= 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = 0,
                              .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    CHECK(bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    CHECK(listen(lfd, 4) == 0);
    int fl = fcntl(lfd, F_GETFL, 0);
    if (fl >= 0)
        fcntl(lfd, F_SETFL, fl | O_NONBLOCK);
    g_fs.listen_fd = lfd;
    CHECK(fs_resize_conns() == 0);
    g_fs.inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    g_fs.stop = 0;

    CHECK(pthread_create(&g_fs.thread, NULL, fs_thread, NULL) == 0);
    int cfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    socklen_t len = sizeof(sa);
    getsockname(lfd, (struct sockaddr *)&sa, &len);
    connect(cfd, (struct sockaddr *)&sa, len);
    usleep(50000);
    close(cfd);

    g_fs.stop = 1;
    pthread_join(g_fs.thread, NULL);
    close(g_fs.listen_fd);
    if (g_fs.inotify_fd >= 0)
        close(g_fs.inotify_fd);
}

static void test_dedupe(void)
{
    fs_conn_t c;
    memset(&c, 0, sizeof(c));
    c.fd = -1;
    hfs_meta_t a, b;
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    strcpy(a.path, "/tmp/same");
    strcpy(b.path, "/tmp/same");
    memset(a.sha, 'a', 64); a.sha[64] = 0;
    memset(b.sha, 'b', 64); b.sha[64] = 0;
    uint8_t data[] = { 1, 2, 3, 4 };
    CHECK(conn_enqueue(&c, HFS_UP_FILE, &a, data, sizeof(data)));
    CHECK(conn_enqueue(&c, HFS_UP_FILE, &b, data, sizeof(data)));
    CHECK(c.pending_items == 1);
    CHECK(c.pending && !strcmp(c.pending->meta.sha, b.sha));

    /* A delete supersedes the pending file, and vice versa. */
    CHECK(conn_enqueue(&c, HFS_UP_DELETE, &a, NULL, 0));
    CHECK(c.pending_items == 1 && c.pending->kind == HFS_UP_DELETE);
    CHECK(conn_enqueue(&c, HFS_UP_FILE, &b, data, sizeof(data)));
    CHECK(c.pending_items == 1 && c.pending->kind == HFS_UP_FILE);
    conn_close(&c);
}

static void test_overflow(void)
{
    fs_conn_t c;
    memset(&c, 0, sizeof(c));
    c.fd = -1;
    c.pending_bytes = HFS_PENDING_MAX_BYTES - 1;
    hfs_meta_t m;
    memset(&m, 0, sizeof(m));
    strcpy(m.path, "/tmp/big");
    uint8_t data[] = { 1, 2 };
    CHECK(!conn_enqueue(&c, HFS_UP_FILE, &m, data, sizeof(data)));
    CHECK(c.pending_items == 0); /* unchanged on failure */
}

static void test_delete_and_meta(const char *dir)
{
    hadc_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    snprintf(ctx.conf.filesync.paths[0], HADC_PATH_MAX, "%s", dir);
    ctx.conf.filesync.n_paths = 1;
    g_fs.ctx = &ctx;

    char target[HADC_PATH_MAX];
    snprintf(target, sizeof(target), "%s/target.conf", dir);

    /* BEGIN + CHUNK + END with mode/uid/gid/mtime/atime. */
    const char *body = "hello world";
    char sha[HADC_CONF_SHA_HEX];
    hadc_config_sha256_bytes(body, strlen(body), sha);
    uid_t uid = getuid();
    gid_t gid = getgid();
    int64_t mt = 1700000000123456789LL, at = 1600000000987654321LL;
    char *meta = NULL;
    if (asprintf(&meta, "{\"path\":\"%s\",\"sha\":\"%s\",\"size\":%zu,\"mode\":%d,"
                 "\"uid\":%u,\"gid\":%u,\"mtime\":%lld,\"atime\":%lld}",
                 target, sha, strlen(body), 0640, (unsigned)uid, (unsigned)gid,
                 (long long)mt, (long long)at) >= 0) {
        fs_conn_t c;
        memset(&c, 0, sizeof(c));
        c.fd = -1;
        feed_frame(&c, HFS_BEGIN, meta, (uint32_t)strlen(meta));
        uint8_t chunk[4 + 32];
        uint32_t off = 0;
        memcpy(chunk, &off, 4);
        memcpy(chunk + 4, body, strlen(body));
        feed_frame(&c, HFS_CHUNK, chunk, (uint32_t)(4 + strlen(body)));
        feed_frame(&c, HFS_END, NULL, 0);
        conn_close(&c);
        free(meta);
    }

    struct stat st;
    CHECK(stat(target, &st) == 0);
    CHECK(S_ISREG(st.st_mode));
    CHECK((st.st_mode & 07777) == 0640);
    CHECK(st.st_uid == uid && st.st_gid == gid);
    CHECK((int64_t)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec == mt);
    CHECK((int64_t)st.st_atim.tv_sec * 1000000000LL + st.st_atim.tv_nsec == at);

    /* HFS_DELETE removes it. */
    char *del = NULL;
    if (asprintf(&del, "{\"path\":\"%s\"}", target) >= 0) {
        fs_conn_t c;
        memset(&c, 0, sizeof(c));
        c.fd = -1;
        feed_frame(&c, HFS_DELETE, del, (uint32_t)strlen(del));
        conn_close(&c);
        free(del);
    }
    CHECK(stat(target, &st) != 0 && errno == ENOENT);
}

static void test_view_diff(const char *dir)
{
    hadc_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.role = HADC_ROLE_MASTER;
    snprintf(ctx.conf.filesync.paths[0], HADC_PATH_MAX, "%s", dir);
    ctx.conf.filesync.n_paths = 1;
    g_fs.ctx = &ctx;

    char live[HADC_PATH_MAX], stale[HADC_PATH_MAX];
    snprintf(live, sizeof(live), "%s/live.conf", dir);
    snprintf(stale, sizeof(stale), "%s/stale.conf", dir);
    FILE *f = fopen(live, "w");
    CHECK(f != NULL);
    if (f) { fputs("master content", f); fclose(f); }

    /* VIEW claims the stale file and omits the live one. */
    char *view = NULL;
    if (asprintf(&view, "[{\"path\":\"%s\",\"sha\":\"0000\",\"size\":1,"
                 "\"mode\":420,\"uid\":0,\"gid\":0,\"mtime\":0,\"atime\":0}]",
                 stale) >= 0) {
        fs_conn_t c;
        memset(&c, 0, sizeof(c));
        c.fd = -1;
        feed_frame(&c, HFS_VIEW, view, (uint32_t)strlen(view));
        size_t files = 0, deletes = 0;
        for (hfs_update_t *u = c.pending; u; u = u->next) {
            if (u->kind == HFS_UP_FILE && !strcmp(u->meta.path, live)) files++;
            if (u->kind == HFS_UP_DELETE && !strcmp(u->meta.path, stale)) deletes++;
        }
        CHECK(files == 1);
        CHECK(deletes == 1);
        conn_close(&c);
        free(view);
    }
    unlink(live);
}

/* End-to-end: stage a file update into one socket, read and apply it from
 * the other. Exercises fs_stage -> conn_write -> conn_read -> conn_frame. */
static void test_pipeline(const char *master_dir, const char *slave_dir)
{
    g_fs.stop = 0; /* test_thread left the loop flag set */
    char src[HADC_PATH_MAX], target[HADC_PATH_MAX];
    snprintf(src, sizeof(src), "%s/target.conf", master_dir);
    snprintf(target, sizeof(target), "%s/target.conf", slave_dir);
    FILE *f = fopen(src, "w");
    CHECK(f != NULL);
    if (f) { fputs("pipeline data", f); fclose(f); }
    struct timespec want[2] = { { .tv_sec = 1500000000, .tv_nsec = 123456789 },
                                { .tv_sec = 1600000000, .tv_nsec = 987654321 } };
    CHECK(utimensat(AT_FDCWD, src, want, 0) == 0);

    hfs_meta_t m;
    CHECK(stat_meta(src, &m, NULL, 0));
    strcpy(m.path, target); /* the path is interpreted on the slave */

    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);

    hadc_ctx_t master, slave;
    memset(&master, 0, sizeof(master));
    memset(&slave, 0, sizeof(slave));
    master.role = HADC_ROLE_MASTER;
    snprintf(master.conf.filesync.paths[0], HADC_PATH_MAX, "%s", master_dir);
    master.conf.filesync.n_paths = 1;

    fs_conn_t mc, sc;
    memset(&mc, 0, sizeof(mc));
    memset(&sc, 0, sizeof(sc));
    mc.fd = sv[0];
    sc.fd = sv[1];

    g_fs.ctx = &master;
    uint8_t data[64];
    size_t len = strlen("pipeline data");
    memcpy(data, "pipeline data", len);
    CHECK(conn_enqueue(&mc, HFS_UP_FILE, &m, data, len));
    conn_write(&mc);
    CHECK(mc.pending_items == 0 && mc.cur == NULL);

    snprintf(slave.conf.filesync.paths[0], HADC_PATH_MAX, "%s", slave_dir);
    slave.conf.filesync.n_paths = 1;
    g_fs.ctx = &slave;
    conn_read(&sc);

    struct stat st;
    CHECK(stat(target, &st) == 0);
    if (stat(target, &st) == 0) {
        CHECK(st.st_size == (off_t)len);
        char got[64] = {0};
        FILE *rf = fopen(target, "rb");
        if (rf) {
            size_t n = fread(got, 1, sizeof(got) - 1, rf);
            got[n] = 0;
            fclose(rf);
        }
        CHECK(!strcmp(got, "pipeline data"));
        CHECK((int64_t)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec ==
              1600000000987654321LL);
        CHECK((int64_t)st.st_atim.tv_sec * 1000000000LL + st.st_atim.tv_nsec ==
              1500000000123456789LL);
    }
    conn_close(&mc);
    conn_close(&sc);
    unlink(src);
    unlink(target);
}

/* A mode/time-only change must produce a META frame (no file bytes), and
 * applying it must update the file's attributes on the other end. */
static void test_meta_only(const char *dir)
{
    g_fs.stop = 0;
    char target[HADC_PATH_MAX];
    snprintf(target, sizeof(target), "%s/meta.conf", dir);
    FILE *f = fopen(target, "w");
    CHECK(f != NULL);
    if (f) { fputs("unchanged content", f); fclose(f); }

    hadc_ctx_t master, slave;
    memset(&master, 0, sizeof(master));
    memset(&slave, 0, sizeof(slave));
    master.role = HADC_ROLE_MASTER;
    snprintf(master.conf.filesync.paths[0], HADC_PATH_MAX, "%s", dir);
    master.conf.filesync.n_paths = 1;
    snprintf(slave.conf.filesync.paths[0], HADC_PATH_MAX, "%s", dir);
    slave.conf.filesync.n_paths = 1;

    hfs_meta_t before, after;
    CHECK(stat_meta(target, &before, NULL, 0));
    after = before;
    after.mode = 0600;
    after.mtime_ns = 1700000000000000000LL;
    chmod(target, after.mode);
    struct timespec newts[2] = {
        { .tv_sec = (time_t)(after.atime_ns / 1000000000LL),
          .tv_nsec = (long)(after.atime_ns % 1000000000LL) },
        { .tv_sec = (time_t)(after.mtime_ns / 1000000000LL),
          .tv_nsec = (long)(after.mtime_ns % 1000000000LL) }
    };
    CHECK(utimensat(AT_FDCWD, target, newts, 0) == 0);

    int sv[2];
    CHECK(socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sv) == 0);
    fs_conn_t mc, sc;
    memset(&mc, 0, sizeof(mc));
    memset(&sc, 0, sizeof(sc));
    mc.fd = sv[0];
    sc.fd = sv[1];
    mc.view = calloc(HFS_MAX_FILES, sizeof(*mc.view));
    CHECK(mc.view != NULL);
    mc.view[0] = before;
    mc.n_view = 1;

    g_fs.ctx = &master;
    fs_diff_into_conn(&mc);
    CHECK(mc.pending_items == 1);
    CHECK(mc.pending && mc.pending->kind == HFS_UP_META && mc.pending->len == 0);
    conn_write(&mc);

    g_fs.ctx = &slave;
    conn_read(&sc);

    struct stat st;
    CHECK(stat(target, &st) == 0);
    if (stat(target, &st) == 0) {
        CHECK((st.st_mode & 07777) == 0600);
        CHECK((int64_t)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec ==
              after.mtime_ns);
        char body[64] = {0};
        FILE *rf = fopen(target, "rb");
        if (rf) {
            size_t n = fread(body, 1, sizeof(body) - 1, rf);
            body[n] = 0;
            fclose(rf);
        }
        CHECK(!strcmp(body, "unchanged content"));
    }
    conn_close(&mc);
    conn_close(&sc);
    unlink(target);
}

/* A change in a subdirectory must be seen: watches are installed recursively
 * for configured directories, and a periodic tick reconciles even when an
 * inotify event was missed. */
static void test_recursive_watch(const char *dir)
{
    g_fs.stop = 0;
    char sub[HADC_PATH_MAX];
    snprintf(sub, sizeof(sub), "%s/sub", dir);
    CHECK(mkdir(sub, 0755) == 0);

    hadc_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.role = HADC_ROLE_MASTER;
    snprintf(ctx.conf.filesync.paths[0], HADC_PATH_MAX, "%s/", dir);
    ctx.conf.filesync.n_paths = 1;
    ctx.conf.filesync.interval_s = 30;
    g_fs.ctx = &ctx;

    g_fs.inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    CHECK(g_fs.inotify_fd >= 0);
    fs_add_watches();
    g_fs.n_local = collect_files(g_fs.local, HFS_MAX_FILES);

    /* Inotify path: a write below the subdirectory is noticed. */
    char f1[HADC_PATH_MAX];
    snprintf(f1, sizeof(f1), "%s/lease.csv", sub);
    FILE *f = fopen(f1, "w");
    CHECK(f != NULL);
    if (f) { fputs("one", f); fclose(f); }
    read_inotify(g_fs.inotify_fd);
    CHECK(meta_index(g_fs.local, g_fs.n_local, f1) < g_fs.n_local);

    /* Periodic path: a change that produced no processed event is still
     * reconciled once the interval elapses (not before). */
    char f2[HADC_PATH_MAX];
    snprintf(f2, sizeof(f2), "%s/other.csv", sub);
    f = fopen(f2, "w");
    CHECK(f != NULL);
    if (f) { fputs("two", f); fclose(f); }
    g_last_scan_ms = 0;
    fs_reconcile_tick(29999);
    CHECK(meta_index(g_fs.local, g_fs.n_local, f2) == g_fs.n_local);
    fs_reconcile_tick(30000);
    CHECK(meta_index(g_fs.local, g_fs.n_local, f2) < g_fs.n_local);

    close(g_fs.inotify_fd);
    g_fs.inotify_fd = -1;
    unlink(f1);
    unlink(f2);
    rmdir(sub);
}

/* Pool is 2 slots per cluster member and carries live slots across resizes. */
static void test_pool_resize(void)
{
    hadc_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    g_fs.ctx = &ctx;
    ctx.conf.n_members = 2;
    CHECK(fs_resize_conns() == 0 && g_fs.n_conns == 4);
    g_fs.conns[0].fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(g_fs.conns[0].fd >= 0);
    ctx.conf.n_members = 5;
    CHECK(fs_resize_conns() == 0 && g_fs.n_conns == 10);
    CHECK(g_fs.conns[0].fd >= 0); /* live connection carried over */
    ctx.conf.n_members = 1;
    CHECK(fs_resize_conns() == 0 && g_fs.n_conns == 2);
    CHECK(g_fs.conns[0].fd >= 0);
    close(g_fs.conns[0].fd);
    g_fs.conns[0].fd = -1;
}

/* A sync root that does not exist on the receiver yet is created while opening
 * it, but a symlinked component is still refused. */
static void test_missing_sync_root(const char *dir)
{
    hadc_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    char root[HADC_PATH_MAX], target[HADC_PATH_MAX], name[HADC_PATH_MAX];
    snprintf(root, sizeof(root), "%s/new/scripts", dir);
    snprintf(ctx.conf.filesync.paths[0], HADC_PATH_MAX, "%s/", root);
    ctx.conf.filesync.n_paths = 1;
    g_fs.ctx = &ctx;

    snprintf(target, sizeof(target), "%s/notify.sh", root);
    int fd = open_target_dir(&ctx, target, name, sizeof(name));
    CHECK(fd >= 0);
    if (fd >= 0)
        close(fd);
    CHECK(strcmp(name, "notify.sh") == 0);
    struct stat st;
    CHECK(stat(root, &st) == 0 && S_ISDIR(st.st_mode));

    char link[HADC_PATH_MAX], real[HADC_PATH_MAX];
    snprintf(real, sizeof(real), "%s/real", dir);
    snprintf(link, sizeof(link), "%s/link", dir);
    CHECK(mkdir(real, 0755) == 0);
    CHECK(symlink(real, link) == 0);
    snprintf(ctx.conf.filesync.paths[0], HADC_PATH_MAX, "%s/scripts", link);
    snprintf(target, sizeof(target), "%s/scripts/x.conf", link);
    fd = open_target_dir(&ctx, target, name, sizeof(name));
    CHECK(fd < 0);
    if (fd >= 0)
        close(fd);

    char p[HADC_PATH_MAX];
    snprintf(p, sizeof(p), "%s/scripts", root);
    rmdir(p);
    snprintf(p, sizeof(p), "%s/new", dir);
    rmdir(p);
    rmdir(real);
    unlink(link);
}

int main(void)
{
    g_fs.local = calloc(HFS_MAX_FILES, sizeof(*g_fs.local));
    g_fs.scratch = calloc(HFS_MAX_FILES, sizeof(*g_fs.scratch));
    CHECK(g_fs.local != NULL && g_fs.scratch != NULL);

    char dir[] = "/tmp/hadc-filesync-XXXXXX";
    char mdir[] = "/tmp/hadc-fsync-master-XXXXXX";
    char sdir[] = "/tmp/hadc-fsync-slave-XXXXXX";
    CHECK(mkdtemp(dir) != NULL);
    CHECK(mkdtemp(mdir) != NULL);
    CHECK(mkdtemp(sdir) != NULL);

    test_pool_resize();
    test_thread();
    test_dedupe();
    test_overflow();
    test_delete_and_meta(dir);
    test_view_diff(dir);
    test_pipeline(mdir, sdir);
    test_meta_only(dir);
    test_recursive_watch(dir);
    test_missing_sync_root(dir);

    rmdir(dir);
    rmdir(mdir);
    rmdir(sdir);
    if (failures == 0)
        printf("filesync_test: OK\n");
    return failures != 0;
}
