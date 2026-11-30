/* Dedicated filesync thread test: the thread owns its listen socket and
 * inotify fd, starts/stops cleanly, and survives a nonblocking accept loop. */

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
int hadc_config_sha256_bytes(const void *d, size_t n, char out[HADC_CONF_SHA_HEX])
{ (void)d; (void)n; memset(out, '0', 64); out[64] = 0; return 0; }
void hadc_notify_sync(hadc_ctx_t *ctx, const char *path) { (void)ctx; (void)path; }

#include "../src/filesync.c"

int main(void)
{
    hadc_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    g_fs.ctx = &ctx; /* filesync disabled: no peer pushes */

    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) {
        perror("socket");
        return 1;
    }
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = 0, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) < 0 || listen(lfd, 4) < 0) {
        perror("bind/listen");
        return 1;
    }
    /* accept_peers() drains until accept4() returns EAGAIN; the listening
     * socket must be nonblocking or the worker thread blocks in accept4(). */
    int fl = fcntl(lfd, F_GETFL, 0);
    if (fl >= 0)
        fcntl(lfd, F_SETFL, fl | O_NONBLOCK);
    g_fs.listen_fd = lfd;
    for (size_t i = 0; i < HFS_MAX_CONN; i++)
        g_fs.conns[i].fd = -1;
    g_fs.inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    g_fs.stop = 0;

    if (pthread_create(&g_fs.thread, NULL, fs_thread, NULL) != 0) {
        printf("filesync_test: FAIL (thread create)\n");
        return 1;
    }
    /* Drive a connection through the thread's nonblocking accept path. */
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
    printf("filesync_test: OK\n");
    return 0;
}
