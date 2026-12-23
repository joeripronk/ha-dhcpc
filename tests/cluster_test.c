/* Cluster self-monitor (P0-3): the heartbeat send cadence runs on its own thread
 * so a stall it detects is a real process-wide stop, not main-loop contention.
 * The thread never mutates shared state; on a genuine stall it wakes the main
 * loop via the self-pipe, and the main loop performs the demote. This test drives
 * that seam directly (simulating the thread's stall signal) and checks the
 * main-loop guard: demote only for a master in a real cluster, not for a slave
 * and not during a graceful restart. */

#include <arpa/inet.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "ha-dhcpc/cluster.h"
#include "ha-dhcpc/config.h"
#include "ha-dhcpc/types.h"
#include "internal.h"

extern uint32_t stub_ospf_flush_last_rid;
extern int stub_ospf_flush_count;
extern int stub_ospf_flush_peer_count;

static int hook_count;
static hadc_role_t hook_old, hook_new;

static void role_hook(void *arg, hadc_role_t old_role, hadc_role_t new_role)
{
    (void)arg;
    hook_count++;
    hook_old = old_role;
    hook_new = new_role;
}

static int fail(const char *what)
{
    printf("cluster_test: FAIL (%s)\n", what);
    return 1;
}

static uint64_t now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts); /* peer last_seen_ms is monotonic (hadc_now_ms) */
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static uint64_t realtime_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts); /* graceful_restart_until_ms is realtime */
    return (uint64_t)ts.tv_sec * 1000 + (uint64_t)ts.tv_nsec / 1000000;
}

static void setup(hadc_ctx_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    snprintf(ctx->conf.self, sizeof(ctx->conf.self), "A");
    ctx->conf.priority = 10;
    ctx->conf.default_role_master = true;
    ctx->conf.cluster.heartbeat_ms = 10;
    ctx->conf.cluster.election_deadline_ms = 60;
    ctx->conf.cluster.self_demote_gap_ms = 100;
    ctx->conf.n_members = 2;
    snprintf(ctx->conf.members[0].id, HADC_NODE_ID_MAX, "A");
    ctx->conf.members[0].priority = 10;
    snprintf(ctx->conf.members[1].id, HADC_NODE_ID_MAX, "B");
    ctx->conf.members[1].priority = 5;
    snprintf(ctx->conf.designated_master, sizeof(ctx->conf.designated_master), "A");
    ctx->n_peers = 2;
    snprintf(ctx->peers[0].id, HADC_NODE_ID_MAX, "A");
    snprintf(ctx->peers[1].id, HADC_NODE_ID_MAX, "B");
    ctx->udp_fd = -1; /* transport closed: sends are guarded no-ops */
    if (pthread_mutex_init(&ctx->hb_lock, NULL) != 0)
        return;
    {
        pthread_condattr_t ca;
        pthread_condattr_init(&ca);
        pthread_condattr_setclock(&ca, CLOCK_MONOTONIC);
        pthread_cond_init(&ctx->hb_cond, &ca);
        pthread_condattr_destroy(&ca);
    }
    if (pipe2(ctx->hb_selfpipe, O_NONBLOCK | O_CLOEXEC) != 0)
        return;
    hadc_cluster_set_role_hook(role_hook, ctx);
}

static void signal_stall(hadc_ctx_t *ctx)
{
    char b = 1;
    (void)!write(ctx->hb_selfpipe[1], &b, 1);
}

int main(void)
{
    hadc_ctx_t ctx;

    /* A master in a real cluster, with a live peer, must demote when the heartbeat
     * thread reports a stall. Mark B seen so it is the handoff target. Demotion
     * enters a forwarding hold (DEMOTING) until the new master is ready. */
    setup(&ctx);
    ctx.role = HADC_ROLE_MASTER;
    ctx.peers[1].last_seen_ms = now_ms(); /* B live: the handoff target */
    signal_stall(&ctx);
    hadc_cluster_selfpipe_ready(&ctx);
    if (hook_count != 1)
        return fail("stalled master did not demote on the main loop");
    if (hook_old != HADC_ROLE_MASTER || hook_new != HADC_ROLE_DEMOTING)
        return fail("self-demotion role transition wrong");
    if (ctx.role != HADC_ROLE_DEMOTING)
        return fail("role not settled to demoting");
    if (strcmp(ctx.conf.designated_master, "B") != 0)
        return fail("did not hand the role to the live peer");

    /* A slave has nothing to demote: the main-loop guard must not fire. */
    hook_count = 0;
    setup(&ctx);
    ctx.role = HADC_ROLE_SLAVE;
    signal_stall(&ctx);
    hadc_cluster_selfpipe_ready(&ctx);
    if (hook_count != 0)
        return fail("slave demoted on the main loop");
    if (ctx.role != HADC_ROLE_SLAVE)
        return fail("slave role changed");

    /* During a graceful restart no role switch is allowed. */
    hook_count = 0;
    setup(&ctx);
    ctx.role = HADC_ROLE_MASTER;
    ctx.peers[1].alive = true;
    ctx.graceful_restart_until_ms = realtime_ms() + 100000;
    signal_stall(&ctx);
    hadc_cluster_selfpipe_ready(&ctx);
    if (hook_count != 0)
        return fail("demoted during a graceful restart");
    if (ctx.role != HADC_ROLE_MASTER)
        return fail("master role changed during graceful restart");

    /* Fast OSPF convergence: a peer that transitions alive->dead has its LSAs
     * flushed with MaxAge (router-id == member sync_address) on the heartbeat
     * cadence instead of waiting for the OSPF dead timer. */
    hook_count = 0;
    stub_ospf_flush_count = 0;
    stub_ospf_flush_peer_count = 0;
    setup(&ctx);
    ctx.role = HADC_ROLE_MASTER;
    inet_pton(AF_INET, "10.10.0.2", &ctx.conf.members[1].sync_address);
    ctx.peers[1].alive = true;
    ctx.peers[1].last_seen_ms = now_ms() - 5000; /* past the 60ms deadline */
    hadc_cluster_heartbeat(&ctx);
    if (stub_ospf_flush_count != 1)
        return fail("dead peer did not flush its LSAs");
    if (stub_ospf_flush_last_rid != 0x0a0a0002u)
        return fail("flush used the wrong router-id");
    if (stub_ospf_flush_peer_count != 1)
        return fail("dead peer did not flush by neighbor router-id");
    hadc_cluster_heartbeat(&ctx);
    if (stub_ospf_flush_count != 1 || stub_ospf_flush_peer_count != 1)
        return fail("flush repeated for an already-dead peer");

    /* During a graceful restart the LSDB must not move: no flush. */
    stub_ospf_flush_count = 0;
    stub_ospf_flush_peer_count = 0;
    setup(&ctx);
    ctx.role = HADC_ROLE_MASTER;
    inet_pton(AF_INET, "10.10.0.2", &ctx.conf.members[1].sync_address);
    ctx.peers[1].alive = true;
    ctx.peers[1].last_seen_ms = now_ms() - 5000;
    ctx.graceful_restart_until_ms = realtime_ms() + 100000;
    hadc_cluster_heartbeat(&ctx);
    if (stub_ospf_flush_count != 0 || stub_ospf_flush_peer_count != 0)
        return fail("flush fired during graceful restart");

    /* Normal startup decision: with no live master claim in the window, the
     * helper only requests promotion for a node that should be master; it never
     * changes the role itself (the caller does that after the dataplane is up). */
    setup(&ctx);
    ctx.role = HADC_ROLE_SLAVE;
    if (hadc_cluster_startup_decide(&ctx, false) != 0)
        return fail("startup slave requested promotion");
    if (hadc_cluster_startup_decide(&ctx, true) != 1)
        return fail("startup master did not request promotion");
    if (ctx.role != HADC_ROLE_SLAVE)
        return fail("startup decide changed the role itself");

    /* A peer's master claim must not move the role during a graceful window,
     * even when it outranks us; outside the window priority decides. */
    setup(&ctx);
    ctx.conf.members[1].priority = 20; /* B outranks A (10) */
    if (!hadc_cluster_should_yield(&ctx, &ctx.conf.members[1]))
        return fail("higher-priority claimant did not win outside graceful");
    ctx.graceful_restart_until_ms = realtime_ms() + 100000;
    if (hadc_cluster_should_yield(&ctx, &ctx.conf.members[1]))
        return fail("yielded to a claimant during graceful restart");
    if (hadc_cluster_should_yield(&ctx, NULL))
        return fail("yielded to an unknown claimant");

    /* A node that adopts a graceful window while listening must not promote. */
    setup(&ctx);
    ctx.role = HADC_ROLE_SLAVE;
    ctx.graceful_restart_until_ms = realtime_ms() + 100000;
    if (hadc_cluster_startup_decide(&ctx, true) != 0)
        return fail("startup promoted during graceful restart");

    /* A slave whose stale designated_master is itself is not a live master: it
     * must still fail over instead of pinning itself as a zombie slave forever. */
    hook_count = 0;
    setup(&ctx);
    ctx.role = HADC_ROLE_SLAVE;
    ctx.peers[0].last_seen_ms = now_ms() - 5000; /* self-designated master is not live */
    ctx.peers[1].alive = true;
    ctx.peers[1].last_seen_ms = now_ms();
    snprintf(ctx.peers[1].role_view, sizeof(ctx.peers[1].role_view), "slave");
    snprintf(ctx.peers[1].master_view, sizeof(ctx.peers[1].master_view), "A");
    ctx.peers[1].seen_known = true;
    ctx.peers[1].seen_bits = 0x3;
    hadc_cluster_heartbeat(&ctx);
    if (hook_count != 1 || hook_new != HADC_ROLE_MASTER)
        return fail("slave with designated_master=self did not fail over");

    /* Preemption: a higher-priority slave must ask the live master to hand
     * over rather than promote itself (hadc_cluster_promote refuses while a
     * live peer still reports role=master); once the incumbent reports slave,
     * the preemption completes locally. */
    hook_count = 0;
    setup(&ctx);
    ctx.role = HADC_ROLE_SLAVE;
    ctx.conf.cluster.preempt = true;
    snprintf(ctx.conf.designated_master, sizeof(ctx.conf.designated_master), "B");
    ctx.peers[1].alive = true;
    ctx.peers[1].last_seen_ms = now_ms();
    snprintf(ctx.peers[1].master_view, sizeof(ctx.peers[1].master_view), "B");
    snprintf(ctx.peers[1].role_view, sizeof(ctx.peers[1].role_view), "master");
    int prx = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in paddr = { .sin_family = AF_INET,
                                 .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (prx < 0 || bind(prx, (struct sockaddr *)&paddr, sizeof(paddr)) != 0)
        return fail("preempt test: cannot bind loopback socket");
    socklen_t plen = sizeof(paddr);
    (void)getsockname(prx, (struct sockaddr *)&paddr, &plen);
    ctx.conf.cluster.port = ntohs(paddr.sin_port);
    inet_pton(AF_INET, "127.0.0.1", &ctx.conf.members[1].sync_address);
    ctx.udp_fd = prx;
    hadc_cluster_heartbeat(&ctx);
    if (hook_count != 0)
        return fail("preempt promoted itself over a live master");
    {
        char rbuf[512];
        struct timeval tv = { .tv_sec = 0, .tv_usec = 100000 };
        setsockopt(prx, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        ssize_t rn = recv(prx, rbuf, sizeof(rbuf) - 1, 0);
        if (rn <= 0)
            return fail("preempt did not send a handover request");
        rbuf[rn] = '\0';
        if (!strstr(rbuf, "\"type\":\"ctl_promote\"") ||
            !strstr(rbuf, "\"new_master\":\"A\""))
            return fail("preempt handover request malformed");
    }
    snprintf(ctx.peers[1].role_view, sizeof(ctx.peers[1].role_view), "slave");
    hadc_cluster_heartbeat(&ctx);
    if (hook_count != 1 || hook_new != HADC_ROLE_MASTER)
        return fail("preempt did not complete after the incumbent demoted");
    close(ctx.udp_fd);
    ctx.udp_fd = -1;

    /* Heartbeat thread lifecycle: started lazily (reload), idempotent, and
     * joined on stop so it cannot outlive the context. */
    setup(&ctx);
    inet_pton(AF_INET, "127.0.0.1", &ctx.conf.members[1].sync_address);
    ctx.conf.cluster.port = 9;
    ctx.udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ctx.udp_fd < 0)
        return fail("hb test: cannot create socket");
    if (hadc_cluster_hb_start(&ctx) != 0 || !ctx.hb_thread_started)
        return fail("heartbeat thread did not start");
    if (hadc_cluster_hb_start(&ctx) != 0 || !ctx.hb_thread_started)
        return fail("heartbeat start is not idempotent");
    hadc_cluster_hb_notify(&ctx);
    usleep(30000);
    hadc_cluster_hb_stop(&ctx);
    if (ctx.hb_thread_started)
        return fail("heartbeat thread not stopped");
    close(ctx.udp_fd);
    ctx.udp_fd = -1;

    /* Startup gate during a graceful restart: the persisted master role must not
     * resume a second master when a live peer that outranks us asserted itself
     * during the window. Startup runs before the dataplane exists, so the gate
     * applies the role directly instead of through the role hook. */
    hook_count = 0;
    setup(&ctx);
    ctx.conf.members[1].priority = 50; /* B outranks A (10) */
    inet_pton(AF_INET, "127.0.0.2", &ctx.conf.members[1].sync_address);
    ctx.conf.cluster.startup_wait_ms = 100;
    ctx.role = HADC_ROLE_MASTER;
    ctx.graceful_restart_until_ms = realtime_ms() + 100000;
    int rx = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in bind_addr = { .sin_family = AF_INET,
                                     .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (rx < 0 || bind(rx, (struct sockaddr *)&bind_addr, sizeof(bind_addr)) != 0)
        return fail("gate test: cannot bind loopback socket");
    socklen_t alen = sizeof(bind_addr);
    (void)getsockname(rx, (struct sockaddr *)&bind_addr, &alen);
    ctx.conf.cluster.port = ntohs(bind_addr.sin_port);
    ctx.udp_fd = rx;
    {
        int tx = socket(AF_INET, SOCK_DGRAM, 0);
        struct sockaddr_in src = { .sin_family = AF_INET,
                                   .sin_addr.s_addr = htonl(0x7f000002) }; /* 127.0.0.2: B's sync addr */
        if (tx < 0 || bind(tx, (struct sockaddr *)&src, sizeof(src)) != 0)
            return fail("gate test: cannot bind source socket");
        uint8_t hb[17] = {0};
        uint64_t ts = realtime_ms() & 0xffffffffu;
        hb[0] = 0; /* binary heartbeat */
        hb[1] = 1; /* origin: B */
        hb[2] = 1; /* asserted master: B */
        hb[3] = HADC_WIRE_ROLE_MASTER;
        hb[12] = (uint8_t)(ts >> 24);
        hb[13] = (uint8_t)(ts >> 16);
        hb[14] = (uint8_t)(ts >> 8);
        hb[15] = (uint8_t)ts;
        hb[16] = 0x02; /* B heard itself */
        struct sockaddr_in dst = { .sin_family = AF_INET,
                                   .sin_port = htons(ctx.conf.cluster.port),
                                   .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        if (tx < 0 || sendto(tx, hb, sizeof(hb), 0, (struct sockaddr *)&dst, sizeof(dst)) < 0)
            return fail("gate test: cannot inject heartbeat");
        close(tx);
    }
    hadc_cluster_startup_wait(&ctx);
    if (hadc_cluster_startup_gate(&ctx) != 1)
        return fail("gate did not follow an outranking master during graceful start");
    if (ctx.role != HADC_ROLE_SLAVE)
        return fail("gate left the role as master during graceful start");
    if (strcmp(ctx.conf.designated_master, "B") != 0)
        return fail("gate did not adopt the outranking master");
    if (hook_count != 0)
        return fail("gate ran the role hook before the dataplane was initialized");
    close(ctx.udp_fd);
    ctx.udp_fd = -1;

    /* has_peers: only true when a member other than self is configured, so a
     * standalone node does not wait for heartbeats that can never arrive. */
    {
        hadc_ctx_t c;
        memset(&c, 0, sizeof(c));
        snprintf(c.conf.self, sizeof(c.conf.self), "A");
        c.conf.n_members = 1;
        snprintf(c.conf.members[0].id, HADC_NODE_ID_MAX, "A");
        if (hadc_cluster_has_peers(&c))
            return fail("has_peers true with only self");
        c.conf.n_members = 2;
        snprintf(c.conf.members[1].id, HADC_NODE_ID_MAX, "B");
        if (!hadc_cluster_has_peers(&c))
            return fail("has_peers false with a peer");
        c.conf.n_members = 0;
        if (hadc_cluster_has_peers(&c))
            return fail("has_peers true with no members");
    }

    printf("cluster_test: OK\n");
    return 0;
}
