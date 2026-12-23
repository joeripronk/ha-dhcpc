/* Internal shared context + helpers (not a public interface). */
#ifndef HA_DHCPC_INTERNAL_H
#define HA_DHCPC_INTERNAL_H

#include "ha-dhcpc/cluster.h"
#include "ha-dhcpc/config.h"
#include "ha-dhcpc/executor.h"
#include "ha-dhcpc/lease.h"
#include "ha-dhcpc/persist.h"
#include "ha-dhcpc/types.h"

#include <pthread.h>

struct hadc_conntrack;

struct hadc_ctx {
    hadc_conf_t conf; /* effective merged config: shared doc + local overlay */

    /* runtime state (frozen semantics: role is runtime state, not config) */
    hadc_role_t role;
    hadc_lease_t lease; /* current lease state; slaves mirror the master's */
    uint64_t acked_version; /* last version this node confirmed applied */
    uint64_t applied_hash_src; /* informational; config_hash holds the digest */
    hadc_peer_t peers[HADC_MEMBERS_MAX];
    size_t n_peers;

    char persist_path[HADC_PATH_MAX];
    char pidfile_path[HADC_PATH_MAX];

    int epfd;
    int maintfd;    /* cluster maintenance (peer aging/failover/election), decoupled from heartbeat send */
    int periodicfd; /* 1 s maintenance ticks (audit/gwping/routing/gw-mac/graceful) */
    int core_timerfd; /* DHCP core timers (dhcpcore adapter) */
    int ctl_fd;    /* unix control socket */
    int udp_fd;    /* cluster transport, bound to local sync_address */
    bool running;
    bool shutting_down;

    /* graceful cluster restart: wall-clock ms deadline (0 = inactive). */
    uint64_t graceful_restart_until_ms;
    /* Window discarded at the startup gate when following a live master: a
     * re-announcement of exactly this deadline is ignored so it cannot restore
     * the window and suppress our failover again. A new window is adopted. */
    uint64_t graceful_ignored_until_ms;

    /* Startup restore of self-originated OSPF LSAs (persist load -> OSPF init).
     * persist_ospf_lsas is a json array [{type,id,seq,age,body_hex}]; NULL if
     * none. persist_ospf_seq is the next self-LSA sequence (0 = fresh). */
    void *persist_ospf_lsas;
    uint64_t persist_ospf_seq;

    /* ctl newip: force a fresh DISCOVER and, on success, optionally abort TCP
     * connections that were using the previous lease address. */
    bool newip_pending;
    struct in_addr newip_old_addr;

    /* Controlled handoff: old master keeps forwarding (VIPs removed, public
     * IP/route kept, nft egress off) until the new master is ready or timeout. */
    bool handoff_forward_hold;
    uint64_t handoff_hold_until_ms;
    /* Post-handoff grace: a demoted node still receives traffic to the old VIP
     * until clients re-ARP, so routing must keep forwarding (and keep the primary
     * default route) for this long after the hold completes. */
    uint64_t handoff_route_grace_until_ms;
    char handoff_target[HADC_NODE_ID_MAX];

    /* Demote return-traffic steering over fabric to the new master (opt-in).
     * Requires OSPF on a non-VIP interface; invalid configs disable the
     * behavior and are reported with an error. */
    bool demote_route_via_new_master_active;
    bool demote_route_via_new_master_invalid;
    char demote_route_via_new_master_reason[128];
    /* Promotion completion deferred: do not advertise role=master/gwping until
     * dataplane+VIP announce is done (and optionally after start delay). */
    bool promotion_pending;
    uint64_t gwping_start_after_ms;
    /* Worker -> main handoff for DHCP core actions: the maintenance worker's
     * gateway probe decides what to do, but the single-threaded DHCP core may
     * only be driven from the main loop (hadc_dhcpcore_step). Written by the
     * worker, consumed by the main loop with __atomic builtins. */
    int core_action; /* HADC_CORE_ACTION_* */

    /* Seamless takeover handshake (SEAMLESS_TAKEOVER.md, new-master side): the
     * live peer that handed master over to us (set on an accepted role_change
     * promotion from a node asserting master). When set, promotion prepares
     * locally (public IP/routing verified, VIPs assigned without GARP), sends
     * takeover_prep, and defers GARP + ready until that node acks the installed
     * /+1 steering routes or promotion_finalize_at_ms expires (then GARP
     * anyway). steering_routes_ready is the demoting-side ack basis. */
    char takeover_from[HADC_NODE_ID_MAX];
    uint64_t promotion_finalize_at_ms;
    /* True when promotion_finalize_at_ms is the takeover ack budget (a prep was
     * actually sent to takeover_from); false when it only retries the WAN-path
     * verification. Distinguishes the finalize reason for the log. */
    bool promotion_ack_pending;
    /* First time a promotion announce was deferred because the public IP/default
     * route was not verified yet (0 = not waiting). Bounds the retry so a broken
     * WAN path cannot defer the announce forever. */
    uint64_t promotion_route_wait_since_ms;
    bool steering_routes_ready;

    /* Heartbeat thread: the send cadence runs here so it is never blocked by
     * main-loop work (executor/OSPF/persist); the self-monitor watchdog measures
     * a real process stall, not loop contention. Guards the fields the thread
     * reads (role, lease.version, graceful_restart_until_ms). */
    /* VIP/cluster-interface neighbor sync (master-collected, synced to slaves).
     * vip_neigh holds the effective set: master's last snapshot or slaves' last
     * received set. Applied to VIP interfaces on promotion only. */
    hadc_vip_neigh_t *vip_neighs;
    size_t n_vip_neighs;
    size_t vip_neighs_cap;
    uint64_t vip_neigh_last_resync_ms;
    pthread_mutex_t hb_lock;
    pthread_cond_t hb_cond;   /* wakes the hb thread on a cadence change or stop */
    pthread_t hb_thread;
    bool hb_thread_started;
    bool hb_thread_stop;
    int hb_selfpipe[2]; /* [0] read by main loop, [1] written by thread */

    struct hadc_conntrack *conntrack;
};

/* sha256 (frozen: config_hash = sha256 of canonical desired state) */
void hadc_sha256(const void *data, size_t len, uint8_t out[32]);

/* Complete a deferred promotion (main.c): GARP burst, DHCP core start, ready
 * announce (role flip), gateway probe, conntrack ownership + persist. Called
 * from the takeover_ack handler and the finalize deadline. */
void hadc_promotion_finalize_complete(hadc_ctx_t *ctx, const char *reason);

/* gateway-reachability probe (ping.c): master pings the lease gateway after a
 * promote and fails over after gateway_probe_fail_threshold consecutive
 * misses; start sends the first probe at once, tick drives the cadence and
 * reply timeout, results are logged and feed the executor's master
 * default-route failover (apply.master_backup_gateway). Once the gateway is
 * pronounced dead the probe backs off and a fresh DHCP DISCOVER is requested
 * through the main loop. */
void hadc_gwping_start(hadc_ctx_t *ctx);
void hadc_gwping_stop(hadc_ctx_t *ctx);
bool hadc_gwping_tick(hadc_ctx_t *ctx); /* true when the reachability verdict changed */
/* A lease (or its loss) was just applied on the main loop: probe the possibly
 * new gateway immediately. The dead verdict is kept until a reply proves the
 * path, so the backup default route is not restored unverified. */
void hadc_gwping_lease_applied(hadc_ctx_t *ctx);

/* DHCP core actions requested from the maintenance worker (ctx->core_action):
 * the worker never touches the single-threaded core itself. */
#define HADC_CORE_ACTION_NONE     0
#define HADC_CORE_ACTION_RENEW    1
#define HADC_CORE_ACTION_DISCOVER 2

/* Hand an action to the main loop (any thread) / take it on the main loop.
 * A later request replaces an unconsumed one: the actions are idempotent
 * "re-enter the core" requests, not a queue. */
static inline void hadc_core_action_request(hadc_ctx_t *ctx, int action)
{
    __atomic_store_n(&ctx->core_action, action, __ATOMIC_RELEASE);
}

static inline int hadc_core_action_take(hadc_ctx_t *ctx)
{
    return __atomic_exchange_n(&ctx->core_action, HADC_CORE_ACTION_NONE,
                               __ATOMIC_ACQ_REL);
}

/* True while this node must own the primary forwarding path (lease default
 * route): as master, during a handoff hold and its post-handoff grace, and as
 * a slave already designated as the next master (so the route exists before
 * the old node steers traffic here). */
bool hadc_route_forwarding(const hadc_ctx_t *ctx);
void hadc_cluster_announce_role(hadc_ctx_t *ctx);

/* Dual-master tie-break: yield to a higher-priority claimant, except during a
 * graceful-restart window (never move the master role there). Exposed for the
 * cluster unit test. */
bool hadc_cluster_should_yield(hadc_ctx_t *ctx, const hadc_member_t *claimant);

/* Serialized maintenance worker (step 3): heavy/IO maintenance (fsync-heavy
 * persist, netlink-heavy executor audit/routing reconcile) runs on a dedicated
 * thread, fed by main-loop dirty/event signals, so a slow netlink dump or disk
 * sync does not delay packet/ctl handling. hadc_maint_lock serializes the
 * executor/routing/ping/persist state between the worker and the main loop;
 * it is recursive so public entry points may nest.
 *
 * Lock order, outermost to innermost: hadc_maint_lock -> OSPF lock
 * (hadc_ospf_lock/hadc_ospf_unlock) -> hb_lock (HB_LOCK in cluster.c). Never
 * acquire an outer lock while holding an inner one: the OSPF thread and reload
 * take OSPF->HB, while executor/routing take MAINT->OSPF and MAINT->HB. Do not
 * hold HB across an OSPF call (age_peers releases it before flushing LSAs).
 * conntrack's ct->lock must stay independent: never hold it while acquiring
 * any lock above, and never hold those locks while calling conntrack. */
typedef void (*hadc_maint_fn_t)(void *arg);
int  hadc_maint_start(hadc_ctx_t *ctx);
void hadc_maint_stop(void);
int  hadc_maint_post_tick(hadc_ctx_t *ctx);
int  hadc_maint_post_fn(hadc_maint_fn_t fn, void *arg);
void hadc_maint_lock(void);
void hadc_maint_unlock(void);
bool hadc_maint_running(void);

void hadc_validate_demote_route_config(hadc_ctx_t *ctx, const char *why);

/* keepalived-style control scripts and master->slave file sync (src/notify.c,
 * src/filesync.c). Notifications are posted to the maintenance worker so a
 * slow script never blocks the main loop. */
void hadc_notify_role(hadc_ctx_t *ctx, hadc_role_t old_role, hadc_role_t new_role,
                      const char *reason);
void hadc_notify_sync(hadc_ctx_t *ctx, const char *path);
void hadc_notify_stop(hadc_ctx_t *ctx);
int  hadc_filesync_init(hadc_ctx_t *ctx);
void hadc_filesync_shutdown(void);
void hadc_filesync_on_role(hadc_ctx_t *ctx, hadc_role_t role);

/* OSPF self-LSA persistence hooks (implemented in ospf.c, called by persist.c;
 * arr is a jansson json_t* array, void* to keep this header dependency-free). */
void hadc_ospf_collect_self_lsas(void *arr);
uint64_t hadc_ospf_next_seq(void);
/* last reported verdict: failover threshold reached and not yet recovered */
bool hadc_gwping_unreachable(void);

/* event loop registration */
/* Owner cleanup cannot re-establish this fd, so drop its registration when the
 * fd reports EPOLLERR/EPOLLHUP instead of letting it spin the loop. */
#define HADC_FD_ERR_DROP 0x1
int hadc_loop_add(hadc_ctx_t *ctx, int fd, void (*cb)(hadc_ctx_t *, int), int events);
int hadc_loop_del(hadc_ctx_t *ctx, int fd);
typedef void (*hadc_fd_cb_t)(hadc_ctx_t *, int);

#endif /* HA_DHCPC_INTERNAL_H */
