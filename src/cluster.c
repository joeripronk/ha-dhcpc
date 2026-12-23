/* Cluster module: heartbeat + versioned sync + role handling (plan §4).
 * Heartbeats are sent cluster-wide, the master pushes lease state on change,
 * slaves pre-apply then ack, and role changes propagate. Failover is built in:
 * a dead master is replaced by the highest-priority live member once quorum is
 * satisfied, and every master owns the configured cluster addresses. */

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <jansson.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "ha-dhcpc/cluster.h"
#include "ha-dhcpc/conntrack.h"
#include "ha-dhcpc/dhcpcore.h"
#include "ha-dhcpc/executor.h"
#include "ha-dhcpc/ipv4.h"
#include "ha-dhcpc/lease.h"
#include "ha-dhcpc/log.h"
#include "ha-dhcpc/persist.h"
#include "ha-dhcpc/reload.h"
#include "ha-dhcpc/routing.h"
#include "internal.h"
#include "ospf.h"

/* Guards the fields the heartbeat thread reads (role, lease.version,
 * graceful_restart_until_ms, cadence/gap, the member table, conf.self/udp_fd,
 * conf.designated_master and the peer liveness it snapshots for the seen-nodes
 * bitmap). Keep critical sections tight: lock only the field write/read, never
 * across a call that itself locks. */
#define HB_LOCK(ctx)   pthread_mutex_lock(&(ctx)->hb_lock)
#define HB_UNLOCK(ctx) pthread_mutex_unlock(&(ctx)->hb_lock)

static hadc_ctx_t *g_ctx;

void hadc_cluster_lock(void)
{
    if (g_ctx)
        pthread_mutex_lock(&g_ctx->hb_lock);
}

void hadc_cluster_unlock(void)
{
    if (g_ctx)
        pthread_mutex_unlock(&g_ctx->hb_lock);
}

static void (*g_role_hook)(void *arg, hadc_role_t old_role, hadc_role_t new_role);
static void *g_role_hook_arg;
static uint64_t g_cluster_start_ms;
static uint64_t g_no_elect_until_ms; /* manual demote cooldown */
static uint64_t g_handoff_until_ms;  /* authoritative handoff: suppress preempt/election, not failover */
static struct sockaddr_in g_bound; /* what udp_fd is bound to (rebind check) */
/* Stable duplicate for the heartbeat thread: replaced only on rebind, so the
 * hot tick needs no fcntl/close pair. Guarded by hb_lock. */
static int g_hb_fd = -1;
static uint64_t g_fd_gen; /* incremented on every rebind */
/* Gateway-MAC observation dumps link+neighbor caches: run it on a slow cadence,
 * but immediately when the gateway, role or lease version changes. */
static uint64_t g_last_gw_mac_ms;
static uint32_t g_last_gw_mac_gw;
static uint64_t g_last_gw_mac_lease_ver;
static int g_last_gw_mac_role = -1;

static void propagate_role(hadc_ctx_t *ctx);
static bool beats(const hadc_member_t *a, const char *b_id, int b_prio);
static const hadc_member_t *best_alive(hadc_ctx_t *ctx, bool include_self);
int cluster_startup_claim(hadc_ctx_t *ctx, char *out, size_t outsz);
static bool master_is_alive(hadc_ctx_t *ctx, const char *id);
static void age_peers(hadc_ctx_t *ctx);
static int send_json(hadc_ctx_t *ctx, const struct sockaddr_in *to, json_t *msg);
static void send_json_all(hadc_ctx_t *ctx, json_t *msg, const char *what);
static void log_refusal_once(hadc_log_level_t level, const char *msg);
static bool quorum_closure_ok(const hadc_ctx_t *ctx);

static void udp_ready(hadc_ctx_t *ctx, int fd);

static uint8_t role_wire(hadc_role_t r)
{
    switch (r) {
    case HADC_ROLE_MASTER:    return HADC_WIRE_ROLE_MASTER;
    case HADC_ROLE_SLAVE:     return HADC_WIRE_ROLE_SLAVE;
    case HADC_ROLE_PROMOTING: return HADC_WIRE_ROLE_PROMOTING;
    case HADC_ROLE_DEMOTING:  return HADC_WIRE_ROLE_DEMOTING;
    default:                  return HADC_WIRE_ROLE_UNKNOWN;
    }
}

/* A dead-master promotion sets role=MASTER immediately but keeps
 * promotion_pending until the WAN path is verified and the VIP announce is
 * done. Do not let peers treat it as ready in that window. */
static uint8_t role_wire_for(const hadc_ctx_t *ctx)
{
    hadc_role_t r = ctx->role;
    if (ctx->promotion_pending && r == HADC_ROLE_MASTER)
        r = HADC_ROLE_PROMOTING;
    return role_wire(r);
}

static bool role_is_master_ready(hadc_role_t r) { return r == HADC_ROLE_MASTER; }
static bool role_claims_master(hadc_role_t r) { return hadc_role_claims_master(r); }

/* Compact binary heartbeat (minimum-frame sized): 16-byte base + seen-nodes
 * bitmap, 64-byte Ethernet frame (the full field set stays within the 32-byte
 * minimum-frame payload). Members are referenced by index into the shared
 * config, so index identity assumes the same shared document cluster-wide; a
 * sender whose index is unknown here is skipped by the assertion paths, which
 * are driven by role_change propagation and the conf-sync push instead.
 *
 *   0  type: 0 = heartbeat (JSON datagrams start with '{', so 0 is the
 *      discriminator for the whole wire)
 *   1  origin member index (255 = unknown)
 *   2  master member index (254 = no master, 255 = unknown)
 *   3  role wire code (HADC_WIRE_ROLE_*)
 *   4  lease_version, big-endian u64
 *   12 ts_ms, big-endian u32 low bits of CLOCK_REALTIME ms (decoded to the
 *      nearest full ms to our clock, so the ~49-day wrap is harmless)
 *   16 seen-nodes bitmap, ceil(n_members/8) bytes (1 byte covers members
 *      0..7, a second byte extends the view to members 8..15): bit i set = the
 *      sender heard member i (including itself) within its own deadline. This
 *      is what makes shared-witness partitions visible: a direct-view majority
 *      whose heard peers report seeing nodes outside the view cannot prove it
 *      is the only majority, so promotion must not fire there. Receivers accept
 *      bitmap-less 16-byte frames from mixed-version senders during an upgrade
 *      (bitmap unknown); senders always send the full field set, so upgrade
 *      deploys run inside the graceful-restart window.
 */
#define HADC_WIRE_HB_LEN       16
#define HADC_WIRE_IDX_UNKNOWN  255
#define HADC_WIRE_IDX_NONE     254



#define HADC_GRACEFUL_WINDOW_MS 180000ULL

bool hadc_cluster_graceful_active(hadc_ctx_t *ctx)
{
    if (!ctx)
        return false;
    HB_LOCK(ctx);
    uint64_t until = ctx->graceful_restart_until_ms;
    if (until && (uint64_t)hadc_realtime_ms() >= until) {
        /* expired: clear lazily while already holding the lock */
        ctx->graceful_restart_until_ms = 0;
        until = 0;
    }
    HB_UNLOCK(ctx);
    return until != 0;
}

/* Should a master yield to a peer that also claims the master role? Priority
 * order breaks a dual-master tie, but never during a graceful-restart window:
 * that window exists to keep the master stable across a deploy, so a restarted
 * peer's claim must not move the role (plan §4/§11.2). */
bool hadc_cluster_should_yield(hadc_ctx_t *ctx, const hadc_member_t *claimant)
{
    if (!claimant || hadc_cluster_graceful_active(ctx))
        return false;
    return claimant->priority > ctx->conf.priority ||
        (claimant->priority == ctx->conf.priority &&
         strcmp(claimant->id, ctx->conf.self) < 0);
}

bool hadc_route_forwarding(const hadc_ctx_t *ctx)
{
    if (!ctx)
        return false;
    uint64_t now = (uint64_t)hadc_now_ms();
    if (hadc_role_claims_master(ctx->role))
        return true;
    if (ctx->role == HADC_ROLE_DEMOTING && ctx->handoff_forward_hold)
        return true;
    /* A still-slave node that has already learned it is the designated master
     * must have the primary default route before the old node starts steering
     * traffic to it: the role_change callback can lag the steering apply. */
    if (ctx->role == HADC_ROLE_SLAVE && ctx->conf.designated_master[0] &&
        !strcmp(ctx->conf.designated_master, ctx->conf.self) &&
        ctx->lease.address.s_addr != 0 && ctx->lease.state != HADC_LEASE_NONE)
        return true;
    return ctx->handoff_route_grace_until_ms > now;
}

void hadc_cluster_broadcast_graceful(hadc_ctx_t *ctx)
{
    /* Called from the main loop and the maintenance worker; snapshot every
     * heartbeat-protected field (including the conf strings, which a reload on
     * the main loop swaps under the same lock) before sending. */
    char self[HADC_NODE_ID_MAX], master[HADC_NODE_ID_MAX], sha[HADC_CONF_SHA_HEX];
    HB_LOCK(ctx);
    int fd = ctx->udp_fd;
    uint64_t until = ctx->graceful_restart_until_ms;
    uint64_t lease_version = ctx->lease.version;
    hadc_role_t role = ctx->role;
    snprintf(self, sizeof(self), "%s", ctx->conf.self);
    snprintf(master, sizeof(master), "%s", ctx->conf.designated_master);
    snprintf(sha, sizeof(sha), "%s", ctx->conf.sha256);
    HB_UNLOCK(ctx);
    if (fd < 0)
        return;
    json_t *msg = json_pack("{s:s, s:s, s:s, s:I, s:I}", "type", HADC_MSG_GRACEFUL,
                            "origin", self, "master_id", master, "lease_version",
                            (json_int_t)lease_version, "graceful_restart_until_ms",
                            (json_int_t)until);
    if (!msg)
        return;
    json_object_set_new(msg, "conf_sha256", json_string(sha));
    json_object_set_new(msg, "ts_ms", json_integer((json_int_t)hadc_realtime_ms()));
    json_object_set_new(msg, "role", json_string(hadc_role_name(role)));
    send_json_all(ctx, msg, "graceful_restart");
}

static void graceful_adopt(hadc_ctx_t *ctx, uint64_t until_ms, const char *from)
{
    if (until_ms == ctx->graceful_restart_until_ms)
        return;
    /* adopt announced state (enable or cancel/expiry) */
    HB_LOCK(ctx);
    ctx->graceful_restart_until_ms = until_ms;
    HB_UNLOCK(ctx);
    if (until_ms == 0)
        hadc_info("cluster: graceful restart cancelled (from %s)", from ? from : "?");
    else
        hadc_info("cluster: graceful restart active until %llu ms realtime (from %s)",
                  (unsigned long long)until_ms, from ? from : "?");
    hadc_persist_save(ctx);
}

int hadc_cluster_set_graceful_restart(hadc_ctx_t *ctx, bool enable)
{
    uint64_t until = 0;
    if (enable)
        until = hadc_realtime_ms() + HADC_GRACEFUL_WINDOW_MS;
    HB_LOCK(ctx);
    uint64_t cur = ctx->graceful_restart_until_ms;
    bool active = cur != 0 && (uint64_t)hadc_realtime_ms() < cur;
    if (until == cur && enable == active) {
        HB_UNLOCK(ctx);
        return 0;
    }
    ctx->graceful_restart_until_ms = until;
    HB_UNLOCK(ctx);
    if (enable)
        hadc_info("cluster: graceful restart enabled for %llu ms (no master switches)",
                  (unsigned long long)HADC_GRACEFUL_WINDOW_MS);
    else
        hadc_info("cluster: graceful restart disabled");
    hadc_persist_save(ctx);
    /* burst so peers persist before restarts; heartbeats/JSON carry it too */
    for (int i = 0; i < 5; i++) {
        hadc_cluster_broadcast_graceful(ctx);
        if (i < 4)
            usleep(50000);
    }
    return 0;
}


static size_t put_be(uint8_t *p, uint64_t v, size_t n)
{
    for (size_t i = 0; i < n; i++)
        p[i] = (uint8_t)(v >> (8 * (n - 1 - i)));
    return n;
}

static uint64_t get_be(const uint8_t *p, size_t n)
{
    uint64_t v = 0;
    for (size_t i = 0; i < n; i++)
        v = (v << 8) | p[i];
    return v;
}

/* Reconstruct a full CLOCK_REALTIME ms from the 32-bit wire field: the nearest
 * value to our own clock (peers are seconds apart, never ~24 days apart), so a
 * wrap does not turn the timestamp into garbage. */
static uint64_t unwrap_ms(uint32_t low32)
{
    uint64_t now = hadc_realtime_ms();
    int32_t delta = (int32_t)(uint32_t)(low32 - (uint32_t)now);
    return (uint64_t)((int64_t)now + delta);
}

static int member_index(const hadc_ctx_t *ctx, const char *id)
{
    if (!id[0])
        return HADC_WIRE_IDX_NONE;
    for (size_t i = 0; i < ctx->conf.n_members; i++)
        if (!strcmp(ctx->conf.members[i].id, id))
            return (int)i;
    return HADC_WIRE_IDX_UNKNOWN;
}

static const char *member_id_by_index(const hadc_ctx_t *ctx, int idx)
{
    if (idx == HADC_WIRE_IDX_NONE)
        return "";
    if (idx < 0 || idx >= (int)ctx->conf.n_members)
        return NULL;
    return ctx->conf.members[idx].id;
}

static size_t hb_bitmap_len(const hadc_ctx_t *ctx)
{
    size_t blen = (ctx->conf.n_members + 7) / 8; /* 1 byte covers 8 members, a second extends to 16 */
    return blen ? blen : 1;
}

/* Our own seen-nodes view: self plus every peer heard within the deadline. */
static uint64_t hb_seen_bits(const hadc_ctx_t *ctx)
{
    int self_idx = member_index(ctx, ctx->conf.self);
    uint64_t bits = (self_idx >= 0 && self_idx < HADC_MEMBERS_MAX)
                        ? (1ULL << (uint64_t)self_idx) : 0;
    for (size_t i = 0; i < ctx->conf.n_members; i++)
        if (ctx->peers[i].alive)
            bits |= 1ULL << (uint64_t)i;
    return bits;
}

/* Fill one binary heartbeat frame. Single source of the wire layout, shared by
 * the main loop (build_bin_heartbeat) and the hb thread (which fills it from
 * its lock-held snapshot). Returns the full frame length (base + bitmap). */
static size_t hb_fill(uint8_t *out, uint8_t self_idx, uint8_t master_idx, uint8_t role,
                      uint64_t lease_version, uint32_t ts_low32, uint64_t bits, size_t blen)
{
    memset(out, 0, HADC_WIRE_HB_LEN + blen);
    out[1] = self_idx;
    out[2] = master_idx;
    out[3] = role;
    put_be(out + 4, lease_version, 8);
    put_be(out + 12, ts_low32, 4);
    for (size_t j = 0; j < blen; j++)
        out[HADC_WIRE_HB_LEN + j] = (uint8_t)(bits >> (8 * j));
    return HADC_WIRE_HB_LEN + blen;
}

/* Main-loop only (peers[] is main-loop state; the hb thread builds its frame
 * from its snapshot). Returns the full frame length (base + bitmap). */
static size_t build_bin_heartbeat(const hadc_ctx_t *ctx, uint8_t *out)
{
    return hb_fill(out, (uint8_t)member_index(ctx, ctx->conf.self),
                   (uint8_t)member_index(ctx, ctx->conf.designated_master),
                   role_wire_for(ctx), ctx->lease.version,
                   (uint32_t)hadc_realtime_ms(), hb_seen_bits(ctx), hb_bitmap_len(ctx));
}

static int decode_bin_heartbeat(const hadc_ctx_t *ctx, const uint8_t *p, size_t len,
                                hadc_msg_t *out)
{
    size_t blen = hb_bitmap_len(ctx);
    if (len < HADC_WIRE_HB_LEN || p[0] != 0)
        return -1;
    const char *id;
    memset(out, 0, sizeof(*out));
    out->type = HADC_MSG_HEARTBEAT;
    /* An index outside our member table (or "none") leaves the id empty: the
     * caller drops the datagram. Never guess an identity from a mismatched
     * shared document. */
    id = member_id_by_index(ctx, p[1]);
    if (id && id[0])
        snprintf(out->origin, sizeof(out->origin), "%s", id);
    id = member_id_by_index(ctx, p[2]);
    if (id && id[0])
        snprintf(out->master_id, sizeof(out->master_id), "%s", id);
    if (p[3] == HADC_WIRE_ROLE_MASTER)
        snprintf(out->role, sizeof(out->role), "master");
    else if (p[3] == HADC_WIRE_ROLE_SLAVE)
        snprintf(out->role, sizeof(out->role), "slave");
    else if (p[3] == HADC_WIRE_ROLE_PROMOTING)
        snprintf(out->role, sizeof(out->role), "promoting");
    else if (p[3] == HADC_WIRE_ROLE_DEMOTING)
        snprintf(out->role, sizeof(out->role), "demoting");
    else
        snprintf(out->role, sizeof(out->role), "unknown");
    out->lease_version = get_be(p + 4, 8);
    out->ts_ms = unwrap_ms((uint32_t)get_be(p + 12, 4));
    /* The bitmap is index-based and its length follows the sender's member
     * count, which a mixed-config sender may differ on. Decode our prefix only
     * when the frame carried the whole bitmap we expect; a shorter one leaves
     * the seen view explicitly unknown (quorum closure then fails closed). */
    if (len > HADC_WIRE_HB_LEN && len - HADC_WIRE_HB_LEN >= blen) {
        out->seen_bits_known = true;
        for (size_t i = 0; i < blen * 8; i++)
            if ((p[HADC_WIRE_HB_LEN + i / 8] >> (i % 8)) & 1)
                out->seen_bits |= 1ULL << i;
    }
    return 0;
}

/* Step the clock during startup timesync / alarm at runtime when a peer's
 * clock differs from ours by more than this many milliseconds. */
#define HADC_TIMESYNC_STEP_MS 2000

/* Startup-timesync sanity: a peer clock that predates this has not been set
 * (unsynced boot clock); its vote is ignored. */
#define HADC_TIMESYNC_MIN_MS 1767225600000LL /* 2026-01-01T00:00:00Z */

void hadc_cluster_set_role_hook(void (*fn)(void *arg, hadc_role_t old_role,
                                           hadc_role_t new_role), void *arg)
{
    g_role_hook = fn;
    g_role_hook_arg = arg;
}

static void send_heartbeats_now(hadc_ctx_t *ctx);

static void set_role(hadc_ctx_t *ctx, hadc_role_t new_role)
{
    hadc_role_t old_role;
    HB_LOCK(ctx);
    old_role = ctx->role;
    if (old_role == new_role) {
        HB_UNLOCK(ctx);
        return;
    }
    ctx->role = new_role;
    if (new_role == HADC_ROLE_DEMOTING || new_role == HADC_ROLE_SLAVE) {
        /* Abandoned promotion: never let a stale pending flag suppress the
         * next role announcement or fire a stale finalize deadline. */
        ctx->promotion_pending = false;
        ctx->promotion_finalize_at_ms = 0;
        ctx->promotion_ack_pending = false;
        ctx->promotion_route_wait_since_ms = 0;
        ctx->takeover_from[0] = '\0';
    }
    HB_UNLOCK(ctx);
    if (g_role_hook != NULL)
        g_role_hook(g_role_hook_arg, old_role, new_role);
    send_heartbeats_now(ctx);
}

static int send_json(hadc_ctx_t *ctx, const struct sockaddr_in *to, json_t *msg)
{
    char *txt = json_dumps(msg, JSON_PRESERVE_ORDER | JSON_COMPACT);
    if (!txt) {
        json_decref(msg);
        return -1;
    }
    ssize_t r = sendto(ctx->udp_fd, txt, strlen(txt), 0, (const struct sockaddr *)to, sizeof(*to));
    free(txt);
    json_decref(msg);
    return r < 0 ? -1 : 0;
}

/* Fan out one identical message: serialize once, then only sendto() per
 * member. Avoids N json_pack/json_dumps/free cycles and N maintenance-lock
 * acquisitions from build_msg()/vip_neighs_json().
 *
 * This also runs from the maintenance worker (graceful broadcast, gateway-MAC
 * push), while reload swaps the transport fd and the member table under
 * hb_lock. Snapshot both under the lock and send on a private dup, so a
 * concurrent rebind/close cannot invalidate the fd mid-send (the hb thread
 * uses the same dup trick). */
static void send_json_all(hadc_ctx_t *ctx, json_t *msg, const char *what)
{
    struct sockaddr_in dst[HADC_MEMBERS_MAX];
    char ids[HADC_MEMBERS_MAX][HADC_NODE_ID_MAX];
    size_t ndst = 0;
    int fd = -1;
    int dup_errno = 0;

    if (!msg)
        return;
    char *txt = json_dumps(msg, JSON_PRESERVE_ORDER | JSON_COMPACT);
    json_decref(msg);
    if (!txt)
        return;
    size_t len = strlen(txt);
    HB_LOCK(ctx);
    if (ctx->udp_fd >= 0) {
        fd = fcntl(ctx->udp_fd, F_DUPFD_CLOEXEC, 0);
        if (fd < 0) {
            dup_errno = errno;
        } else {
            uint16_t port = htons(ctx->conf.cluster.port);
            for (size_t i = 0; i < ctx->conf.n_members && ndst < HADC_MEMBERS_MAX; i++) {
                const hadc_member_t *m = &ctx->conf.members[i];
                if (!strcmp(m->id, ctx->conf.self))
                    continue;
                dst[ndst] = (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = port,
                                                  .sin_addr = m->sync_address };
                snprintf(ids[ndst], sizeof(ids[ndst]), "%s", m->id);
                ndst++;
            }
        }
    }
    HB_UNLOCK(ctx);
    if (dup_errno)
        hadc_warn("cluster: %s: cannot duplicate transport fd: %s", what, strerror(dup_errno));
    for (size_t i = 0; i < ndst; i++)
        if (sendto(fd, txt, len, 0, (const struct sockaddr *)&dst[i], sizeof(dst[i])) < 0)
            hadc_warn("cluster: %s send to %s failed", what, ids[i]);
    if (fd >= 0)
        close(fd);
    free(txt);
}

static int send_bytes(hadc_ctx_t *ctx, const struct sockaddr_in *to, const uint8_t *buf,
                       size_t len)
{
    if (ctx->udp_fd < 0)
        return -1;
    ssize_t r = sendto(ctx->udp_fd, buf, len, 0, (const struct sockaddr *)to, sizeof(*to));
    return r < 0 ? -1 : 0;
}

/* Swap the transport fd under hb_lock (the hb thread snapshots it); returns
 * the old fd so callers can deregister/close it outside the lock. */
static int udp_fd_swap(hadc_ctx_t *ctx, int new_fd)
{
    int old;

    HB_LOCK(ctx);
    old = ctx->udp_fd;
    if (g_hb_fd >= 0) {
        close(g_hb_fd);
        g_hb_fd = -1;
    }
    ctx->udp_fd = new_fd;
    if (new_fd >= 0) {
        g_hb_fd = fcntl(new_fd, F_DUPFD_CLOEXEC, 0);
        if (g_hb_fd < 0)
            hadc_warn("cluster: heartbeat fd dup failed: %s", strerror(errno));
    }
    g_fd_gen++;
    HB_UNLOCK(ctx);
    return old;
}

static void send_heartbeats_now(hadc_ctx_t *ctx)
{
    if (ctx->udp_fd < 0)
        return;
    uint8_t hb[32];
    size_t hlen = build_bin_heartbeat(ctx, hb);
    uint16_t port = htons(ctx->conf.cluster.port);
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        const hadc_member_t *m = &ctx->conf.members[i];
        if (!strcmp(m->id, ctx->conf.self))
            continue;
        struct sockaddr_in to = { .sin_family = AF_INET,
                                   .sin_port = port,
                                   .sin_addr = m->sync_address };
        if (send_bytes(ctx, &to, hb, hlen) != 0)
            hadc_warn("cluster: send heartbeat to %s failed", m->id);
    }
}

/* Heartbeat send cadence + self-monitor watchdog, on its own thread so its
 * cadence is never blocked by main-loop work (executor/OSPF/persist/netlink).
 * Everything the thread uses — role, lease.version, graceful, cadence/gap and the
 * member table — is copied under hb_lock in one snapshot; the reload conf swap
 * takes hb_lock too, so the snapshot is race-free. Send, logging and watchdog run
 * outside the lock. The thread never mutates shared state and calls nothing that
 * locks (member_index/put_be/send_bytes/write are lock-free). A genuine stall
 * (send gap past heartbeat_ms + gap_ms, both re-read every tick) is handed to the
 * main loop via the self-pipe, which performs the demote. A lone-master/standalone
 * node has nobody to hand to, so it runs no cadence here. */
/* Monotonic absolute deadline for the heartbeat nap. */
static void hb_deadline_after_ms(struct timespec *ts, uint32_t ms)
{
    clock_gettime(CLOCK_MONOTONIC, ts);
    ts->tv_sec += ms / 1000;
    ts->tv_nsec += (long)(ms % 1000) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec++;
        ts->tv_nsec -= 1000000000L;
    }
}

static void *hb_thread_main(void *arg)
{
    hadc_ctx_t *ctx = arg;
    uint64_t last_send_ms = 0;
    int send_fd = -1;      /* private dup, owned solely by this thread */
    uint64_t send_fd_gen = UINT64_MAX;

    for (;;) {
        struct {
            uint8_t role, master_idx, self_idx, n_members;
            uint16_t port;
            uint32_t cadence_ms, gap_ms;
            uint64_t lease_version;
            bool graceful;
            hadc_member_t members[HADC_MEMBERS_MAX];
            char self_id[HADC_NODE_ID_MAX];
            uint8_t peer_alive[HADC_MEMBERS_MAX]; /* feeds the seen-nodes bitmap */
            int udp_fd;
        } snap;

        /* Sleep first, on the current cadence (re-read every tick). The nap is
         * a condvar wait so hb_notify() (cadence change after reload) and
         * hb_stop() take effect immediately instead of one nap late. */
        HB_LOCK(ctx);
        if (ctx->hb_thread_stop) {
            HB_UNLOCK(ctx);
            goto done;
        }
        {
            uint32_t nap_ms = ctx->conf.cluster.heartbeat_ms ? ctx->conf.cluster.heartbeat_ms : 1000;
            struct timespec deadline;
            hb_deadline_after_ms(&deadline, nap_ms);
            pthread_cond_timedwait(&ctx->hb_cond, &ctx->hb_lock, &deadline);
        }
        bool stop = ctx->hb_thread_stop;
        HB_UNLOCK(ctx);
        if (stop)
            goto done;

        HB_LOCK(ctx);
        snap.role = role_wire_for(ctx);
        snap.lease_version = ctx->lease.version;
        snap.master_idx = (uint8_t)member_index(ctx, ctx->conf.designated_master);
        snap.self_idx = (uint8_t)member_index(ctx, ctx->conf.self);
        snap.graceful = (ctx->graceful_restart_until_ms != 0 &&
                          (uint64_t)hadc_realtime_ms() < ctx->graceful_restart_until_ms);
        snap.cadence_ms = ctx->conf.cluster.heartbeat_ms;
        snap.gap_ms = ctx->conf.cluster.self_demote_gap_ms;
        snap.port = ctx->conf.cluster.port;
        snap.n_members = (uint8_t)ctx->conf.n_members;
        memcpy(snap.members, ctx->conf.members, sizeof(snap.members));
        snprintf(snap.self_id, sizeof(snap.self_id), "%s", ctx->conf.self);
        for (size_t i = 0; i < HADC_MEMBERS_MAX; i++)
            snap.peer_alive[i] = ctx->peers[i].alive ? 1 : 0;
        /* Refresh our private duplicate only when a rebind changed g_hb_fd.
         * The fd number stays stable for the whole send loop, so a concurrent
         * rebind can never reuse it under an in-flight sendto(). */
        if (send_fd_gen != g_fd_gen) {
            if (send_fd >= 0)
                close(send_fd);
            send_fd = g_hb_fd >= 0 ? fcntl(g_hb_fd, F_DUPFD_CLOEXEC, 0) : -1;
            send_fd_gen = g_fd_gen;
        }
        snap.udp_fd = send_fd;
        HB_UNLOCK(ctx);
        if (snap.cadence_ms == 0) { /* hot-reload can zero the cadence: idle ticks */
            last_send_ms = (uint64_t)hadc_now_ms();
            continue;
        }

        uint8_t hb[32];
        uint64_t bits = snap.self_idx < HADC_MEMBERS_MAX ? (1ULL << snap.self_idx) : 0;
        for (uint8_t i = 0; i < snap.n_members; i++)
            if (snap.peer_alive[i])
                bits |= 1ULL << i;
        size_t blen = (snap.n_members + 7) / 8;
        if (!blen)
            blen = 1;
        size_t hlen = hb_fill(hb, snap.self_idx, snap.master_idx, snap.role,
                              snap.lease_version, (uint32_t)hadc_realtime_ms(), bits, blen);

        /* Elapsed-time measurement for the stall watchdog must be monotonic:
         * a realtime step (NTP/date) would underflow the uint64_t delta and
         * demote a healthy master. The wire timestamp below stays realtime. */
        uint64_t now_ms = (uint64_t)hadc_now_ms();
        uint16_t port_net = htons(snap.port);
        for (uint8_t i = 0; i < snap.n_members; i++) {
            const hadc_member_t *m = &snap.members[i];
            if (!strcmp(m->id, snap.self_id))
                continue;
            struct sockaddr_in to = { .sin_family = AF_INET,
                                      .sin_port = port_net,
                                      .sin_addr = m->sync_address };
            if (snap.udp_fd >= 0 &&
                sendto(snap.udp_fd, hb, hlen, 0, (const struct sockaddr *)&to, sizeof(to)) < 0)
                hadc_warn("cluster: send heartbeat to %s failed", m->id);
        }

        if (snap.gap_ms == 0) { /* watchdog off */
            last_send_ms = now_ms;
            continue;
        }
        uint64_t threshold_ms = (uint64_t)snap.cadence_ms + snap.gap_ms;
        if (last_send_ms != 0 && (snap.role == HADC_WIRE_ROLE_MASTER || snap.role == HADC_WIRE_ROLE_PROMOTING) &&
            snap.n_members >= 2 && !snap.graceful &&
            now_ms - last_send_ms > threshold_ms) {
            hadc_warn("cluster: master heartbeat send %llu ms late (> heartbeat %u ms + "
                      "gap %u ms): real process stall, requesting demote",
                      (unsigned long long)(now_ms - last_send_ms), snap.cadence_ms, snap.gap_ms);
            char wake = 1;
            (void)!write(ctx->hb_selfpipe[1], &wake, 1);
        }
        last_send_ms = now_ms;
    }
done:
    if (send_fd >= 0)
        close(send_fd);
    return NULL;
}

/* Drain the self-pipe and perform the demote the heartbeat thread requested. The
 * main loop owns all role mutation, so the action runs here, not on the thread.
 * Re-checks the guard against the live state before demoting. */
void hadc_cluster_selfpipe_ready(hadc_ctx_t *ctx)
{
    char buf[64];
    while (read(ctx->hb_selfpipe[0], buf, sizeof(buf)) > 0)
        ;
    HB_LOCK(ctx);
    bool gactive = (ctx->graceful_restart_until_ms != 0 &&
                    (uint64_t)hadc_realtime_ms() < ctx->graceful_restart_until_ms);
    bool fire = ((hadc_role_claims_master(ctx->role)) && ctx->conf.n_members >= 2 && !gactive);
    HB_UNLOCK(ctx);
    if (fire) {
        hadc_info("cluster: self-monitor requested demote (main loop)");
        hadc_cluster_demote(ctx);
    }
}

int hadc_cluster_hb_start(hadc_ctx_t *ctx)
{
    if (ctx->hb_thread_started)
        return 0; /* already running (reload calls this again) */
    if (ctx->conf.n_members == 0)
        return 0; /* standalone: no cadence */
    if (ctx->conf.cluster.heartbeat_ms == 0)
        return 0;
    if (ctx->udp_fd < 0)
        return -1;
    if (pthread_create(&ctx->hb_thread, NULL, hb_thread_main, ctx) != 0)
        return -1;
    ctx->hb_thread_started = true;
    return 0;
}

/* Re-read a changed cadence (or apply a conf change) without waiting out the
 * current nap. */
void hadc_cluster_hb_notify(hadc_ctx_t *ctx)
{
    if (!ctx->hb_thread_started)
        return;
    HB_LOCK(ctx);
    pthread_cond_broadcast(&ctx->hb_cond);
    HB_UNLOCK(ctx);
}

/* Join the heartbeat thread at shutdown: it reads ctx (the main stack frame)
 * and must be gone before cleanup or return from main. */
void hadc_cluster_hb_stop(hadc_ctx_t *ctx)
{
    if (!ctx->hb_thread_started)
        return;
    HB_LOCK(ctx);
    ctx->hb_thread_stop = true;
    pthread_cond_broadcast(&ctx->hb_cond);
    HB_UNLOCK(ctx);
    pthread_join(ctx->hb_thread, NULL);
    ctx->hb_thread_started = false;
}


static const hadc_member_t *member_by_id(const hadc_ctx_t *ctx, const char *id)
{
    for (size_t i = 0; i < ctx->conf.n_members; i++)
        if (!strcmp(ctx->conf.members[i].id, id))
            return &ctx->conf.members[i];
    return NULL;
}

/* Validate a datagram's claimed sender: it must name a configured member and,
 * when that member has a sync address, come from it. The transport is
 * unauthenticated (v1, trusted LAN), but a source that does not even match the
 * claimed member is a spoof, or a stale/mismatched shared document; acting on
 * it could attribute a role claim to the wrong node. */
static bool sender_is_valid(const hadc_ctx_t *ctx, const hadc_msg_t *msg,
                            const struct sockaddr_in *from, const char *what)
{
    static uint64_t last_warn_ms;
    const hadc_member_t *m = msg->origin[0] ? member_by_id(ctx, msg->origin) : NULL;
    uint64_t now = (uint64_t)hadc_now_ms();
    char abuf[INET_ADDRSTRLEN];

    if (!m) {
        if (now - last_warn_ms >= 5000) {
            last_warn_ms = now;
            hadc_warn("cluster: ignoring %s from unknown sender '%s' (%s:%d): "
                      "shared configs disagree?", what, msg->origin,
                      hadc_ipv4_format(from->sin_addr, abuf, sizeof(abuf)),
                      ntohs(from->sin_port));
        }
        return false;
    }
    if (m->sync_address.s_addr != 0 && m->sync_address.s_addr != from->sin_addr.s_addr) {
        if (now - last_warn_ms >= 5000) {
            char mbuf[INET_ADDRSTRLEN];
            last_warn_ms = now;
            hadc_warn("cluster: ignoring %s from %s: source %s does not match its "
                      "sync address %s", what, msg->origin,
                      hadc_ipv4_format(from->sin_addr, abuf, sizeof(abuf)),
                      hadc_ipv4_format(m->sync_address, mbuf, sizeof(mbuf)));
        }
        return false;
    }
    return true;
}

static hadc_peer_t *peer_entry(hadc_ctx_t *ctx, const char *id)
{
    for (size_t i = 0; i < ctx->n_peers; i++)
        if (!strcmp(ctx->peers[i].id, id))
            return &ctx->peers[i];
    return NULL;
}

static int send_to_member(hadc_ctx_t *ctx, const hadc_member_t *m, json_t *msg)
{
    if (!msg)
        return -1;
    if (ctx->udp_fd < 0 || !m) {
        json_decref(msg);
        return -1;
    }
    struct sockaddr_in to = { .sin_family = AF_INET,
                               .sin_port = htons(ctx->conf.cluster.port),
                               .sin_addr = m->sync_address };
    if (send_json(ctx, &to, msg) != 0) {
        hadc_warn("cluster: send to %s failed", m->id);
        return -1;
    }
    return 0;
}


static json_t *vip_neighs_json(hadc_ctx_t *ctx)
{
    json_t *arr = json_array();
    if (!arr)
        return NULL;
    hadc_maint_lock();
    for (size_t i = 0; i < ctx->n_vip_neighs; i++) {
        const hadc_vip_neigh_t *n = &ctx->vip_neighs[i];
        char ip[INET_ADDRSTRLEN], mac[32];
        inet_ntop(AF_INET, &n->ip, ip, sizeof(ip));
        snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                 n->mac[0], n->mac[1], n->mac[2], n->mac[3], n->mac[4], n->mac[5]);
        json_array_append_new(arr, json_pack("{s:s, s:s, s:s}", "if", n->ifname, "ip", ip, "mac", mac));
    }
    hadc_maint_unlock();
    return arr;
}

static int ensure_vip_neigh_cap(hadc_ctx_t *ctx, size_t need)
{
    size_t cap = ctx->conf.cluster.neighbor_sync_max;
    if (need > cap) need = cap;
    if (ctx->vip_neighs_cap >= need)
        return 0;
    if (cap == 0)
        return 0;
    size_t ncap = ctx->vip_neighs_cap ? ctx->vip_neighs_cap : 16;
    while (ncap < need && ncap < cap)
        ncap *= 2;
    if (ncap > cap) ncap = cap;
    hadc_vip_neigh_t *p = realloc(ctx->vip_neighs, ncap * sizeof(*p));
    if (!p)
        return -1;
    ctx->vip_neighs = p;
    ctx->vip_neighs_cap = ncap;
    return 0;
}

static void parse_vip_neighs(json_t *vn, hadc_ctx_t *ctx)
{
    ctx->n_vip_neighs = 0;
    if (!vn || !json_is_array(vn) || ctx->conf.cluster.neighbor_sync_max == 0)
        return;
    size_t limit = ctx->conf.cluster.neighbor_sync_max;
    size_t arrsz = json_array_size(vn);
    if (arrsz > limit) arrsz = limit;
    if (ensure_vip_neigh_cap(ctx, arrsz) != 0)
        return;
    size_t idx; json_t *e;
    json_array_foreach(vn, idx, e) {
        if (ctx->n_vip_neighs >= limit || ctx->n_vip_neighs >= ctx->vip_neighs_cap)
            break;
        const char *ifn = json_string_value(json_object_get(e, "if"));
        const char *ip = json_string_value(json_object_get(e, "ip"));
        const char *macs = json_string_value(json_object_get(e, "mac"));
        if (!ifn || !ip || !macs)
            continue;
        hadc_vip_neigh_t *n = &ctx->vip_neighs[ctx->n_vip_neighs];
        memset(n, 0, sizeof(*n));
        snprintf(n->ifname, sizeof(n->ifname), "%s", ifn);
        if (inet_pton(AF_INET, ip, &n->ip) != 1)
            continue;
        unsigned b[6];
        if (sscanf(macs, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
            continue;
        for (int i = 0; i < 6; i++) n->mac[i] = (uint8_t)b[i];
        ctx->n_vip_neighs++;
    }
}

/* Snapshot of the hb_lock-protected fields a JSON message carries. Messages
 * are also built from the maintenance worker, so every shared field is copied
 * under the lock instead of being read from ctx directly. */
typedef struct {
    hadc_lease_t lease;
    char self[HADC_NODE_ID_MAX];
    char master_id[HADC_NODE_ID_MAX];
    char conf_sha256[HADC_CONF_SHA_HEX];
    hadc_role_t role;
    uint64_t graceful_restart_until_ms;
} hadc_msg_state_t;

static void msg_state_snapshot(hadc_ctx_t *ctx, const hadc_lease_t *lease_override,
                               hadc_msg_state_t *out)
{
    HB_LOCK(ctx);
    out->lease = lease_override ? *lease_override : ctx->lease;
    snprintf(out->self, sizeof(out->self), "%s", ctx->conf.self);
    snprintf(out->master_id, sizeof(out->master_id), "%s", ctx->conf.designated_master);
    snprintf(out->conf_sha256, sizeof(out->conf_sha256), "%s", ctx->conf.sha256);
    out->role = ctx->role;
    out->graceful_restart_until_ms = ctx->graceful_restart_until_ms;
    HB_UNLOCK(ctx);
}

static json_t *build_msg_snap(hadc_ctx_t *ctx, const char *type, int with_lease,
                              const hadc_msg_state_t *s)
{
    json_t *m = json_pack("{s:s, s:s, s:s, s:I, s:s?}", "type", type, "origin", s->self,
                           "master_id", s->master_id, "lease_version",
                           (json_int_t)s->lease.version, "role", hadc_role_name(s->role));
    if (!m)
        return NULL;
    if (with_lease) {
        json_t *lj = hadc_lease_to_json(&s->lease);
        if (lj)
            json_object_set_new(m, "lease", lj);
    }
    /* every message carries our shared-document digest so a member can spot a
     * stale copy (plan §6) */
    json_object_set_new(m, "conf_sha256", json_string(s->conf_sha256));
    json_object_set_new(m, "ts_ms", json_integer((json_int_t)hadc_realtime_ms()));
    json_object_set_new(m, "graceful_restart_until_ms",
                        json_integer((json_int_t)s->graceful_restart_until_ms));
    json_object_set_new(m, "vip_neighbors", vip_neighs_json(ctx));
    return m;
}

static json_t *build_msg(hadc_ctx_t *ctx, const char *type, int with_lease)
{
    hadc_msg_state_t s;

    msg_state_snapshot(ctx, NULL, &s);
    return build_msg_snap(ctx, type, with_lease, &s);
}

static void load_msg_fields(hadc_ctx_t *ctx, json_t *m, hadc_msg_t *out)
{
    (void)ctx;
    memset(out, 0, sizeof(*out));
    const char *s;
    if ((s = json_string_value(json_object_get(m, "type"))))
        out->type = s; /* static strings; lifetime ends with json */
    if ((s = json_string_value(json_object_get(m, "origin"))))
        snprintf(out->origin, sizeof(out->origin), "%s", s);
    if ((s = json_string_value(json_object_get(m, "master_id"))))
        snprintf(out->master_id, sizeof(out->master_id), "%s", s);
    json_t *v = json_object_get(m, "lease_version");
    if (v && json_is_integer(v))
        out->lease_version = (uint64_t)json_integer_value(v);
    v = json_object_get(m, "acked_version");
    if (v && json_is_integer(v))
        out->acked_version = (uint64_t)json_integer_value(v);
    if ((s = json_string_value(json_object_get(m, "new_master"))))
        snprintf(out->new_master, sizeof(out->new_master), "%s", s);
    if ((s = json_string_value(json_object_get(m, "conf_sha256"))))
        snprintf(out->conf_sha256, sizeof(out->conf_sha256), "%s", s);
    v = json_object_get(m, "conf_text");
    if (json_is_string(v)) {
        out->conf_text = json_string_value(v);
        out->conf_text_len = json_string_length(v); /* may contain NUL: keep the length */
    }
    v = json_object_get(m, "ts_ms");
    if (v && json_is_integer(v))
        out->ts_ms = (uint64_t)json_integer_value(v);
    if ((s = json_string_value(json_object_get(m, "role"))))
        snprintf(out->role, sizeof(out->role), "%s", s);
    v = json_object_get(m, "graceful_restart_until_ms");
    if (v && json_is_integer(v)) {
        out->graceful_restart_until_ms = (uint64_t)json_integer_value(v);
        out->graceful_present = true;
    }
    v = json_object_get(m, "steered");
    if (v && json_is_boolean(v))
        out->steered = json_is_true(v);
    hadc_lease_from_json(json_object_get(m, "lease"), &out->lease);
}

static void peer_touch(hadc_ctx_t *ctx, const char *id)
{
    HB_LOCK(ctx); /* the hb thread snapshots peer liveness for the seen bitmap */
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        if (!strcmp(ctx->conf.members[i].id, id)) {
            ctx->peers[i].alive = true;
            ctx->peers[i].last_seen_ms = (uint64_t)hadc_now_ms();
            snprintf(ctx->peers[i].id, HADC_NODE_ID_MAX, "%s", id);
            ctx->peers[i].sync_address = ctx->conf.members[i].sync_address;
            ctx->n_peers = ctx->conf.n_members;
            HB_UNLOCK(ctx);
            return;
        }
    }
    HB_UNLOCK(ctx);
}

/* peers[] is index-aligned with conf.members[]. After a reload the member
 * table may be reordered or resized, so remap each peer onto its member by id
 * and drop peers of removed members; otherwise a peer inherits another
 * member's liveness and a dead master can look alive (or vice versa) until the
 * next heartbeat. Caller holds hb_lock (reload holds it via
 * hadc_cluster_lock()). */
void hadc_cluster_members_reloaded(hadc_ctx_t *ctx)
{
    hadc_peer_t old[HADC_MEMBERS_MAX];
    size_t n_old = ctx->n_peers;
    if (n_old > HADC_MEMBERS_MAX)
        n_old = HADC_MEMBERS_MAX;
    memcpy(old, ctx->peers, sizeof(old));
    memset(ctx->peers, 0, sizeof(ctx->peers));
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        for (size_t j = 0; j < n_old; j++) {
            if (old[j].id[0] && !strcmp(old[j].id, ctx->conf.members[i].id)) {
                ctx->peers[i] = old[j];
                break;
            }
        }
        snprintf(ctx->peers[i].id, HADC_NODE_ID_MAX, "%s", ctx->conf.members[i].id);
        ctx->peers[i].sync_address = ctx->conf.members[i].sync_address;
    }
    ctx->n_peers = ctx->conf.n_members;
}

/* ---- shared-config sync (plan §6): the master's copy is authoritative ---- */

static json_t *build_conf_msg(hadc_ctx_t *ctx, const char *type, const char *sha)
{
    json_t *m = json_pack("{s:s, s:s, s:s, s:I, s:s}", "type", type, "origin", ctx->conf.self,
                           "master_id", ctx->conf.designated_master, "lease_version",
                           (json_int_t)ctx->lease.version, "conf_sha256", sha ? sha : "");
    return m;
}

/* Push our copy of the shared document to one member as bytes, so the copy the
 * receiver writes keeps its comments and formatting. */
static int send_conf_sync(hadc_ctx_t *ctx, const hadc_member_t *to)
{
    char err[256], sha[HADC_CONF_SHA_HEX];
    char *bytes = NULL;
    size_t len;

    if (!to)
        return -1;
    if (hadc_config_read_bytes(ctx->conf.base_path, HADC_CONF_MAX_BYTES, &bytes, &len, err,
                               sizeof(err)) != 0) {
        hadc_warn("conf: cannot read %s to push to %s: %s", ctx->conf.base_path, to->id, err);
        return -1;
    }
    hadc_config_sha256_bytes(bytes, len, sha);
    if (strcmp(sha, ctx->conf.sha256) != 0)
        hadc_info("conf: pushing %s as it is on disk (%s), not the loaded copy (%s)",
                  ctx->conf.base_path, sha, ctx->conf.sha256);

    json_t *m = build_conf_msg(ctx, HADC_MSG_CONF_SYNC, sha);
    if (!m) {
        free(bytes);
        return -1;
    }
    /* The document travels as a JSON string: reject what cannot round-trip
     * (a NUL byte truncates at the receiver's strlen, invalid UTF-8 makes
     * json_string fail) instead of pushing a document the digest check will
     * always reject. */
    if (memchr(bytes, '\0', len) != NULL) {
        hadc_warn("conf: %s contains NUL bytes; cannot sync it as a JSON document",
                  ctx->conf.base_path);
        json_decref(m);
        free(bytes);
        return -1;
    }
    json_t *jt = json_stringn(bytes, len);
    free(bytes);
    if (!jt) {
        hadc_warn("conf: %s is not valid UTF-8; cannot sync it as a JSON document",
                  ctx->conf.base_path);
        json_decref(m);
        return -1;
    }
    json_object_set_new(m, "conf_text", jt);
    if (send_to_member(ctx, to, m) != 0)
        return -1;
    hadc_info("conf: conf_sync (%s) sent to %s", sha, to->id);
    return 0;
}

int hadc_cluster_push_conf(hadc_ctx_t *ctx, const char *member_id)
{
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        const hadc_member_t *m = &ctx->conf.members[i];
        if (!strcmp(m->id, ctx->conf.self))
            continue;
        if (member_id && strcmp(m->id, member_id))
            continue;
        send_conf_sync(ctx, m);
    }
    return 0;
}

/* A member accepts the document only from the master: verify the digest, write
 * it to our own copy of the shared path (atomic, verified), reload — which
 * applies it live — and ack. */
static void conf_accept(hadc_ctx_t *ctx, const hadc_msg_t *msg)
{
    char err[256], sha[HADC_CONF_SHA_HEX];
    hadc_peer_t *p = peer_entry(ctx, msg->origin);

    if (!msg->conf_text) {
        hadc_warn("conf: conf_sync from %s carried no document; ignored", msg->origin);
        return;
    }
    if (memchr(msg->conf_text, '\0', msg->conf_text_len) != NULL) {
        hadc_warn("conf: document from %s contains NUL bytes; not written", msg->origin);
        return;
    }
    hadc_config_sha256_bytes(msg->conf_text, msg->conf_text_len, sha);
    if (!msg->conf_sha256[0] || strcmp(sha, msg->conf_sha256) != 0) {
        hadc_warn("conf: document from %s digests to %s, not the claimed %s; not written",
                  msg->origin, sha, msg->conf_sha256);
        return;
    }
    if (strcmp(sha, ctx->conf.sha256) == 0) {
        hadc_dbg("conf: document from %s matches what we already have; nothing to do",
                 msg->origin);
    } else if (hadc_config_write_text(ctx->conf.base_path, msg->conf_text, sha, err,
                                      sizeof(err)) != 0) {
        hadc_err("conf: %s", err);
        return;
    } else {
        hadc_info("conf: shared document from %s written to %s", msg->origin,
                  ctx->conf.base_path);
    }
    if (p)
        snprintf(p->conf_sha256, sizeof(p->conf_sha256), "%s", sha);
    if (strcmp(sha, ctx->conf.sha256) != 0)
        hadc_conf_reload(ctx, "conf_sync");

    json_t *ack = build_conf_msg(ctx, HADC_MSG_CONF_ACK, ctx->conf.sha256);
    send_to_member(ctx, member_by_id(ctx, msg->origin), ack);
}

/* Rebind the UDP transport after a reload changed the port or this node's
 * sync_address; 0 when nothing changed. */
int hadc_cluster_rebind(hadc_ctx_t *ctx)
{
    const hadc_member_t *self = NULL;

    for (size_t i = 0; i < ctx->conf.n_members; i++)
        if (!strcmp(ctx->conf.members[i].id, ctx->conf.self))
            self = &ctx->conf.members[i];
    if (!self) {
        if (ctx->conf.n_members == 0) {
            int old = udp_fd_swap(ctx, -1);
            if (old >= 0) {
                hadc_loop_del(ctx, old);
                close(old);
            }
            memset(&g_bound, 0, sizeof(g_bound));
            return 0;
        }
        hadc_warn("cluster: this node (%s) is not in the shared config members", ctx->conf.self);
        return -1;
    }
    if (ntohs(g_bound.sin_port) == ctx->conf.cluster.port &&
        memcmp(&g_bound.sin_addr, &self->sync_address, sizeof(self->sync_address)) == 0)
        return 0;

    /* Bind the new socket before dropping the old one: a failed rebind must
     * leave the current cluster transport in place. */
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        hadc_err("cluster: socket: %s", strerror(errno));
        return -1;
    }
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(ctx->conf.cluster.port),
                                .sin_addr = self->sync_address };
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        char abuf[INET_ADDRSTRLEN];
        hadc_err("cluster: bind %s:%u: %s", hadc_ipv4_format(addr.sin_addr, abuf, sizeof(abuf)),
                 (unsigned)ctx->conf.cluster.port, strerror(errno));
        close(fd);
        return -1;
    }
    fcntl(fd, F_SETFL, O_NONBLOCK);
    /* Register before swapping: if epoll add fails, keep the old transport
     * intact instead of leaving the node deaf to all cluster traffic. */
    if (hadc_loop_add(ctx, fd, udp_ready, 0) != 0) {
        hadc_err("cluster: cannot register rebound transport: %s", strerror(errno));
        close(fd);
        return -1;
    }
    int old = udp_fd_swap(ctx, fd);
    if (old >= 0) {
        hadc_loop_del(ctx, old);
        close(old);
    }
    g_bound = addr;
    {
        char abuf[INET_ADDRSTRLEN];
        hadc_info("cluster: transport rebound to %s:%u for node %s", hadc_ipv4_format(addr.sin_addr, abuf, sizeof(abuf)),
                  (unsigned)ctx->conf.cluster.port, ctx->conf.self);
    }
    return 1;
}

/* Slave pre-apply: adopt the master's lease state, apply via executor, ack. */
static void slave_adopt_and_ack(hadc_ctx_t *ctx, const hadc_msg_t *msg, json_t *vip_neighs, int is_full)
{
    hadc_desired_t desired;
    const hadc_member_t *master = member_by_id(ctx, msg->origin);

    HB_LOCK(ctx);
    ctx->lease = msg->lease;
    ctx->lease.version = msg->lease_version;
    HB_UNLOCK(ctx);
    /* Refresh the conntrack worker's owned-address snapshot: the lease IP may
     * have changed, and flow classification must not use the old one. */
    hadc_conntrack_notify_lease(ctx);
    hadc_maint_lock();
    if (vip_neighs)
        parse_vip_neighs(vip_neighs, ctx);
    else
        ctx->n_vip_neighs = 0;
    hadc_maint_unlock();
    /* Lease timers are absolute UTC anchors: no transit/snapshot aging needed. */
    hadc_executor_desired(ctx, &ctx->lease, &desired);
    hadc_executor_apply(ctx, &desired, hadc_lease_state_name(ctx->lease.state));
    ctx->acked_version = ctx->lease.version;
    hadc_persist_save(ctx);
    hadc_dhcpcore_write_lease_file(ctx, &ctx->lease); /* for renew-only duty */

    hadc_info("sync: %s v%llu adopted from %s; applied and acked",
              is_full ? "full_state" : "state_push",
              (unsigned long long)ctx->lease.version, msg->origin);

    json_t *ack = json_pack("{s:s, s:s, s:s, s:I, s:I}", "type", HADC_MSG_APPLY_ACK, "origin",
                             ctx->conf.self, "master_id", ctx->conf.designated_master,
                             "lease_version", (json_int_t)ctx->lease.version, "acked_version",
                             (json_int_t)ctx->acked_version);
    send_to_member(ctx, master, ack);
}

static void udp_ready(hadc_ctx_t *ctx, int fd)
{
    char buf[HADC_CONF_MAX_BYTES + 4096]; /* shared document cap + headroom */
    struct sockaddr_in from = {0};
    socklen_t fromlen = sizeof(from);
    ssize_t n = recvfrom(fd, buf, sizeof(buf) - 1, 0, (struct sockaddr *)&from, &fromlen);
    if (n <= 0)
        return;
    buf[n] = '\0';

    hadc_msg_t msg;
    json_t *m = NULL;
    if ((uint8_t)buf[0] == 0) { /* compact binary heartbeat (JSON starts with '{') */
        if (decode_bin_heartbeat(ctx, (const uint8_t *)buf, (size_t)n, &msg) != 0) {
            char abuf[INET_ADDRSTRLEN];
            hadc_warn("sync: malformed binary heartbeat from %s:%d (%zd bytes, ignored)",
                      hadc_ipv4_format(from.sin_addr, abuf, sizeof(abuf)), ntohs(from.sin_port), n);
            return;
        }
    } else {
        json_error_t jerr;
        m = json_loads(buf, 0, &jerr);
        if (!m) {
            char abuf[INET_ADDRSTRLEN];
            hadc_warn("sync: malformed datagram from %s:%d (ignored): %s",
                      hadc_ipv4_format(from.sin_addr, abuf, sizeof(abuf)), ntohs(from.sin_port), jerr.text);
            return;
        }
        load_msg_fields(ctx, m, &msg);
    }
    if (!msg.type) {
        char abuf[INET_ADDRSTRLEN];
        hadc_warn("sync: datagram from %s:%d carries no message type (ignored)",
                  hadc_ipv4_format(from.sin_addr, abuf, sizeof(abuf)), ntohs(from.sin_port));
        if (m)
            json_decref(m);
        return;
    }
    if (!sender_is_valid(ctx, &msg, &from, msg.type)) {
        if (m)
            json_decref(m);
        return;
    }
    int first_seen = peer_entry(ctx, msg.origin) == NULL;
    peer_touch(ctx, msg.origin); /* creates the peer on the first message */
    hadc_peer_t *p = peer_entry(ctx, msg.origin);

    /* timestamps: every message carries the sender's CLOCK_REALTIME ms; keep
     * the observed offset per peer (startup timesync + drift alarm below) */
    if (p && msg.ts_ms != 0 && strcmp(msg.origin, ctx->conf.self))
        p->clock_offset_ms = (int64_t)msg.ts_ms - (int64_t)hadc_realtime_ms();

    /* seen-nodes bitmap (heartbeats only): the sender's own heard-members view,
     * used by the quorum closure check; legacy bitmap-less frames stay unknown */
    if (p && msg.seen_bits_known && strcmp(msg.origin, ctx->conf.self)) {
        p->seen_bits = msg.seen_bits;
        p->seen_known = true;
    }

    /* Binary heartbeats have no room for graceful_restart_until_ms; only adopt
     * from JSON messages that carry the field explicitly. A window we discarded
     * at the startup gate is not adopted back (the announcing master may still
     * hold the window we announced before restarting). */
    if (m && msg.graceful_present &&
        msg.graceful_restart_until_ms != ctx->graceful_restart_until_ms &&
        msg.graceful_restart_until_ms != ctx->graceful_ignored_until_ms &&
        strcmp(msg.origin, ctx->conf.self)) {
        bool from_master = msg.master_id[0] && !strcmp(msg.origin, msg.master_id);
        bool from_designated = ctx->conf.designated_master[0] &&
            !strcmp(msg.origin, ctx->conf.designated_master);
        if (from_master || from_designated)
            graceful_adopt(ctx, msg.graceful_restart_until_ms, msg.origin);
    }

    if (!strcmp(msg.type, HADC_MSG_HEARTBEAT)) {
        static uint64_t last_drift_alarm_ms;
        hadc_dbg("sync: heartbeat from %s (master=%s, role=%s, version=%llu)", msg.origin,
                 msg.master_id[0] ? msg.master_id : "(none)",
                 msg.role[0] ? msg.role : "unknown", (unsigned long long)msg.lease_version);
        if (p) {
            snprintf(p->master_view, sizeof(p->master_view), "%s", msg.master_id);
            if (msg.role[0])
                snprintf(p->role_view, sizeof(p->role_view), "%s", msg.role);
        }

        /* A peer that names itself master is asserting the role. If we are the
         * master too, the higher priority (ties by id) wins; the loser demotes.
         * If we are a slave, follow the asserted master when our current one is
         * gone or has a lower priority. PROMOTING counts as asserting/active. */
        if (strcmp(msg.origin, ctx->conf.self) && !strcmp(msg.master_id, msg.origin) &&
            (role_claims_master(hadc_role_from_name(msg.role)))) {
            const hadc_member_t *om = member_by_id(ctx, msg.origin);
            if (hadc_role_claims_master(ctx->role)) {
                bool peer_wins = om && (om->priority > ctx->conf.priority ||
                    (om->priority == ctx->conf.priority &&
                     strcmp(om->id, ctx->conf.self) < 0));
                if (hadc_cluster_should_yield(ctx, om)) {
                    hadc_warn("cluster: %s also claims master; yielding (its priority %d, "
                              "ours %d)", msg.origin, om->priority, ctx->conf.priority);
                    hadc_cluster_promote(ctx, msg.origin);
                } else {
                    if (peer_wins)
                        hadc_info("cluster: %s also claims master; keeping the role during "
                                  "graceful restart", msg.origin);
                    else
                        hadc_info("cluster: %s also claims master; keeping the role (our priority "
                                  "%d, its %d)", msg.origin, ctx->conf.priority,
                                  om ? om->priority : 0);
                    propagate_role(ctx);
                }
            } else if (!hadc_cluster_graceful_active(ctx) &&
                       strcmp(msg.master_id, ctx->conf.designated_master) && role_is_master_ready(hadc_role_from_name(msg.role))) {
                const hadc_member_t *cur = member_by_id(ctx, ctx->conf.designated_master);
                bool take = !master_is_alive(ctx, ctx->conf.designated_master) ||
                    (ctx->conf.cluster.preempt && om &&
                     (!cur || beats(om, cur->id, cur->priority)));
                if (om && take) {
                    HB_LOCK(ctx); /* hb thread snapshots it for the wire under lock */
                    snprintf(ctx->conf.designated_master, HADC_NODE_ID_MAX, "%s", om->id);
                    HB_UNLOCK(ctx);
                    ctx->takeover_from[0] = '\0';
                    set_role(ctx, HADC_ROLE_SLAVE);
                    hadc_info("cluster: following master %s (was %s)", om->id,
                              cur ? cur->id : "(none)");
                    hadc_persist_save(ctx);
                }
            }
        }
        if (p && p->clock_offset_ms != 0 &&
            llabs(p->clock_offset_ms) > HADC_TIMESYNC_STEP_MS &&
            (strcmp(msg.origin, ctx->conf.designated_master) == 0 ||
             strcmp(msg.master_id, msg.origin) == 0) &&
            (uint64_t)hadc_now_ms() - last_drift_alarm_ms >=
                ctx->conf.cluster.election_deadline_ms) {
            last_drift_alarm_ms = (uint64_t)hadc_now_ms();
            hadc_warn("ALARM: master %s clock is %lld ms off ours (heartbeat ts); startup "
                      "timesync only, no runtime step",
                      msg.origin, (long long)p->clock_offset_ms);
        }
        /* Shared-config sync (plan §6): the master's copy is authoritative, so a
         * member whose digest differs asks for it, and a member that just showed
         * up gets it pushed. */
        if (ctx->role == HADC_ROLE_MASTER && strcmp(msg.origin, ctx->conf.self) && first_seen) {
            send_conf_sync(ctx, member_by_id(ctx, msg.origin));
        } else if (ctx->role == HADC_ROLE_SLAVE &&
                   !strcmp(msg.origin, ctx->conf.designated_master) &&
                   strcmp(ctx->conf.designated_master, ctx->conf.self) && msg.conf_sha256[0] &&
                   strcmp(msg.conf_sha256, ctx->conf.sha256) != 0) {
            hadc_info("conf: master's shared document is %s, ours is %s; requesting it",
                      msg.conf_sha256, ctx->conf.sha256);
            send_to_member(ctx, member_by_id(ctx, msg.origin),
                            build_conf_msg(ctx, HADC_MSG_CONF_REQ, ctx->conf.sha256));
        }
        if (ctx->role == HADC_ROLE_SLAVE && !strcmp(msg.origin, ctx->conf.designated_master) &&
            strcmp(ctx->conf.designated_master, ctx->conf.self)) {
            int gap = first_seen || msg.lease_version > ctx->lease.version + 1;
            if (gap) {
                hadc_info("sync: version gap (theirs=%llu ours=%llu%s); requesting full state",
                          (unsigned long long)msg.lease_version,
                          (unsigned long long)ctx->lease.version,
                          first_seen ? ", join" : "");
                json_t *req = json_pack("{s:s, s:s, s:s, s:I}", "type", HADC_MSG_FULL_STATE_REQ,
                                        "origin", ctx->conf.self, "master_id",
                                        ctx->conf.designated_master, "lease_version",
                                        (json_int_t)ctx->lease.version);
                send_to_member(ctx, member_by_id(ctx, msg.origin), req);
            }
        }
    } else if (!strcmp(msg.type, HADC_MSG_STATE_PUSH) || !strcmp(msg.type, HADC_MSG_FULL_STATE)) {
        if (ctx->role == HADC_ROLE_SLAVE && !strcmp(msg.origin, ctx->conf.designated_master))
            slave_adopt_and_ack(ctx, &msg, m ? json_object_get(m, "vip_neighbors") : NULL,
                                 !strcmp(msg.type, HADC_MSG_FULL_STATE));
        else
            hadc_info("sync: %s from %s version=%llu (ignored: role/master mismatch)", msg.type,
                      msg.origin, (unsigned long long)msg.lease_version);
    } else if (!strcmp(msg.type, HADC_MSG_APPLY_ACK)) {
        hadc_peer_t *ap = peer_entry(ctx, msg.origin);
        if (ap && msg.acked_version >= ap->acked_version)
            ap->acked_version = msg.acked_version;
        hadc_info("sync: apply-ack from %s acked_version=%llu", msg.origin,
                  (unsigned long long)msg.acked_version);
    } else if (!strcmp(msg.type, HADC_MSG_FULL_STATE_REQ)) {
        if (ctx->role == HADC_ROLE_MASTER && strcmp(msg.origin, ctx->conf.self)) {
            json_t *rep = build_msg(ctx, HADC_MSG_FULL_STATE, 1);
            send_to_member(ctx, member_by_id(ctx, msg.origin), rep);
            hadc_info("sync: full_state sent to %s", msg.origin);
        }
    } else if (!strcmp(msg.type, HADC_MSG_GRACEFUL)) {
        /* state adopted above */
    } else if (!strcmp(msg.type, HADC_MSG_CTL_PROMOTE)) {
        if (ctx->role == HADC_ROLE_MASTER && msg.new_master[0] &&
            member_by_id(ctx, msg.new_master)) {
            hadc_info("cluster: ctl_promote from %s requests master %s", msg.origin, msg.new_master);
            hadc_cluster_promote(ctx, msg.new_master);
        } else {
            hadc_dbg("cluster: ctl_promote from %s ignored (role=%s)", msg.origin, hadc_role_name(ctx->role));
        }
    } else if (!strcmp(msg.type, HADC_MSG_ROLE_CHANGE)) {
        /* A claim we already follow is a fixed point: do not re-log it or
         * re-propagate, or peers that agree keep echoing the same message to
         * each other (a storm of "master is now X" during a promote). */
        bool unchanged = msg.new_master[0] &&
                         !strcmp(msg.new_master, ctx->conf.designated_master);
        if (unchanged)
            hadc_dbg("sync: role_change from %s: master already %s", msg.origin, msg.new_master);
        else
            hadc_info("sync: role_change from %s: master is now %s", msg.origin, msg.new_master);
        if (hadc_cluster_graceful_active(ctx)) {
            if (!unchanged)
                hadc_info("cluster: role_change from %s ignored (graceful restart active)",
                          msg.origin);
        } else if (msg.new_master[0] && !unchanged &&
                   (member_by_id(ctx, msg.new_master) || !strcmp(msg.new_master, ctx->conf.self))) {
            age_peers(ctx);
            const hadc_member_t *claim = member_by_id(ctx, msg.new_master);
            bool ours = !strcmp(msg.new_master, ctx->conf.self);
            bool authority = !strcmp(msg.origin, ctx->conf.designated_master);
            const hadc_member_t *winner = best_alive(ctx, true);

            /* Plan §4: only the election winner's announcements (or a push from
               the master we already follow) move the role; a lower-ranked
               member's self-announcement must not demote the master. Without
               preemption, an existing live master is left alone. */
            bool accept = ours || authority;

            if (!accept && claim && winner && !strcmp(winner->id, claim->id))
                accept = ctx->conf.cluster.preempt || !master_is_alive(ctx, ctx->conf.designated_master);
            if (!accept && claim && winner && !strcmp(winner->id, claim->id))
                /* During the brief post-demote election cooldown, accept the
                   election winner (aged) even when preempt is off, so the
                   demote settles cluster-wide. Any other claim is still
                   rejected. (Handoff arms only g_handoff_until_ms, which gates
                   this node's own preempt/election, not this accept path.) */
                accept = (ctx->role == HADC_ROLE_SLAVE) &&
                    (uint64_t)hadc_now_ms() < g_no_elect_until_ms;

            if (!accept) {
                hadc_info("cluster: role_change from %s ignored (%s stays master)", msg.origin,
                          ctx->conf.designated_master[0] ? ctx->conf.designated_master : "(none)");
                propagate_role(ctx);
            } else {
                bool handoff = authority && strcmp(msg.origin, ctx->conf.self) != 0 &&
                               strcmp(msg.new_master, msg.origin) != 0;
                HB_LOCK(ctx); /* hb thread snapshots it for the wire under lock */
                snprintf(ctx->conf.designated_master, HADC_NODE_ID_MAX, "%s", msg.new_master);
                HB_UNLOCK(ctx);
                if (handoff)
                    g_handoff_until_ms = (uint64_t)hadc_now_ms() + 60000;
                /* Seamless takeover: when we are being promoted by another live
                 * peer (the node that just handed master over to us), record it
                 * as the handshake peer: promotion prepares locally, signals it
                 * via takeover_prep, and defers GARP + ready until it acks the
                 * installed /+1 steering routes (or the budget expires). A
                 * self-originated election has no handshake peer and keeps the
                 * immediate-GARP behavior. */
                snprintf(ctx->takeover_from, sizeof(ctx->takeover_from), "%s",
                         (ours && handoff && strcmp(msg.origin, ctx->conf.self))
                             ? msg.origin : "");
                if (ours && !handoff) {
                    /* no handshake to wait for */
                    ctx->promotion_finalize_at_ms = 0;
                    ctx->promotion_ack_pending = false;
                    ctx->promotion_route_wait_since_ms = 0;
                }
                /* Adopt self-mastery via the full promotion flow so dataplane and
                 * the DHCP engine are started; never jump straight to MASTER.
                 * When yielding mastership, enter DEMOTING so VIPs drop immediately
                 * but public IP and default route are held for the handoff window. */
                /* PROMOTING is only meaningful with a live demoting peer to
                 * handshake with; a dead-master claim goes straight to MASTER. */
                set_role(ctx, ours ? (handoff ? HADC_ROLE_PROMOTING : HADC_ROLE_MASTER)
                                   : (hadc_role_claims_master(ctx->role))
                                         ? HADC_ROLE_DEMOTING
                                         : HADC_ROLE_SLAVE);
                hadc_persist_save(ctx);
            }
        }
    } else if (!strcmp(msg.type, HADC_MSG_TAKEOVER_PREP)) {
        /* The node we handed off to has prepared locally (public IP/routing
         * verified, VIPs assigned without GARP) and asks us to steer via the
         * /+1 routes. The routes are installed on this node's demote-hold
         * apply; ack with what we can actually deliver (SEAMLESS_TAKEOVER.md). */
        if (strcmp(msg.origin, ctx->conf.self) && ctx->role == HADC_ROLE_DEMOTING &&
            ctx->handoff_forward_hold && ctx->handoff_target[0] &&
            !strcmp(msg.origin, ctx->handoff_target)) {
            bool steered = ctx->demote_route_via_new_master_active && ctx->steering_routes_ready;
            json_t *ack = build_msg(ctx, HADC_MSG_TAKEOVER_ACK, 0);
            if (ack) {
                json_object_set_new(ack, "steered", json_boolean(steered));
                send_to_member(ctx, member_by_id(ctx, msg.origin), ack);
            }
            hadc_info("seamless: takeover_prep from %s (the node we handed off to); acked steered=%s",
                      msg.origin, steered ? "yes" : "no");
        } else {
            hadc_dbg("cluster: takeover_prep from %s ignored (we are not holding for it)",
                     msg.origin);
        }
    } else if (!strcmp(msg.type, HADC_MSG_TAKEOVER_ACK)) {
        if (ctx->role == HADC_ROLE_PROMOTING && ctx->takeover_from[0] &&
            !strcmp(msg.origin, ctx->takeover_from)) {
            hadc_info("seamless: takeover_ack from %s (steered=%s); completing promotion",
                      msg.origin, msg.steered ? "yes" : "no");
            hadc_promotion_finalize_complete(ctx,
                msg.steered ? "takeover-ack" : "takeover-ack-unsteered");
        } else {
            hadc_dbg("cluster: takeover_ack from %s ignored (not awaiting it)", msg.origin);
        }
    } else if (!strcmp(msg.type, HADC_MSG_CONF_SYNC)) {
        if (strcmp(msg.origin, ctx->conf.self) && !strcmp(msg.origin, ctx->conf.designated_master))
            conf_accept(ctx, &msg);
        else
            hadc_info("conf: conf_sync from %s ignored (only %s is authoritative for it)",
                      msg.origin, ctx->conf.designated_master);
    } else if (!strcmp(msg.type, HADC_MSG_CONF_REQ)) {
        if (ctx->role == HADC_ROLE_MASTER && !strcmp(msg.master_id, ctx->conf.self) &&
            strcmp(msg.origin, ctx->conf.self))
            send_conf_sync(ctx, member_by_id(ctx, msg.origin));
        else
            hadc_info("conf: conf_req from %s ignored (we are not the master)", msg.origin);
    } else if (!strcmp(msg.type, HADC_MSG_CONF_ACK)) {
        hadc_peer_t *cp = peer_entry(ctx, msg.origin);
        if (cp)
            snprintf(cp->conf_sha256, sizeof(cp->conf_sha256), "%s", msg.conf_sha256);
        hadc_info("conf: %s acked shared document %s", msg.origin, msg.conf_sha256);
    } else {
        hadc_warn("sync: unknown message type '%s' from %s", msg.type, msg.origin);
    }
    if (m) /* load_msg_fields borrows strings from the parsed JSON */
        json_decref(m);
}

int hadc_cluster_init(hadc_ctx_t *ctx)
{
    g_ctx = ctx;
    g_cluster_start_ms = (uint64_t)hadc_now_ms();

    ctx->udp_fd = -1;
    g_hb_fd = -1;
    memset(&g_bound, 0, sizeof(g_bound));
    if (ctx->conf.n_members == 0) {
        hadc_info("cluster: standalone mode (no members configured); heartbeat transport disabled");
        return 0;
    }

    const hadc_member_t *self = NULL;
    for (size_t i = 0; i < ctx->conf.n_members; i++)
        if (!strcmp(ctx->conf.members[i].id, ctx->conf.self))
            self = &ctx->conf.members[i];
    if (!self) {
        hadc_err("cluster: this node (%s) is not in the shared config members", ctx->conf.self);
        return -1;
    }

    ctx->udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (ctx->udp_fd < 0) {
        hadc_err("cluster: socket: %s", strerror(errno));
        return -1;
    }
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(ctx->conf.cluster.port),
                                .sin_addr = self->sync_address };
    if (bind(ctx->udp_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        char abuf[INET_ADDRSTRLEN];
        hadc_err("cluster: bind %s:%u: %s", hadc_ipv4_format(addr.sin_addr, abuf, sizeof(abuf)),
                 (unsigned)ctx->conf.cluster.port, strerror(errno));
        close(ctx->udp_fd);
        ctx->udp_fd = -1;
        return -1;
    }
    fcntl(ctx->udp_fd, F_SETFL, O_NONBLOCK);
    if (hadc_loop_add(ctx, ctx->udp_fd, udp_ready, 0) != 0) {
        hadc_err("cluster: registering transport fd with the event loop failed");
        close(ctx->udp_fd);
        ctx->udp_fd = -1;
        return -1;
    }
    g_bound = addr;
    g_hb_fd = fcntl(ctx->udp_fd, F_DUPFD_CLOEXEC, 0);
    if (g_hb_fd < 0)
        hadc_warn("cluster: heartbeat fd dup failed: %s", strerror(errno));
    {
        char abuf[INET_ADDRSTRLEN];
        hadc_info("cluster: transport bound to %s:%u for node %s (v1 unauthenticated trusted LAN)",
                  hadc_ipv4_format(self->sync_address, abuf, sizeof(abuf)), (unsigned)ctx->conf.cluster.port, ctx->conf.self);
    }
    return 0;
}

/* Age the per-member view from the heartbeat deadline. A peer that has never
 * been seen is not alive; a peer whose last heartbeat is older than the
 * deadline is not alive either. */
static void age_peers(hadc_ctx_t *ctx)
{
    uint64_t now = (uint64_t)hadc_now_ms();
    uint32_t deadline;
    uint32_t flush_rids[HADC_MEMBERS_MAX];
    struct in_addr flush_ips[HADC_MEMBERS_MAX];
    size_t n_flush = 0;
    HB_LOCK(ctx); /* the hb thread snapshots peer liveness for the seen bitmap */
    deadline = ctx->conf.cluster.election_deadline_ms;
    if (deadline == 0)
        deadline = 6000;
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        hadc_peer_t *p = &ctx->peers[i];
        bool was_alive = p->alive;
        if (p->last_seen_ms == 0) {
            p->alive = false;
            continue;
        }
        p->alive = now - p->last_seen_ms <= deadline;
        if (was_alive && !p->alive && ctx->conf.members[i].sync_address.s_addr) {
            flush_rids[n_flush] = ntohl(ctx->conf.members[i].sync_address.s_addr);
            flush_ips[n_flush] = ctx->conf.members[i].sync_address;
            n_flush++;
        }
    }
    HB_UNLOCK(ctx);
    /* Fast OSPF convergence: the cluster heartbeat is our fast failure detector,
     * so a peer we just declared dead has its LSAs flushed with MaxAge
     * (router-id == member sync_address, the config fallback default) instead
     * of waiting out the OSPF dead timer. Done after HB_UNLOCK: the OSPF thread
     * takes the OSPF->HB order, so we must not take it HB->OSPF. Skipped during
     * a graceful restart, where the LSDB must not move. */
    if (n_flush && !hadc_cluster_graceful_active(ctx)) {
        for (size_t i = 0; i < n_flush; i++) {
            hadc_ospf_flush_lsas_of_rid(flush_rids[i]);
            hadc_ospf_flush_lsas_of_peer(flush_ips[i]);
        }
    }
}

static size_t alive_members(hadc_ctx_t *ctx)
{
    size_t n = 1; /* self */

    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        const hadc_member_t *m = &ctx->conf.members[i];
        if (!strcmp(m->id, ctx->conf.self))
            continue;
        if (ctx->peers[i].alive)
            n++;
    }
    return n;
}

static bool master_is_alive(hadc_ctx_t *ctx, const char *id)
{
    if (!id || !*id)
        return false;
    if (!strcmp(id, ctx->conf.self))
        /* We are only alive-as-master when we actually hold the role. A slave
         * whose stale designated_master is itself must not count as a live
         * master: that would stop it following the real master, syncing state
         * and ever failing over. */
        return hadc_role_claims_master(ctx->role);
    int idx = member_index(ctx, id); /* one scan, then index-aligned peers[] */
    return idx >= 0 && (size_t)idx < HADC_MEMBERS_MAX && ctx->peers[idx].alive;
}

/* (priority, ties by lowest node id) ordering from plan §4: does a outrank
 * the member b_id/b_prio? */
static bool beats(const hadc_member_t *a, const char *b_id, int b_prio)
{
    return a->priority > b_prio ||
        (a->priority == b_prio && strcmp(a->id, b_id) < 0);
}

/* Quorum closure via the heartbeat seen-nodes bitmap: a direct-view majority
 * (ourselves plus the peers we hear) is only safe when the view is provably
 * closed — every member we hear must report a seen set that is a subset of our
 * own. A heard peer that reports seeing nodes we cannot see means a shared
 * witness: the same node can sit in two "majorities", so another side may hold
 * the role and promotion must not fire. A heard peer with no reported bitmap
 * (legacy sender) makes the closure unprovable and blocks promotion. */
static bool quorum_closure_ok(const hadc_ctx_t *ctx)
{
    int self_idx = member_index(ctx, ctx->conf.self);
    uint64_t view = self_idx >= 0 ? (1ULL << (uint64_t)self_idx) : 0;
    for (size_t i = 0; i < ctx->conf.n_members; i++)
        if (ctx->peers[i].alive)
            view |= 1ULL << (uint64_t)i;
    if (__builtin_popcountll(view) * 2 <= (int)ctx->conf.n_members)
        return false; /* not a majority of the full membership */
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        if (i == (size_t)self_idx || !(view & (1ULL << (uint64_t)i)))
            continue; /* our own view is the baseline; unseen peers cannot vote */
        if (!ctx->peers[i].seen_known)
            return false; /* mixed-version sender: closure unprovable */
        if (ctx->peers[i].seen_bits & ~view)
            return false; /* heard peer sees someone we do not: shared witness */
    }
    return true;
}

/* Highest-priority live member; ties by lowest node id. include_self selects
 * whether this node counts as live (the election winner always includes it). */
static const hadc_member_t *best_alive(hadc_ctx_t *ctx, bool include_self)
{
    const hadc_member_t *best = NULL;

    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        const hadc_member_t *m = &ctx->conf.members[i];
        bool alive = !strcmp(m->id, ctx->conf.self) ? include_self : ctx->peers[i].alive;

        if (!alive)
            continue;
        if (!best || beats(m, best->id, best->priority))
            best = m;
    }
    return best;
}

/* Built-in failover: the designated master stopped heartbeating, we have
 * quorum, and this node is the highest-priority live member. */
static void failover_check(hadc_ctx_t *ctx)
{
    uint64_t now = (uint64_t)hadc_now_ms();
    uint32_t deadline = ctx->conf.cluster.election_deadline_ms;
    const hadc_member_t *winner;

    if (hadc_cluster_graceful_active(ctx))
        return;
    if (ctx->role != HADC_ROLE_SLAVE)
        return;
    if (ctx->conf.n_members <= 1)
        return; /* single-node bootstrap is elect_check's job */
    if (!ctx->conf.designated_master[0])
        return;
    /* A self designation on a slave is a leftover from a persisted master role
     * that was normalized to slave at startup. Do not treat it as a live master
     * (that would disable failover and the follow path forever): it is handled
     * as an unseen master below, exactly like a master that never answered. */
    bool designated_self = !strcmp(ctx->conf.designated_master, ctx->conf.self);
    if (deadline == 0)
        deadline = 6000;
    if (now < g_no_elect_until_ms)
        return;

    hadc_peer_t *mp = designated_self ? NULL : peer_entry(ctx, ctx->conf.designated_master);
    bool master_dead;
    if (mp && mp->last_seen_ms != 0)
        master_dead = now - mp->last_seen_ms > deadline;
    else
        master_dead = now - g_cluster_start_ms > deadline;
    if (!master_dead)
        return;

    if (ctx->conf.cluster.quorum == HADC_QUORUM_MAJORITY) {
        if (alive_members(ctx) * 2 <= ctx->conf.n_members) {
            static uint64_t last_alarm_ms;
            if (now - last_alarm_ms >= deadline) {
                last_alarm_ms = now;
                hadc_warn("ALARM: master %s is down but only %zu/%zu members are alive; "
                          "no quorum, not promoting",
                          ctx->conf.designated_master, alive_members(ctx),
                          ctx->conf.n_members);
            }
            return;
        }
        if (!quorum_closure_ok(ctx)) {
            /* majority that is not a closed view is a shared-witness partition:
             * the node we share with another group can make both sides a
             * "majority", so a second master would not be settled by us alone */
            log_refusal_once(HADC_LOG_INFO,
                             "cluster: failover deferred: majority view not closed (a heard peer "
                             "reports nodes we do not see); shared-witness partition, not promoting");
            return;
        }
    }

    winner = best_alive(ctx, true);
    if (!winner || strcmp(winner->id, ctx->conf.self) != 0)
        return;

    /* Never promote into a live peer that is already asserting itself as
     * master, and only promote once every other live peer is confirmed
     * demoted (slave) so no non-slave node is left in the cluster. */
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        hadc_peer_t *p = &ctx->peers[i];
        if (!strcmp(ctx->conf.members[i].id, ctx->conf.self))
            continue;
        if (p->alive && !strcmp(p->master_view, ctx->conf.members[i].id) && (strcmp(p->role_view, "master")==0 || strcmp(p->role_view, "promoting")==0))
            return;
        if (p->alive && strcmp(p->role_view, "slave") != 0 && strcmp(p->role_view, "demoting") != 0) {
            hadc_info("cluster: failover deferred: %s not confirmed demoted (role=%s)",
                      ctx->conf.members[i].id,
                      p->role_view[0] ? p->role_view : "unknown");
            return;
        }
    }

    hadc_info("cluster: failover: master %s missed the %ums deadline; promoting self "
              "(priority %d, %zu/%zu alive)",
              ctx->conf.designated_master, deadline, ctx->conf.priority,
              alive_members(ctx), ctx->conf.n_members);
    hadc_cluster_promote(ctx, ctx->conf.self);
}

/* Edge-triggered refusal logging (main loop only): the preempt path retries every
 * heartbeat tick, so a persistent refusal must not log per tick — the line fires
 * when the refusal reason changes, and once more when it clears. */
static void log_refusal_once(hadc_log_level_t level, const char *msg)
{
    static char last[256];

    if (strcmp(last, msg) == 0)
        return;
    snprintf(last, sizeof(last), "%s", msg);
    hadc_log(level, "%s", msg);
}

/* Preemption resend interval: the handover request is one datagram on an
 * unreliable transport, so it is retried while the incumbent still asserts
 * master. */
#define HADC_PREEMPT_REQUEST_MS 1000

/* Preemption (cluster.preempt, plan §4): when enabled, the cluster converges
 * on the highest-priority live member: a live slave that outranks the current
 * master takes the role over. Only acts when the current master is alive
 * (the dead-master path is failover_check's job); the ordering is a total
 * order, so this cannot ping-pong.
 *
 * While the incumbent still asserts master we ask it to hand over via
 * ctl_promote (the same path ctl promote uses) instead of promoting locally:
 * hadc_cluster_promote refuses while a live peer reports role=master, and the
 * incumbent's role_change then drives the seamless-takeover handshake back to
 * us. If the incumbent already stepped down but its role_change was lost, we
 * complete the preemption locally once it is confirmed slave. */
static void preempt_check(hadc_ctx_t *ctx)
{
    const hadc_member_t *self, *cur;
    static uint64_t last_request_ms;

    if (hadc_cluster_graceful_active(ctx))
        return;
    if (ctx->role != HADC_ROLE_SLAVE)
        return;
    if ((uint64_t)hadc_now_ms() < g_no_elect_until_ms ||
        (uint64_t)hadc_now_ms() < g_handoff_until_ms)
        return;
    if (!ctx->conf.designated_master[0] ||
        !strcmp(ctx->conf.designated_master, ctx->conf.self))
        return;
    cur = member_by_id(ctx, ctx->conf.designated_master);
    if (!cur)
        return;
    const hadc_peer_t *p = peer_entry(ctx, ctx->conf.designated_master);
    if (!p || !p->alive)
        return; /* not alive: the election's job */
    self = member_by_id(ctx, ctx->conf.self);
    if (!self || !beats(self, cur->id, cur->priority))
        return;

    /* Every other live peer must have settled as slave before we move. */
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        const hadc_peer_t *pp = &ctx->peers[i];
        if (!strcmp(ctx->conf.members[i].id, ctx->conf.self) ||
            !strcmp(ctx->conf.members[i].id, cur->id))
            continue;
        if (pp->alive && strcmp(pp->role_view, "slave") != 0)
            return;
    }

    bool asserting = !strcmp(p->master_view, cur->id) &&
        (!strcmp(p->role_view, "master") || !strcmp(p->role_view, "promoting"));
    if (asserting) {
        uint64_t now = (uint64_t)hadc_now_ms();
        if (last_request_ms && now - last_request_ms < HADC_PREEMPT_REQUEST_MS)
            return;
        last_request_ms = now; /* rate-limit retries, including failed sends */
        json_t *msg = json_pack("{s:s, s:s, s:s, s:I, s:s}", "type", HADC_MSG_CTL_PROMOTE,
                                "origin", ctx->conf.self, "master_id", cur->id,
                                "lease_version", (json_int_t)ctx->lease.version,
                                "new_master", ctx->conf.self);
        if (send_to_member(ctx, cur, msg) == 0)
            hadc_info("cluster: preempt: requested handover from live master %s "
                      "(priority %d outranks %d)", cur->id, self->priority, cur->priority);
        return;
    }
    if (!strcmp(p->role_view, "slave")) {
        char m[256];
        snprintf(m, sizeof(m), "cluster: preempt: promoting self (priority %d outranks live master %s (%d))",
                 self->priority, cur->id, cur->priority);
        log_refusal_once(HADC_LOG_INFO, m);
        hadc_cluster_promote(ctx, ctx->conf.self);
    }
}

/* Slow-cadence gateway-MAC refresh (master): netlink observe can be costly, so
 * this runs from periodic maintenance/events rather than every heartbeat tick.
 * On change, persist and push state so members hold it before a failover. */
void hadc_cluster_gateway_mac_refresh(hadc_ctx_t *ctx)
{
    /* Runs on the maintenance worker; snapshot the fields the main loop also
     * writes under hb_lock before doing the (slow) netlink observation. */
    HB_LOCK(ctx);
    hadc_role_t role_snap = ctx->role;
    bool is_master = (role_snap == HADC_ROLE_MASTER);
    hadc_lease_t lease_snap = ctx->lease;
    bool standalone = (ctx->conf.n_members == 0);
    HB_UNLOCK(ctx);
    if (!is_master || lease_snap.gateway.s_addr == 0)
        return;
    uint64_t now = (uint64_t)hadc_now_ms();
    bool key_changed = lease_snap.gateway.s_addr != g_last_gw_mac_gw ||
                       lease_snap.version != g_last_gw_mac_lease_ver ||
                       (int)role_snap != g_last_gw_mac_role;
    if (!key_changed && now - g_last_gw_mac_ms < 30000)
        return;
    uint8_t mac[HADC_MAC_LEN];
    if (hadc_executor_observe_gw_mac(ctx, mac) != 0)
        return;
    g_last_gw_mac_ms = now;
    g_last_gw_mac_gw = lease_snap.gateway.s_addr;
    g_last_gw_mac_lease_ver = lease_snap.version;
    g_last_gw_mac_role = (int)role_snap;
    if (lease_snap.gw_mac_valid && hadc_mac_equal(lease_snap.gw_mac, mac))
        return;
    HB_LOCK(ctx);
    memcpy(ctx->lease.gw_mac, mac, sizeof(mac));
    ctx->lease.gw_mac_valid = true;
    lease_snap = ctx->lease;
    HB_UNLOCK(ctx);
    {
        char gwbuf[INET_ADDRSTRLEN];
        hadc_info("cluster: gateway %s lladdr %02x:%02x:%02x:%02x:%02x:%02x cached%s",
                  hadc_ipv4_format(lease_snap.gateway, gwbuf, sizeof(gwbuf)), mac[0], mac[1], mac[2], mac[3],
                  mac[4], mac[5], standalone ? "" : "; pushing state");
    }
    hadc_persist_save(ctx);
    if (!standalone)
        hadc_cluster_push_state(ctx, &lease_snap);
}

/* Periodic graceful-restart keepalive/expiry handling. The active window is
 * broadcast on transitions and here at a slow cadence instead of every heartbeat
 * tick; expiry is detected and persisted once. */
void hadc_cluster_graceful_keepalive(hadc_ctx_t *ctx)
{
    HB_LOCK(ctx);
    uint64_t until = ctx->graceful_restart_until_ms;
    size_t n_members = ctx->conf.n_members;
    HB_UNLOCK(ctx);
    if (!until)
        return;
    if (!hadc_cluster_graceful_active(ctx)) {
        /* expired: lazily cleared above; persist once */
        hadc_info("cluster: graceful restart window expired");
        hadc_persist_save(ctx);
        return;
    }
    if (n_members != 0)
        hadc_cluster_broadcast_graceful(ctx);
}

uint32_t hadc_cluster_maint_interval_ms(const hadc_ctx_t *ctx)
{
    uint32_t interval_ms = 500;
    uint32_t dl = ctx->conf.cluster.election_deadline_ms;
    if (dl == 0)
        dl = 6000;
    if (dl / 2 < interval_ms)
        interval_ms = dl / 2;
    if (interval_ms < 100)
        interval_ms = dl < 100 ? (dl ? dl : 100) : 100;
    if (interval_ms > 1000)
        interval_ms = 1000;
    return interval_ms;
}

/* Cluster maintenance tick: called from the maintenance timer on every role.
 * Heartbeat send cadence and the stall watchdog run on the hb thread; this does
 * lightweight peer aging/failover/election. Heavy netlink/persist/fanout runs
 * from periodic maintenance. */
void hadc_cluster_heartbeat(hadc_ctx_t *ctx)
{
    size_t n_members;
    bool preempt;

    HB_LOCK(ctx);
    n_members = ctx->conf.n_members;
    preempt = ctx->conf.cluster.preempt;
    HB_UNLOCK(ctx);

    if (n_members == 0) {
        hadc_cluster_elect_check(ctx);
        return;
    }

    /* The heartbeat send cadence and the self-monitor watchdog run on their own
     * thread (hb_thread_main), so they are never blocked by this loop's work.
     * Here we only do the main-loop maintenance that mutates shared state. */
    age_peers(ctx);
    failover_check(ctx);
    if (preempt)
        preempt_check(ctx);
    hadc_cluster_elect_check(ctx);
}

/* Default-role bootstrap election: with default_role=master and no master
 * known, a node self-promotes when it is a single node, when every member is
 * alive and none is master (all slaves), or once cluster_timeout_ms has
 * elapsed (partial view: dual-master partitions still alarm). Election is by
 * priority (mirrored in the shared config), ties by lowest node id; the winner
 * announces via the normal role_change propagation path. */
void hadc_cluster_elect_check(hadc_ctx_t *ctx)
{
    bool all_alive, timeout_path;
    const char *winner;
    int wprio;

    if (hadc_cluster_graceful_active(ctx))
        return;
    if (ctx->conf.n_members == 0) {
        if (ctx->role != HADC_ROLE_MASTER)
            hadc_cluster_promote(ctx, ctx->conf.self);
        return;
    }
    if (!ctx->conf.default_role_master)
        return;
    if ((uint64_t)hadc_now_ms() < g_no_elect_until_ms ||
        (uint64_t)hadc_now_ms() < g_handoff_until_ms)
        return;
    if (ctx->conf.designated_master[0] != '\0')
        return; /* a master is known: configured or elected */
    if (ctx->role != HADC_ROLE_SLAVE)
        return;

    all_alive = true;
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        const hadc_peer_t *p;
        if (!strcmp(ctx->conf.members[i].id, ctx->conf.self))
            continue;
        p = &ctx->peers[i];
        if (!p->alive)
            all_alive = false;
    }
    timeout_path = ctx->conf.cluster.cluster_timeout_ms > 0 &&
        (uint64_t)hadc_now_ms() - g_cluster_start_ms >=
            ctx->conf.cluster.cluster_timeout_ms;
    if (!all_alive && !timeout_path)
        return;

    winner = ctx->conf.self;
    wprio = ctx->conf.priority;
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        const hadc_member_t *m = &ctx->conf.members[i];
        const hadc_peer_t *p;
        if (!strcmp(m->id, ctx->conf.self))
            continue;
        p = &ctx->peers[i];
        if (!p->alive)
            continue; /* not visible: cannot vote in its absence */
        if (beats(m, winner, wprio)) {
            wprio = m->priority;
            winner = m->id;
        }
    }
    if (strcmp(winner, ctx->conf.self) != 0)
        return;

    /* Election only elects when no live peer already asserts master and every
     * live peer is confirmed demoted (slave); a live claimant is followed
     * instead and unknown/non-slave roles mean demotion is not yet confirmed. */
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        const hadc_peer_t *p;
        if (!strcmp(ctx->conf.members[i].id, ctx->conf.self))
            continue;
        p = &ctx->peers[i];
        if (p->alive && !strcmp(p->master_view, ctx->conf.members[i].id) && (strcmp(p->role_view, "master")==0 || strcmp(p->role_view, "promoting")==0))
            return;
        if (p->alive && strcmp(p->role_view, "slave") != 0 && strcmp(p->role_view, "demoting") != 0)
            return;
    }

    hadc_info("cluster: default-role election: promoting self (priority %d, %s)", wprio,
              all_alive ? "all members alive" : "cluster timeout elapsed");
    hadc_cluster_promote(ctx, ctx->conf.self);
}

void hadc_cluster_announce_role(hadc_ctx_t *ctx)
{
    propagate_role(ctx);
}

/* Send a role_change cluster-wide (plan §4: every role change propagates). */
static void propagate_role(hadc_ctx_t *ctx)
{
    if (ctx->udp_fd < 0)
        return;
    json_t *m = json_pack("{s:s, s:s, s:s, s:I, s:s, s:I}", "type", HADC_MSG_ROLE_CHANGE, "origin",
                          ctx->conf.self, "master_id", ctx->conf.designated_master,
                          "lease_version", (json_int_t)ctx->lease.version, "new_master",
                          ctx->conf.designated_master, "graceful_restart_until_ms",
                          (json_int_t)ctx->graceful_restart_until_ms);
    send_json_all(ctx, m, "role_change");
}

int hadc_cluster_startup_gate(hadc_ctx_t *ctx)
{
    char claim[HADC_NODE_ID_MAX];
    bool graceful;

    if (!hadc_role_claims_master(ctx->role))
        return 0;
    if (!cluster_startup_claim(ctx, claim, sizeof(claim)))
        return 0;
    const hadc_member_t *c = member_by_id(ctx, claim);
    const hadc_member_t *self = NULL;
    for (size_t i = 0; i < ctx->conf.n_members; i++)
        if (!strcmp(ctx->conf.members[i].id, ctx->conf.self))
            self = &ctx->conf.members[i];
    if (!c || !self || !beats(c, ctx->conf.self, ctx->conf.priority))
        return 0;
    /* A graceful restart resumes the persisted role, but it must never resume a
     * second master: a live peer that outranks us and asserted itself wins. The
     * gate runs before the dataplane is initialized, so during a graceful start
     * the role is applied directly (no role hook); the startup pass below then
     * applies the slave desired state and notifies the subsystems. */
    graceful = hadc_cluster_graceful_active(ctx);
    HB_LOCK(ctx); /* hb thread snapshots it for the wire under lock */
    snprintf(ctx->conf.designated_master, sizeof(ctx->conf.designated_master), "%s", c->id);
    if (graceful) {
        ctx->role = HADC_ROLE_SLAVE;
        ctx->promotion_pending = false;
        ctx->promotion_finalize_at_ms = 0;
        ctx->promotion_ack_pending = false;
        ctx->promotion_route_wait_since_ms = 0;
        ctx->takeover_from[0] = '\0';
        /* This node is no longer the restarting master, so its graceful window
         * must not keep suppressing its own failover if the adopted master dies
         * before the window expires. Cleared locally only (peers keep theirs);
         * the discarded deadline is remembered so the master re-announcing that
         * same window cannot restore it here. */
        ctx->graceful_ignored_until_ms = ctx->graceful_restart_until_ms;
        ctx->graceful_restart_until_ms = 0;
    }
    HB_UNLOCK(ctx);
    if (!graceful)
        set_role(ctx, HADC_ROLE_SLAVE);
    hadc_info("startup: live master %s outranks us (%d > %d); following it instead of "
              "resuming master%s", c->id, c->priority, ctx->conf.priority,
              graceful ? " (graceful)" : "");
    return 1;
}

/* Before this node becomes master, verify every other cluster member is
 * demoted (slave) and not asserting itself as master. A peer that is not
 * currently alive cannot be asserting master; alive peers must report the
 * slave role and must not claim master in their heartbeat view. During a
 * graceful restart promotion need not wait for demotion confirmation. */
static bool cluster_all_others_demoted(hadc_ctx_t *ctx)
{
    if (hadc_cluster_graceful_active(ctx))
        return true;
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        const hadc_member_t *m = &ctx->conf.members[i];
        const hadc_peer_t *p;

        if (!strcmp(m->id, ctx->conf.self))
            continue;
        p = &ctx->peers[i];
        if (!p->alive)
            continue;
        if (!strcmp(p->role_view, "master") || !strcmp(p->role_view, "promoting") || (!strcmp(p->master_view, m->id) && strcmp(p->role_view, "slave") && strcmp(p->role_view, "demoting"))) {
            char m2[256];
            snprintf(m2, sizeof(m2), "cluster: cannot promote: %s is not demoted (role=%s master_view=%s)",
                     m->id, p->role_view[0] ? p->role_view : "unknown",
                     p->master_view[0] ? p->master_view : "(none)");
            log_refusal_once(HADC_LOG_INFO, m2);
            return false;
        }
        if (strcmp(p->role_view, "slave") != 0 && strcmp(p->role_view, "demoting") != 0) {
            char m2[256];
            snprintf(m2, sizeof(m2), "cluster: cannot promote: %s role not confirmed slave yet (role=%s)",
                     m->id, p->role_view[0] ? p->role_view : "unknown");
            log_refusal_once(HADC_LOG_INFO, m2);
            return false;
        }
    }
    return true;
}

int hadc_cluster_promote(hadc_ctx_t *ctx, const char *new_master_id)
{
    const char *target = (new_master_id && *new_master_id) ? new_master_id : ctx->conf.self;
    bool handoff = strcmp(target, ctx->conf.self) != 0;
    if (handoff && !member_by_id(ctx, target)) {
        hadc_warn("cluster: promote(%s) refused: no such cluster member", target);
        return -1;
    }

    if (!strcmp(ctx->conf.designated_master, target) &&
        ((handoff && (ctx->role == HADC_ROLE_SLAVE || ctx->role == HADC_ROLE_DEMOTING)) ||
         (!handoff && (hadc_role_claims_master(ctx->role))))) {
        hadc_dbg("cluster: promote(%s) is idempotent (already master/promoting)", target);
        return 0;
    }
    if (hadc_cluster_graceful_active(ctx)) {
        hadc_info("cluster: promote(%s) refused (graceful restart active)", target);
        return -1;
    }
    /* Becoming master requires a unanimous demoted view of all other members:
     * only promote once every alive peer is confirmed slave and no peer asserts
     * master. Handoffs make this node a slave and are not a self-promotion. */
    if (!handoff && !cluster_all_others_demoted(ctx)) {
        char m[256];
        snprintf(m, sizeof(m), "cluster: promote(%s) refused: not all cluster members are demoted slaves",
                 target);
        log_refusal_once(HADC_LOG_WARN, m);
        return -1;
    }
    HB_LOCK(ctx); /* hb thread snapshots it for the wire under lock */
    snprintf(ctx->conf.designated_master, HADC_NODE_ID_MAX, "%s", target);
    HB_UNLOCK(ctx);
    if (handoff) {
        if (hadc_role_claims_master(ctx->role)) {
            /* Controlled handoff: keep public IP/routing and forwarding briefly so
             * in-flight traffic and return paths survive until the new master is
             * ready. cb_role_change enters DEMOTING hold for handoff_hold_ms. */
            set_role(ctx, HADC_ROLE_DEMOTING);
        } else {
            set_role(ctx, HADC_ROLE_SLAVE);
        }
        /* An operator handoff to a lower-ranked member must not be immediately
           undone by this node's own preempt/election; the authority push below
           carries it cluster-wide. Failover (a dead master) is never suppressed,
           so only the handoff cooldown (preempt/election) is armed here. */
        g_handoff_until_ms = (uint64_t)hadc_now_ms() + 60000;
    } else {
        /* Dead-master failover: there is no demoting node to handshake with, so
         * skip the transient PROMOTING step and go straight to MASTER. The role
         * hook still runs the full dataplane sequence (IP/routes/VIPs/GARP) before
         * propagate_role announces it. PROMOTING is only for a live handoff. */
        ctx->takeover_from[0] = '\0';
        ctx->promotion_finalize_at_ms = 0;
        ctx->promotion_ack_pending = false;
        ctx->promotion_route_wait_since_ms = 0;
        set_role(ctx, HADC_ROLE_MASTER);
    }
    hadc_info("cluster: role change -> master=%s (this node: %s)", ctx->conf.designated_master,
              hadc_role_name(ctx->role));
    /* Self-promotion is announced by promotion_finalize() once the dataplane
     * is ready (immediately or at its deadline). Only a handoff, where this
     * node steps down, needs an announcement here. */
    if (handoff)
        propagate_role(ctx);
    hadc_persist_save(ctx);
    return 0;
}

int hadc_cluster_demote(hadc_ctx_t *ctx)
{
    /* A demote issued anywhere settles dual-master cluster-wide (plan §11.2).
     * When this node is the master we hand over to the best live peer; with no
     * live peer the VIP is withdrawn and election is suppressed for one
     * deadline so the operator's demote is not immediately undone. */
    if (hadc_cluster_graceful_active(ctx)) {
        hadc_info("cluster: demote refused (graceful restart active)");
        return -1;
    }
    if (ctx->role != HADC_ROLE_MASTER) {
        set_role(ctx, HADC_ROLE_SLAVE);
        hadc_info("cluster: demoted; master remains %s",
                  ctx->conf.designated_master[0] ? ctx->conf.designated_master : "(none)");
        propagate_role(ctx);
        return 0;
    }

    age_peers(ctx);
    const hadc_member_t *best = best_alive(ctx, false);
    if (best) {
        HB_LOCK(ctx); /* hb thread snapshots it for the wire under lock */
        snprintf(ctx->conf.designated_master, HADC_NODE_ID_MAX, "%s", best->id);
        HB_UNLOCK(ctx);
        /* enter DEMOTING: keep forwarding, defer egress block until new master ready */
        set_role(ctx, HADC_ROLE_DEMOTING);
        hadc_info("cluster: demoted; handing the master role to %s (hold for handoff)", best->id);
    } else {
        HB_LOCK(ctx); /* hb thread snapshots it for the wire under lock */
        ctx->conf.designated_master[0] = '\0';
        HB_UNLOCK(ctx);
        set_role(ctx, HADC_ROLE_SLAVE);
        g_no_elect_until_ms = (uint64_t)hadc_now_ms() +
            (ctx->conf.cluster.election_deadline_ms ? ctx->conf.cluster.election_deadline_ms
                                                    : 6000);
        hadc_info("cluster: demoted; no live peer to take over (election suppressed for "
                  "%ums)", ctx->conf.cluster.election_deadline_ms ? ctx->conf.cluster.election_deadline_ms
                                                                  : 6000);
    }
    propagate_role(ctx);
    hadc_persist_save(ctx);
    return 0;
}

int hadc_cluster_handoff(hadc_ctx_t *ctx)
{
    /* Graceful shutdown: hand the master role to the best live peer when one
     * exists. With no live peer the serving master must not withdraw service
     * (VIP/routes) — it just shuts down and stays master in state, so a
     * restart or partition heal can resume. Returns 1 if a handoff was made. */
    if (hadc_cluster_graceful_active(ctx))
        return 0;
    if (!hadc_role_claims_master(ctx->role))
        return 0;
    age_peers(ctx);
    const hadc_member_t *best = best_alive(ctx, false);
    if (!best)
        return 0;
    HB_LOCK(ctx); /* hb thread snapshots it for the wire under lock */
    snprintf(ctx->conf.designated_master, HADC_NODE_ID_MAX, "%s", best->id);
    HB_UNLOCK(ctx);
    /* Controlled handoff: enter DEMOTING so a caller that keeps running (e.g.
     * a self-monitor demote) keeps forwarding for the hold window while the
     * new master takes over.  Shutdown callers exit right after this returns:
     * the demoting apply (steering routes, VIP hold + ARP-reply suppression,
     * NOTRACK) then survives as kernel state for the takeover window — exit
     * cleanup must not touch it (clear_slave_isolation owns only netdev
     * ha_dhcpc, not the takeover tables), and the new master falls back to
     * timeout-GARP since no ack can come from a departed old master. */
    set_role(ctx, HADC_ROLE_DEMOTING);
    g_handoff_until_ms = (uint64_t)hadc_now_ms() + 60000; /* preempt/election only; failover stays live */
    hadc_info("cluster: handing the master role to %s before shutdown", best->id);
    propagate_role(ctx);
    hadc_persist_save(ctx);
    return 1;
}

int hadc_cluster_send_takeover_prep(hadc_ctx_t *ctx)
{
    if (!ctx->takeover_from[0] || !strcmp(ctx->takeover_from, ctx->conf.self))
        return -1;
    const hadc_member_t *m = member_by_id(ctx, ctx->takeover_from);
    if (!m)
        return -1;
    const hadc_peer_t *p = peer_entry(ctx, m->id);
    if (!p || !p->alive)
        return -1;
    json_t *msg = build_msg(ctx, HADC_MSG_TAKEOVER_PREP, 0);
    if (!msg)
        return -1;
    if (send_to_member(ctx, m, msg) != 0) {
        hadc_warn("seamless: cannot send takeover_prep to %s", m->id);
        return -1;
    }
    return 0;
}

int hadc_cluster_push_state(hadc_ctx_t *ctx, const hadc_lease_t *lease)
{
    hadc_msg_state_t s;

    /* The maintenance worker calls this too (gateway-MAC refresh): snapshot
     * every shared field under hb_lock instead of reading ctx directly, and
     * build the message from that snapshot. */
    msg_state_snapshot(ctx, lease, &s);
    if (!hadc_role_claims_master(s.role))
        return 0;
    /* Lease timers are absolute UTC anchors; push the full lease state. Build
     * and serialize once for all members (the message has no per-peer fields). */
    json_t *msg = build_msg_snap(ctx, HADC_MSG_STATE_PUSH, 1, &s);
    send_json_all(ctx, msg, "state_push"); /* takes ownership of msg */
    hadc_dbg("sync: state_push v%llu sent to peers", (unsigned long long)s.lease.version);
    return 0;
}

/* Startup time sync (plan §4): a starting node syncs its CLOCK_REALTIME with
 * the cluster before joining. It heartbeats, listens for one window, and
 * collects each peer's wall clock from the timestamps its messages carry. The
 * current master's vote wins; otherwise the median of the observed offsets
 * decides. The clock is stepped only when the winning offset exceeds
 * HADC_TIMESYNC_STEP_MS; monotonic timers are unaffected.
 *
 * The window also records which live peers asserted themselves as master:
 * cluster_startup_claim() reports the highest-ranked one, so a node never
 * resumes the master role under a live, higher-ranked master. */
static char g_startup_claims[HADC_MEMBERS_MAX][HADC_NODE_ID_MAX];
static size_t g_n_startup_claims;

int cluster_startup_claim(hadc_ctx_t *ctx, char *out, size_t outsz)
{
    if (!g_n_startup_claims)
        return 0;
    const hadc_member_t *best = NULL;
    for (size_t c = 0; c < g_n_startup_claims; c++) {
        const hadc_member_t *m = member_by_id(ctx, g_startup_claims[c]);
        if (m && (!best || beats(m, best->id, best->priority)))
            best = m;
    }
    if (!best)
        return 0;
    snprintf(out, outsz, "%s", best->id);
    return 1;
}

bool hadc_cluster_has_peers(const hadc_ctx_t *ctx)
{
    for (size_t i = 0; i < ctx->conf.n_members; i++)
        if (strcmp(ctx->conf.members[i].id, ctx->conf.self))
            return true;
    return false;
}

static int timesync_run(hadc_ctx_t *ctx, uint64_t window)
{
    struct {
        char id[HADC_NODE_ID_MAX];
        int64_t offset_ms;
        bool claims_master;
        uint64_t seen_ms;
    } seen[HADC_MEMBERS_MAX] = {0};
    size_t n_seen = 0;

    if (ctx->udp_fd < 0 || !hadc_cluster_has_peers(ctx))
        return 0;

    uint8_t hb[32];
    size_t hlen = build_bin_heartbeat(ctx, hb);
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        const hadc_member_t *m = &ctx->conf.members[i];
        if (!strcmp(m->id, ctx->conf.self))
            continue;
        struct sockaddr_in to = { .sin_family = AF_INET,
                                   .sin_port = htons(ctx->conf.cluster.port),
                                   .sin_addr = m->sync_address };
        send_bytes(ctx, &to, hb, hlen);
    }

    hadc_info("timesync: listening %llums for cluster clocks", (unsigned long long)window);
    uint64_t deadline = (uint64_t)hadc_now_ms() + window;
    while ((uint64_t)hadc_now_ms() < deadline) {
        struct pollfd pfd = { .fd = ctx->udp_fd, .events = POLLIN };
        /* Unsigned underflow would cast to -1 (poll: wait forever) if the
         * clock crosses the deadline between the loop guard and this call. */
        uint64_t now = (uint64_t)hadc_now_ms();
        uint64_t remaining = now < deadline ? deadline - now : 0;
        int timeout_ms = remaining > INT_MAX ? INT_MAX : (int)remaining;
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr <= 0)
            break;
        char buf[HADC_CONF_MAX_BYTES + 4096];
        struct sockaddr_in from;
        socklen_t fromlen = sizeof(from);
        ssize_t n = recvfrom(ctx->udp_fd, buf, sizeof(buf) - 1, 0, (struct sockaddr *)&from,
                             &fromlen);
        if (n <= 0)
            continue;
        buf[n] = '\0';
        hadc_msg_t msg;
        json_t *m = NULL;
        if ((uint8_t)buf[0] == 0) { /* compact binary heartbeat */
            if (decode_bin_heartbeat(ctx, (const uint8_t *)buf, (size_t)n, &msg) != 0)
                continue;
        } else {
            json_error_t jerr;
            m = json_loads(buf, 0, &jerr);
            if (!m)
                continue;
            load_msg_fields(ctx, m, &msg);
        }
        char mtype[64];
        snprintf(mtype, sizeof(mtype), "%s", msg.type ? msg.type : "");
        if (m)
            json_decref(m);
        if (strcmp(mtype, HADC_MSG_HEARTBEAT) || !msg.ts_ms ||
            !strcmp(msg.origin, ctx->conf.self))
            continue;
        if (!sender_is_valid(ctx, &msg, &from, "heartbeat"))
            continue;
        if ((int64_t)msg.ts_ms < HADC_TIMESYNC_MIN_MS) {
            hadc_dbg("timesync: %s clock (%llu ms) predates the sanity floor, vote "
                     "ignored", msg.origin, (unsigned long long)msg.ts_ms);
            continue;
        }
        int64_t offset = (int64_t)msg.ts_ms - (int64_t)hadc_realtime_ms();
        size_t j = 0;
        for (; j < n_seen; j++)
            if (!strcmp(seen[j].id, msg.origin))
                break;
        if (j == n_seen) {
            if (n_seen >= HADC_MEMBERS_MAX)
                continue;
            n_seen++;
        }
        snprintf(seen[j].id, sizeof(seen[j].id), "%s", msg.origin);
        seen[j].offset_ms = offset;
        seen[j].claims_master = !strcmp(msg.master_id, msg.origin);
        seen[j].seen_ms = (uint64_t)hadc_now_ms();
    }

    /* Record every live master claim seen during the window (startup gate);
     * cluster_startup_claim picks the highest-ranked claimant, not just the
     * first one seen. */
    for (size_t j = 0; j < n_seen; j++) {
        if (!seen[j].claims_master)
            continue;
        size_t c = 0;
        for (; c < g_n_startup_claims; c++)
            if (!strcmp(g_startup_claims[c], seen[j].id))
                break;
        if (c == g_n_startup_claims && g_n_startup_claims < HADC_MEMBERS_MAX)
            g_n_startup_claims++;
        if (c < g_n_startup_claims)
            snprintf(g_startup_claims[c], sizeof(g_startup_claims[c]), "%.*s",
                     (int)sizeof(g_startup_claims[c]) - 1, seen[j].id);
    }

    if (n_seen == 0) {
        hadc_info("timesync: no cluster clocks seen, keeping ours");
        return 0;
    }

    /* the (recent) master's vote wins; otherwise the median of the peers */
    size_t pick = n_seen;
    for (size_t j = 0; j < n_seen; j++)
        if (seen[j].claims_master && seen[j].seen_ms > (pick == n_seen ? 0 : seen[pick].seen_ms))
            pick = j;
    int64_t offset;
    const char *from_id;
    if (pick < n_seen) {
        offset = seen[pick].offset_ms;
        from_id = seen[pick].id;
    } else {
        int64_t sorted[HADC_MEMBERS_MAX];
        for (size_t j = 0; j < n_seen; j++)
            sorted[j] = seen[j].offset_ms;
        for (size_t a = 0; a < n_seen; a++)
            for (size_t b = a + 1; b < n_seen; b++)
                if (sorted[b] < sorted[a]) {
                    int64_t t = sorted[a];
                    sorted[a] = sorted[b];
                    sorted[b] = t;
                }
        offset = sorted[n_seen / 2]; /* even counts take the upper median */
        from_id = "cluster median";
    }

    if (llabs(offset) <= HADC_TIMESYNC_STEP_MS) {
        hadc_info("timesync: clock agrees with the cluster (winning offset %lld ms from %s)",
                  (long long)offset, from_id);
        return 0;
    }

    uint64_t target = hadc_realtime_ms() + (uint64_t)offset;
    struct timespec ts = {
        .tv_sec = (time_t)(target / 1000),
        .tv_nsec = (long)(target % 1000) * 1000000,
    };
    if (clock_settime(CLOCK_REALTIME, &ts) != 0) {
        hadc_warn("timesync: clock_settime failed (%s), keeping ours", strerror(errno));
        return 0;
    }
    hadc_info("timesync: CLOCK_REALTIME stepped by %+lld ms (voted by %s)", (long long)offset,
              from_id);
    return 0;
}

int hadc_cluster_timesync(hadc_ctx_t *ctx)
{
    uint64_t window = 3 * ctx->conf.cluster.heartbeat_ms;
    if (window < 1000)
        window = 1000;
    if (window > 10000)
        window = 10000;
    return timesync_run(ctx, window);
}

int hadc_cluster_startup_wait(hadc_ctx_t *ctx)
{
    /* A normal start deliberately uses the configured wait instead of the
     * heartbeat-derived timesync window: this is the window in which the node
     * listens for an already-live master before it may promote itself. */
    hadc_info("startup: listening %ums for peer heartbeats before choosing a role",
              ctx->conf.cluster.startup_wait_ms);
    return timesync_run(ctx, ctx->conf.cluster.startup_wait_ms);
}

int hadc_cluster_startup_decide(hadc_ctx_t *ctx, bool should_be_master)
{
    char claim[HADC_NODE_ID_MAX];

    /* A graceful window adopted during the listen window suppresses any
     * promotion: the window exists to keep the master stable across restarts. */
    if (hadc_cluster_graceful_active(ctx)) {
        hadc_info("startup: graceful restart active; staying slave");
        return 0;
    }
    if (cluster_startup_claim(ctx, claim, sizeof(claim))) {
        HB_LOCK(ctx); /* hb thread snapshots it for the wire under lock */
        snprintf(ctx->conf.designated_master, sizeof(ctx->conf.designated_master), "%s", claim);
        HB_UNLOCK(ctx);
        hadc_info("startup: live master %s seen during the heartbeat window; staying slave",
                  claim);
        return -1;
    }
    if (should_be_master) {
        hadc_info("startup: no live master seen during the heartbeat window; promoting self");
        return 1;
    }
    hadc_info("startup: no live master seen during the heartbeat window; staying slave");
    return 0;
}
