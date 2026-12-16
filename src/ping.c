/* Gateway-reachability probe (layer-3 liveness): after a promote the master
 * pings the lease's gateway on a configured interval/timeout, so a silent
 * uplink failure is visible in the log and can move the default route to
 * apply.master_backup_gateway while the gateway stays silent. Once the gateway
 * is pronounced dead (gateway_probe_fail_threshold consecutive misses) the
 * probe backs off and a fresh DHCP DISCOVER is requested, so a dead path is
 * renegotiated instead of being pinged forever. Kernel ping sockets
 * (SOCK_DGRAM/ICMP) are tried first, falling back to a raw ICMP socket when
 * unavailable. */
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/ip.h>
#include <netinet/ip_icmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "ha-dhcpc/cluster.h"
#include "ha-dhcpc/dhcpcore.h"
#include "ha-dhcpc/executor.h"
#include "ha-dhcpc/ipv4.h"
#include "ha-dhcpc/log.h"
#include "ha-dhcpc/persist.h"
#include "ha-dhcpc/routing.h"
#include "ha-dhcpc/util.h"
#include "internal.h"

/* magic + pid + per-probe seq + padding, so stray echo replies cannot be
 * mistaken for ours (raw sockets also see other processes' ICMP traffic).
 * The total echo packet is the standard 64 bytes: some CPE/DSLAM gear simply
 * does not answer smaller echoes. */
#define GWPING_PAYLOAD 56

/* After the dead verdict: stop hammering the gateway at the configured
 * interval, but keep a slow probe so a recovered path is noticed even without
 * a lease event. A lease update probes immediately (lease_applied). */
#define GWPING_DEAD_INTERVAL_MS 30000
/* Minimum spacing between DISCOVER requests while the gateway stays dead: a
 * discovery storm against a reachable DHCP server is worse than a dead path. */
#define GWPING_REDISCOVER_MS 30000

static const char g_token[16] = "ha-dhcpc-gwping";
static int g_fd = -1;
static bool g_raw;          /* kernel ping socket unavailable; raw ICMP */
static bool g_awaiting;     /* probe in flight */
static bool g_unreachable;  /* failover verdict: threshold misses reached */
static bool g_unreachable_logged; /* the failover warn went out; repeats are debug */

static bool g_probe_logged; /* first success reported at info level */
static unsigned g_failures; /* consecutive unanswered probes */
static uint32_t g_seq;
static uint64_t g_last_send_ms;
static uint64_t g_unreachable_since_ms;
static uint64_t g_last_discover_ms;
static uint32_t g_interval_ms = 10000;
static uint32_t g_timeout_ms = 2000;
static unsigned g_fail_threshold = 3;
static pid_t g_cached_pid; /* getpid() never changes after daemon startup */

/* The probe verdict drives the master default-route failover
 * (apply.master_backup_gateway), so a verdict change is acted on at once
 * instead of waiting for the next lease, role or reload event. */
static void reroute(hadc_ctx_t *ctx, const char *reason)
{
    hadc_desired_t desired;

    hadc_routing_reconcile(ctx, reason);
    hadc_executor_desired(ctx, &ctx->lease, &desired);
    hadc_executor_apply(ctx, &desired, reason);
}

static void validate_retained_lease(hadc_ctx_t *ctx)
{
    hadc_desired_t desired;
    bool expired;

    if (!ctx->lease.retention_active || ctx->role != HADC_ROLE_MASTER ||
        ctx->lease.state != HADC_LEASE_RETAINED || ctx->lease.address.s_addr == 0)
        return;

    /* A gateway echo reply proves L3 reachability, not lease validity. Keep
     * the last-known-good configuration applied, but never claim BOUND for a
     * lease whose T3 has passed: that would advertise stale timers as live. */
    expired = ctx->lease.t3_at_utc > 0 &&
              (long long)(hadc_now_ms() / 1000) >= ctx->lease.t3_at_utc;
    if (!expired) {
        hadc_info("gwping: gateway validated; promoting retained lease to BOUND");
        hadc_cluster_lock();
        ctx->lease.retention_active = false;
        ctx->lease.state = HADC_LEASE_BOUND;
        hadc_cluster_unlock();
        ctx->acked_version = ctx->lease.version;
        hadc_cluster_push_state(ctx, &ctx->lease);
        hadc_persist_save(ctx);
    } else {
        hadc_dbg("gwping: gateway validated but lease expired; keeping retention");
    }
    hadc_executor_desired(ctx, &ctx->lease, &desired);
    hadc_executor_apply(ctx, &desired, expired ? "RETAINED-KEEP" : "RETAINED-EXIT");
    hadc_routing_reconcile(ctx, "gwping-validated");
}

static void ping_ready(hadc_ctx_t *ctx, int fd)
{
    uint8_t buf[1024];
    bool do_reroute = false, do_validate = false;
    char reroute_reason[32] = "";

    hadc_maint_lock(); /* ping globals are shared with the maintenance worker (tick) */
    /* The worker may have stopped the probe and closed/reused this fd after the
     * main loop copied the callback entry. Under the lock, verify it is still
     * ours before touching it. */
    if (g_fd < 0 || fd != g_fd) {
        hadc_maint_unlock();
        return;
    }
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                break;
            /* Ping sockets report ICMP errors (EHOSTUNREACH, ENETUNREACH,
             * ECONNREFUSED, EMSGSIZE, ...) through recv(). Those are missed
             * probes, not a broken fd: leave g_awaiting set so the timeout
             * path counts them and the unreachable verdict still fires. */
            if (errno != EBADF && errno != ENOTSOCK && errno != ENOTCONN) {
                hadc_dbg("gwping: recv error %s", strerror(errno));
                break;
            }
            /* Genuinely unusable fd: close and deregister it here. The probe
             * fd must not be marked HADC_FD_ERR_DROP: ordinary ICMP errors set
             * EPOLLERR too, and the main loop would orphan a healthy socket. */
            hadc_warn("gwping: probe socket unusable: %s; restarting", strerror(errno));
            if (fd == g_fd) {
                bool was_unreachable = g_unreachable;
                hadc_loop_del(ctx, fd);
                close(fd);
                g_fd = -1;
                g_awaiting = false;
                g_failures = 0;
                g_probe_logged = false;
                ctx->gwping_start_after_ms = hadc_now_ms() + g_interval_ms;
                if (was_unreachable) {
                    g_unreachable = false;
                    g_unreachable_logged = false;
                    g_unreachable_since_ms = 0;
                    do_reroute = true;
                    snprintf(reroute_reason, sizeof(reroute_reason), "GWPING-FD-RESET");
                }
            }
            break;
        }
        size_t off = 0;
        if (g_raw) {
            if ((size_t)n < sizeof(struct iphdr))
                continue;
            if (buf[9] != IPPROTO_ICMP)
                continue;
            off = (size_t)((struct iphdr *)buf)->ihl * 4;
            if (off < sizeof(struct iphdr))
                continue;
        }
        if ((size_t)n < off + sizeof(struct icmphdr) + GWPING_PAYLOAD)
            continue;
        const struct icmphdr *icmp = (const struct icmphdr *)(buf + off);
        const uint8_t *payload = buf + off + sizeof(*icmp);
        if (icmp->type != ICMP_ECHOREPLY)
            continue;
        /* Offsets below refer to payload: [0..15] magic, [16..19] pid,
         * [20..23] probe seq. */
        if (memcmp(payload, g_token, sizeof(g_token)) != 0)
            continue;
        uint32_t pid_net, seq;
        memcpy(&pid_net, payload + sizeof(g_token), sizeof(pid_net));
        memcpy(&seq, payload + sizeof(g_token) + 4, sizeof(seq));
        if (!g_cached_pid)
            g_cached_pid = getpid();
        if (pid_net != (uint32_t)g_cached_pid || seq != g_seq || !g_awaiting)
            continue; /* stale or foreign reply */
        g_awaiting = false;
        g_failures = 0;
        uint64_t rtt = (uint64_t)hadc_now_ms() - g_last_send_ms;
        if (g_unreachable) {
            g_unreachable = false;
            g_unreachable_logged = false; /* next failover warns again */
            g_unreachable_since_ms = 0;
            g_last_discover_ms = 0;
            hadc_info("gwping: gateway reachable again (rtt %llums)",
                      (long long)rtt);
            do_reroute = true;
            snprintf(reroute_reason, sizeof(reroute_reason), "GWPING-OK");
        } else if (!g_probe_logged) {
            g_probe_logged = true;
            hadc_info("gwping: gateway reachable (rtt %llums)", (long long)rtt);
        } else {
            hadc_dbg("gwping: gateway echo ok (rtt %llums)", (long long)rtt);
        }
        do_validate = true;
    }
    hadc_maint_unlock();

    /* Heavy work outside the maintenance lock: routing reconcile and persist
     * writes would otherwise block every other maint-lock caller. */
    if (do_reroute)
        reroute(ctx, reroute_reason);
    if (do_validate)
        validate_retained_lease(ctx);
}

static void send_probe(struct in_addr gateway, uint64_t now)
{
    uint8_t buf[sizeof(struct icmphdr) + GWPING_PAYLOAD];
    struct icmphdr *icmp = (struct icmphdr *)buf;
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_addr = gateway };
    if (!g_cached_pid)
        g_cached_pid = getpid();
    uint32_t pid = (uint32_t)g_cached_pid, seq = ++g_seq;

    memset(buf, 0, sizeof(buf));
    icmp->type = ICMP_ECHO;
    icmp->code = 0;
    icmp->un.echo.id = htons((uint16_t)pid);
    icmp->un.echo.sequence = htons((uint16_t)(seq & 0xffff));
    memcpy(buf + sizeof(*icmp), g_token, sizeof(g_token));
    memcpy(buf + sizeof(*icmp) + sizeof(g_token), &pid, sizeof(pid));
    memcpy(buf + sizeof(*icmp) + sizeof(g_token) + 4, &seq, sizeof(seq));
    if (g_raw)
        icmp->checksum = htons(hadc_checksum_net(buf, sizeof(buf)));
    if (sendto(g_fd, buf, sizeof(buf), MSG_DONTWAIT,
               (struct sockaddr *)&to, sizeof(to)) < 0) {
        char gwbuf[INET_ADDRSTRLEN];
        hadc_warn("gwping: probe to %s failed: %s", hadc_ipv4_format(to.sin_addr, gwbuf, sizeof(gwbuf)),
                  strerror(errno));
        /* Count this like an unanswered probe: otherwise the timeout path
         * never runs and the gateway can never be declared unreachable. */
        g_last_send_ms = now;
        g_awaiting = true;
        return;
    }
    g_last_send_ms = now;
    g_awaiting = true;
    { char gwbuf[INET_ADDRSTRLEN]; hadc_dbg("gwping: echo sent to %s (seq %u)", hadc_ipv4_format(to.sin_addr, gwbuf, sizeof(gwbuf)), seq); }
}

void hadc_gwping_start(hadc_ctx_t *ctx)
{
    /* ping globals are shared with the main loop and the worker (tick,
     * ping_ready); the mutex is recursive, so tick callers are safe */
    hadc_maint_lock();
    if (g_fd >= 0)
        goto out;
    if (!ctx->conf.apply.gateway_probe)
        goto out;
    if (ctx->gwping_start_after_ms && (uint64_t)hadc_now_ms() < ctx->gwping_start_after_ms)
        goto out; /* delayed to avoid probe traffic/mac flips during handoff */
    g_interval_ms = ctx->conf.apply.gateway_probe_interval_ms;
    g_timeout_ms = ctx->conf.apply.gateway_probe_timeout_ms;
    g_fail_threshold = ctx->conf.apply.gateway_probe_fail_threshold;
    if (g_interval_ms == 0 || g_timeout_ms == 0 || g_fail_threshold == 0)
        goto out;
    g_fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMP);
    if (g_fd >= 0) {
        /* The kernel demuxes echo replies by the socket's bound ident, so a
           datagram ping socket has to be bound to the id we send with. */
        struct sockaddr_in sa = { .sin_family = AF_INET,
                                  .sin_port = htons((uint16_t)getpid()),
                                  .sin_addr.s_addr = INADDR_ANY };
        g_raw = false;
        if (bind(g_fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
            close(g_fd);
            g_fd = -1;
        }
    }
    if (g_fd < 0) {
        g_fd = socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMP);
        g_raw = true;
    }
    if (g_fd < 0) {
        hadc_warn("gwping: ICMP socket failed: %s (probe skipped)",
                  strerror(errno));
        goto out;
    }
    if (hadc_loop_add(ctx, g_fd, ping_ready, 0) != 0) {
        hadc_warn("gwping: probe fd could not be registered; skipped");
        close(g_fd);
        g_fd = -1;
        goto out;
    }
    /* Always probe over the local route to the gateway: the socket follows the
       default route otherwise, and once the failover moves that default to the
       backup router, the probe would measure the backup path instead of the
       gateway. */
    if (setsockopt(g_fd, SOL_SOCKET, SO_BINDTODEVICE, ctx->conf.interface,
                   strlen(ctx->conf.interface) + 1) < 0)
        hadc_warn("gwping: could not bind the probe to %s: %s", ctx->conf.interface,
                  strerror(errno));
    g_awaiting = false;
    g_unreachable = false;
    g_unreachable_logged = false;
    g_probe_logged = false;
    g_failures = 0;
    g_last_send_ms = 0; /* the next tick sends the first probe at once */
    hadc_info("gwping: gateway probe active (every %ums, timeout %ums, failover after %u failures)",
              g_interval_ms, g_timeout_ms, g_fail_threshold);
out:
    hadc_maint_unlock();
}

void hadc_gwping_stop(hadc_ctx_t *ctx)
{
    hadc_maint_lock(); /* ping globals are shared with the main loop and the worker */
    if (g_fd < 0) {
        hadc_maint_unlock();
        return;
    }
    hadc_dbg("gwping: gateway probe stopped");
    hadc_loop_del(ctx, g_fd);
    close(g_fd);
    g_fd = -1;
    g_awaiting = false;
    g_unreachable = false;      /* no probe running, so no verdict */
    g_unreachable_logged = false;
    g_probe_logged = false;
    g_failures = 0;
    g_unreachable_since_ms = 0;
    g_last_discover_ms = 0;
    hadc_maint_unlock();
}

/* The tick runs on the maintenance worker, but the DHCP core is
 * single-threaded and pumped from the main loop: hand the action over
 * (hadc_dhcpcore_step executes it) instead of touching core state here. */
static void request_core_action(hadc_ctx_t *ctx, int action)
{
    hadc_core_action_request(ctx, action);
}

bool hadc_gwping_tick(hadc_ctx_t *ctx)
{
    bool verdict_changed = false;
    struct in_addr gateway = { .s_addr = 0 };
    hadc_maint_lock(); /* serializes ping globals with the main loop (ping_ready); recursive */
    if (ctx->role != HADC_ROLE_MASTER) {
        ctx->gwping_start_after_ms = 0;
        if (g_fd >= 0)
            hadc_gwping_stop(ctx);
        hadc_maint_unlock();
        return verdict_changed;
    }
    if (g_fd < 0) {
        if (ctx->gwping_start_after_ms && (uint64_t)hadc_now_ms() >= ctx->gwping_start_after_ms) {
            ctx->gwping_start_after_ms = 0;
            hadc_gwping_start(ctx);
            hadc_info("gwping: delayed probe start reached");
        }
        hadc_maint_unlock();
        return verdict_changed;
    }
    hadc_cluster_lock(); /* lease is written by the main loop under hb_lock */
    gateway = ctx->lease.gateway;
    hadc_cluster_unlock();
    uint64_t now = (uint64_t)hadc_now_ms();
    if (g_awaiting && now - g_last_send_ms >= g_timeout_ms) {
        g_awaiting = false;
        g_failures++;
        if (g_failures >= g_fail_threshold) {
            if (!g_unreachable_logged) {
                char gwbuf[INET_ADDRSTRLEN];
                g_unreachable = true;
                g_unreachable_logged = true;
                g_unreachable_since_ms = now;
                verdict_changed = true;
                hadc_warn("gwping: gateway %s unreachable (%u consecutive probes without reply, timeout %ums); requesting a fresh DHCP DISCOVER",
                          hadc_ipv4_format(gateway, gwbuf, sizeof(gwbuf)), g_failures, g_timeout_ms);
                request_core_action(ctx, HADC_CORE_ACTION_DISCOVER);
                g_last_discover_ms = now;
            } else {
                g_unreachable = true;
                hadc_dbg("gwping: gateway unreachable (repeated; probing every %ums)",
                         GWPING_DEAD_INTERVAL_MS);
                /* Unicast renew can stay stuck on a dead path; keep asking for a
                 * DISCOVER while the gateway remains unreachable, rate-limited. */
                if (now - g_unreachable_since_ms >= GWPING_REDISCOVER_MS &&
                    now - g_last_discover_ms >= GWPING_REDISCOVER_MS) {
                    hadc_warn("gwping: gateway still unreachable; requesting a fresh DHCP DISCOVER again");
                    request_core_action(ctx, HADC_CORE_ACTION_DISCOVER);
                    g_last_discover_ms = now;
                }
            }
        }
    }
    if (gateway.s_addr && !g_awaiting &&
        now - g_last_send_ms >= (g_unreachable ? GWPING_DEAD_INTERVAL_MS : g_interval_ms))
        send_probe(gateway, now);
    hadc_maint_unlock();
    return verdict_changed;
}

/* A lease was just applied (or lost) on the main loop: probe the (possibly
 * new) gateway at once instead of waiting out the current interval, and start a
 * fresh failure count while no verdict is set. The dead verdict itself is kept
 * until an echo reply proves the path again, so the backup default route is
 * never restored on an unverified gateway. */
void hadc_gwping_lease_applied(hadc_ctx_t *ctx)
{
    (void)ctx;
    hadc_maint_lock();
    g_awaiting = false;  /* drop an in-flight probe for the old lease */
    g_last_send_ms = 0;  /* the next tick probes immediately */
    if (!g_unreachable)
        g_failures = 0;
    hadc_maint_unlock();
}

bool hadc_gwping_unreachable(void)
{
    hadc_maint_lock(); /* writers hold it in hadc_gwping_tick(); recursive for callers under maint */
    bool unreachable = g_unreachable;
    hadc_maint_unlock();
    return unreachable;
}
