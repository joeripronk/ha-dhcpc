/* Config reload (plan §6): re-read the shared document plus this node's local
 * overlay and apply a changed effective config live — heartbeat timer, cluster
 * transport, ctl socket, DHCP knobs, executor re-apply. An interface change
 * restarts the DHCP engine on the new interface (master-only, engine start is
 * the engine's own bootstrap, so the engine re-enters its state machine there).
 *
 * A file that no longer parses is refused and the current effective config is
 * kept: a bad edit never takes a live node down. Heartbeat, transport bind, ctl
 * socket, DHCP send knobs, members, priority, default_role and the election
 * timers all apply live; requested DHCP options and the hook script are read at
 * engine start, so a change to those alone takes effect on restart. */

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <netinet/in.h>
#include <sys/timerfd.h>
#include <unistd.h>

#include "ha-dhcpc/cluster.h"
#include "ha-dhcpc/config.h"
#include "ha-dhcpc/conntrack.h"
#include "ha-dhcpc/ctl.h"
#include "ha-dhcpc/dhcpcore.h"
#include "ha-dhcpc/executor.h"
#include "ha-dhcpc/log.h"
#include "ha-dhcpc/persist.h"
#include "ha-dhcpc/reload.h"
#include "ha-dhcpc/routing.h"
#include "internal.h"
#include "ospf.h"

static const struct in_addr *self_sync(hadc_ctx_t *ctx)
{
    for (size_t i = 0; i < ctx->conf.n_members; i++)
        if (!strcmp(ctx->conf.members[i].id, ctx->conf.self))
            return &ctx->conf.members[i].sync_address;
    return NULL;
}

static const struct in_addr *self_sync_of(hadc_conf_t *c)
{
    for (size_t i = 0; i < c->n_members; i++)
        if (!strcmp(c->members[i].id, c->self))
            return &c->members[i].sync_address;
    return NULL;
}

/* Restore the effective config after a failed live apply. Both the OSPF thread
 * and the heartbeat thread read conf without a combined lock, so take both in
 * the same order as the swap above. */
static void restore_conf(hadc_ctx_t *ctx, const hadc_conf_t *prev)
{
    hadc_ospf_lock();
    hadc_cluster_lock();
    ctx->conf = *prev;
    hadc_cluster_members_reloaded(ctx);
    hadc_cluster_unlock();
    hadc_ospf_unlock();
    hadc_log_set_level(ctx->conf.loglevel);
}

static void arm_maint_timer(hadc_ctx_t *ctx)
{
    uint32_t maint_ms = hadc_cluster_maint_interval_ms(ctx);
    struct itimerspec its = {
        .it_interval = { .tv_sec = maint_ms / 1000,
                         .tv_nsec = (long)(maint_ms % 1000) * 1000000 },
        .it_value = { .tv_sec = maint_ms / 1000,
                      .tv_nsec = (long)(maint_ms % 1000) * 1000000 },
    };
    if (ctx->maintfd >= 0 && timerfd_settime(ctx->maintfd, 0, &its, NULL) != 0)
        hadc_warn("reload: maintfd re-arm failed: %s", strerror(errno));
}

int hadc_conf_reload(hadc_ctx_t *ctx, const char *why)
{
    hadc_conf_t next;
    char err[512];
    char changes[512] = "";
    size_t n = 0;

    if (hadc_config_load(ctx->conf.base_path, ctx->conf.local_path, &next, err, sizeof(err)) != 0) {
        hadc_err("reload(%s): %s; keeping the config in use", why, err);
        return -1;
    }
    if (hadc_config_identity_check(&next, err, sizeof(err)) != 0) {
        hadc_err("reload(%s): %s; keeping the config in use", why, err);
        return -1;
    }
    /* The file's designated_master is only the cold-start seed. Keep the
     * runtime master (possibly elected) unless the operator changed the seed,
     * so an unchanged reload compares equal and does nothing. */
    if (!strcmp(next.seed_master, ctx->conf.seed_master))
        memcpy(next.designated_master, ctx->conf.designated_master,
               sizeof(next.designated_master));
    if (memcmp(&next, &ctx->conf, sizeof(next)) == 0) {
        hadc_dbg("reload(%s): no change", why);
        return 0;
    }

    /* What changed, so the log says what was applied and what needs a restart. */
    const struct in_addr *sync_old = self_sync(ctx), *sync_new = self_sync_of(&next);
    int transport = next.cluster.port != ctx->conf.cluster.port ||
        (sync_old && sync_new && memcmp(sync_old, sync_new, sizeof(*sync_new)) != 0);
    int ctl = strcmp(next.ctl_socket, ctx->conf.ctl_socket) != 0;
    int interface_changed = strcmp(next.interface, ctx->conf.interface) != 0;
    int mac_changed = memcmp(next.master_mac, ctx->conf.master_mac,
                             sizeof(next.master_mac)) != 0;
    int dhcp_knobs = next.dhcp.retention != ctx->conf.dhcp.retention ||
        next.dhcp.rate_limit_ms != ctx->conf.dhcp.rate_limit_ms ||
        next.dhcp.renew_retry_interval_s != ctx->conf.dhcp.renew_retry_interval_s ||
        next.dhcp.rediscover_in_retention != ctx->conf.dhcp.rediscover_in_retention ||
        strcmp(next.lease_file, ctx->conf.lease_file) != 0;
    int restart_only = next.dhcp.n_request_options != ctx->conf.dhcp.n_request_options ||
        (next.dhcp.n_request_options > 0 &&
         memcmp(next.dhcp.request_options, ctx->conf.dhcp.request_options,
                next.dhcp.n_request_options * sizeof(next.dhcp.request_options[0])) != 0) ||
        strcmp(next.apply.dns_hook, ctx->conf.apply.dns_hook) != 0;
    /* read at use time from the merged conf, so swapping it is enough */
    int role_timers = next.default_role_master != ctx->conf.default_role_master ||
        next.priority != ctx->conf.priority ||
        next.cluster.election_deadline_ms != ctx->conf.cluster.election_deadline_ms ||
        next.cluster.cluster_timeout_ms != ctx->conf.cluster.cluster_timeout_ms ||
        next.cluster.quorum != ctx->conf.cluster.quorum ||
        strcmp(next.seed_master, ctx->conf.seed_master) != 0;
    int cluster_addrs = next.cluster.n_ifaces != ctx->conf.cluster.n_ifaces ||
        memcmp(next.cluster.ifaces, ctx->conf.cluster.ifaces,
               sizeof(next.cluster.ifaces)) != 0;
    int routing_changed = next.routing.enabled != ctx->conf.routing.enabled ||
        next.routing.advertise.public_ip32 != ctx->conf.routing.advertise.public_ip32 ||
        next.routing.advertise.vip_subnets != ctx->conf.routing.advertise.vip_subnets ||
        next.routing.advertise.default_route != ctx->conf.routing.advertise.default_route ||
        next.routing.accept.default_route != ctx->conf.routing.accept.default_route ||
        strcmp(next.routing.backend, ctx->conf.routing.backend) != 0 ||
        next.ospf.n_interfaces != ctx->conf.ospf.n_interfaces ||
        memcmp(next.ospf.interfaces, ctx->conf.ospf.interfaces, sizeof(next.ospf.interfaces)) != 0 ||
        strcmp(next.ospf.router_id, ctx->conf.ospf.router_id) != 0 ||
        next.ospf.auth.type != ctx->conf.ospf.auth.type ||
        strcmp(next.ospf.auth.key, ctx->conf.ospf.auth.key) != 0 ||
        next.ospf.auth.key_id != ctx->conf.ospf.auth.key_id;
    int conntrack_changed = memcmp(&next.conntrack_sync, &ctx->conf.conntrack_sync,
                                   sizeof(next.conntrack_sync)) != 0;
    int neigh_sync_changed = next.cluster.neighbor_sync != ctx->conf.cluster.neighbor_sync ||
        next.cluster.neighbor_sync_resync_s != ctx->conf.cluster.neighbor_sync_resync_s ||
        next.cluster.neighbor_sync_max != ctx->conf.cluster.neighbor_sync_max;

    int heartbeat = next.cluster.heartbeat_ms != ctx->conf.cluster.heartbeat_ms ||
                    next.cluster.election_deadline_ms != ctx->conf.cluster.election_deadline_ms ||
                    next.cluster.self_demote_gap_ms != ctx->conf.cluster.self_demote_gap_ms ||
                    next.cluster.preempt != ctx->conf.cluster.preempt;
    heartbeat = heartbeat || neigh_sync_changed;

    int apply = interface_changed || cluster_addrs ||
        next.apply.routes != ctx->conf.apply.routes ||
        next.apply.backup_gateway.s_addr != ctx->conf.apply.backup_gateway.s_addr ||
        next.apply.master_backup_gateway.s_addr != ctx->conf.apply.master_backup_gateway.s_addr ||
        next.apply.slave_isolation != ctx->conf.apply.slave_isolation ||
        next.apply.slave_sync_wan != ctx->conf.apply.slave_sync_wan ||
        next.apply.demote_route_via_new_master != ctx->conf.apply.demote_route_via_new_master ||
        next.apply.demote_nat_bypass_mark != ctx->conf.apply.demote_nat_bypass_mark ||
        next.apply.demote_notrack != ctx->conf.apply.demote_notrack ||
        next.apply.slave_wan_local_via_master != ctx->conf.apply.slave_wan_local_via_master ||
        next.apply.slave_wan_local_table != ctx->conf.apply.slave_wan_local_table ||
        next.apply.gateway_probe != ctx->conf.apply.gateway_probe ||
        next.apply.gateway_probe_interval_ms != ctx->conf.apply.gateway_probe_interval_ms ||
        next.apply.gateway_probe_timeout_ms != ctx->conf.apply.gateway_probe_timeout_ms ||
        next.apply.gateway_probe_fail_threshold != ctx->conf.apply.gateway_probe_fail_threshold ||
        next.apply.abort_tcp_on_newip != ctx->conf.apply.abort_tcp_on_newip ||
        next.apply.disable_ipv6 != ctx->conf.apply.disable_ipv6 ||
        next.apply.dhcp_disable_ipv6_set != ctx->conf.apply.dhcp_disable_ipv6_set ||
        next.apply.dhcp_disable_ipv6 != ctx->conf.apply.dhcp_disable_ipv6 ||
        next.apply.disable_rp_filter != ctx->conf.apply.disable_rp_filter ||
        routing_changed;

    if (heartbeat)
        n += (size_t)snprintf(changes + n, sizeof(changes) - n, "%sheartbeat", n ? " " : "");
    if (transport)
        n += (size_t)snprintf(changes + n, sizeof(changes) - n, "%stransport", n ? " " : "");
    if (ctl)
        n += (size_t)snprintf(changes + n, sizeof(changes) - n, "%sctl_socket", n ? " " : "");
    if (interface_changed)
        n += (size_t)snprintf(changes + n, sizeof(changes) - n, "%sinterface", n ? " " : "");
    if (mac_changed)
        n += (size_t)snprintf(changes + n, sizeof(changes) - n, "%sdhcp_mac", n ? " " : "");
    if (dhcp_knobs)
        n += (size_t)snprintf(changes + n, sizeof(changes) - n, "%sdhcp", n ? " " : "");
    if (next.n_members != ctx->conf.n_members)
        n += (size_t)snprintf(changes + n, sizeof(changes) - n, "%smembers", n ? " " : "");
    if (role_timers)
        n += (size_t)snprintf(changes + n, sizeof(changes) - n, "%srole/priority/timers",
                              n ? " " : "");
    if (routing_changed)
        n += (size_t)snprintf(changes + n, sizeof(changes) - n, "%srouting", n ? " " : "");
    if (cluster_addrs)
        n += (size_t)snprintf(changes + n, sizeof(changes) - n, "%scluster_addresses",
                              n ? " " : "");
    if (conntrack_changed)
        n += (size_t)snprintf(changes + n, sizeof(changes) - n, "%sconntrack_sync", n ? " " : "");
    if (restart_only)
        n += (size_t)snprintf(changes + n, sizeof(changes) - n, "%soptions/hook(needs restart)",
                              n ? " " : "");
    if (n == 0)
        snprintf(changes, sizeof(changes), "unspecified");

    if (strcmp(next.seed_master, ctx->conf.seed_master) != 0)
        hadc_info("reload: designated_master seed changed %s -> %s",
                  ctx->conf.seed_master[0] ? ctx->conf.seed_master : "(none)",
                  next.seed_master[0] ? next.seed_master : "(none)");

    hadc_conf_t prev = ctx->conf;
    hadc_ospf_lock();    /* the OSPF thread reads conf.ospf.* every tick/packet */
    hadc_cluster_lock(); /* the heartbeat thread snapshots conf every tick     */
    ctx->conf = next;
    /* members[] may have been reordered/resized; re-align peers[] by id while
     * still holding the lock (peers[] is index-parallel to members[]). */
    hadc_cluster_members_reloaded(ctx);
    hadc_cluster_unlock();
    hadc_ospf_unlock();
    hadc_log_set_level(ctx->conf.loglevel);
    hadc_info("reload(%s): %s -> %s", why, ctx->conf.base_path, changes);

    /* Cluster maintenance cadence depends on election deadline (heartbeat send
     * rate is driven by the hb thread and reads conf each tick). */
    arm_maint_timer(ctx);
    if (transport && hadc_cluster_rebind(ctx) != 0) {
        hadc_err("reload(%s): cluster rebind failed; keeping the config in use", why);
        restore_conf(ctx, &prev);
        arm_maint_timer(ctx);
        return -1;
    }
    if (ctl && hadc_ctl_rebind(ctx) != 0) {
        hadc_err("reload(%s): control socket rebind failed; keeping the config in use", why);
        restore_conf(ctx, &prev);
        arm_maint_timer(ctx);
        if (transport && hadc_cluster_rebind(ctx) != 0)
            hadc_err("reload(%s): rollback cluster rebind failed; transport may not "
                     "match the restored config", why);
        return -1;
    }
    hadc_validate_demote_route_config(ctx, why ? why : "reload");
    if (mac_changed || interface_changed)
        (void)hadc_executor_ensure_mac(ctx->conf.interface, ctx->conf.master_mac);

    /* Executor first: the address and routes move to the new interface before
     * the engine starts speaking on it. */
    if (apply) {
        hadc_desired_t desired;
        /* Clear a stale gateway verdict before computing desired state: the
         * probe is about to be restarted, so applying with "unreachable" would
         * leave the backup default route installed until a later audit. */
        hadc_gwping_stop(ctx);
        if (routing_changed)
            hadc_routing_reconcile(ctx, "reload");
        hadc_executor_desired(ctx, &ctx->lease, &desired);
        if (hadc_executor_apply(ctx, &desired, "RELOAD") != 0) {
            hadc_err("reload(%s): executor apply failed; keeping the config in use", why);
            restore_conf(ctx, &prev);
            arm_maint_timer(ctx);
            hadc_gwping_start(ctx);
            return -1;
        }
        if ((hadc_role_claims_master(ctx->role)) && cluster_addrs)
            hadc_executor_announce_cluster(ctx);
        if (hadc_role_claims_master(ctx->role))
            hadc_gwping_start(ctx);
    } else if (routing_changed) {
        hadc_routing_reconcile(ctx, "reload");
    }
    if (conntrack_changed) {
        hadc_conntrack_notify_config(ctx);
        (void)hadc_conntrack_start(ctx);
    }
    if (cluster_addrs)
        hadc_conntrack_notify_vip(ctx);
    if (dhcp_knobs)
        hadc_dhcpcore_reload(ctx);
    if (interface_changed)
        hadc_dhcpcore_restart(ctx);
    if (restart_only)
        hadc_warn("reload(%s): requested DHCP options and the hook script are read at engine "
                  "start; they take effect on restart",
                  why);

    hadc_persist_save(ctx);
    /* A standalone node can become a cluster member (or a zeroed heartbeat
     * cadence can be enabled) through this reload: hb_start only ran at process
     * start, so start it lazily here; hb_notify makes a running thread re-read
     * the new cadence without waiting out its current nap. */
    if (hadc_cluster_hb_start(ctx) != 0)
        hadc_warn("reload(%s): heartbeat thread start failed", why);
    hadc_cluster_hb_notify(ctx);
    return 0;
}
