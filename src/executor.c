/* Executor: declarative desired state + idempotent netlink reconcile (plan §3).
 * Adds/removes only on delta; addresses and routes we did not apply ourselves
 * (per-node sync secondaries) are left alone. dhclient-script compatible
 * dns_hook dispatch with the standard reasons. */

#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <jansson.h>
#include <linux/if.h>
#include <linux/if_arp.h>
#include <linux/ethtool.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/neighbour.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <netlink/netlink.h>
#include <netlink/route/link.h>
#include <netlink/route/link/vlan.h>
#include <netlink/route/neighbour.h>
#include <netlink/route/route.h>
#include <netlink/route/addr.h>
#include <netlink/route/rule.h>
#include <netlink/socket.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ha-dhcpc/cluster.h"
#include "ha-dhcpc/executor.h"
#include "ha-dhcpc/ipv4.h"
#include "ha-dhcpc/log.h"
#include "ha-dhcpc/routing.h"
#include "executor_internal.h"
#include "internal.h"

static int nl_addr_add(struct nl_sock *sk, int ifindex, const struct in_addr *ip,
                       unsigned prefixlen);
static int nl_link_set_state(struct nl_sock *sk, int ifindex, bool up);
static int ensure_vlan_link(const char *ifname, const char *parent_name, uint16_t vlan_id);
static void reconcile_cluster_mac(const hadc_cluster_if_t *ci, bool master);
static int verify_desired(hadc_ctx_t *ctx, const hadc_desired_t *d,
                          const hadc_desired_t *prev);
static int executor_apply_locked(hadc_ctx_t *ctx, const hadc_desired_t *desired,
                                 const char *reason, bool from_drift);
static void monitor_ready(hadc_ctx_t *ctx, int fd);
static void apply_slave_nft_block(const char *ifname, bool block, const char *reason);
static void apply_demote_hold_nft(hadc_ctx_t *ctx, const hadc_desired_t *desired,
    const hadc_desired_t *prev, const char *reason, bool setup_phase);
static void takeover_nft_reset(const char *reason);
static bool route_has_gateway(struct rtnl_route *r, const struct in_addr *gw);

static struct nl_sock *g_sk;

/* Drift self-heal state: the applied-set memo is a fast path, not the truth. */
static struct nl_sock *g_mon_sk;
static int g_mon_fd = -1;
static uint64_t g_mon_last_reconcile_ms;
static bool g_mon_pending; /* monitor events set this; a heartbeat tick acts on it */
static bool g_vip_neigh_pending; /* coalesce neighbor-driven VIP snapshot refresh */
static uint64_t g_last_vip_neigh_collect_ms;
static uint64_t g_last_audit_ms;
static uint64_t g_drift_reconciled;
static int g_last_verify = -1; /* -1 = unverified, 0 = matches, 1 = drift */
/* Bumped on observed live-state changes; a clean verify records the value it
 * checked so subsequent no-op applies can skip another full cache dump. */
static uint64_t g_state_gen;
static uint64_t g_verified_gen;

/* Routes someone else put in the main table (e.g. `ip route add ...`). We do
 * not delete them; we log when they appear and when they later disappear. */
#define HADC_MANUAL_ROUTE_MAX 32
typedef struct {
    struct in_addr dst;
    unsigned plen;
    struct in_addr gw;
} hadc_manual_route_t;
static hadc_manual_route_t g_manual[HADC_MANUAL_ROUTE_MAX];
static size_t g_n_manual;
static uint64_t g_manual_added;
static uint64_t g_manual_removed;

static void nl_idx_invalidate_all(void);

static void nl_cache_drop(struct nl_cache **c)
{
    if (c && *c) {
        nl_cache_put(*c);
        *c = NULL;
    }
}

static int hadc_nl_alloc_caches(struct nl_sock *sk, struct nl_cache **lcache,
    struct nl_cache **acache, struct nl_cache **rcache, struct nl_cache **ncache)
{
    /* Fresh cache objects may reuse the address of a recently freed cache;
     * invalidate the pointer-keyed lookup indexes before any new dump. */
    nl_idx_invalidate_all();
    if (lcache && rtnl_link_alloc_cache(sk, AF_UNSPEC, lcache) < 0)
        goto fail;
    if (acache && rtnl_addr_alloc_cache(sk, acache) < 0)
        goto fail;
    if (rcache && rtnl_route_alloc_cache(sk, AF_INET, 0, rcache) < 0)
        goto fail;
    if (ncache && rtnl_neigh_alloc_cache(sk, ncache) < 0)
        goto fail;
    return 0;
fail:
    nl_cache_drop(ncache);
    nl_cache_drop(rcache);
    nl_cache_drop(acache);
    nl_cache_drop(lcache);
    return -1;
}

/* Lookup indexes over the freshly dumped netlink caches. Building one index
 * per cache turns the many full-cache scans in verify/apply into O(1) bucket
 * lookups. The indexes are keyed by cache pointer because every dump creates
 * a new cache object; they are rebuilt lazily on the next lookup. */
#define NL_IDX_HASH 1024
#define NL_IDX_MASK (NL_IDX_HASH - 1)

typedef struct { struct rtnl_link *link; int32_t next; } nl_link_idx_t;
typedef struct {
    struct rtnl_addr *addr;
    uint32_t ip;
    int ifindex;
    int32_t next;
} nl_addr_idx_t;
typedef struct {
    struct rtnl_route *route;
    uint32_t net;
    unsigned plen;
    int32_t next;
} nl_route_idx_t;

typedef struct {
    struct nl_cache *owner;
    int32_t buckets[NL_IDX_HASH];
    void *ents;
    size_t n, cap, ent_size;
    bool failed;
} nl_lookup_idx_t;

static nl_lookup_idx_t g_link_idx, g_addr_idx, g_route_idx;

static void nl_idx_reset(nl_lookup_idx_t *idx, struct nl_cache *owner, size_t ent_size)
{
    memset(idx->buckets, 0xff, sizeof(idx->buckets));
    free(idx->ents);
    idx->ents = NULL;
    idx->n = idx->cap = 0;
    idx->ent_size = ent_size;
    idx->failed = false;
    idx->owner = owner;
}

static void *nl_idx_grow(nl_lookup_idx_t *idx)
{
    if (idx->n < idx->cap)
        return (char *)idx->ents + idx->n * idx->ent_size;
    size_t cap = idx->cap ? idx->cap * 2 : 64;
    void *p = realloc(idx->ents, cap * idx->ent_size);
    if (!p) {
        idx->failed = true;
        return NULL;
    }
    idx->ents = p;
    idx->cap = cap;
    return (char *)idx->ents + idx->n * idx->ent_size;
}

static uint32_t nl_name_hash(const char *name)
{
    uint32_t h = 2166136261u;
    for (; *name; name++) {
        h ^= (uint8_t)*name;
        h *= 16777619u;
    }
    return h & NL_IDX_MASK;
}

static void nl_link_idx_cb(struct nl_object *obj, void *p)
{
    nl_lookup_idx_t *idx = p;
    const char *name = rtnl_link_get_name((struct rtnl_link *)obj);
    if (!name)
        return;
    nl_link_idx_t *e = nl_idx_grow(idx);
    if (!e)
        return;
    e->link = (struct rtnl_link *)obj;
    uint32_t b = nl_name_hash(name);
    e->next = idx->buckets[b];
    idx->buckets[b] = (int32_t)idx->n;
    idx->n++;
}

static void nl_addr_idx_cb(struct nl_object *obj, void *p)
{
    nl_lookup_idx_t *idx = p;
    struct rtnl_addr *a = (struct rtnl_addr *)obj;
    struct nl_addr *local = rtnl_addr_get_local(a);
    if (!local || nl_addr_get_family(local) != AF_INET || nl_addr_get_len(local) != 4)
        return;
    nl_addr_idx_t *e = nl_idx_grow(idx);
    if (!e)
        return;
    e->addr = a;
    e->ifindex = rtnl_addr_get_ifindex(a);
    memcpy(&e->ip, nl_addr_get_binary_addr(local), 4);
    uint32_t b = ((uint32_t)e->ifindex * 31u + e->ip) & NL_IDX_MASK;
    e->next = idx->buckets[b];
    idx->buckets[b] = (int32_t)idx->n;
    idx->n++;
}

static void nl_route_idx_cb(struct nl_object *obj, void *p)
{
    nl_lookup_idx_t *idx = p;
    struct rtnl_route *r = (struct rtnl_route *)obj;
    struct nl_addr *dst = rtnl_route_get_dst(r);
    if (rtnl_route_get_table(r) != RT_TABLE_MAIN ||
        rtnl_route_get_type(r) != RTN_UNICAST ||
        !dst || nl_addr_get_family(dst) != AF_INET || nl_addr_get_len(dst) != 4)
        return;
    nl_route_idx_t *e = nl_idx_grow(idx);
    if (!e)
        return;
    e->route = r;
    e->plen = nl_addr_get_prefixlen(dst);
    if (e->plen > 32)
        return;
    uint32_t raw = 0;
    memcpy(&raw, nl_addr_get_binary_addr(dst), 4);
    e->net = ntohl(raw) & hadc_ipv4_prefix_mask_host(e->plen);
    uint32_t b = (e->plen * 2654435761u ^ e->net) & NL_IDX_MASK;
    e->next = idx->buckets[b];
    idx->buckets[b] = (int32_t)idx->n;
    idx->n++;
}

static void nl_idx_invalidate_all(void)
{
    nl_idx_reset(&g_link_idx, NULL, sizeof(nl_link_idx_t));
    nl_idx_reset(&g_addr_idx, NULL, sizeof(nl_addr_idx_t));
    nl_idx_reset(&g_route_idx, NULL, sizeof(nl_route_idx_t));
}

static bool nl_idx_ensure(nl_lookup_idx_t *idx, struct nl_cache *cache,
    size_t ent_size, void (*cb)(struct nl_object *, void *))
{
    if (!cache)
        return false;
    if (idx->owner == cache && idx->ents && !idx->failed)
        return true;
    nl_idx_reset(idx, cache, ent_size);
    nl_cache_foreach(cache, cb, idx);
    return idx->ents != NULL && !idx->failed;
}

static struct rtnl_link *idx_link_by_name(struct nl_cache *cache, const char *name)
{
    if (!nl_idx_ensure(&g_link_idx, cache, sizeof(nl_link_idx_t), nl_link_idx_cb))
        return rtnl_link_get_by_name(cache, name);
    uint32_t b = nl_name_hash(name);
    for (int32_t i = g_link_idx.buckets[b]; i >= 0; i = ((nl_link_idx_t *)g_link_idx.ents)[i].next) {
        const nl_link_idx_t *e = &((nl_link_idx_t *)g_link_idx.ents)[i];
        if (!strcmp(rtnl_link_get_name(e->link), name))
            return rtnl_link_get(cache, rtnl_link_get_ifindex(e->link));
    }
    return NULL;
}

static struct rtnl_addr *idx_find_addr(struct nl_cache *cache, int ifindex,
    const struct in_addr *ip, int plen, bool *ok)
{
    *ok = nl_idx_ensure(&g_addr_idx, cache, sizeof(nl_addr_idx_t), nl_addr_idx_cb);
    if (!*ok)
        return NULL;
    uint32_t b = ((uint32_t)ifindex * 31u + ip->s_addr) & NL_IDX_MASK;
    struct rtnl_addr *found = NULL;
    for (int32_t i = g_addr_idx.buckets[b]; i >= 0; i = ((nl_addr_idx_t *)g_addr_idx.ents)[i].next) {
        const nl_addr_idx_t *e = &((nl_addr_idx_t *)g_addr_idx.ents)[i];
        if (e->ifindex == ifindex && e->ip == ip->s_addr &&
            (plen < 0 || (int)rtnl_addr_get_prefixlen(e->addr) == plen))
            found = e->addr; /* last match wins, matching addr_match_cb */
    }
    return found;
}

static size_t idx_route_bucket(struct nl_cache *cache, unsigned plen, uint32_t net,
    struct rtnl_route **out, size_t max, bool *ok)
{
    *ok = nl_idx_ensure(&g_route_idx, cache, sizeof(nl_route_idx_t), nl_route_idx_cb);
    if (!*ok)
        return 0;
    uint32_t b = (plen * 2654435761u ^ net) & NL_IDX_MASK;
    size_t n = 0;
    for (int32_t i = g_route_idx.buckets[b]; i >= 0 && n < max;
         i = ((nl_route_idx_t *)g_route_idx.ents)[i].next) {
        const nl_route_idx_t *e = &((nl_route_idx_t *)g_route_idx.ents)[i];
        if (e->plen == plen && e->net == net)
            out[n++] = e->route;
    }
    return n;
}

bool executor_action_is_fatal(int action_rc, bool action_is_fatal)
{
    return action_is_fatal && action_rc < 0;
}

/* Metric of the slave-only backup default route: higher than the DHCP-derived
 * primary (metric 0), so it is used only when that primary is gone. */
#define HADC_BACKUP_ROUTE_METRIC 100

/* A procfs scope is an interface name or a pseudo-interface ("all"/"default").
 * Interface names may contain '.' (VLANs such as br-lan.300) but never '/';
 * reject only path separators and exact "."/".." components. */
static bool procfs_scope_ok(const char *name)
{
    return name && name[0] && !strchr(name, '/') &&
        strcmp(name, ".") != 0 && strcmp(name, "..") != 0;
}

static void set_ipv6_disabled(const char *ifname, bool disable)
{
    char path[128];
    FILE *f;
    const char want = disable ? '1' : '0';

    if (!procfs_scope_ok(ifname))
        return;
    snprintf(path, sizeof(path), "/proc/sys/net/ipv6/conf/%s/disable_ipv6", ifname);
    f = fopen(path, "r");
    if (f) {
        char cur[8];
        size_t n = fread(cur, 1, sizeof(cur) - 1, f);
        cur[n] = '\0';
        fclose(f);
        if (cur[0] == want && (cur[1] == '\n' || cur[1] == '\0'))
            return;
    }
    f = fopen(path, "w");
    if (!f) {
        hadc_dbg("executor: set disable_ipv6=%c on %s: %s", want, ifname, strerror(errno));
        return;
    }
    if (fwrite(&want, 1, 1, f) == 1)
        hadc_info("executor: IPv6 %s on %s", disable ? "disabled" : "enabled", ifname);
    else
        hadc_dbg("executor: set disable_ipv6=%c on %s: %s", want, ifname, strerror(errno));
    fclose(f);
}

static bool cluster_if_disable_ipv6(const hadc_ctx_t *ctx, const char *ifname)
{
    for (size_t i = 0; i < ctx->conf.cluster.n_ifaces; i++) {
        const hadc_cluster_if_t *ci = &ctx->conf.cluster.ifaces[i];
        if (!strcmp(ci->interface, ifname))
            return ci->ipv6_disable_set ? ci->ipv6_disable : ctx->conf.apply.disable_ipv6;
    }
    return ctx->conf.apply.disable_ipv6;
}

#define HADC_RP_FILTER_MAX (3 + 2 * HADC_CLUSTER_IF_MAX)

static void set_rp_filter_value(const char *scope, const char *value);

static struct {
    char scope[HADC_IFNAME_MAX];
    char value[8];
} g_rp_saved[HADC_RP_FILTER_MAX];
static size_t g_rp_saved_n;

static bool read_rp_filter_value(const char *scope, char *out, size_t outlen)
{
    char path[128];
    FILE *f;
    if (!procfs_scope_ok(scope))
        return false;
    snprintf(path, sizeof(path), "/proc/sys/net/ipv4/conf/%s/rp_filter", scope);
    f = fopen(path, "r");
    if (!f)
        return false;
    if (!fgets(out, (int)outlen, f)) {
        fclose(f);
        return false;
    }
    fclose(f);
    out[strcspn(out, "\r\n")] = '\0';
    return out[0] != '\0';
}

static void save_rp_filter(const char *scope)
{
    if (!scope || !scope[0])
        return;
    for (size_t i = 0; i < g_rp_saved_n; i++)
        if (!strcmp(g_rp_saved[i].scope, scope))
            return;
    if (g_rp_saved_n >= HADC_RP_FILTER_MAX)
        return;
    char value[8];
    if (!read_rp_filter_value(scope, value, sizeof(value)))
        return;
    snprintf(g_rp_saved[g_rp_saved_n].scope, sizeof(g_rp_saved[0].scope), "%s", scope);
    snprintf(g_rp_saved[g_rp_saved_n].value, sizeof(g_rp_saved[0].value), "%s", value);
    g_rp_saved_n++;
}

static void restore_rp_filter(void)
{
    for (size_t i = 0; i < g_rp_saved_n; i++)
        set_rp_filter_value(g_rp_saved[i].scope, g_rp_saved[i].value);
    g_rp_saved_n = 0;
}

static void set_rp_filter_value(const char *scope, const char *value)
{
    char path[128];
    FILE *f;
    if (!procfs_scope_ok(scope))
        return;
    snprintf(path, sizeof(path), "/proc/sys/net/ipv4/conf/%s/rp_filter", scope);
    f = fopen(path, "w");
    if (!f) {
        hadc_dbg("executor: set rp_filter=%s on %s: %s", value, scope, strerror(errno));
        return;
    }
    if (fputs(value, f) < 0)
        hadc_dbg("executor: set rp_filter=%s on %s: %s", value, scope, strerror(errno));
    fclose(f);
}

static void apply_disable_ipv6(hadc_ctx_t *ctx)
{
    bool dhcp = ctx->conf.apply.dhcp_disable_ipv6_set ?
        ctx->conf.apply.dhcp_disable_ipv6 : ctx->conf.apply.disable_ipv6;
    set_ipv6_disabled(ctx->conf.interface, dhcp);
    for (size_t i = 0; i < ctx->conf.cluster.n_ifaces; i++) {
        const hadc_cluster_if_t *ci = &ctx->conf.cluster.ifaces[i];
        set_ipv6_disabled(ci->interface, cluster_if_disable_ipv6(ctx, ci->interface));
    }
}

static uint64_t rp_filter_signature(const hadc_ctx_t *ctx)
{
    uint64_t h = 1469598103934665603ULL;
    const char *names[2][HADC_CLUSTER_IF_MAX];
    size_t counts[2] = { (size_t)!!ctx->conf.interface[0], 0 };
    names[0][0] = ctx->conf.interface;
    for (size_t i = 0; i < ctx->conf.cluster.n_ifaces && counts[1] < HADC_CLUSTER_IF_MAX; i++)
        if (ctx->conf.cluster.ifaces[i].interface[0])
            names[1][counts[1]++] = ctx->conf.cluster.ifaces[i].interface;
    for (size_t g = 0; g < 2; g++) {
        for (size_t i = 0; i < counts[g]; i++) {
            for (const unsigned char *p = (const unsigned char *)names[g][i]; *p; p++) {
                h ^= *p;
                h *= 1099511628211ULL;
            }
            h ^= 0xff;
            h *= 1099511628211ULL;
        }
    }
    for (size_t i = 0; i < ctx->conf.ospf.n_interfaces; i++) {
        for (const unsigned char *p = (const unsigned char *)ctx->conf.ospf.interfaces[i]; *p; p++) {
            h ^= *p;
            h *= 1099511628211ULL;
        }
        h ^= 0xff;
        h *= 1099511628211ULL;
    }
    h ^= (uint64_t)!!ctx->conf.apply.disable_rp_filter;
    return h;
}

static void apply_rp_filter(hadc_ctx_t *ctx)
{
    /* Writing ~12 /proc files per apply is wasted on hash-matched no-ops and
     * would overwrite the saved original values with our own zeros. Key on
     * the merged fields actually used, not the shared-file digest (a local
     * overlay change would otherwise be ignored). */
    static uint64_t applied_sig;
    static bool applied;
    uint64_t sig = rp_filter_signature(ctx);
    if (applied && applied_sig == sig)
        return;
    applied = true;
    applied_sig = sig;
    if (!ctx->conf.apply.disable_rp_filter) {
        restore_rp_filter();
        return;
    }
    save_rp_filter("all");
    save_rp_filter("default");
    if (ctx->conf.interface[0])
        save_rp_filter(ctx->conf.interface);
    for (size_t i = 0; i < ctx->conf.cluster.n_ifaces; i++) {
        const hadc_cluster_if_t *ci = &ctx->conf.cluster.ifaces[i];
        if (ci->interface[0])
            save_rp_filter(ci->interface);
    }
    for (size_t i = 0; i < ctx->conf.ospf.n_interfaces; i++) {
        if (ctx->conf.ospf.interfaces[i][0])
            save_rp_filter(ctx->conf.ospf.interfaces[i]);
    }
    set_rp_filter_value("all", "0");
    set_rp_filter_value("default", "0");
    if (ctx->conf.interface[0])
        set_rp_filter_value(ctx->conf.interface, "0");
    for (size_t i = 0; i < ctx->conf.cluster.n_ifaces; i++) {
        const hadc_cluster_if_t *ci = &ctx->conf.cluster.ifaces[i];
        if (ci->interface[0])
            set_rp_filter_value(ci->interface, "0");
    }
    for (size_t i = 0; i < ctx->conf.ospf.n_interfaces; i++) {
        if (ctx->conf.ospf.interfaces[i][0])
            set_rp_filter_value(ctx->conf.ospf.interfaces[i], "0");
    }
}

int hadc_executor_init(hadc_ctx_t *ctx)
{
    g_sk = nl_socket_alloc();
    if (!g_sk) {
        hadc_err("executor: nl_socket_alloc failed");
        return -1;
    }
    if (nl_connect(g_sk, NETLINK_ROUTE) != 0) {
        hadc_err("executor: netlink connect failed");
        nl_socket_free(g_sk);
        g_sk = NULL;
        return -1;
    }
    hadc_info("executor: netlink ready");
    apply_disable_ipv6(ctx);
    return 0;
}

/* Escape exactly like jansson's compact dump so hashes stay stable. */
static void canon_escape(const char *s, char *buf, size_t bufsz)
{
    size_t o = 0;
    for (; *s && o + 1 < bufsz; s++) {
        unsigned char c = (unsigned char)*s;
        char tmp[8];
        const char *e = NULL;
        if (c == '"')
            e = "\\\"";
        else if (c == '\\')
            e = "\\\\";
        else if (c == '\b')
            e = "\\b";
        else if (c == '\f')
            e = "\\f";
        else if (c == '\n')
            e = "\\n";
        else if (c == '\r')
            e = "\\r";
        else if (c == '\t')
            e = "\\t";
        else if (c < 0x20) {
            snprintf(tmp, sizeof(tmp), "\\u%04x", c);
            e = tmp;
        }
        if (e) {
            size_t l = strlen(e);
            if (o + l >= bufsz)
                break;
            memcpy(buf + o, e, l);
            o += l;
        } else {
            buf[o++] = (char)c;
        }
    }
    buf[o] = '\0';
}

/* Canonical desired-state text for hashing: stable field order, formatted
 * directly into the caller's buffer (no jansson heap churn per reconcile). */
static void canonical_desired(const hadc_desired_t *d, char *out, size_t outsz)
{
    char addr[INET_ADDRSTRLEN], gw[INET_ADDRSTRLEN], backup[INET_ADDRSTRLEN];
    char via[INET_ADDRSTRLEN], sid[INET_ADDRSTRLEN], steer[INET_ADDRSTRLEN];
    char esc[512];
    size_t pos = 0;
    bool trunc = false;

    hadc_ipv4_format(d->address, addr, sizeof(addr));
    hadc_ipv4_format(d->gateway, gw, sizeof(gw));
    hadc_ipv4_format(d->backup_gateway, backup, sizeof(backup));
    hadc_ipv4_format(d->default_via, via, sizeof(via));
    hadc_ipv4_format(d->server_id, sid, sizeof(sid));
    hadc_ipv4_format(d->steer_via, steer, sizeof(steer));

#define CANON_APP(fmt, ...)                                                                     \
    do {                                                                                      \
        int w_ = snprintf(out + pos, outsz - pos, fmt, ##__VA_ARGS__);                        \
        if (w_ < 0) {                                                                         \
            trunc = true;                                                                    \
        } else if ((size_t)w_ >= outsz - pos) {                                               \
            trunc = true;                                                                    \
            pos = outsz - 1;                                                                 \
        } else                                                                               \
            pos += (size_t)w_;                                                               \
    } while (0)

    canon_escape(d->interface, esc, sizeof(esc));
    CANON_APP("{\"interface\":\"%s\"", esc);
    CANON_APP(",\"present\":%s", d->present ? "true" : "false");
    canon_escape(addr, esc, sizeof(esc));
    CANON_APP(",\"address\":\"%s\"", esc);
    CANON_APP(",\"prefixlen\":%u", d->prefixlen);
    canon_escape(gw, esc, sizeof(esc));
    CANON_APP(",\"gateway\":\"%s\"", esc);
    canon_escape(backup, esc, sizeof(esc));
    CANON_APP(",\"backup_gateway\":\"%s\"", esc);
    CANON_APP(",\"backup_route\":%s", d->backup_route ? "true" : "false");
    CANON_APP(",\"dns\":[");
    for (size_t i = 0; i < d->n_dns; i++) {
        char dbuf[INET_ADDRSTRLEN];
        hadc_ipv4_format(d->dns[i], dbuf, sizeof(dbuf));
        canon_escape(dbuf, esc, sizeof(esc));
        CANON_APP("%s\"%s\"", i ? "," : "", esc);
    }
    CANON_APP("]");
    CANON_APP(",\"routes\":\"%s\"", d->add_routes ? "yes" : "no");
    CANON_APP(",\"link_state\":%u", d->link_state);
    canon_escape(via, esc, sizeof(esc));
    CANON_APP(",\"default_via\":\"%s\"", esc);
    CANON_APP(",\"slave_nft_block\":%s", d->slave_nft_block ? "true" : "false");
    CANON_APP(",\"slave_sync_wan\":%s", d->slave_sync_wan ? "true" : "false");
    CANON_APP(",\"slave_wan_local_via_master\":%s", d->slave_wan_local_via_master ? "true" : "false");
    CANON_APP(",\"slave_wan_local_table\":%d", d->slave_wan_local_table);
    canon_escape(sid, esc, sizeof(esc));
    CANON_APP(",\"server_id\":\"%s\"", esc);
    canon_escape(steer, esc, sizeof(esc));
    CANON_APP(",\"steer_via\":\"%s\"", esc);
    CANON_APP(",\"vip_hold_suppress\":%s", d->vip_hold_suppress ? "true" : "false");
    CANON_APP(",\"nat_bypass_mark\":%llu", (unsigned long long)d->nat_bypass_mark);
    CANON_APP(",\"nat_bypass_notrack\":%s", d->nat_bypass_notrack ? "true" : "false");
    CANON_APP(",\"cluster_present\":%s", d->cluster_addrs_present ? "true" : "false");
    CANON_APP(",\"cluster_ifaces\":[");
    for (size_t i = 0; i < d->n_cluster_ifaces; i++) {
        const hadc_cluster_if_t *ci = &d->cluster_ifaces[i];
        canon_escape(ci->interface, esc, sizeof(esc));
        CANON_APP("%s{\"interface\":\"%s\",\"addresses\":[", i ? "," : "", esc);
        for (size_t j = 0; j < ci->n_addrs; j++) {
            char caddr[INET_ADDRSTRLEN + 8];
            char ipbuf[INET_ADDRSTRLEN];
            hadc_ipv4_format(ci->addrs[j].address, ipbuf, sizeof(ipbuf));
            snprintf(caddr, sizeof(caddr), "%s/%u", ipbuf, ci->addrs[j].prefixlen);
            canon_escape(caddr, esc, sizeof(esc));
            CANON_APP("%s\"%s\"", j ? "," : "", esc);
        }
        CANON_APP("]");
        if (ci->vlan_set) {
            canon_escape(ci->vlan_parent, esc, sizeof(esc));
            CANON_APP(",\"vlan_parent\":\"%s\",\"vlan_id\":%u", esc, ci->vlan_id);
        }
        if (ci->mac_set) {
            char mbuf[18];
            snprintf(mbuf, sizeof(mbuf), "%02x:%02x:%02x:%02x:%02x:%02x",
                ci->mac[0], ci->mac[1], ci->mac[2], ci->mac[3], ci->mac[4], ci->mac[5]);
            CANON_APP(",\"mac\":\"%s\"", mbuf);
        }
        CANON_APP("}");
    }
    CANON_APP("]");
    CANON_APP("}");
#undef CANON_APP

    if (trunc) {
        /* Must never hash as a truncated prefix silently: make it loud. */
        snprintf(out, outsz, "UNHASHABLE");
        hadc_warn("executor: canonical desired state overflowed %zu bytes", outsz);
    }
}

/* Default-route nexthop: the lease gateway, or the master backup router while
 * the gateway probe is failing or there is no lease IP yet. Neighbor entries
 * keep the lease gateway (its lladdr is what the lease cached). */
static const struct in_addr *default_nexthop(const hadc_desired_t *d)
{
    return d->default_via.s_addr ? &d->default_via : &d->gateway;
}

/* True when the DHCP server-id is only reachable through the lease gateway,
 * so a /32 pin is what keeps unicast DHCPREQUESTs alive while the gateway
 * probe has moved the default route to the backup router. On-link servers and
 * the gateway itself are already covered by the connected route. */
static bool server_needs_pin(const hadc_desired_t *d)
{
    uint32_t mask;

    if (!d->present || d->server_id.s_addr == 0 || d->gateway.s_addr == 0)
        return false;
    if (d->server_id.s_addr == d->gateway.s_addr)
        return false;
    if (d->prefixlen >= 32)
        return true;
    mask = hadc_ipv4_prefix_mask(d->prefixlen).s_addr;
    return (d->server_id.s_addr & mask) != (d->address.s_addr & mask);
}


static struct in_addr demote_route_nexthop(hadc_ctx_t *ctx)
{
    struct in_addr none = {0};
    if (!ctx || !ctx->demote_route_via_new_master_active)
        return none;
    if (!(ctx->role == HADC_ROLE_DEMOTING && ctx->handoff_forward_hold))
        return none;
    const char *target = ctx->handoff_target[0] ? ctx->handoff_target : ctx->conf.designated_master;
    if (!target || !*target)
        return none;
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        if (!strcmp(ctx->conf.members[i].id, target))
            return ctx->conf.members[i].sync_address;
    }
    return none;
}

void hadc_executor_desired(hadc_ctx_t *ctx, const hadc_lease_t *lease, hadc_desired_t *out)
{
    memset(out, 0, sizeof(*out));
    snprintf(out->interface, sizeof(out->interface), "%s", ctx->conf.interface);
    out->add_routes = ctx->conf.apply.routes;
    out->backup_gateway = ctx->conf.apply.backup_gateway;
    {
        struct in_addr rgw = hadc_routing_backup_gateway(ctx);
        if (rgw.s_addr != 0)
            out->backup_gateway = rgw;
    }
    bool master_like = (hadc_role_claims_master(ctx->role));
    bool forwarding = hadc_route_forwarding(ctx);
    bool demote_hold = (ctx->role == HADC_ROLE_DEMOTING && ctx->handoff_forward_hold);
    struct in_addr demote_via = demote_route_nexthop(ctx);
    bool steering = demote_via.s_addr != 0;
    /* Seamless takeover: while steering is active during the demoting hold the VIPs
     * stay assigned (ARP replies for them are suppressed and no VIP-source traffic
     * leaves this node), so stray traffic can still be forwarded to the new master;
     * the VIPs are removed only when the hold completes. */
    out->cluster_addrs_present = master_like || (demote_hold && steering);
    out->n_cluster_ifaces = ctx->conf.cluster.n_ifaces;
    for (size_t i = 0; i < out->n_cluster_ifaces; i++)
        out->cluster_ifaces[i] = ctx->conf.cluster.ifaces[i];
    /* Slave-only default via the active master (the backup gateway). Installed
     * with a higher metric so a lease-derived primary wins whenever it exists;
     * with slave_sync_wan the ISP default is dropped, leaving this as the
     * default. A master never uses it. Effective gateway may come from static
     * config or fabric-learned routing. */
    out->backup_route = (ctx->role == HADC_ROLE_SLAVE) && out->backup_gateway.s_addr != 0 &&
                        !forwarding;

    if (lease->state == HADC_LEASE_NONE) {
        out->present = false;
    } else {
        out->present = true;
        out->address = lease->address;
        out->prefixlen = hadc_ipv4_netmask_prefix(lease->netmask);
        out->gateway = lease->gateway;
        out->gw_mac_valid = lease->gw_mac_valid && lease->gateway.s_addr != 0;
        if (out->gw_mac_valid)
            memcpy(out->gw_mac, lease->gw_mac, sizeof(out->gw_mac));
        out->n_dns = lease->n_dns;
        for (size_t i = 0; i < lease->n_dns; i++)
            out->dns[i] = lease->dns[i];
        out->server_id = lease->server_id;
    }
    /* Slaves do not own the DHCP default route by default: they reach the network through
     * the master's VIP via the configured backup gateway. Optional slave_sync_wan keeps
     * the synced lease IP on slaves (and still removes VIPs), but the default route still
     * points at the active master, not at the ISP. */
    if (ctx->role == HADC_ROLE_SLAVE) {
        if (ctx->conf.apply.slave_sync_wan) {
            /* Keep present/dns/routes from the synced lease (like master), but no VIPs. */
            if (lease->address.s_addr == 0 || lease->state == HADC_LEASE_NONE)
                out->present = false;
            /* Keep the WAN address ready for takeover, but do not install the
             * ISP default: a slave routes via the active master through the
             * backup route. Without a known master nexthop, keep the synced
             * default so the slave stays reachable. */
            if (!forwarding && out->backup_gateway.s_addr != 0)
                out->gateway.s_addr = 0;
        } else if (!forwarding) {
            /* Only a plain slave drops the lease default route. A designated
             * master or a node in the post-handoff grace is still forwarding
             * and must keep it (the forwarding branch below re-enables routes). */
            out->gateway.s_addr = 0;
        }
    } else if (forwarding && lease->state != HADC_LEASE_NONE)
        out->gateway = lease->gateway;
    out->link_state = 0;
    out->slave_nft_block = false;
    if (master_like) {
        out->link_state = 1;
    } else if (ctx->role == HADC_ROLE_DEMOTING) {
        out->link_state = 1;
        out->slave_nft_block = false; /* enabled only after new master ready */
        if (lease->address.s_addr != 0 && lease->state != HADC_LEASE_NONE)
            out->present = true;
        if (ctx->handoff_forward_hold && lease->state != HADC_LEASE_NONE) {
            /* Keep public IP and default route during handoff hold; VIPs removed. */
            out->gateway = lease->gateway;
            out->add_routes = ctx->conf.apply.routes;
            out->backup_route = false;
        }
    } else if (ctx->role == HADC_ROLE_SLAVE && !ctx->shutting_down) {
        if (forwarding && lease->state != HADC_LEASE_NONE) {
            /* Designated master (or post-handoff grace): forward now, before the
             * role_change callback and before the old node steers traffic here. */
            out->link_state = 1;
            out->slave_nft_block = false;
            out->present = true;
            out->add_routes = ctx->conf.apply.routes;
            out->backup_route = false;
        } else if (ctx->conf.apply.slave_sync_wan) {
            out->link_state = 1;
            out->slave_nft_block = false;
            /* Keep the synced WAN address; the default route stays on the
             * slave-only backup route via the active master. */
        } else if (ctx->conf.apply.slave_isolation == HADC_SLAVE_ISO_DOWN) {
            out->link_state = 2;
            out->present = false;
        } else if (ctx->conf.apply.slave_isolation == HADC_SLAVE_ISO_NFT_EGRESS) {
            out->link_state = 1; /* keep interface up, block egress via nft */
            out->slave_nft_block = true;
            out->present = false;
        }
    }
    out->slave_sync_wan = ctx->conf.apply.slave_sync_wan;
    out->slave_wan_local_via_master = ctx->conf.apply.slave_wan_local_via_master;
    out->slave_wan_local_table = ctx->conf.apply.slave_wan_local_table;
    /* Master-only failover: while the gateway probe is failing or we have no
     * lease IP yet, the default route goes to the configured backup router and
     * hands back to the lease gateway as soon as the gateway answers again. */
    out->default_via.s_addr = 0;
    if (master_like &&
        ctx->conf.apply.master_backup_gateway.s_addr != 0 &&
        (hadc_gwping_unreachable() || lease->address.s_addr == 0))
        out->default_via = ctx->conf.apply.master_backup_gateway;
    /* Seamless takeover steering: additive split /1 routes via the new master's
     * fabric nexthop; the default route itself stays on the lease gateway. */
    out->steer_via = demote_via;
    out->nat_bypass_mark = steering ? ctx->conf.apply.demote_nat_bypass_mark : 0;
    out->nat_bypass_notrack = steering ? ctx->conf.apply.demote_notrack : false;
    out->vip_hold_suppress = demote_hold && steering;
    char canon[8192]; /* 8 ifaces x 16 addrs, worst-case CIDR text */
    canonical_desired(out, canon, sizeof(canon));
    hadc_sha256(canon, strlen(canon), out->config_hash);
}

static hadc_desired_t g_applied;
/* Takeover nft state is tracked separately: an apply can install the chains and
 * then fail later (fatal route cleanup), leaving g_applied unchanged. Teardown
 * must follow what was actually installed, not the last committed desired. */
static hadc_desired_t g_nft_installed;
static bool g_nft_valid;
static bool g_nft_reset_done;
static bool g_applied_valid;
static bool g_applied_ok; /* last apply completed without a fatal error */

struct addr_match {
    int ifindex;
    const struct in_addr *ip;
    int plen; /* -1 = any prefix */
    struct rtnl_addr *found;
};

static void addr_match_cb(struct nl_object *obj, void *p)
{
    struct addr_match *m = p;
    struct rtnl_addr *a = (struct rtnl_addr *)obj;
    struct nl_addr *local = rtnl_addr_get_local(a);

    if (rtnl_addr_get_ifindex(a) != m->ifindex)
        return;
    if (!local || nl_addr_get_family(local) != AF_INET || nl_addr_get_len(local) != 4)
        return;
    if (m->plen >= 0 && (unsigned)rtnl_addr_get_prefixlen(a) != (unsigned)m->plen)
        return;
    if (memcmp(nl_addr_get_binary_addr(local), m->ip, 4) == 0)
        m->found = a;
}

static struct rtnl_addr *find_addr(struct nl_cache *cache, int ifindex,
    const struct in_addr *ip, int plen)
{
    bool ok;
    struct rtnl_addr *found = idx_find_addr(cache, ifindex, ip, plen, &ok);
    if (ok)
        return found;
    struct addr_match m = { ifindex, ip, plen, NULL };
    nl_cache_foreach(cache, addr_match_cb, &m);
    return m.found;
}

static bool desired_has_cluster_addr(const hadc_desired_t *d, const char *ifname,
    const struct in_addr *ip, unsigned plen)
{
    for (size_t i = 0; i < d->n_cluster_ifaces; i++) {
        const hadc_cluster_if_t *ci = &d->cluster_ifaces[i];
        if (strcmp(ci->interface, ifname))
            continue;
        for (size_t j = 0; j < ci->n_addrs; j++)
            if (ci->addrs[j].address.s_addr == ip->s_addr &&
                ci->addrs[j].prefixlen == plen)
                return true;
    }
    return false;
}

/* Virtual/shared cluster addresses: the master holds them, slaves must not.
 * Reconcile the exact configured set (never other addresses on the interface),
 * so a node that was master before a crash/reboot also removes a leftover VIP
 * when it comes back as a slave. */
static void hadc_executor_apply_vip_neighs(hadc_ctx_t *ctx, const hadc_desired_t *desired,
    struct nl_cache *lcache);

static void apply_cluster_addrs(hadc_ctx_t *ctx, struct nl_cache *lcache,
    struct nl_cache *acache, const hadc_desired_t *d, const hadc_desired_t *prev,
    const char *reason)
{
    bool present = d->cluster_addrs_present;
    bool graceful = hadc_cluster_graceful_active(ctx);
    int rc;

    for (size_t i = 0; i < d->n_cluster_ifaces; i++) {
        const hadc_cluster_if_t *ci = &d->cluster_ifaces[i];
        struct rtnl_link *link = idx_link_by_name(lcache,ci->interface);
        int ifindex;

        if (!link) {
            /* Slaves need not have the VIP interface; only warn when we are
             * supposed to be holding the addresses on it. */
            if (present && ci->n_addrs)
                hadc_warn("executor: cluster interface %s not found", ci->interface);
            continue;
        }
        ifindex = rtnl_link_get_ifindex(link);
        for (size_t j = 0; j < ci->n_addrs; j++) {
            const hadc_cluster_addr_t *a = &ci->addrs[j];
            struct rtnl_addr *cur = find_addr(acache, ifindex, &a->address, -1);

            {
                char abuf[INET_ADDRSTRLEN];
                hadc_ipv4_format(a->address, abuf, sizeof(abuf));
                if (present) {
                    if (cur && (unsigned)rtnl_addr_get_prefixlen(cur) != a->prefixlen) {
                        if ((rc = rtnl_addr_delete(g_sk, cur, 0)) < 0)
                            hadc_warn("executor: replacing cluster address %s/%u on %s failed: %s",
                                abuf, (unsigned)rtnl_addr_get_prefixlen(cur), ci->interface,
                                nl_geterror(rc));
                        else
                            hadc_info("executor: replaced cluster address %s/%u on %s (reason=%s)",
                                abuf, (unsigned)rtnl_addr_get_prefixlen(cur), ci->interface, reason);
                        cur = NULL;
                    }
                    if (!cur) {
                        if ((rc = nl_addr_add(g_sk, ifindex, &a->address, a->prefixlen)) < 0)
                            hadc_warn("executor: adding cluster address %s/%u on %s failed: %s",
                                abuf, a->prefixlen, ci->interface, nl_geterror(rc));
                        else
                            hadc_info("executor: added cluster address %s/%u on %s (reason=%s)",
                                abuf, a->prefixlen, ci->interface, reason);
                    }
                } else if (cur) {
                    /* Graceful restart: keep VIPs in place across shutdown/restart. */
                    if (graceful) {
                        hadc_dbg("executor: graceful restart active; keeping cluster address %s/%u on %s",
                            abuf, a->prefixlen, ci->interface);
                    } else {
                        /* Any prefix left behind by a previous master is stale. */
                        if ((rc = rtnl_addr_delete(g_sk, cur, 0)) < 0)
                            hadc_warn("executor: removing cluster address %s/%u from %s failed: %s",
                                abuf, a->prefixlen, ci->interface, nl_geterror(rc));
                        else
                            hadc_info("executor: removed cluster address %s/%u from %s (reason=%s)",
                                abuf, a->prefixlen, ci->interface, reason);
                    }
                }
            }
        }
        rtnl_link_put(link);
    }

    if (present)
        hadc_executor_apply_vip_neighs(ctx, d, lcache);

    /* An address dropped from the shared config must not linger. */
    if (prev && !graceful) {
        for (size_t i = 0; i < prev->n_cluster_ifaces; i++) {
            const hadc_cluster_if_t *ci = &prev->cluster_ifaces[i];
            struct rtnl_link *link = idx_link_by_name(lcache,ci->interface);
            if (!link)
                continue;
            for (size_t j = 0; j < ci->n_addrs; j++) {
                const hadc_cluster_addr_t *a = &ci->addrs[j];
                struct rtnl_addr *stale;

                if (desired_has_cluster_addr(d, ci->interface, &a->address,
                                             a->prefixlen))
                    continue;
                stale = find_addr(acache, rtnl_link_get_ifindex(link), &a->address,
                                  (int)a->prefixlen);
                if (!stale)
                    continue;
                {
                    char abuf[INET_ADDRSTRLEN];
                    hadc_ipv4_format(a->address, abuf, sizeof(abuf));
                    if ((rc = rtnl_addr_delete(g_sk, stale, 0)) < 0)
                        hadc_warn("executor: removing stale cluster address %s/%u from %s "
                            "failed: %s", abuf, a->prefixlen, ci->interface, nl_geterror(rc));
                    else
                        hadc_info("executor: removed stale cluster address %s/%u from %s "
                            "(reason=%s)", abuf, a->prefixlen, ci->interface, reason);
                }
            }
            rtnl_link_put(link);
        }
    }
}

/* All default-route entries that conflict with ours (any type, any gateway). */
struct route_collect {
    struct rtnl_route *out[16];
    size_t n;
};

static void route_collect_cb(struct nl_object *obj, void *p)
{
    struct route_collect *c = p;
    struct rtnl_route *r = (struct rtnl_route *)obj;
    struct nl_addr *dst = rtnl_route_get_dst(r);
    static const struct in_addr any;

    if (c->n >= sizeof(c->out) / sizeof(c->out[0]))
        return;
    /* The cache spans every table; only the main table is ours to manage. */
    if (rtnl_route_get_table(r) != RT_TABLE_MAIN)
        return;
    if (!dst || nl_addr_get_family(dst) != AF_INET || nl_addr_get_len(dst) != 4)
        return;
    if (nl_addr_get_prefixlen(dst) == 0 &&
        memcmp(nl_addr_get_binary_addr(dst), &any, 4) == 0)
        c->out[c->n++] = r;
}

struct host_match {
    const struct in_addr *dst;
    const struct in_addr *gw;
    unsigned want_plen;
    struct rtnl_route *found;
};

static void host_route_match_cb(struct nl_object *obj, void *p)
{
    struct host_match *m = p;
    struct rtnl_route *r = (struct rtnl_route *)obj;
    struct nl_addr *dst = rtnl_route_get_dst(r);
    int i;

    if (rtnl_route_get_table(r) != RT_TABLE_MAIN)
        return;
    if (rtnl_route_get_type(r) != RTN_UNICAST)
        return;
    if (m->dst == NULL) {
        static const struct in_addr any;
        if (!dst || nl_addr_get_family(dst) != AF_INET || nl_addr_get_len(dst) != 4)
            return;
        if (nl_addr_get_prefixlen(dst) != m->want_plen ||
            memcmp(nl_addr_get_binary_addr(dst), &any, 4) != 0)
            return;
    } else {
        uint32_t base, got;
        if (!dst || nl_addr_get_family(dst) != AF_INET || nl_addr_get_len(dst) != 4)
            return;
        if (nl_addr_get_prefixlen(dst) != m->want_plen)
            return;
        /* prefix comparison on the network address, not the raw row */
        base = ntohl(m->dst->s_addr) & hadc_ipv4_prefix_mask_host(m->want_plen);
        got = ntohl(*(const uint32_t *)nl_addr_get_binary_addr(dst)) & hadc_ipv4_prefix_mask_host(m->want_plen);
        if (got != base)
            return;
    }
    for (i = 0; i < rtnl_route_get_nnexthops(r); i++) {
        struct nl_addr *gw = rtnl_route_nh_get_gateway(rtnl_route_nexthop_n(r, i));
        if (gw && nl_addr_get_len(gw) == 4 &&
            memcmp(nl_addr_get_binary_addr(gw), m->gw, 4) == 0) {
            m->found = r;
            return;
        }
    }
}

static struct rtnl_route *find_route(struct nl_cache *cache, const struct in_addr *dst,
    unsigned plen, const struct in_addr *gw)
{
    uint32_t net = dst ? (ntohl(dst->s_addr) & hadc_ipv4_prefix_mask_host(plen)) : 0;
    struct rtnl_route *routes[64];
    bool ok;
    size_t n = idx_route_bucket(cache, plen, net, routes, 64, &ok);
    if (ok) {
        for (size_t i = 0; i < n; i++)
            if (route_has_gateway(routes[i], gw))
                return routes[i];
        return NULL;
    }
    struct host_match m;
    memset(&m, 0, sizeof(m));
    m.dst = dst;
    m.gw = gw;
    m.want_plen = plen;
    nl_cache_foreach(cache, host_route_match_cb, &m);
    return m.found;
}

static struct rtnl_route *find_default(struct nl_cache *cache, const struct in_addr *gw)
{
    return find_route(cache, NULL, 0, gw);
}

static struct rtnl_route *find_host_route(struct nl_cache *cache, const struct in_addr *dst,
    const struct in_addr *gw)
{
    return find_route(cache, dst, 32, gw);
}

static struct rtnl_route *find_prefix_route(struct nl_cache *cache, const struct in_addr *dst,
    unsigned plen, const struct in_addr *gw)
{
    return find_route(cache, dst, plen, gw);
}

/* All live routes for a prefix, regardless of gateway (cleanup of stale
 * steering routes installed via an earlier nexthop). */
struct prefix_collect {
    struct in_addr dst;
    unsigned plen;
    struct rtnl_route *out[16];
    size_t n;
};

static void prefix_collect_cb(struct nl_object *obj, void *p)
{
    struct prefix_collect *c = p;
    struct rtnl_route *r = (struct rtnl_route *)obj;
    struct nl_addr *dst = rtnl_route_get_dst(r);
    uint32_t base, got;

    if (c->n >= sizeof(c->out) / sizeof(c->out[0]))
        return;
    if (rtnl_route_get_table(r) != RT_TABLE_MAIN)
        return;
    if (rtnl_route_get_type(r) != RTN_UNICAST)
        return;
    if (!dst || nl_addr_get_family(dst) != AF_INET || nl_addr_get_len(dst) != 4 ||
        nl_addr_get_prefixlen(dst) != c->plen)
        return;
    base = ntohl(c->dst.s_addr) & hadc_ipv4_prefix_mask_host(c->plen);
    got = ntohl(*(const uint32_t *)nl_addr_get_binary_addr(dst)) & hadc_ipv4_prefix_mask_host(c->plen);
    if (got != base)
        return;
    c->out[c->n++] = r;
}

static size_t collect_prefix_routes(struct nl_cache *cache, const struct in_addr *dst,
    unsigned plen, struct rtnl_route *out[], size_t max)
{
    uint32_t net = ntohl(dst->s_addr) & hadc_ipv4_prefix_mask_host(plen);
    struct rtnl_route *routes[64];
    bool ok;
    size_t n = idx_route_bucket(cache, plen, net, routes, 64, &ok);
    if (ok) {
        n = n < max ? n : max;
        for (size_t i = 0; i < n; i++)
            out[i] = routes[i];
        return n;
    }
    struct prefix_collect c;
    memset(&c, 0, sizeof(c));
    c.dst = *dst;
    c.plen = plen;
    nl_cache_foreach(cache, prefix_collect_cb, &c);
    n = c.n < max ? c.n : max;
    for (size_t i = 0; i < n; i++)
        out[i] = c.out[i];
    return n;
}

/* True when a route has at least one nexthop via gw. */
static bool route_has_gateway(struct rtnl_route *r, const struct in_addr *gw)
{
    for (int i = 0; i < rtnl_route_get_nnexthops(r); i++) {
        struct nl_addr *g = rtnl_route_nh_get_gateway(rtnl_route_nexthop_n(r, i));
        if (g && nl_addr_get_len(g) == 4 &&
            memcmp(nl_addr_get_binary_addr(g), gw, 4) == 0)
            return true;
    }
    return false;
}

/* Is this gateway one of ours (a cluster sync address or a steering nexthop
 * we previously used)?  Used to avoid treating third-party /1 routes (e.g.
 * VPN default-gateway def1) as our stale state. */
static bool steering_nexthop_known(hadc_ctx_t *ctx, struct rtnl_route *r)
{
    for (size_t i = 0; i < ctx->conf.n_members; i++)
        if (route_has_gateway(r, &ctx->conf.members[i].sync_address))
            return true;
    if (g_applied_valid && g_applied.steer_via.s_addr &&
        route_has_gateway(r, &g_applied.steer_via))
        return true;
    return false;
}

/* Seamless-takeover VIP splits: for each cluster address with a CIDR prefix
 * (prefixlen <= 31), the two sub-prefixes at prefixlen+1 covering its subnet.
 * They beat the connected route for the subnet, so forwarded traffic for
 * addresses inside it is steered to the new master instead of being processed
 * on this node. Packets whose destination is the VIP address itself still hit
 * the kernel's /32 local route (longest prefix) and are handled by the nft
 * scoping chains. Addresses whose subnet contains the steering nexthop are
 * skipped: the route to the nexthop would resolve through the splits. */
size_t vip_splits(const hadc_desired_t *d, const struct in_addr *via,
    vip_split_t out[], size_t max)
{
    size_t n = 0;

    for (size_t i = 0; i < d->n_cluster_ifaces; i++) {
        for (size_t j = 0; j < d->cluster_ifaces[i].n_addrs; j++) {
            const hadc_cluster_addr_t *a = &d->cluster_ifaces[i].addrs[j];
            unsigned plen = a->prefixlen;
            uint32_t mask, base, half;
            vip_split_t s[2];

            if (!a->address.s_addr || plen > 31)
                continue;
            mask = hadc_ipv4_prefix_mask_host(plen);
            base = ntohl(a->address.s_addr) & mask;
            if (via->s_addr && (ntohl(via->s_addr) & mask) == base)
                continue;
            half = 1u << (32 - (plen + 1));
            s[0].net.s_addr = htonl(base);
            s[0].plen = plen + 1;
            s[1].net.s_addr = htonl(base + half);
            s[1].plen = plen + 1;
            for (size_t k = 0; k < 2 && n < max; k++) {
                bool dup = false;
                for (size_t m2 = 0; m2 < n; m2++) {
                    if (out[m2].net.s_addr == s[k].net.s_addr && out[m2].plen == s[k].plen) {
                        dup = true;
                        break;
                    }
                }
                if (!dup)
                    out[n++] = s[k];
            }
        }
    }
    return n;
}

/* Count steering-prefix routes in rcache that are NOT via the expected
 * gateway.  When steering is off (expected==NULL) every such route via a
 * known cluster nexthop is stale.  Called unconditionally by drift verify so
 * leftovers from an earlier hold are detected even after g_applied cleared. */
static int steering_route_stale_count(hadc_ctx_t *ctx, struct nl_cache *rcache,
    const struct in_addr *expected, const hadc_desired_t *d)
{
    static const struct in_addr split_low = { 0 };
    struct in_addr split_high;
    struct in_addr prefixes[2 + VIP_SPLIT_MAX];
    unsigned plens[2 + VIP_SPLIT_MAX];
    size_t n = 0;
    int stale = 0;
    struct rtnl_route *routes[16];

    split_high.s_addr = htonl(0x80000000u);
    prefixes[n] = split_low;     plens[n++] = 1;
    prefixes[n] = split_high;    plens[n++] = 1;
    /* vip_splits skips the subnet containing the nexthop; pass a zero
     * nexthop when steering is off so all subnets are considered. */
    static const struct in_addr no_via = { 0 };
    {
        vip_split_t vips[VIP_SPLIT_MAX];
        size_t nv = vip_splits(d, &no_via, vips, VIP_SPLIT_MAX);
        for (size_t i = 0; i < nv && n < sizeof(prefixes)/sizeof(prefixes[0]); i++) {
            prefixes[n] = vips[i].net;
            plens[n++] = vips[i].plen;
        }
    }
    for (size_t i = 0; i < n; i++) {
        size_t nr = collect_prefix_routes(rcache, &prefixes[i], plens[i],
            routes, sizeof(routes) / sizeof(routes[0]));
        for (size_t j = 0; j < nr; j++) {
            if (!steering_nexthop_known(ctx, routes[j]))
                continue; /* not one of ours */
            if (expected && route_has_gateway(routes[j], expected))
                continue; /* correct nexthop */
            stale++;
        }
    }
    return stale;
}

/* Delete every steering split route via a cluster nexthop other than
 * expected (NULL = all of them).  Returns the number of failed deletes. */
static int steering_route_cleanup(hadc_ctx_t *ctx, struct nl_sock *sk,
    struct nl_cache *rcache, const hadc_desired_t *d,
    const struct in_addr *expected, const char *reason)
{
    static const struct in_addr split_low = { 0 };
    struct in_addr split_high;
    struct in_addr prefixes[2 + VIP_SPLIT_MAX];
    unsigned plens[2 + VIP_SPLIT_MAX];
    size_t n = 0;
    static const struct in_addr no_via = { 0 };
    struct rtnl_route *routes[16];
    int failed = 0;

    split_high.s_addr = htonl(0x80000000u);
    prefixes[n] = split_low;  plens[n++] = 1;
    prefixes[n] = split_high; plens[n++] = 1;
    {
        vip_split_t vips[VIP_SPLIT_MAX];
        size_t nv = vip_splits(d, &no_via, vips, VIP_SPLIT_MAX);
        for (size_t i = 0; i < nv && n < sizeof(prefixes)/sizeof(prefixes[0]); i++) {
            prefixes[n] = vips[i].net;
            plens[n++] = vips[i].plen;
        }
    }
    for (size_t i = 0; i < n; i++) {
        char dstbuf[INET_ADDRSTRLEN];
        hadc_ipv4_format(prefixes[i], dstbuf, sizeof(dstbuf));
        size_t nr = collect_prefix_routes(rcache, &prefixes[i], plens[i],
            routes, sizeof(routes)/sizeof(routes[0]));
        for (size_t j = 0; j < nr; j++) {
            if (!steering_nexthop_known(ctx, routes[j]))
                continue;
            if (expected && route_has_gateway(routes[j], expected))
                continue;
            int ar = rtnl_route_delete(sk, routes[j], 0);
            if (ar < 0 && ar != -NLE_OBJ_NOTFOUND) {
                hadc_warn("executor: deleting stale steering route %s/%u failed: %s",
                    dstbuf, plens[i], nl_geterror(ar));
                failed++;
            } else {
                hadc_info("executor: removed stale steering route %s/%u (reason=%s)",
                    dstbuf, plens[i], reason);
            }
        }
    }
    return failed;
}

static int nl_route_del_default_table(struct nl_sock *sk, uint32_t table, const struct in_addr *gw)
{
    struct nl_msg *m = nlmsg_alloc_simple(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK);
    struct rtmsg *rt;

    if (!m)
        return -1;
    rt = (struct rtmsg *) nlmsg_reserve(m, sizeof(*rt), NLA_ALIGNTO);
    if (!rt) {
        nlmsg_free(m);
        return -1;
    }
    rt->rtm_family = AF_INET;
    rt->rtm_dst_len = 0;
    rt->rtm_src_len = 0;
    rt->rtm_tos = 0;
    if (table < 256) {
        rt->rtm_table = (unsigned char)table;
    } else {
        rt->rtm_table = RT_TABLE_UNSPEC;
    }
    rt->rtm_protocol = RTPROT_STATIC;
    rt->rtm_scope = RT_SCOPE_UNIVERSE;
    rt->rtm_type = RTN_UNICAST;
    nla_put(m, RTA_GATEWAY, 4, gw);
    if (table >= 256) {
        uint32_t t = table;
        nla_put(m, RTA_TABLE, 4, &t);
    }
    return nl_send_sync(sk, m); /* consumes m */
}

/* Non-blocking hook dispatch.
 *
 * run_hook used to fork and waitpid inline on the calling thread. That thread is
 * the executor (often the maintenance worker), so a slow hook -- e.g. ddclient
 * updating DDNS while the uplink is still coming up -- stalled route
 * reconciliation for the hook's whole lifetime (observed: a ~2 min curl
 * timeout blocked re-installing the default route after a soft-reboot). Instead
 * the hook is copied into a job and handed to one dedicated "nanny" thread that
 * runs hooks strictly one at a time, reaps the child, logs its exit and frees
 * the job. The apply path returns immediately. */
typedef struct hook_job {
    struct hook_job *next;
    char **argv;  /* NULL-terminated, owned */
    char **envp;  /* NULL-terminated, owned */
    char *reason; /* owned */
} hook_job_t;

static pthread_mutex_t g_hook_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_hook_cond = PTHREAD_COND_INITIALIZER;
static hook_job_t *g_hook_head, *g_hook_tail;
static pthread_t g_hook_thread;
static bool g_hook_started;
static bool g_hook_stop;

static char *hook_strdup(const char *s)
{
    return strdup(s ? s : "");
}

static void hook_job_free(hook_job_t *j)
{
    if (!j)
        return;
    for (char **p = j->argv; p && *p; p++)
        free(*p);
    free(j->argv);
    for (char **p = j->envp; p && *p; p++)
        free(*p);
    free(j->envp);
    free(j->reason);
    free(j);
}

static void hook_job_run(const hook_job_t *j)
{
    pid_t pid = fork();
    if (pid < 0) {
        hadc_warn("executor: fork for hook %s failed: %s", j->argv[0], strerror(errno));
        return;
    }
    if (pid == 0) {
        execve(j->argv[0], j->argv, j->envp);
        _exit(127); /* only async-signal-safe calls between fork and exec */
    }
    int status;
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0)
        hadc_warn("executor: hook %s (reason=%s) did not exit 0", j->argv[0], j->reason);
    else
        hadc_info("executor: hook %s done (reason=%s)", j->argv[0], j->reason);
}

static void *hook_worker_main(void *arg)
{
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&g_hook_lock);
        while (!g_hook_head && !g_hook_stop)
            pthread_cond_wait(&g_hook_cond, &g_hook_lock);
        if (g_hook_stop && !g_hook_head) {
            pthread_mutex_unlock(&g_hook_lock);
            break;
        }
        hook_job_t *j = g_hook_head;
        g_hook_head = j->next;
        if (!g_hook_head)
            g_hook_tail = NULL;
        pthread_mutex_unlock(&g_hook_lock);
        hook_job_run(j);
        hook_job_free(j);
    }
    return NULL;
}

static void hook_enqueue(char *const argv[], char *const envp[], const char *reason)
{
    size_t na = 0, ne = 0;
    while (argv[na])
        na++;
    while (envp[ne])
        ne++;

    hook_job_t *j = calloc(1, sizeof(*j));
    if (!j)
        return;
    j->argv = calloc(na + 1, sizeof(char *));
    j->envp = calloc(ne + 1, sizeof(char *));
    j->reason = hook_strdup(reason);
    if (!j->argv || !j->envp || !j->reason) {
        hook_job_free(j);
        return;
    }
    for (size_t i = 0; i < na; i++)
        j->argv[i] = hook_strdup(argv[i]);
    for (size_t i = 0; i < ne; i++)
        j->envp[i] = hook_strdup(envp[i]);

    pthread_mutex_lock(&g_hook_lock);
    if (g_hook_stop) {
        /* The nanny thread has been told to stop (shutdown): run this last hook
         * inline rather than start a thread nobody will join. */
        pthread_mutex_unlock(&g_hook_lock);
        hook_job_run(j);
        hook_job_free(j);
        return;
    }
    if (!g_hook_started) {
        if (pthread_create(&g_hook_thread, NULL, hook_worker_main, NULL) != 0) {
            pthread_mutex_unlock(&g_hook_lock);
            hadc_warn("executor: hook thread start failed; running %s inline", argv[0]);
            hook_job_run(j); /* preserve behaviour, blocking, on thread failure */
            hook_job_free(j);
            return;
        }
        g_hook_started = true;
    }
    if (g_hook_tail)
        g_hook_tail->next = j;
    else
        g_hook_head = j;
    g_hook_tail = j;
    pthread_cond_signal(&g_hook_cond);
    pthread_mutex_unlock(&g_hook_lock);
}

void hadc_executor_hooks_stop(void)
{
    pthread_mutex_lock(&g_hook_lock);
    if (!g_hook_started) {
        pthread_mutex_unlock(&g_hook_lock);
        return;
    }
    g_hook_stop = true;
    /* Drop queued-but-unstarted jobs; the in-flight one finishes before join. */
    hook_job_t *j = g_hook_head;
    g_hook_head = g_hook_tail = NULL;
    pthread_cond_signal(&g_hook_cond);
    pthread_mutex_unlock(&g_hook_lock);
    while (j) {
        hook_job_t *next = j->next;
        hook_job_free(j);
        j = next;
    }
    pthread_join(g_hook_thread, NULL);
    g_hook_started = false;
}

/* dhclient-script compatible hook environment. */
static void run_hook(char *const argv[], const hadc_desired_t *prev,
    const hadc_desired_t *d, const char *reason)
{
    char e_reason[96], e_if[96], e_newip[96], e_oldip[96], e_mask[96], e_gw[96];
    char e_dns[512];
    char *envp[9];
    size_t n = 0, pos;

    {
        char abuf[INET_ADDRSTRLEN], obuf[INET_ADDRSTRLEN], mbuf[INET_ADDRSTRLEN], gbuf[INET_ADDRSTRLEN];
        struct in_addr mask = hadc_ipv4_prefix_mask(d->prefixlen);
        snprintf(e_reason, sizeof(e_reason), "reason=%s", reason);
        snprintf(e_if, sizeof(e_if), "interface=%s", d->interface);
        snprintf(e_newip, sizeof(e_newip), "new_ip_address=%s",
            d->present ? hadc_ipv4_format(d->address, abuf, sizeof(abuf)) : "");
        snprintf(e_oldip, sizeof(e_oldip), "old_ip_address=%s",
            prev && prev->present ? hadc_ipv4_format(prev->address, obuf, sizeof(obuf)) : "");
        snprintf(e_mask, sizeof(e_mask), "new_mask=%s",
            d->present ? hadc_ipv4_format(mask, mbuf, sizeof(mbuf)) : "");
        snprintf(e_gw, sizeof(e_gw), "new_routers=%s",
            d->gateway.s_addr ? hadc_ipv4_format(d->gateway, gbuf, sizeof(gbuf)) : "");
    }
    pos = (size_t)snprintf(e_dns, sizeof(e_dns), "new_domain_name_servers=");
    for (size_t i = 0; i < d->n_dns && pos < sizeof(e_dns) - 64; i++) {
        char dbuf[INET_ADDRSTRLEN];
        pos += (size_t)snprintf(e_dns + pos, sizeof(e_dns) - pos, "%s%s", i ? " " : "",
            hadc_ipv4_format(d->dns[i], dbuf, sizeof(dbuf)));
    }

    envp[n++] = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
    envp[n++] = e_reason;
    envp[n++] = e_if;
    envp[n++] = e_newip;
    envp[n++] = e_oldip;
    envp[n++] = e_mask;
    envp[n++] = e_gw;
    envp[n++] = e_dns;
    envp[n] = NULL;

    hook_enqueue(argv, envp, reason);
}

/* libnl's high-level addr builder always sends prefixlen 32 for primary
   addresses, so add via a hand-built RTM_NEWADDR with the real prefix. */
static int nl_addr_add(struct nl_sock *sk, int ifindex, const struct in_addr *ip,
    unsigned plen)
{
    struct nl_msg *m = nlmsg_alloc_simple(RTM_NEWADDR,
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK);
    struct ifaddrmsg *ifa;

    if (!m)
        return -1;
    ifa = (struct ifaddrmsg *) nlmsg_reserve(m, sizeof(*ifa), NLA_ALIGNTO);
    if (!ifa) {
        nlmsg_free(m);
        return -1;
    }
    ifa->ifa_family = AF_INET;
    ifa->ifa_prefixlen = (unsigned char)plen;
    ifa->ifa_flags = 0;
    ifa->ifa_scope = RT_SCOPE_UNIVERSE;
    ifa->ifa_index = (unsigned int)ifindex;
    if (plen < 32) {
        uint32_t mask = hadc_ipv4_prefix_mask_host(plen);
        struct in_addr bc;
        bc.s_addr = htonl((ntohl(ip->s_addr) & mask) | ~mask);
        nla_put(m, IFA_BROADCAST, 4, &bc);
    }
    nla_put(m, IFA_LOCAL, 4, ip);
    nla_put(m, IFA_ADDRESS, 4, ip);
    return nl_send_sync(sk, m); /* consumes m */
}

static int nl_route_add_default_table(struct nl_sock *sk, int ifindex, const struct in_addr *gw,
    uint32_t metric, uint32_t table)
{
    struct nl_msg *m = nlmsg_alloc_simple(RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK);
    struct rtmsg *rt;

    if (!m)
        return -1;
    rt = (struct rtmsg *) nlmsg_reserve(m, sizeof(*rt), NLA_ALIGNTO);
    if (!rt) {
        nlmsg_free(m);
        return -1;
    }
    rt->rtm_family = AF_INET;
    rt->rtm_dst_len = 0;
    rt->rtm_src_len = 0;
    rt->rtm_tos = 0;
    if (table < 256) {
        rt->rtm_table = (unsigned char)table;
    } else {
        rt->rtm_table = RT_TABLE_UNSPEC;
    }
    rt->rtm_protocol = RTPROT_STATIC;
    rt->rtm_scope = RT_SCOPE_UNIVERSE;
    rt->rtm_type = RTN_UNICAST;
    if (ifindex)
        rt->rtm_flags = RTNH_F_ONLINK;
    if (metric)
        nla_put(m, RTA_PRIORITY, 4, &metric);
    nla_put(m, RTA_GATEWAY, 4, gw);
    if (ifindex)
        nla_put(m, RTA_OIF, 4, &ifindex);
    if (table >= 256) {
        uint32_t t = table;
        nla_put(m, RTA_TABLE, 4, &t);
    }
    return nl_send_sync(sk, m); /* consumes m */
}

static int nl_route_add_default(struct nl_sock *sk, int ifindex, const struct in_addr *gw,
    uint32_t metric)
{
    return nl_route_add_default_table(sk, ifindex, gw, metric, RT_TABLE_MAIN);
}

/* Pinned /32 host route to the DHCP server-id via the on-link lease gateway.
 * It survives a gateway-probe failover that moves the default route, so
 * unicast DHCPREQUESTs keep reaching the server that owns the lease. */
static int nl_route_add_host(struct nl_sock *sk, int ifindex, const struct in_addr *dst,
    const struct in_addr *gw)
{
    struct nl_msg *m = nlmsg_alloc_simple(RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK);
    struct rtmsg *rt;

    if (!m)
        return -1;
    rt = (struct rtmsg *) nlmsg_reserve(m, sizeof(*rt), NLA_ALIGNTO);
    if (!rt) {
        nlmsg_free(m);
        return -1;
    }
    rt->rtm_family = AF_INET;
    rt->rtm_dst_len = 32;
    rt->rtm_src_len = 0;
    rt->rtm_tos = 0;
    rt->rtm_table = RT_TABLE_MAIN;
    rt->rtm_protocol = RTPROT_BOOT;
    rt->rtm_scope = RT_SCOPE_UNIVERSE;
    rt->rtm_type = RTN_UNICAST;
    rt->rtm_flags = RTNH_F_ONLINK; /* the lease gateway is on-link on the DHCP link */
    nla_put(m, RTA_DST, 4, dst);
    nla_put(m, RTA_GATEWAY, 4, gw);
    nla_put(m, RTA_OIF, 4, &ifindex);
    return nl_send_sync(sk, m); /* consumes m */
}

/* Split-prefix route for seamless-takeover steering: a more-specific prefix
 * (e.g. 0.0.0.0/1 or 128.0.0.0/1) via the new master's fabric nexthop. The
 * nexthop is on-link on the fabric, so no explicit device/ONLINK is pinned. */
static int nl_route_add_prefix(struct nl_sock *sk, const struct in_addr *dst,
    unsigned plen, const struct in_addr *gw)
{
    struct nl_msg *m = nlmsg_alloc_simple(RTM_NEWROUTE,
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_EXCL | NLM_F_ACK);
    struct rtmsg *rt;

    if (!m)
        return -1;
    rt = (struct rtmsg *) nlmsg_reserve(m, sizeof(*rt), NLA_ALIGNTO);
    if (!rt) {
        nlmsg_free(m);
        return -1;
    }
    rt->rtm_family = AF_INET;
    rt->rtm_dst_len = (unsigned char)plen;
    rt->rtm_src_len = 0;
    rt->rtm_tos = 0;
    rt->rtm_table = RT_TABLE_MAIN;
    rt->rtm_protocol = RTPROT_STATIC;
    rt->rtm_scope = RT_SCOPE_UNIVERSE;
    rt->rtm_type = RTN_UNICAST;
    nla_put(m, RTA_DST, 4, dst);
    nla_put(m, RTA_GATEWAY, 4, gw);
    return nl_send_sync(sk, m); /* consumes m */
}

static int nl_rule_set_lookup_table(struct nl_sock *sk, uint32_t table, uint32_t prio, bool add)
{
    struct rtnl_rule *rule = rtnl_rule_alloc();
    int rc;
    if (!rule)
        return -1;
    rtnl_rule_set_family(rule, AF_INET);
    rtnl_rule_set_table(rule, table);
    if (prio)
        rtnl_rule_set_prio(rule, prio);
    if (add)
        rc = rtnl_rule_add(sk, rule, NLM_F_CREATE | NLM_F_ACK);
    else
        rc = rtnl_rule_delete(sk, rule, 0);
    if (rc == -NLE_EXIST && add)
        rc = 0;
    if (rc == -NLE_OBJ_NOTFOUND && !add)
        rc = 0;
    rtnl_rule_put(rule);
    return rc;
}

/* Program the cached gateway hardware address as a permanent neighbor entry
 * (RTM_NEWNEIGH, NUD_PERMANENT) so forwarding via the gateway works without
 * re-discovering it with ARP after a failover. Idempotent: an entry that
 * already carries the cached lladdr is left alone. */
static void apply_gw_neigh(int ifindex, const struct in_addr *gw,
    const uint8_t mac[HADC_MAC_LEN], const char *reason)
{
    struct nl_cache *ncache = NULL;
    struct rtnl_neigh *cur, *n;
    struct nl_addr *dst;
    char gwbuf[INET_ADDRSTRLEN];
    int rc;

    if (!g_sk)
        return;
    hadc_ipv4_format(*gw, gwbuf, sizeof(gwbuf));
    dst = nl_addr_build(AF_INET, (void *)gw, 4);
    if (!dst)
        return;
    if (hadc_nl_alloc_caches(g_sk, NULL, NULL, NULL, &ncache) < 0 || !ncache) {
        hadc_warn("executor: neighbor cache dump failed (gateway %s cache not "
            "programmed, reason=%s)", gwbuf, reason);
        nl_addr_put(dst);
        return;
    }
    cur = rtnl_neigh_get(ncache, ifindex, dst);
    if (cur) {
        struct nl_addr *ll = rtnl_neigh_get_lladdr(cur);
        if (ll && nl_addr_get_len(ll) == HADC_MAC_LEN &&
            memcmp(nl_addr_get_binary_addr(ll), mac, HADC_MAC_LEN) == 0) {
            hadc_dbg("executor: neighbor entry for %s already holds the cached "
                "lladdr", gwbuf);
            rtnl_neigh_put(cur);
            nl_cache_drop(&ncache);
            nl_addr_put(dst);
            return;
        }
        rtnl_neigh_put(cur);
    }
    n = rtnl_neigh_alloc();
    if (!n) {
        nl_cache_drop(&ncache);
        nl_addr_put(dst);
        return;
    }
    rtnl_neigh_set_family(n, AF_INET);
    rtnl_neigh_set_ifindex(n, ifindex);
    rtnl_neigh_set_state(n, NUD_PERMANENT);
        {
            struct nl_addr *ll = nl_addr_build(AF_UNSPEC, (void *)mac, HADC_MAC_LEN);
            struct nl_addr *dstc = nl_addr_clone(dst);
            if (!ll || !dstc || rtnl_neigh_set_dst(n, dstc) < 0) {
                if (ll)
                    nl_addr_put(ll);
                if (dstc)
                    nl_addr_put(dstc);
                hadc_warn("executor: building neighbor entry for %s failed (reason=%s)",
                    gwbuf, reason);
                rtnl_neigh_put(n);
                nl_cache_drop(&ncache);
                nl_addr_put(dst);
                return;
            }
            nl_addr_put(dstc); /* set_dst took its own reference */
            rtnl_neigh_set_lladdr(n, ll);
            nl_addr_put(ll); /* set_lladdr took its own reference */
        }
    rc = rtnl_neigh_add(g_sk, n, NLM_F_CREATE | NLM_F_REPLACE | NLM_F_ACK);
    if (rc < 0)
        hadc_warn("executor: programming permanent neighbor %s -> "
            "%02x:%02x:%02x:%02x:%02x:%02x failed: %s", gwbuf, mac[0],
            mac[1], mac[2], mac[3], mac[4], mac[5], nl_geterror(rc));
    else
        hadc_info("executor: programmed permanent neighbor %s -> "
            "%02x:%02x:%02x:%02x:%02x:%02x on ifindex %d (reason=%s)",
            gwbuf, mac[0], mac[1], mac[2], mac[3], mac[4], mac[5],
            ifindex, reason);
    rtnl_neigh_put(n);
    nl_cache_drop(&ncache);
    nl_addr_put(dst);
}

/* Drop a permanent neighbor entry we programmed for a gateway that changed. */
static void delete_gw_neigh(int ifindex, const struct in_addr *gw)
{
    struct nl_cache *ncache = NULL;
    struct rtnl_neigh *n;
    struct nl_addr *dst;
    char gwbuf[INET_ADDRSTRLEN];

    if (!g_sk || !gw->s_addr)
        return;
    hadc_ipv4_format(*gw, gwbuf, sizeof(gwbuf));
    dst = nl_addr_build(AF_INET, (void *)gw, 4);
    if (!dst)
        return;
    if (hadc_nl_alloc_caches(g_sk, NULL, NULL, NULL, &ncache) < 0 || !ncache) {
        nl_addr_put(dst);
        return;
    }
    n = rtnl_neigh_get(ncache, ifindex, dst);
    if (n) {
        if (rtnl_neigh_delete(g_sk, n, 0) == 0)
            hadc_info("executor: removed permanent neighbor for old gateway %s", gwbuf);
        rtnl_neigh_put(n);
    }
    nl_cache_drop(&ncache);
    nl_addr_put(dst);
}

/* Observe the gateway's hardware address from this node's neighbor table
 * (master-side cache population: only states the kernel would actually use
 * for forwarding count). 0 = learned, -1 = nothing resolved. */
int hadc_executor_observe_gw_mac(hadc_ctx_t *ctx, uint8_t mac[HADC_MAC_LEN])
{
    struct nl_cache *lcache = NULL, *ncache = NULL;
    struct rtnl_link *link = NULL;
    struct nl_addr *dst = NULL;
    struct rtnl_neigh *n = NULL;
    int rc = -1;

    hadc_maint_lock();
    if (!g_sk || !ctx->lease.gateway.s_addr)
        goto out;
    dst = nl_addr_build(AF_INET, (void *)&ctx->lease.gateway, 4);
    if (!dst)
        goto out;
    if (hadc_nl_alloc_caches(g_sk, &lcache, NULL, NULL, &ncache) < 0 || !lcache || !ncache) {
        hadc_dbg("executor: neighbor observation: netlink cache dump failed");
        goto out;
    }
    link = idx_link_by_name(lcache,ctx->conf.interface);
    if (!link) {
        hadc_dbg("executor: neighbor observation: interface %s not found",
            ctx->conf.interface);
        goto out;
    }
    n = rtnl_neigh_get(ncache, rtnl_link_get_ifindex(link), dst);
    if (!n)
        goto out;
    switch (rtnl_neigh_get_state(n)) {
    case NUD_REACHABLE:
    case NUD_DELAY:
    case NUD_STALE:
    case NUD_PERMANENT:
        break;
    default:
        goto out; /* unresolved or not usable for forwarding */
    }
    {
        struct nl_addr *ll = rtnl_neigh_get_lladdr(n);
        if (ll && nl_addr_get_len(ll) == HADC_MAC_LEN) {
            memcpy(mac, nl_addr_get_binary_addr(ll), HADC_MAC_LEN);
            rc = 0;
        }
    }
out:
    if (n)
        rtnl_neigh_put(n);
    if (link)
        rtnl_link_put(link);
    nl_cache_drop(&lcache);
    nl_cache_drop(&ncache);
    nl_addr_put(dst);
    hadc_maint_unlock();
    return rc;
}


static bool vip_neigh_collectable_ifindex(struct nl_cache *lcache, const char *ifname, int *out_ifindex)
{
    struct rtnl_link *link = idx_link_by_name(lcache,ifname);
    if (!link)
        return false;
    *out_ifindex = rtnl_link_get_ifindex(link);
    rtnl_link_put(link);
    return true;
}

static int vip_neigh_cmp(const void *a, const void *b)
{
    const hadc_vip_neigh_t *x = a, *y = b;
    int c = strcmp(x->ifname, y->ifname);
    if (c) return c;
    if (x->ip.s_addr != y->ip.s_addr)
        return (ntohl(x->ip.s_addr) < ntohl(y->ip.s_addr)) ? -1 : 1;
    return memcmp(x->mac, y->mac, HADC_MAC_LEN);
}

/* Collect resolved IPv4 neighbors on cluster/VIP interfaces (master-side). */
int hadc_executor_collect_vip_neighs(hadc_ctx_t *ctx, bool force_push)
{
    /* Grow-only scratch for the next snapshot: a steady-state collect (no
     * change) performs no heap work. The committed snapshot keeps its own
     * allocation so cluster-side growth stays as before. */
    static hadc_vip_neigh_t *s_scratch;
    static size_t s_scratch_cap;
    struct nl_cache *lcache = NULL, *ncache = NULL;
    hadc_vip_neigh_t *out = NULL;
    size_t n = 0, cap = 0;
    bool do_push = false, did_change = false, collected = false;
    size_t log_n = 0;
    int rc = -1;

    hadc_maint_lock();
    if (!g_sk || !ctx->conf.cluster.neighbor_sync || ctx->conf.n_members == 0 ||
        ctx->conf.cluster.neighbor_sync_max == 0)
        goto out_unlock;
    if (!hadc_role_claims_master(ctx->role))
        goto out_unlock;
    if (hadc_nl_alloc_caches(g_sk, &lcache, NULL, NULL, &ncache) < 0 || !lcache || !ncache)
        goto out_unlock;

    cap = ctx->conf.cluster.neighbor_sync_max;
    if (s_scratch_cap < cap) {
        hadc_vip_neigh_t *grown = realloc(s_scratch, cap * sizeof(*s_scratch));
        if (!grown)
            goto out_unlock;
        s_scratch = grown;
        s_scratch_cap = cap;
    }
    out = s_scratch;

    /* iterate configured cluster interfaces and pick resolved neighbors.
     * Include usable states (REACHABLE/STALE/DELAY/PROBE/PERMANENT) so kernel
     * reachability-timer transitions do not churn the snapshot; updates reflect
     * add/delete or IP/MAC changes only. */
    for (size_t ci = 0; ci < ctx->conf.cluster.n_ifaces && n < cap; ci++) {
        int ifindex;
        const char *ifname = ctx->conf.cluster.ifaces[ci].interface;
        if (!vip_neigh_collectable_ifindex(lcache, ifname, &ifindex))
            continue;
        for (struct nl_object *obj = nl_cache_get_first(ncache); obj && n < cap;
             obj = nl_cache_get_next(obj)) {
            struct rtnl_neigh *ne = (struct rtnl_neigh *)obj;
            int state = rtnl_neigh_get_state(ne);
            if (rtnl_neigh_get_ifindex(ne) != ifindex)
                continue;
            if (rtnl_neigh_get_family(ne) != AF_INET)
                continue;
            if (!(state & (NUD_REACHABLE | NUD_STALE | NUD_DELAY | NUD_PROBE | NUD_PERMANENT)))
                continue;
            struct nl_addr *dst = rtnl_neigh_get_dst(ne);
            struct nl_addr *ll = rtnl_neigh_get_lladdr(ne);
            if (!dst || nl_addr_get_len(dst) != 4 || !ll || nl_addr_get_len(ll) != HADC_MAC_LEN)
                continue;
            hadc_vip_neigh_t *e = &out[n];
            memset(e, 0, sizeof(*e));
            snprintf(e->ifname, sizeof(e->ifname), "%s", ifname);
            memcpy(&e->ip, nl_addr_get_binary_addr(dst), 4);
            memcpy(e->mac, nl_addr_get_binary_addr(ll), HADC_MAC_LEN);
            n++;
        }
    }

    /* stable order for comparison/push */
    if (n > 1)
        qsort(out, n, sizeof(out[0]), vip_neigh_cmp);

    {
        bool changed = (n != ctx->n_vip_neighs) ||
            (n && (!ctx->vip_neighs || memcmp(out, ctx->vip_neighs, n * sizeof(out[0])) != 0));
        if (changed) {
            hadc_vip_neigh_t *np = NULL;
            if (n > 0) {
                np = malloc(n * sizeof(*np));
                if (np) {
                    memcpy(np, out, n * sizeof(*np));
                } else {
                    hadc_warn("executor: vip neighbor snapshot alloc failed; keeping previous snapshot");
                    changed = false;
                }
            }
            if (changed) {
                free(ctx->vip_neighs);
                ctx->vip_neighs = np;
                ctx->n_vip_neighs = n;
                ctx->vip_neighs_cap = n;
                did_change = true;
                log_n = n;
            }
        }
        collected = true;
        do_push = force_push || did_change;
        rc = did_change ? 1 : 0;
    }

out_unlock:
    nl_cache_drop(&lcache);
    nl_cache_drop(&ncache);
    hadc_maint_unlock();

    if (collected && do_push)
        hadc_cluster_push_state(ctx, &ctx->lease);
    if (did_change)
        hadc_info("executor: vip neighbor snapshot updated (%zu entries)", log_n);

    return rc;
}

/* Apply synced VIP neighbors on cluster interfaces as non-permanent entries.
 * Called during VIP install/promotion path; requires interface/link context. */
static void hadc_executor_apply_vip_neighs(hadc_ctx_t *ctx, const hadc_desired_t *desired,
    struct nl_cache *lcache)
{
    if (!g_sk || !ctx->conf.cluster.neighbor_sync || !desired || !desired->cluster_addrs_present)
        return;
    for (size_t i = 0; i < ctx->n_vip_neighs; i++) {
        const hadc_vip_neigh_t *vn = &ctx->vip_neighs[i];
        /* only for interfaces we are bringing up as VIP owner now */
        bool want_if = false;
        for (size_t j = 0; j < desired->n_cluster_ifaces; j++)
            if (!strcmp(desired->cluster_ifaces[j].interface, vn->ifname)) { want_if = true; break; }
        if (!want_if)
            continue;
        struct rtnl_link *link = idx_link_by_name(lcache,vn->ifname);
        if (!link)
            continue;
        int ifindex = rtnl_link_get_ifindex(link);
        struct rtnl_neigh *n = rtnl_neigh_alloc();
        struct nl_addr *dst = nl_addr_build(AF_INET, (void *)&vn->ip, 4);
        struct nl_addr *ll = nl_addr_build(AF_UNSPEC, (void *)vn->mac, HADC_MAC_LEN);
        if (n && dst && ll) {
            rtnl_neigh_set_family(n, AF_INET);
            rtnl_neigh_set_ifindex(n, ifindex);
            rtnl_neigh_set_state(n, NUD_REACHABLE);
            rtnl_neigh_set_dst(n, dst);
            rtnl_neigh_set_lladdr(n, ll);
            int rc = rtnl_neigh_add(g_sk, n, NLM_F_CREATE | NLM_F_REPLACE);
            if (rc < 0 && rc != -NLE_EXIST) {
                char vnbuf[INET_ADDRSTRLEN];
                hadc_dbg("executor: vip neighbor %s dev %s add: %s", hadc_ipv4_format(vn->ip, vnbuf, sizeof(vnbuf)), vn->ifname, nl_geterror(rc));
            }
        }
        if (dst) nl_addr_put(dst);
        if (ll) nl_addr_put(ll);
        if (n) rtnl_neigh_put(n);
        rtnl_link_put(link);
    }
}


/* Does the neighbor cache hold an entry for gw carrying exactly this lladdr? */
static bool neigh_holds(struct nl_cache *ncache, int ifindex,
    const struct in_addr *gw, const uint8_t mac[HADC_MAC_LEN])
{
    struct nl_addr *dst = nl_addr_build(AF_INET, (void *)gw, 4);
    struct rtnl_neigh *n;
    bool ok = false;

    if (!dst)
        return false;
    n = rtnl_neigh_get(ncache, ifindex, dst);
    if (n) {
        struct nl_addr *ll = rtnl_neigh_get_lladdr(n);
        ok = ll && nl_addr_get_len(ll) == HADC_MAC_LEN &&
             memcmp(nl_addr_get_binary_addr(ll), mac, HADC_MAC_LEN) == 0;
        rtnl_neigh_put(n);
    }
    nl_addr_put(dst);
    return ok;
}

/* Is (dst,plen,gw) one of the routes the executor promised? */
static bool promised_route_one(const hadc_desired_t *d, const struct in_addr *dst,
                               unsigned plen, const struct in_addr *gw)
{
    if (!d)
        return false;
    const struct in_addr *via = default_nexthop(d);
    if (plen == 0 && dst->s_addr == 0 && gw->s_addr == via->s_addr)
        return true;
    if (d->backup_route && plen == 0 && dst->s_addr == 0 &&
        gw->s_addr == d->backup_gateway.s_addr)
        return true;
    if (server_needs_pin(d) && plen == 32 && dst->s_addr == d->server_id.s_addr &&
        gw->s_addr == d->gateway.s_addr)
        return true;
    if (d->steer_via.s_addr && gw->s_addr == d->steer_via.s_addr) {
        static const struct in_addr low;
        struct in_addr high;
        high.s_addr = htonl(0x80000000u);
        if (plen == 1 && (dst->s_addr == low.s_addr || dst->s_addr == high.s_addr))
            return true;
        vip_split_t vips[VIP_SPLIT_MAX];
        size_t n = vip_splits(d, &d->steer_via, vips, VIP_SPLIT_MAX);
        for (size_t i = 0; i < n; i++)
            if (vips[i].plen == plen && vips[i].net.s_addr == dst->s_addr)
                return true;
    }
    return false;
}

/* A route still owned by the predecessor is not a manual addition: a failed
 * non-fatal delete may leave it in the kernel until a later reconcile. */
static bool promised_route(const hadc_desired_t *d, const hadc_desired_t *prev,
                           const struct in_addr *dst, unsigned plen,
                           const struct in_addr *gw)
{
    return promised_route_one(d, dst, plen, gw) ||
           promised_route_one(prev, dst, plen, gw);
}

static bool manual_known(const struct in_addr *dst, unsigned plen,
                         const struct in_addr *gw, size_t *idx)
{
    for (size_t i = 0; i < g_n_manual; i++) {
        if (g_manual[i].dst.s_addr == dst->s_addr && g_manual[i].plen == plen &&
            g_manual[i].gw.s_addr == gw->s_addr) {
            *idx = i;
            return true;
        }
    }
    return false;
}

static void manual_route_log(const char *what, const struct in_addr *dst,
                             unsigned plen, const struct in_addr *gw)
{
    char dbuf[INET_ADDRSTRLEN], gwbuf[INET_ADDRSTRLEN];
    hadc_ipv4_format(*dst, dbuf, sizeof(dbuf));
    hadc_ipv4_format(*gw, gwbuf, sizeof(gwbuf));
    hadc_info("executor: manual route %s: %s/%u via %s", what, dbuf, plen, gwbuf);
}

struct manual_scan {
    const hadc_desired_t *d;
    const hadc_desired_t *prev;
    bool seen[HADC_MANUAL_ROUTE_MAX];
    bool resolved[HADC_MANUAL_ROUTE_MAX]; /* still present, but now ours */
};

static void manual_scan_cb(struct nl_object *obj, void *p)
{
    struct manual_scan *s = p;
    struct rtnl_route *r = (struct rtnl_route *)obj;
    if (rtnl_route_get_table(r) != RT_TABLE_MAIN ||
        rtnl_route_get_type(r) != RTN_UNICAST)
        return;
    /* RTPROT_OSPF is routing.c's namespace, including routes left in the
     * kernel by a previous instance across a restart: not manual additions. */
    if (rtnl_route_get_protocol(r) == RTPROT_OSPF)
        return;
    struct nl_addr *dst = rtnl_route_get_dst(r);
    if (!dst || nl_addr_get_family(dst) != AF_INET || nl_addr_get_len(dst) != 4)
        return;
    /* Connected/kernel routes carry no gateway: not a hand-added route. */
    if (rtnl_route_get_nnexthops(r) == 0)
        return;
    struct nl_addr *gwa = rtnl_route_nh_get_gateway(rtnl_route_nexthop_n(r, 0));
    if (!gwa || nl_addr_get_len(gwa) != 4)
        return;
    struct in_addr d4, gw4;
    memcpy(&d4, nl_addr_get_binary_addr(dst), 4);
    memcpy(&gw4, nl_addr_get_binary_addr(gwa), 4);
    unsigned plen = nl_addr_get_prefixlen(dst);

    size_t idx = 0;
    bool known = manual_known(&d4, plen, &gw4, &idx);
    if (promised_route(s->d, s->prev, &d4, plen, &gw4) ||
        hadc_routing_route_owned(&d4, plen, &gw4)) {
        /* Still in the kernel, just no longer foreign: mark it resolved so it
         * leaves the manual list without a false "removed" event. */
        if (known) {
            s->seen[idx] = true;
            s->resolved[idx] = true;
        }
        return;
    }
    if (known) {
        s->seen[idx] = true;
        return;
    }
    if (g_n_manual >= HADC_MANUAL_ROUTE_MAX)
        return;
    g_manual[g_n_manual] = (hadc_manual_route_t){ .dst = d4, .plen = plen, .gw = gw4 };
    s->seen[g_n_manual] = true;
    g_n_manual++;
    g_manual_added++;
    manual_route_log("added", &d4, plen, &gw4);
}

/* Compare the live main table against everything we promised (executor plus
 * OSPF-learned routes). Record new foreign routes and report their later
 * removal; never delete them. */
static void check_manual_routes_locked(struct nl_cache *rcache, const hadc_desired_t *d,
                                       const hadc_desired_t *prev)
{
    if (!rcache)
        return;
    struct manual_scan s;
    memset(&s, 0, sizeof(s));
    s.d = d;
    s.prev = prev;
    nl_cache_foreach(rcache, manual_scan_cb, &s);
    for (size_t i = 0; i < g_n_manual; ) {
        if (!s.seen[i]) {
            manual_route_log("removed", &g_manual[i].dst, g_manual[i].plen, &g_manual[i].gw);
            g_manual_removed++;
        } else if (!s.resolved[i]) {
            i++;
            continue;
        }
        g_manual[i] = g_manual[g_n_manual - 1];
        s.seen[i] = s.seen[g_n_manual - 1];
        s.resolved[i] = s.resolved[g_n_manual - 1];
        g_n_manual--;
    }
}

/* Drift verification: compare the desired state against live kernel state for
 * the resources we own (lease address, cluster addresses, default routes,
 * programmed neighbor entry, link state). DNS is hook-managed and not
 * verified here. Returns the number of diverged managed rows (0 = matches),
 * or -1 when live state cannot be read. */
static int verify_desired(hadc_ctx_t *ctx, const hadc_desired_t *d,
                          const hadc_desired_t *prev)
{
    struct nl_cache *lcache = NULL, *acache = NULL, *rcache = NULL, *ncache = NULL;
    struct rtnl_link *link = NULL;
    int drift = 0;
    bool can_check = false; /* interface resolved: safe to classify live routes */

    if (!g_sk)
        return -1;
    /* The neighbor table is usually the largest dump; only fetch it when the
     * gateway-MAC binding is actually part of the desired state. */
    bool need_ncache = d && d->add_routes && d->gw_mac_valid && d->gateway.s_addr;
    if (hadc_nl_alloc_caches(g_sk, &lcache, &acache, &rcache,
                             need_ncache ? &ncache : NULL) < 0) {
        hadc_dbg("executor: drift verify: netlink cache dump failed");
        return -1;
    }
    link = idx_link_by_name(lcache,d->interface);
    if (!link) {
        hadc_dbg("executor: drift verify: interface %s not found", d->interface);
        drift = -1;
        goto out;
    }
    can_check = true;
    {
        int ifindex = rtnl_link_get_ifindex(link);
        bool up = rtnl_link_get_flags(link) & IFF_UP;

        if ((d->link_state == 1 && !up) || (d->link_state == 2 && up))
            drift++;
        if (d->present && !find_addr(acache, ifindex, &d->address,
            (int)d->prefixlen))
            drift++;
        /* The cluster address set is ours in both roles: the master must hold
         * it, a slave must not (a leftover from a previous life as master
         * counts as drift, matching apply_cluster_addrs). */
        if (d->cluster_addrs_present ||
            (prev && prev->cluster_addrs_present)) {
            for (size_t i = 0; i < d->n_cluster_ifaces; i++) {
                const hadc_cluster_if_t *ci = &d->cluster_ifaces[i];
                struct rtnl_link *cl = rtnl_link_get_by_name(lcache,
                    ci->interface);
                if (!cl) {
                    if (ci->n_addrs)
                        drift++;
                    continue;
                }
                for (size_t j = 0; j < ci->n_addrs; j++) {
                    struct rtnl_addr *a = find_addr(acache,
                        rtnl_link_get_ifindex(cl), &ci->addrs[j].address, -1);
                    bool exact = a && (unsigned)rtnl_addr_get_prefixlen(a) ==
                        ci->addrs[j].prefixlen;
                    if (d->cluster_addrs_present ? !exact
                        : (a && exact))
                        drift++;
                }
                rtnl_link_put(cl);
            }
        }
        if (d->add_routes) {
            const struct in_addr *via = default_nexthop(d);

            if (via->s_addr && !find_default(rcache, via))
                drift++;
            if (d->backup_route && d->backup_gateway.s_addr &&
                d->backup_gateway.s_addr != via->s_addr &&
                !find_default(rcache, &d->backup_gateway))
                drift++;
            if (d->gw_mac_valid && d->gateway.s_addr &&
                !neigh_holds(ncache, ifindex, &d->gateway, d->gw_mac))
                drift++;
            if (server_needs_pin(d) &&
                !find_host_route(rcache, &d->server_id, &d->gateway))
                drift++;
        }
        /* Seamless-takeover steering routes (split /1s plus VIP splits) are
         * ours while steering is on (must exist) and gone once it is off (must
         * not linger). */
        if (d->steer_via.s_addr || (prev && prev->steer_via.s_addr)) {
            static const struct in_addr low;
            struct in_addr high;
            const struct in_addr *split[2] = { &low, &high };
            const hadc_desired_t *eff = d->steer_via.s_addr ? d : prev;
            const struct in_addr *via = &eff->steer_via;
            vip_split_t vips[VIP_SPLIT_MAX];
            size_t n_vips;
            high.s_addr = htonl(0x80000000u);
            for (size_t i = 0; i < 2; i++) {
                bool present = find_prefix_route(rcache, split[i], 1, via) != NULL;
                if (d->steer_via.s_addr ? !present : present)
                    drift++;
            }
            n_vips = vip_splits(eff, via, vips, VIP_SPLIT_MAX);
            for (size_t i = 0; i < n_vips; i++) {
                bool present = find_prefix_route(rcache, &vips[i].net, vips[i].plen, via) != NULL;
                if (d->steer_via.s_addr ? !present : present)
                    drift++;
            }
        }
        /* Stale split routes via an old nexthop survive if a delete failed
         * or the handoff target changed mid-hold. Check unconditionally:
         * once the previous steer_via clears, the block above cannot see them. */
        drift += steering_route_stale_count(ctx, rcache,
            d->steer_via.s_addr ? &d->steer_via : NULL, d);
    }
out:
    /* Drift verification also accounts for routes nobody promised: log their
     * appearance and later disappearance (never delete them). */
    if (can_check)
        check_manual_routes_locked(rcache, d, prev);
    if (link)
        rtnl_link_put(link);
    nl_cache_drop(&lcache);
    nl_cache_drop(&acache);
    nl_cache_drop(&rcache);
    nl_cache_drop(&ncache);
    if (drift == 0)
        g_verified_gen = g_state_gen;
    (void)ctx;
    return drift;
}

void hadc_executor_verify_routes(const char *reason)
{
    struct nl_cache *rcache = NULL;
    hadc_maint_lock();
    /* Before the first declarative apply there is no promise to compare
     * against: routes left in the kernel by a previous instance are ours,
     * not manual additions. */
    if (!g_applied_valid) {
        hadc_maint_unlock();
        return;
    }
    if (g_sk && hadc_nl_alloc_caches(g_sk, NULL, NULL, &rcache, NULL) == 0 && rcache) {
        check_manual_routes_locked(rcache, g_applied_valid ? &g_applied : NULL, NULL);
        if (reason)
            hadc_dbg("executor: route drift check done (%s)", reason);
        nl_cache_drop(&rcache);
    }
    hadc_maint_unlock();
}

static void reconcile_now(hadc_ctx_t *ctx, const char *reason)
{
    hadc_desired_t desired;
    int v;

    if (!g_applied_valid)
        return; /* nothing applied yet: nothing to reconcile against */
    hadc_executor_desired(ctx, &ctx->lease, &desired);
    v = verify_desired(ctx, &desired, &g_applied);
    g_last_verify = v < 0 ? -1 : (v > 0 ? 1 : 0);
    if (v <= 0)
        return;
    g_drift_reconciled++;
    hadc_info("executor: drift detected (%d managed row(s) diverged, reason=%s); "
        "re-applying", v, reason);
    executor_apply_locked(ctx, &desired, reason, true);
}

void hadc_executor_audit_tick(hadc_ctx_t *ctx)
{
    hadc_maint_lock();
    if (ctx->conf.cluster.neighbor_sync &&
        (hadc_role_claims_master(ctx->role))) {
        uint64_t now = (uint64_t)hadc_now_ms();
        uint64_t iv = (uint64_t)ctx->conf.cluster.neighbor_sync_resync_s * 1000ULL;
        bool never = (ctx->vip_neigh_last_resync_ms == 0);
        bool periodic = (ctx->conf.cluster.neighbor_sync_resync_s > 0 &&
            (never || now - ctx->vip_neigh_last_resync_ms >= iv));
        bool due = g_vip_neigh_pending &&
            (now - g_last_vip_neigh_collect_ms >= HADC_EXECUTOR_RECONCILE_MIN_INTERVAL_MS);
        if (never || periodic || due) {
            bool initial = never;
            g_vip_neigh_pending = false;
            g_last_vip_neigh_collect_ms = now;
            ctx->vip_neigh_last_resync_ms = now ? now : 1;
            hadc_maint_unlock();
            hadc_executor_collect_vip_neighs(ctx, initial); /* initial snapshot: push once */
            hadc_maint_lock();
        }
    } else {
        g_vip_neigh_pending = false;
    }
    /* Pending monitor events are acted on the first heartbeat tick after the
     * debounce interval, so a burst (netifd flush+re-add) settles first. */
    if (g_mon_pending && (uint64_t)hadc_now_ms() - g_mon_last_reconcile_ms >=
        HADC_EXECUTOR_RECONCILE_MIN_INTERVAL_MS) {
        g_mon_pending = false;
        g_mon_last_reconcile_ms = (uint64_t)hadc_now_ms();
        reconcile_now(ctx, "RECONCILE");
        hadc_maint_unlock();
        return;
    }
    if ((uint64_t)hadc_now_ms() - g_last_audit_ms < HADC_EXECUTOR_AUDIT_MS) {
        hadc_maint_unlock();
        return;
    }
    g_last_audit_ms = (uint64_t)hadc_now_ms();
    reconcile_now(ctx, "AUDIT");
    hadc_maint_unlock();
}

int hadc_executor_monitor_start(hadc_ctx_t *ctx)
{
    if (!g_sk) {
        hadc_warn("executor: monitor start needs the netlink command socket first");
        return -1;
    }
    g_mon_sk = nl_socket_alloc();
    if (!g_mon_sk) {
        hadc_warn("executor: monitor nl_socket_alloc failed");
        return -1;
    }
    if (nl_connect(g_mon_sk, NETLINK_ROUTE) != 0) {
        hadc_warn("executor: monitor netlink connect failed; drift detection "
            "falls back to the periodic audit");
        nl_socket_free(g_mon_sk);
        g_mon_sk = NULL;
        return -1;
    }
    /* libnl group numbers, i.e. the RTMGRP bind-mask bit + 1: 1 = link,
     * 3 = neighbor (RTMGRP_NEIGH), 5 = IPv4 ifaddr, 7 = IPv4 route. */
    if (nl_socket_add_memberships(g_mon_sk, 1, 3, 5, 7, 0) < 0) {
        hadc_warn("executor: monitor netlink memberships failed; drift detection "
            "falls back to the periodic audit");
        nl_socket_free(g_mon_sk);
        g_mon_sk = NULL;
        return -1;
    }
    nl_socket_set_nonblocking(g_mon_sk);
    g_mon_fd = nl_socket_get_fd(g_mon_sk);
    if (hadc_loop_add(ctx, g_mon_fd, monitor_ready, 0) != 0) {
        hadc_warn("executor: monitor fd could not be registered");
        nl_socket_free(g_mon_sk);
        g_mon_sk = NULL;
        g_mon_fd = -1;
        return -1;
    }
    hadc_info("executor: rtnetlink drift monitor active (addr/route/neigh/link groups)");
    return 0;
}

/* A neighbor event matters only when it concerns the gateway or a cluster
 * address; routine ARP/NUD churn from LAN clients must not schedule a full
 * verify (which dumps link/addr/route/neigh caches). */
static bool monitor_neigh_relevant(const hadc_ctx_t *ctx, const struct nlmsghdr *nh)
{
    size_t hdr = NLMSG_HDRLEN + NLMSG_ALIGN(sizeof(struct ndmsg));
    if (!ctx || nh->nlmsg_len < hdr)
        return false;
    const struct ndmsg *nd = NLMSG_DATA(nh);
    if (nd->ndm_family != AF_INET)
        return false;
    /* off and rem are both relative to the first attribute after ndmsg. */
    const char *attrs = (const char *)nd + NLMSG_ALIGN(sizeof(*nd));
    size_t rem = nh->nlmsg_len - hdr;
    uint32_t dst = 0;
    for (size_t off = 0; off + sizeof(struct nlattr) <= rem; ) {
        const struct nlattr *attr = (const struct nlattr *)(attrs + off);
        size_t alen = attr->nla_len;
        if (alen < sizeof(struct nlattr) || alen > rem - off)
            break;
        if (attr->nla_type == NDA_DST && alen == sizeof(struct nlattr) + sizeof(dst)) {
            memcpy(&dst, (const char *)attr + sizeof(struct nlattr), sizeof(dst));
            break;
        }
        size_t step = NLMSG_ALIGN(alen);
        if (step > rem - off)
            break;
        off += step;
    }
    if (dst == 0)
        return false;
    if (ctx->lease.gateway.s_addr == dst)
        return true;
    for (size_t i = 0; i < ctx->conf.cluster.n_ifaces; i++) {
        const hadc_cluster_if_t *ci = &ctx->conf.cluster.ifaces[i];
        for (size_t j = 0; j < ci->n_addrs; j++)
            if (ci->addrs[j].address.s_addr == dst)
                return true;
    }
    return false;
}

/* Drain the multicast queue and mark only the work the events actually imply;
 * the maintenance tick acts after the debounce interval so a burst settles. */
static void monitor_ready(hadc_ctx_t *ctx, int fd)
{
    char buf[4096];
    bool full = false, neigh = false;

    /* Drain off-lock: a multicast burst must not block apply/audit callers
     * that need the maintenance mutex. */
    for (;;) {
        ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n > 0) {
            for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, (unsigned)n);
                 nh = NLMSG_NEXT(nh, n)) {
                switch (nh->nlmsg_type) {
                case RTM_NEWLINK: case RTM_DELLINK:
                case RTM_NEWADDR: case RTM_DELADDR:
                case RTM_NEWROUTE: case RTM_DELROUTE:
                    full = true;
                    break;
                case RTM_NEWNEIGH: case RTM_DELNEIGH:
                    if (monitor_neigh_relevant(ctx, nh))
                        neigh = true;
                    break;
                default:
                    break;
                }
            }
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        break;
    }
    if (!full && !neigh)
        return;
    hadc_maint_lock();
    if (full || neigh) {
        g_state_gen++;
        /* Gateway/VIP neighbor changes can break forwarding (gateway MAC
         * binding), so they still need the fast drift-repair path; unrelated
         * LAN churn does not set 'neigh' and is ignored. */
        g_mon_pending = true;
    }
    if ((full || neigh) && ctx && ctx->conf.cluster.neighbor_sync &&
        (hadc_role_claims_master(ctx->role)))
        g_vip_neigh_pending = true;
    hadc_maint_unlock();
}

json_t *hadc_executor_status(void)
{
    char hash[65] = "";

    hadc_maint_lock();
    if (g_applied_valid && g_applied_ok) {
        for (size_t i = 0; i < 32; i++)
            snprintf(hash + i * 2, 3, "%02x", g_applied.config_hash[i]);
    }
    json_t *o = json_pack("{s:s, s:I, s:I, s:b, s:I, s:I, s:o}", "applied_hash", hash,
        "verified", (json_int_t)g_last_verify, "drift_reconciled",
        (json_int_t)g_drift_reconciled, "monitor", g_mon_fd >= 0,
        "manual_added", (json_int_t)g_manual_added, "manual_removed",
        (json_int_t)g_manual_removed, "manual_routes", json_array());
    json_t *manual = json_object_get(o, "manual_routes");
    for (size_t i = 0; manual && i < g_n_manual; i++) {
        char dbuf[INET_ADDRSTRLEN], gwbuf[INET_ADDRSTRLEN], txt[80];
        hadc_ipv4_format(g_manual[i].dst, dbuf, sizeof(dbuf));
        hadc_ipv4_format(g_manual[i].gw, gwbuf, sizeof(gwbuf));
        snprintf(txt, sizeof(txt), "%s/%u via %s", dbuf, g_manual[i].plen, gwbuf);
        json_array_append_new(manual, json_string(txt));
    }
    hadc_maint_unlock();
    return o;
}

int hadc_executor_apply(hadc_ctx_t *ctx, const hadc_desired_t *desired, const char *reason)
{
    hadc_maint_lock();
    apply_rp_filter(ctx);
    if (g_applied_valid && !memcmp(g_applied.config_hash, desired->config_hash,
        sizeof(g_applied.config_hash))) {
        /* The memo says applied — but it is a fast path, not the truth: an
         * external manager (netifd reload, ip addr flush) may have removed
         * what we applied. A live-state verification is still required unless
         * nothing (monitor event or our own mutation) changed since the last
         * clean verify; audit re-checks on its own 30 s cadence regardless. */
        if (g_last_verify == 0 && g_verified_gen == g_state_gen) {
            g_applied_ok = true;
            hadc_dbg("executor: desired state still verified (no delta, reason=%s)", reason);
            hadc_maint_unlock();
            return 0;
        }
        int v = verify_desired(ctx, desired, &g_applied);
        g_last_verify = v < 0 ? -1 : (v > 0 ? 1 : 0);
        if (v == 0) {
            /* Live state now matches the promise, so any earlier apply failure
             * is resolved: keep the status hash honest. */
            g_applied_ok = true;
            hadc_dbg("executor: desired state already applied (no delta, reason=%s)",
                reason);
            hadc_maint_unlock();
            return 0;
        }
        if (v > 0) {
            g_drift_reconciled++;
            hadc_info("executor: drift detected during apply (%d managed row(s) "
                "diverged, reason=%s); reconciling live state", v, reason);
        }
    }
    int rc = executor_apply_locked(ctx, desired, reason, false);
    hadc_maint_unlock();
    return rc;
}

/* Master-only: make sure each configured VIP interface exists (creating it as a
 * VLAN when configured) and carries its configured MAC, before we try to add
 * addresses to it. Runs before the apply's link cache dump so the new link is
 * visible to it. Best-effort: a failure is logged and the address step reports
 * the missing interface. */
static void provision_cluster_links(const hadc_desired_t *d)
{
    for (size_t i = 0; i < d->n_cluster_ifaces; i++) {
        const hadc_cluster_if_t *ci = &d->cluster_ifaces[i];
        /* The interface itself is only needed while the VIPs are present
         * (master); slaves may not have it. */
        if (d->cluster_addrs_present && ci->vlan_set)
            (void)ensure_vlan_link(ci->interface, ci->vlan_parent, ci->vlan_id);
        /* The custom MAC belongs to the master like the VIP address: on a
         * slave the interface keeps its default MAC. */
        if (ci->mac_set)
            reconcile_cluster_mac(ci, d->cluster_addrs_present);
    }
}

static int executor_apply_locked(hadc_ctx_t *ctx, const hadc_desired_t *desired,
    const char *reason, bool from_drift)
{
    struct nl_cache *lcache = NULL, *acache = NULL, *rcache = NULL;
    struct rtnl_link *link = NULL;
    struct rtnl_addr *stale;
    struct rtnl_route *sroute;
    hadc_desired_t prev_storage;
    const hadc_desired_t *prev = g_applied_valid ? &prev_storage : NULL;
    if (prev)
        prev_storage = g_applied;
    int ifindex, fatal = 0, ar = 0;
    bool steer_cleanup_failed = false;
    bool steer_add_failed = false;
    bool stale_addr_removed = false;
    bool mutated = false; /* an apply was actually attempted (past early checks) */

    if (!g_sk) {
        hadc_err("executor: netlink socket not open");
        g_applied_ok = false;
        return -1;
    }

    /* The DHCP interface and any VIP interfaces may be ours to create; do it
     * before dumping the link cache below so they appear in it. */
    (void)hadc_executor_ensure_link(ctx);
    provision_cluster_links(desired);

    /* Promise first: record the state we are about to make true, before any
     * netlink mutation. Teardown decisions below use the snapshot above, and
     * the post-change verification compares the kernel against this promise.
     * A fatal apply rolls this back at `out:` so failed work is retried. */
    g_applied = *desired;
    g_applied_valid = true;

    hadc_info("executor: apply %s reason=%s interface=%s present=%d hash=%02x%02x%02x%02x",
        from_drift ? "drift" : "delta", reason, desired->interface, desired->present,
        desired->config_hash[0], desired->config_hash[1], desired->config_hash[2],
        desired->config_hash[3]);

    if (hadc_nl_alloc_caches(g_sk, &lcache, &acache, &rcache, NULL) < 0) {
        hadc_warn("executor: netlink cache dump failed");
        if (executor_action_is_fatal(-1, true))
            fatal = -1;
        goto out;
    }
    link = idx_link_by_name(lcache,desired->interface);
    if (!link) {
        hadc_warn("executor: interface %s not found", desired->interface);
        if (executor_action_is_fatal(-1, true))
            fatal = -1;
        goto out;
    }
    ifindex = rtnl_link_get_ifindex(link);
    mutated = true;

    if (desired->link_state == 1 && !(rtnl_link_get_flags(link) & IFF_UP)) {
        if ((ar = nl_link_set_state(g_sk, ifindex, true)) < 0)
            hadc_warn("executor: bringing link %s up failed: %s",
                desired->interface, nl_geterror(ar));
        else
            hadc_info("executor: link %s brought up (reason=%s)",
                desired->interface, reason);
    }

    /* Address reconcile: remove only what we applied, add the desired one;
       addresses we never applied (e.g. per-node sync secondaries) stay. */
    if (prev && prev->present &&
        (!desired->present || desired->address.s_addr != prev->address.s_addr ||
        desired->prefixlen != prev->prefixlen)) {
        stale = find_addr(acache, ifindex, &prev->address, prev->prefixlen);
        if (stale) {
            char abuf[INET_ADDRSTRLEN];
            hadc_ipv4_format(prev->address, abuf, sizeof(abuf));
            if ((ar = rtnl_addr_delete(g_sk, stale, 0)) < 0)
                hadc_warn("executor: deleting address %s/%u failed: %s",
                    abuf, prev->prefixlen, nl_geterror(ar));
            else {
                hadc_info("executor: removed address %s/%u from %s (reason=%s)",
                    abuf, prev->prefixlen, desired->interface, reason);
                /* acache still holds the deleted row; don't delete it twice if
                 * the desired address is the same IP with a new prefix. */
                stale_addr_removed = true;
            }
        }
    }
    if (desired->present) {
        char abuf[INET_ADDRSTRLEN];
        hadc_ipv4_format(desired->address, abuf, sizeof(abuf));
        struct rtnl_addr *cur = NULL;
        if (!stale_addr_removed || !prev || desired->address.s_addr != prev->address.s_addr)
            cur = find_addr(acache, ifindex, &desired->address, -1);
        if (cur && (unsigned)rtnl_addr_get_prefixlen(cur) != desired->prefixlen) {
            /* Same address, wrong prefix (e.g. left over by an older
               build): replace it, it is our lease address. */
            if ((ar = rtnl_addr_delete(g_sk, cur, 0)) < 0)
                hadc_warn("executor: replacing address %s/%u failed: %s",
                    abuf, (unsigned)rtnl_addr_get_prefixlen(cur), nl_geterror(ar));
            else
                hadc_info("executor: replaced address %s/%u on %s (reason=%s)",
                    abuf, (unsigned)rtnl_addr_get_prefixlen(cur),
                    desired->interface, reason);
            cur = NULL;
        }
        if (!cur) {
            if ((ar = nl_addr_add(g_sk, ifindex, &desired->address,
                desired->prefixlen)) < 0)
                hadc_warn("executor: adding address %s/%u failed: %s",
                    abuf, desired->prefixlen, nl_geterror(ar));
            else
                hadc_info("executor: added address %s/%u on %s (reason=%s)",
                    abuf, desired->prefixlen, desired->interface, reason);
        } else {
            hadc_dbg("executor: address %s/%u already present on %s",
                abuf, desired->prefixlen, desired->interface);
        }
    }

    apply_cluster_addrs(ctx, lcache, acache, desired, prev, reason);

    if (desired->add_routes) {
        struct route_collect conflicts = { { NULL }, 0 };
        const struct in_addr *via = default_nexthop(desired);
        size_t ci;
        bool wiped = false;
        bool want_backup = desired->backup_route && desired->backup_gateway.s_addr != 0 &&
            desired->backup_gateway.s_addr != via->s_addr;

        if (desired->gateway.s_addr && desired->gw_mac_valid)
            apply_gw_neigh(ifindex, &desired->gateway, desired->gw_mac, reason);
        if (prev && prev->gw_mac_valid && prev->gateway.s_addr &&
            prev->gateway.s_addr != desired->gateway.s_addr)
            delete_gw_neigh(ifindex, &prev->gateway);

        /* Pin the DHCP server-id with a /32 via the on-link lease gateway so a
         * gateway-probe failover that moves the default route cannot blackhole
         * unicast DHCPREQUESTs. Idempotent; a stale pin is dropped when the
         * server-id or gateway changes or it is no longer needed. */
        if (server_needs_pin(desired)) {
            char sidbuf[INET_ADDRSTRLEN], gwbuf[INET_ADDRSTRLEN];
            inet_ntop(AF_INET, &desired->server_id, sidbuf, sizeof(sidbuf));
            inet_ntop(AF_INET, &desired->gateway, gwbuf, sizeof(gwbuf));
            if (prev && server_needs_pin(prev) &&
                (prev->server_id.s_addr != desired->server_id.s_addr ||
                prev->gateway.s_addr != desired->gateway.s_addr)) {
                sroute = find_host_route(rcache, &prev->server_id, &prev->gateway);
                if (sroute) {
                    char pbuf[INET_ADDRSTRLEN];
                    hadc_ipv4_format(prev->server_id, pbuf, sizeof(pbuf));
                    if ((ar = rtnl_route_delete(g_sk, sroute, 0)) < 0)
                        hadc_warn("executor: deleting stale server pin to %s "
                            "failed: %s", pbuf, nl_geterror(ar));
                    else
                        hadc_info("executor: removed stale server pin to %s "
                            "(reason=%s)", pbuf, reason);
                }
            }
            if (!find_host_route(rcache, &desired->server_id, &desired->gateway)) {
                if ((ar = nl_route_add_host(g_sk, ifindex, &desired->server_id,
                    &desired->gateway)) < 0)
                    hadc_warn("executor: adding server pin /32 to %s via %s "
                        "failed: %s", sidbuf, gwbuf, nl_geterror(ar));
                else
                    hadc_info("executor: pinned server-id %s via %s on %s "
                        "(reason=%s)", sidbuf, gwbuf, desired->interface, reason);
            }
        } else if (prev && server_needs_pin(prev)) {
            sroute = find_host_route(rcache, &prev->server_id, &prev->gateway);
            if (sroute) {
                char pbuf[INET_ADDRSTRLEN];
                hadc_ipv4_format(prev->server_id, pbuf, sizeof(pbuf));
                if ((ar = rtnl_route_delete(g_sk, sroute, 0)) < 0)
                    hadc_warn("executor: deleting server pin /32 to %s failed: %s",
                        pbuf, nl_geterror(ar));
                else
                    hadc_info("executor: removed server pin /32 to %s (reason=%s)",
                        pbuf, reason);
            }
        }

        if (via->s_addr) {
            char viabuf[INET_ADDRSTRLEN];
            hadc_ipv4_format(*via, viabuf, sizeof(viabuf));
            sroute = find_default(rcache, via);
            if (sroute) {
                hadc_dbg("executor: default route via %s already present", viabuf);
            } else {
                /* Remove every conflicting default-route entry
                   (ours from before, netifd's, any type). */
                nl_cache_foreach(rcache, route_collect_cb, &conflicts);
                for (ci = 0; ci < conflicts.n; ci++) {
                    if ((ar = rtnl_route_delete(g_sk, conflicts.out[ci], 0)) < 0)
                        hadc_warn("executor: deleting conflicting "
                            "default route (type %d) failed: %s",
                            rtnl_route_get_type(conflicts.out[ci]),
                            nl_geterror(ar));
                    else
                        hadc_info("executor: removed conflicting "
                            "default route (type %d, reason=%s)",
                            rtnl_route_get_type(conflicts.out[ci]), reason);
                }
                /* The override nexthop lives on another link (the
                   backup router is on the LAN), so let the kernel pick
                   the device; only the lease gateway is on-link on the
                   DHCP interface. */
                int oif = desired->default_via.s_addr ? 0 : ifindex;
                if ((ar = nl_route_add_default(g_sk, oif, via, 0)) < 0)
                    hadc_warn("executor: adding default route via %s failed: %s",
                        viabuf, nl_geterror(ar));
                else
                    hadc_info("executor: added default route via %s on %s (reason=%s)",
                        viabuf, desired->interface, reason);
                wiped = true;
            }
        } else if (prev && default_nexthop(prev)->s_addr) {
            /* the gateway went away: drop what we applied */
            const struct in_addr *pvia = default_nexthop(prev);
            sroute = find_default(rcache, pvia);
            if (sroute) {
                char pvbuf[INET_ADDRSTRLEN];
                hadc_ipv4_format(*pvia, pvbuf, sizeof(pvbuf));
                if ((ar = rtnl_route_delete(g_sk, sroute, 0)) < 0)
                    hadc_warn("executor: deleting default route via %s failed: %s",
                        pvbuf, nl_geterror(ar));
                else
                    hadc_info("executor: removed default route via %s (reason=%s)",
                        pvbuf, reason);
            }
        }

        if (!via->s_addr && want_backup) {
            /* Slave-only mode: only the backup default may remain. */
            nl_cache_foreach(rcache, route_collect_cb, &conflicts);
            for (ci = 0; ci < conflicts.n; ci++) {
                if ((ar = rtnl_route_delete(g_sk, conflicts.out[ci], 0)) < 0)
                    hadc_warn("executor: deleting conflicting "
                        "default route (type %d) failed: %s",
                        rtnl_route_get_type(conflicts.out[ci]), nl_geterror(ar));
                else
                    hadc_info("executor: removed conflicting "
                        "default route (type %d, reason=%s)",
                        rtnl_route_get_type(conflicts.out[ci]), reason);
            }
            if (conflicts.n)
                wiped = true;
        }

        /* Slave-only backup route: higher metric, so the lease-derived
           primary wins whenever it exists and this takes over when it does
           not. It is dropped again on promotion. */
        if (want_backup) {
            char bbuf[INET_ADDRSTRLEN];
            hadc_ipv4_format(desired->backup_gateway, bbuf, sizeof(bbuf));
            if (wiped || !find_default(rcache, &desired->backup_gateway)) {
                if ((ar = nl_route_add_default(g_sk, 0,
                    &desired->backup_gateway, HADC_BACKUP_ROUTE_METRIC)) < 0)
                    hadc_warn("executor: adding backup default route via "
                        "%s failed: %s", bbuf, nl_geterror(ar));
                else
                    hadc_info("executor: added backup default route via %s "
                        "metric %d (reason=%s)", bbuf, HADC_BACKUP_ROUTE_METRIC, reason);
            } else {
                hadc_dbg("executor: backup default route via %s already present", bbuf);
            }
        } else if (prev && prev->backup_route && prev->backup_gateway.s_addr &&
            prev->backup_gateway.s_addr != via->s_addr) {
            sroute = find_default(rcache, &prev->backup_gateway);
            if (sroute) {
                char bbuf[INET_ADDRSTRLEN];
                hadc_ipv4_format(prev->backup_gateway, bbuf, sizeof(bbuf));
                if ((ar = rtnl_route_delete(g_sk, sroute, 0)) < 0)
                    hadc_warn("executor: deleting backup default route via "
                        "%s failed: %s", bbuf, nl_geterror(ar));
                else
                    hadc_info("executor: removed backup default route via %s "
                        "(reason=%s)", bbuf, reason);
            }
        }
        /* Optional: slave local-origin policy routing via master. Tear down
         * the previous rule/route first when the gateway or table changes, or
         * the NLM_F_EXCL add below would leave the old route installed. */
        if (prev && prev->slave_sync_wan && prev->slave_wan_local_via_master && prev->slave_wan_local_table > 0) {
            bool need_cleanup = false;
            if (!desired->slave_sync_wan || !desired->slave_wan_local_via_master ||
                desired->slave_wan_local_table != prev->slave_wan_local_table ||
                desired->backup_gateway.s_addr != prev->backup_gateway.s_addr ||
                desired->backup_gateway.s_addr == 0)
                need_cleanup = true;
            if (need_cleanup) {
                if ((ar = nl_rule_set_lookup_table(g_sk, (uint32_t)prev->slave_wan_local_table, 100, false)) < 0)
                    hadc_dbg("executor: removing policy rule for table %d: %s", prev->slave_wan_local_table, nl_geterror(ar));
                else
                    hadc_info("executor: removed policy rule lookup table %d (reason=%s)", prev->slave_wan_local_table, reason);
                if (prev->backup_gateway.s_addr != 0) {
                    char bbuf[INET_ADDRSTRLEN];
                    hadc_ipv4_format(prev->backup_gateway, bbuf, sizeof(bbuf));
                    if ((ar = nl_route_del_default_table(g_sk, (uint32_t)prev->slave_wan_local_table, &prev->backup_gateway)) < 0) {
                        if (ar == -NLE_OBJ_NOTFOUND || ar == -NLE_NOADDR)
                            hadc_dbg("executor: policy table %d default route via %s not present", prev->slave_wan_local_table, bbuf);
                        else
                            hadc_warn("executor: deleting policy table %d default route via %s failed: %s", prev->slave_wan_local_table, bbuf, nl_geterror(ar));
                    } else
                        hadc_info("executor: removed policy table %d default route via %s (reason=%s)", prev->slave_wan_local_table, bbuf, reason);
                }
            }
        }
        if (desired->slave_sync_wan && desired->slave_wan_local_via_master && desired->slave_wan_local_table > 0 && desired->backup_gateway.s_addr != 0) {
            if ((ar = nl_rule_set_lookup_table(g_sk, (uint32_t)desired->slave_wan_local_table, 100, true)) < 0)
                hadc_warn("executor: adding policy rule for table %d failed: %s", desired->slave_wan_local_table, nl_geterror(ar));
            else
                hadc_info("executor: ensured policy rule lookup table %d (reason=%s)", desired->slave_wan_local_table, reason);
            if ((ar = nl_route_add_default_table(g_sk, 0, &desired->backup_gateway, 0, (uint32_t)desired->slave_wan_local_table)) < 0) {
                char bbuf[INET_ADDRSTRLEN];
                hadc_ipv4_format(desired->backup_gateway, bbuf, sizeof(bbuf));
                if (ar == -NLE_EXIST)
                    hadc_dbg("executor: policy table %d default via %s already present", desired->slave_wan_local_table, bbuf);
                else
                    hadc_warn("executor: adding default in table %d via %s failed: %s", desired->slave_wan_local_table, bbuf, nl_geterror(ar));
            } else {
                char bbuf[INET_ADDRSTRLEN];
                hadc_ipv4_format(desired->backup_gateway, bbuf, sizeof(bbuf));
                hadc_info("executor: added default route in table %d via %s (reason=%s)", desired->slave_wan_local_table, bbuf, reason);
            }
        }
    } else if (prev && prev->add_routes) {
        /* Route management was turned off: withdraw what we installed so no
         * stale default/pin/policy route or permanent neighbor is left behind. */
        const struct in_addr *pvia = default_nexthop(prev);
        if (pvia->s_addr) {
            sroute = find_default(rcache, pvia);
            if (sroute && rtnl_route_delete(g_sk, sroute, 0) == 0)
                hadc_info("executor: removed default route via %s (routes disabled)",
                          inet_ntoa(*pvia));
        }
        if (prev->backup_route && prev->backup_gateway.s_addr) {
            sroute = find_default(rcache, &prev->backup_gateway);
            if (sroute && rtnl_route_delete(g_sk, sroute, 0) == 0)
                hadc_info("executor: removed backup default route via %s (routes disabled)",
                          inet_ntoa(prev->backup_gateway));
        }
        if (server_needs_pin(prev)) {
            sroute = find_host_route(rcache, &prev->server_id, &prev->gateway);
            if (sroute && rtnl_route_delete(g_sk, sroute, 0) == 0)
                hadc_info("executor: removed server pin /32 (routes disabled)");
        }
        if (prev->slave_wan_local_table > 0 && prev->backup_gateway.s_addr) {
            (void)nl_route_del_default_table(g_sk, (uint32_t)prev->slave_wan_local_table,
                                             &prev->backup_gateway);
            (void)nl_rule_set_lookup_table(g_sk, (uint32_t)prev->slave_wan_local_table, 100, false);
        }
        if (prev->gateway.s_addr && prev->gw_mac_valid)
            delete_gw_neigh(ifindex, &prev->gateway);
    }

    /* Install the mark/NOTRACK chains before any steering route: once a split
     * /1 is in place, client packets are forwarded over the fabric, and a
     * tracked/NATed packet there would arrive at the new master already SNATed
     * and create a conflicting no-source-NAT entry there. If a previous
     * instance left takeover scoping behind, clear its steering routes first:
     * dropping the chains while those routes still steer would reopen exactly
     * that window. While a hold is active the routes are wanted, so defer the
     * reset (a restarted instance is normalized to slave, so the stale case is
     * the non-steering one) instead of tearing them down on every retry. */
    if (!g_nft_reset_done && desired->steer_via.s_addr == 0) {
        if (steering_route_cleanup(ctx, g_sk, rcache, desired, NULL, reason))
            steer_cleanup_failed = true;
        else
            takeover_nft_reset(reason);
    }
    apply_demote_hold_nft(ctx, desired, prev, reason, true);

    /* Seamless takeover steering routes: additive split /1s plus per-VIP-subnet
     * splits at prefixlen+1 via the new master's fabric nexthop. Longest-prefix
     * match beats the default route without touching it (and beats the
     * connected route for VIP subnets, steering their address space); the
     * kernel's /32 local route for the VIP address itself still wins, so the
     * nft scoping chains handle VIP-destination traffic. Explicit cleanup when
     * the demoting hold ends. */
    {
        static const struct in_addr split_low = { 0 };
        struct in_addr split_high;
        const struct in_addr *split[2];
        vip_split_t vips[VIP_SPLIT_MAX];
        split_high.s_addr = htonl(0x80000000u);
        split[0] = &split_low;
        split[1] = &split_high;
        if (desired->steer_via.s_addr) {
            char viabuf[INET_ADDRSTRLEN];
            hadc_ipv4_format(desired->steer_via, viabuf, sizeof(viabuf));
            for (size_t i = 0; i < 2; i++) {
                char dstbuf[INET_ADDRSTRLEN];
                hadc_ipv4_format(*split[i], dstbuf, sizeof(dstbuf));
                if (find_prefix_route(rcache, split[i], 1, &desired->steer_via))
                    continue;
                if ((ar = nl_route_add_prefix(g_sk, split[i], 1, &desired->steer_via)) < 0) {
                    hadc_warn("executor: adding steering route %s/1 via %s failed: %s",
                        dstbuf, viabuf, nl_geterror(ar));
                    steer_add_failed = true;
                }
                else
                    hadc_info("executor: added steering route %s/1 via %s (reason=%s)",
                        dstbuf, viabuf, reason);
            }
            size_t n_vips = vip_splits(desired, &desired->steer_via, vips, VIP_SPLIT_MAX);
            for (size_t i = 0; i < n_vips; i++) {
                char dstbuf[INET_ADDRSTRLEN];
                hadc_ipv4_format(vips[i].net, dstbuf, sizeof(dstbuf));
                if (find_prefix_route(rcache, &vips[i].net, vips[i].plen, &desired->steer_via))
                    continue;
                if ((ar = nl_route_add_prefix(g_sk, &vips[i].net, vips[i].plen,
                        &desired->steer_via)) < 0) {
                    hadc_warn("executor: adding steering route %s/%u via %s failed: %s",
                        dstbuf, vips[i].plen, viabuf, nl_geterror(ar));
                    steer_add_failed = true;
                }
                else
                    hadc_info("executor: added steering route %s/%u via %s (reason=%s)",
                        dstbuf, vips[i].plen, viabuf, reason);
            }
            /* Handoff target may have changed mid-hold: remove split
             * routes still pointing at the previous nexthop. */
            if (steering_route_cleanup(ctx, g_sk, rcache, desired,
                    &desired->steer_via, reason)) {
                fatal = -1;
                steer_cleanup_failed = true;
            }
        } else {
            /* Delete every live split route via a known cluster nexthop, not
             * just the last desired one: a failed delete or a target change
             * mid-hold can leave routes via earlier nexthops behind, and a
             * daemon restart during the hold loses prev entirely (a restart
             * cannot rely on the old applied state to know it was steering).
             * desired carries the full VIP set from the shared config, so VIP
             * splits are covered even when the restart resumed as a slave. */
            if (steering_route_cleanup(ctx, g_sk, rcache, desired, NULL, reason)) {
                fatal = -1; /* promise rolled back at out:; retry on next audit */
                steer_cleanup_failed = true;
            }
        }
    }

    if (desired->link_state == 2 && (rtnl_link_get_flags(link) & IFF_UP)) {
        if ((ar = nl_link_set_state(g_sk, ifindex, false)) < 0)
            hadc_warn("executor: bringing link %s down failed: %s",
                desired->interface, nl_geterror(ar));
        else
            hadc_info("executor: link %s brought down (reason=%s)",
                desired->interface, reason);
    }

    apply_slave_nft_block(desired->interface, desired->slave_nft_block, reason);

    /* Only tear down the mark/NOTRACK chains once steering routes are really
     * gone. If cleanup failed, keep them active so remaining steered traffic
     * still bypasses conntrack/NAT and the next audit can retry. */
    if (!steer_cleanup_failed)
        apply_demote_hold_nft(ctx, desired, prev, reason, false);

    if (ctx->conf.apply.dns_hook[0]) {
        char *argv[2] = { ctx->conf.apply.dns_hook, NULL };
        run_hook(argv, prev, desired, reason);
    }

    /* ddclient: one-shot DDNS update, master-only (the node that owns the public
     * IP), only when the applied address changed. ddclient dedups against its own
     * cache, so a reboot that lands on the same IP is a no-op; a node that comes
     * up with a different IP updates. ddclient daemonizes by default when its
     * invocation name ends in 'd' (which "ddclient" does) and its CLI cannot
     * disable daemon mode (daemon=0 is clamped to a 60s minimum), so point
     * apply.ddclient at a name not ending in 'd' (e.g. a ddclient-run symlink)
     * and pass its config file explicitly; then a plain run updates once (its
     * cache dedups a no-change run) and exits. */
    if (!fatal && (hadc_role_claims_master(ctx->role)) && ctx->conf.apply.ddclient[0] && desired->present &&
        (!prev || !prev->present || prev->address.s_addr != desired->address.s_addr)) {
        char *argv[5] = { ctx->conf.apply.ddclient, (char *)"--file", (char *)"/etc/ddclient.conf",
            (char *)"-syslog", NULL };
        run_hook(argv, prev, desired, reason);
    }

out:
    if (!fatal) {
        apply_disable_ipv6(ctx);
    }
    /* Post-change drift check: only meaningful if an apply was attempted. An
     * early fatal exit (cache dump / interface missing) made no change, so
     * comparing an unapplied desired would report bogus drift and clobber the
     * last good verification result. */
    if (mutated) {
        g_state_gen++; /* our own changes invalidated the last clean verify */
        int v = verify_desired(ctx, desired, prev);
        g_last_verify = v < 0 ? -1 : (v > 0 ? 1 : 0);
        if (v > 0)
            hadc_info("executor: post-change drift check: %d managed row(s) "
                      "still diverged (reason=%s)", v, reason);
        else if (v < 0)
            hadc_warn("executor: post-change drift check could not read live state "
                      "(reason=%s)", reason);
    }
    g_applied_ok = (!fatal && !steer_add_failed);
    /* A fatal apply did not finish. With a predecessor, roll the promise back
     * so the drift monitor retries the failed work with the right state (e.g.
     * steering cleanup, only attempted while prev->steer_via is set). On a
     * fatal first apply there is nothing to roll back to: keep the promise so
     * reconcile_now() still detects the divergence and retries the apply. */
    if (fatal && prev)
        g_applied = prev_storage;
    rtnl_link_put(link); /* get_by_name returned a new reference */
    nl_cache_drop(&lcache);
    nl_cache_drop(&acache);
    nl_cache_drop(&rcache);
    /* Report a steering-route install failure even though other resources were
     * applied: callers (handoff takeover ack) must not claim steering is ready
     * when a split route could not be installed. */
    return fatal ? fatal : (steer_add_failed ? -1 : 0);
}

/* Gratuitous ARP: an ARP request with sender and target both set to the VIP,
 * broadcast on the interface, so the switch refreshes its CAM/fdb entry. */
struct garp_pkt {
    uint8_t dst[6];
    uint8_t src[6];
    uint16_t ethertype;
    uint16_t htype;
    uint16_t ptype;
    uint8_t hlen;
    uint8_t plen;
    uint16_t oper;
    uint8_t sha[6];
    uint32_t spa;
    uint8_t tha[6];
    uint32_t tpa;
} __attribute__((packed));

static int garp_announce(const char *ifname, const struct in_addr *ip)
{
    struct ifreq ifr;
    struct sockaddr_ll sa;
    struct garp_pkt p;
    uint8_t mac[6];
    int ctl, s, ifindex, rc = -1;

    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    ctl = socket(AF_INET, SOCK_DGRAM, 0);
    if (ctl < 0) {
        hadc_warn("executor: gratuitous ARP control socket failed: %s", strerror(errno));
        return -1;
    }
    if (ioctl(ctl, SIOCGIFINDEX, &ifr) != 0) {
        hadc_warn("executor: cluster interface %s not found for gratuitous ARP: %s", ifname,
                  strerror(errno));
        close(ctl);
        return -1;
    }
    ifindex = ifr.ifr_ifindex;
    if (ioctl(ctl, SIOCGIFHWADDR, &ifr) != 0) {
        hadc_warn("executor: cannot read MAC of %s for gratuitous ARP: %s", ifname,
                  strerror(errno));
        close(ctl);
        return -1;
    }
    close(ctl);
    memcpy(mac, ifr.ifr_hwaddr.sa_data, sizeof(mac));

    s = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ARP));
    if (s < 0) {
        hadc_warn("executor: gratuitous ARP packet socket failed: %s", strerror(errno));
        return -1;
    }
    memset(&p, 0, sizeof(p));
    memset(p.dst, 0xff, sizeof(p.dst));
    memcpy(p.src, mac, sizeof(mac));
    p.ethertype = htons(ETH_P_ARP);
    p.htype = htons(ARPHRD_ETHER);
    p.ptype = htons(ETH_P_IP);
    p.hlen = sizeof(mac);
    p.plen = 4;
    p.oper = htons(ARPOP_REQUEST); /* gratuitous: request for our own address */
    memcpy(p.sha, mac, sizeof(mac));
    p.spa = ip->s_addr;
    p.tpa = ip->s_addr;

    memset(&sa, 0, sizeof(sa));
    sa.sll_family = AF_PACKET;
    sa.sll_protocol = htons(ETH_P_ARP);
    sa.sll_ifindex = ifindex;
    if (sendto(s, &p, sizeof(p), 0, (struct sockaddr *)&sa, sizeof(sa)) == (ssize_t)sizeof(p))
        rc = 0;
    else
        hadc_warn("executor: gratuitous ARP send on %s failed: %s", ifname, strerror(errno));
    close(s);
    return rc;
}

int hadc_executor_announce_cluster(hadc_ctx_t *ctx)
{
    int announced = 0;

    if (!ctx->conf.apply.announce_gratuitous)
        return 0;
    uint32_t duration_ms = ctx->conf.apply.announce_gratuitous_duration_ms;
    uint64_t deadline = (uint64_t)hadc_now_ms() + duration_ms;
    for (;;) {
        int pass = 0;
        for (size_t i = 0; i < ctx->conf.cluster.n_ifaces; i++) {
            const hadc_cluster_if_t *ci = &ctx->conf.cluster.ifaces[i];
            for (size_t j = 0; j < ci->n_addrs; j++)
                if (garp_announce(ci->interface, &ci->addrs[j].address) == 0)
                    pass++;
        }
        if (pass > announced)
            announced = pass;
        if (duration_ms == 0)
            break;
        uint64_t now = (uint64_t)hadc_now_ms();
        if (now >= deadline)
            break;
        usleep(2000);
    }
    if (announced)
        hadc_info("executor: announced %d cluster address(es) with gratuitous ARP (burst %ums)",
                  announced, duration_ms);
    return 0;
}

/* Block/unblock all egress on an interface via nft netdev hook while keeping
 * the link up (slave isolation alternative to bringing the link down). */
/* Whitelist for interface names embedded in nft CLI arguments (the procfs
 * strpbrk guard above rejects dots, which are normal in VLAN names and safe
 * here: the name sits inside shell single quotes and nft's own quoting). */
static bool nft_iface_ok(const char *ifname)
{
    if (!ifname[0])
        return false;
    for (const char *p = ifname; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.'))
            return false;
    }
    return true;
}

static void nft_chain_name(const char *ifname, char *out, size_t outsz)
{
    size_t j = 0;
    for (size_t i = 0; ifname[i] && j + 1 < outsz; i++) {
        unsigned char c = (unsigned char)ifname[i];
        out[j++] = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '_'
                       ? (char)c
                       : '_';
    }
    out[j] = '\0';
}

static void apply_slave_nft_block(const char *ifname, bool block, const char *reason)
{
    char chain[HADC_IFNAME_MAX * 2 + 16];
    char cmd[512];
    int rc;

    if (!ifname[0] || !nft_iface_ok(ifname))
        return;
    nft_chain_name(ifname, chain, sizeof(chain));

    if (block) {
        snprintf(cmd, sizeof(cmd),
            "nft 'add table netdev ha_dhcpc' 2>/dev/null; "
            "nft 'delete chain netdev ha_dhcpc %s' 2>/dev/null; "
            "nft 'add chain netdev ha_dhcpc %s { type filter hook egress device \"%s\" priority 0; policy drop; }'",
            chain, chain, ifname);
        rc = system(cmd);
        if (rc == 0)
            hadc_info("executor: nft egress block enabled on %s (reason=%s)", ifname, reason);
        else
            hadc_warn("executor: enabling nft egress block on %s failed (rc=%d, reason=%s)",
                ifname, rc, reason);
    } else {
        snprintf(cmd, sizeof(cmd),
            "nft 'delete chain netdev ha_dhcpc %s' 2>/dev/null; "
            "nft 'delete table netdev ha_dhcpc' 2>/dev/null", chain);
        rc = system(cmd);
        if (rc == 0)
            hadc_dbg("executor: nft egress block cleared for %s (reason=%s)", ifname, reason);
        else
            hadc_dbg("executor: nft egress block clear for %s returned rc=%d (reason=%s)",
                ifname, rc, reason);
    }
}

/* Seamless takeover, demoting-hold scoping (plan SEAMLESS_TAKEOVER.md):
 *  - netdev egress chain per VIP interface in our own takeover table
 *    (netdev ha_dhcpc_tk), dropping ARP replies whose sender IP
 *    is a VIP (the demoting node keeps VIPs assigned during the hold but must
 *    not claim them; the new master's GARPs are requests and pass untouched);
 *  - ip-family output chain dropping locally-originated traffic sourced from a
 *    VIP (forwarding only, no VIP-source traffic during the hold);
 *  - NAT-bypass chains at prerouting/postrouting priority -300 (before the
 *    firewall's conntrack/nat hooks) when NOTRACK is enabled: a fib rule
 *    (daddr . iif lookup, so policy routing is respected) untracks exactly the
 *    steered traffic whose FIB lookup exits via a fabric interface, plus the
 *    return direction entering the fabric. NOTRACK must live here (prerouting):
 *    state is created before the forward hook and SNAT runs after it, so a
 *    NOTRACK rule on the outgoing interface alone would not bypass anything.
 *    When a mark is configured it is set before the verdicts (it survives
 *    untracking) as the firewall's scoping handle; the firewall must accept
 *    untracked steered traffic in forward (ct state untracked accept) — see
 *    SEAMLESS_FIREWALL_HOWTO.md.
 * Scoped to the configured VIP set, active only while steering; reconciled on
 * transitions only. */
#define HADC_TAKEOVER_NFT_TABLE "ha_dhcpc_tk"

static void demote_hold_signature(const hadc_desired_t *d, char *out, size_t outsz)
{
    size_t n;

    if (!d) {
        snprintf(out, outsz, "none");
        return;
    }
    n = snprintf(out, outsz, "%d|%u|%d|", d->vip_hold_suppress ? 1 : 0,
        (unsigned)d->nat_bypass_mark, d->nat_bypass_notrack ? 1 : 0);
    for (size_t i = 0; i < d->n_cluster_ifaces && n < outsz - 1; i++) {
        const hadc_cluster_if_t *ci = &d->cluster_ifaces[i];
        for (size_t j = 0; j < ci->n_addrs && n < outsz - 40; j++) {
            char abuf[INET_ADDRSTRLEN];
            hadc_ipv4_format(ci->addrs[j].address, abuf, sizeof(abuf));
            n += (size_t)snprintf(out + n, outsz - n, "%s%s/%u", j ? " " : "a=",
                abuf, ci->addrs[j].prefixlen);
        }
        if (n < outsz - 1)
            n += (size_t)snprintf(out + n, outsz - n, ";");
    }
}

static unsigned g_nft_fail_count;

static int nft_run(const char *cmd, const char *reason, bool enable)
{
    int rc = system(cmd);
    if (rc != 0 && enable) {
        g_nft_fail_count++;
        hadc_warn("executor: takeover nft failed (rc=%d, cmd=%s, reason=%s)", rc, cmd, reason);
    } else if (rc != 0)
        hadc_dbg("executor: takeover nft cleanup rc=%d (cmd=%s, reason=%s)", rc, cmd, reason);
    return rc;
}

/* Remove one takeover table. Absent counts as clean; any other probe/list or
 * delete failure stays a failure so the caller retries instead of latching the
 * reset as done and leaving stale scoping behind. */
static bool takeover_nft_table_clear(const char *family, const char *reason)
{
    char cmd[320];

    snprintf(cmd, sizeof(cmd),
        "err=$(nft 'list table %s " HADC_TAKEOVER_NFT_TABLE "' 2>&1 >/dev/null); rc=$?; "
        "if [ $rc -eq 0 ]; then nft 'delete table %s " HADC_TAKEOVER_NFT_TABLE "'; "
        "elif printf '%%s' \"$err\" | grep -q 'No such file or directory'; then exit 0; "
        "else printf '%%s\\n' \"$err\" >&2; exit 1; fi", family, family);
    return nft_run(cmd, reason, true) == 0;
}

/* Drop takeover scoping left behind by a previous daemon instance. It survives
 * a process restart by design (the departing master's handoff window), but a
 * fresh instance has no installed-state memory: a persisted demoting role is
 * normalized to slave at startup, so nothing continues a hold and any table
 * already present is stale. Left in place, the netdev egress chains keep
 * dropping the VIP ARP replies, and the ip output chain the VIP-sourced
 * traffic, of whatever role this node now serves. The takeover tables are ours
 * alone, so removing them wholesale is safe; an active hold re-installs what it
 * needs from the desired state afterwards. Retried on the next apply until it
 * succeeds; a failure also keeps g_nft_valid false because nft_run counts it. */
static void takeover_nft_reset(const char *reason)
{
    if (g_nft_reset_done)
        return;
    bool netdev_ok = takeover_nft_table_clear("netdev", reason);
    bool ip_ok = takeover_nft_table_clear("ip", reason);
    g_nft_reset_done = netdev_ok && ip_ok;
}

/* setup_phase installs (or replaces) the chains before steering routes are
 * added; the matching teardown_phase call after the routes are removed deletes
 * them. Both phases share the same transition detection, so only the phase
 * matching is_active does work. */
static void apply_demote_hold_nft(hadc_ctx_t *ctx, const hadc_desired_t *desired,
    const hadc_desired_t *prev, const char *reason, bool setup_phase)
{
    char sig_new[6144], sig_old[6144];
    char cmd[512], san[64];
    bool was_active, is_active;
    unsigned fails_before = g_nft_fail_count;

    demote_hold_signature(desired, sig_new, sizeof(sig_new));
    /* Use what is actually installed, not the last committed desired state. */
    const hadc_desired_t *installed = g_nft_valid ? &g_nft_installed : prev;
    demote_hold_signature(installed, sig_old, sizeof(sig_old));
    if (g_nft_valid && !strcmp(sig_new, sig_old))
        return; /* already in this state */

    was_active = installed && (installed->vip_hold_suppress || installed->nat_bypass_mark ||
        installed->nat_bypass_notrack);
    is_active = desired->vip_hold_suppress || desired->nat_bypass_mark ||
        desired->nat_bypass_notrack;
    if (!was_active && !is_active)
        return;
    if (setup_phase != is_active)
        return; /* this transition belongs to the other phase */

    /* Tear down the previous scoping first (only our own chains; the takeover
     * tables are ours alone — the netdev slave-egress table ha_dhcpc has its
     * own lifecycle and must not share one with the ar_* chains). */
    if (was_active) {
        if (installed->vip_hold_suppress) {
            for (size_t i = 0; i < installed->n_cluster_ifaces; i++) {
                if (!installed->cluster_ifaces[i].n_addrs)
                    continue;
                nft_chain_name(installed->cluster_ifaces[i].interface, san, sizeof(san));
                snprintf(cmd, sizeof(cmd), "nft 'delete chain netdev " HADC_TAKEOVER_NFT_TABLE " ar_%s' 2>/dev/null", san);
                nft_run(cmd, reason, false);
            }
            nft_run("nft 'delete chain ip " HADC_TAKEOVER_NFT_TABLE " out' 2>/dev/null", reason, false);
        }
        if (installed->nat_bypass_mark || installed->nat_bypass_notrack) {
            nft_run("nft 'delete chain ip " HADC_TAKEOVER_NFT_TABLE " pre' 2>/dev/null", reason, false);
            nft_run("nft 'delete chain ip " HADC_TAKEOVER_NFT_TABLE " post' 2>/dev/null", reason, false);
        }
        if (!is_active) {
            if (installed->vip_hold_suppress)
                nft_run("nft 'delete table netdev " HADC_TAKEOVER_NFT_TABLE "' 2>/dev/null", reason, false);
            nft_run("nft 'delete table ip " HADC_TAKEOVER_NFT_TABLE "' 2>/dev/null", reason, false);
        }
    }

    if (!is_active) {
        hadc_dbg("executor: takeover ARP/NAT scoping cleared (reason=%s)", reason);
        g_nft_valid = false;
        return;
    }

    if (desired->vip_hold_suppress) {
        char chain[80];
        for (size_t i = 0; i < desired->n_cluster_ifaces; i++) {
            const hadc_cluster_if_t *ci = &desired->cluster_ifaces[i];
            if (!ci->n_addrs || !nft_iface_ok(ci->interface))
                continue;
            nft_chain_name(ci->interface, san, sizeof(san));
            snprintf(chain, sizeof(chain), "ar_%s", san);
            snprintf(cmd, sizeof(cmd),
                "nft 'add table netdev " HADC_TAKEOVER_NFT_TABLE "' 2>/dev/null; "
                "nft 'delete chain netdev " HADC_TAKEOVER_NFT_TABLE " %s' 2>/dev/null; "
                "nft 'add chain netdev " HADC_TAKEOVER_NFT_TABLE " %s { type filter hook egress device \"%s\" priority 0; policy accept; }'",
                chain, chain, ci->interface);
            nft_run(cmd, reason, true);
            for (size_t j = 0; j < ci->n_addrs; j++) {
                char abuf[INET_ADDRSTRLEN];
                hadc_ipv4_format(ci->addrs[j].address, abuf, sizeof(abuf));
                snprintf(cmd, sizeof(cmd),
                    "nft 'add rule netdev " HADC_TAKEOVER_NFT_TABLE " %s ether type arp arp operation reply arp saddr ip %s drop'",
                    chain, abuf);
                nft_run(cmd, reason, true);
            }
        }
        nft_run("nft 'add table ip " HADC_TAKEOVER_NFT_TABLE "' 2>/dev/null; "
                  "nft 'delete chain ip " HADC_TAKEOVER_NFT_TABLE " out' 2>/dev/null; "
                  "nft 'add chain ip " HADC_TAKEOVER_NFT_TABLE " out { type filter hook output priority -150; policy accept; }'",
                  reason, true);
        for (size_t i = 0; i < desired->n_cluster_ifaces; i++) {
            const hadc_cluster_if_t *ci = &desired->cluster_ifaces[i];
            for (size_t j = 0; j < ci->n_addrs; j++) {
                char abuf[INET_ADDRSTRLEN];
                hadc_ipv4_format(ci->addrs[j].address, abuf, sizeof(abuf));
                snprintf(cmd, sizeof(cmd),
                    "nft 'add rule ip " HADC_TAKEOVER_NFT_TABLE " out ip saddr %s drop'",
                    abuf);
                nft_run(cmd, reason, true);
            }
        }
        hadc_info("executor: takeover VIP ARP/source scoping active (reason=%s)", reason);
    }

    if (desired->nat_bypass_mark || desired->nat_bypass_notrack) {
        uint32_t m = desired->nat_bypass_mark;
        nft_run("nft 'add table ip " HADC_TAKEOVER_NFT_TABLE "' 2>/dev/null; "
                  "nft 'delete chain ip " HADC_TAKEOVER_NFT_TABLE " pre' 2>/dev/null; "
                  "nft 'delete chain ip " HADC_TAKEOVER_NFT_TABLE " post' 2>/dev/null; "
                  "nft 'add chain ip " HADC_TAKEOVER_NFT_TABLE " pre { type filter hook prerouting priority -300; policy accept; }'; "
                  "nft 'add chain ip " HADC_TAKEOVER_NFT_TABLE " post { type filter hook postrouting priority -300; policy accept; }'",
                  reason, true);
        /* Mark first (it must survive untracking so the firewall can still
         * match it), then the NOTRACK verdicts. NOTRACK here (prerouting,
         * before conntrack) is what keeps state and NAT off this node: the
         * fib rule untracks exactly the packets whose FIB lookup (iif included
         * so policy routing is respected) exits via a fabric interface — the
         * steered transit — and the iifname rule untracks the return direction
         * entering the fabric. The platform firewall must accept untracked
         * steered traffic in forward (ct state untracked accept). */
        {
            if (m != 0) {
                const char *in_ifaces[1 + HADC_CLUSTER_IF_MAX + HADC_CLUSTER_IF_MAX];
                size_t n_in = 0;
                if (ctx->conf.interface[0])
                    in_ifaces[n_in++] = ctx->conf.interface;
                for (size_t i = 0; i < ctx->conf.cluster.n_ifaces && n_in < sizeof(in_ifaces) / sizeof(in_ifaces[0]); i++)
                    if (ctx->conf.cluster.ifaces[i].interface[0])
                        in_ifaces[n_in++] = ctx->conf.cluster.ifaces[i].interface;
                for (size_t i = 0; i < ctx->conf.ospf.n_interfaces && n_in < sizeof(in_ifaces) / sizeof(in_ifaces[0]); i++)
                    if (ctx->conf.ospf.interfaces[i][0])
                        in_ifaces[n_in++] = ctx->conf.ospf.interfaces[i];
                for (size_t i = 0; i < n_in; i++) {
                    if (!nft_iface_ok(in_ifaces[i]))
                        continue;
                    snprintf(cmd, sizeof(cmd),
                        "nft 'add rule ip " HADC_TAKEOVER_NFT_TABLE " pre iifname \"%s\" meta mark set 0x%x'",
                        in_ifaces[i], m);
                    nft_run(cmd, reason, true);
                    snprintf(cmd, sizeof(cmd),
                        "nft 'add rule ip " HADC_TAKEOVER_NFT_TABLE " post oifname \"%s\" meta mark set 0x%x'",
                        in_ifaces[i], m);
                    nft_run(cmd, reason, true);
                }
            }
            if (desired->nat_bypass_notrack) {
                for (size_t i = 0; i < ctx->conf.ospf.n_interfaces; i++) {
                    const char *f = ctx->conf.ospf.interfaces[i];
                    if (!nft_iface_ok(f))
                        continue;
                    snprintf(cmd, sizeof(cmd),
                        "nft 'add rule ip " HADC_TAKEOVER_NFT_TABLE " pre fib daddr . iif oifname \"%s\" notrack'",
                        f);
                    nft_run(cmd, reason, true);
                    snprintf(cmd, sizeof(cmd),
                        "nft 'add rule ip " HADC_TAKEOVER_NFT_TABLE " pre iifname \"%s\" notrack'",
                        f);
                    nft_run(cmd, reason, true);
                }
            }
        }
        hadc_info("executor: takeover NAT-bypass active (mark 0x%x, notrack %s; "
                  "zone-based firewalls must accept marked/untracked steered traffic; "
                  "reason=%s)", m, desired->nat_bypass_notrack ? "on" : "off", reason);
    }
    g_nft_installed = *desired;
    /* Only record the state as installed when every nft command succeeded;
     * otherwise the signature check would suppress the retry and the hold
     * would run with partially installed scoping. */
    g_nft_valid = (g_nft_fail_count == fails_before);
}

void hadc_executor_clear_slave_isolation(const char *ifname)
{
    apply_slave_nft_block(ifname, false, "SHUTDOWN");
}

/* Hand-built RTM_SETLINK, matching the addr/route helpers above. */
static int nl_link_set_state(struct nl_sock *sk, int ifindex, bool up)
{
    struct nl_msg *m = nlmsg_alloc_simple(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK);
    struct ifinfomsg *ifi;

    if (!m)
        return -1;
    ifi = (struct ifinfomsg *) nlmsg_reserve(m, sizeof(*ifi), NLA_ALIGNTO);
    if (!ifi) {
        nlmsg_free(m);
        return -1;
    }
    ifi->ifi_family = AF_UNSPEC;
    ifi->ifi_index = ifindex;
    ifi->ifi_flags = up ? IFF_UP : 0;
    ifi->ifi_change = IFF_UP;
    return nl_send_sync(sk, m); /* consumes m */
}

/* Create ifname as an 802.1Q VLAN on parent if it does not already exist.
 * Idempotent and safe to call every apply: returns 0 when the link is present
 * (OpenWrt, netplan, or created earlier). Takes the maintenance lock itself. */
static int ensure_vlan_link(const char *ifname, const char *parent_name, uint16_t vlan_id)
{
    struct nl_cache *lcache = NULL;
    struct rtnl_link *parent = NULL, *link = NULL, *existing = NULL;
    int rc = -1;

    hadc_maint_lock();
    if (!g_sk) {
        hadc_warn("executor: netlink socket not open");
        hadc_maint_unlock();
        return -1;
    }
    if (hadc_nl_alloc_caches(g_sk, &lcache, NULL, NULL, NULL) < 0 || !lcache) {
        hadc_warn("executor: netlink cache dump failed");
        hadc_maint_unlock();
        return -1;
    }
    existing = idx_link_by_name(lcache, ifname);
    if (existing) {
        rc = 0; /* already present (OpenWrt, or created on a previous start) */
        goto out;
    }
    parent = idx_link_by_name(lcache, parent_name);
    if (!parent) {
        hadc_warn("executor: vlan parent %s not found; cannot create %s",
            parent_name, ifname);
        goto out;
    }
    link = rtnl_link_alloc();
    if (!link) {
        hadc_warn("executor: rtnl_link_alloc failed");
        goto out;
    }
    rtnl_link_set_name(link, ifname);
    if (rtnl_link_set_type(link, "vlan") < 0) {
        hadc_warn("executor: vlan link type unsupported by libnl");
        goto out;
    }
    rtnl_link_vlan_set_id(link, vlan_id);
    rtnl_link_set_link(link, rtnl_link_get_ifindex(parent));
    int err = rtnl_link_add(g_sk, link, NLM_F_CREATE | NLM_F_EXCL);
    if (err < 0) {
        hadc_warn("executor: creating vlan %s.%u failed: %s",
            parent_name, vlan_id, nl_geterror(err));
        goto out;
    }
    hadc_info("executor: created vlan interface %s (parent %s id %u)",
        ifname, parent_name, vlan_id);
    rc = 0;
out:
    if (link)
        rtnl_link_put(link);
    if (parent)
        rtnl_link_put(parent);
    if (existing)
        rtnl_link_put(existing);
    nl_cache_drop(&lcache);
    hadc_maint_unlock();
    return rc;
}

int hadc_executor_ensure_link(hadc_ctx_t *ctx)
{
    if (!ctx->conf.vlan.set)
        return 0;
    return ensure_vlan_link(ctx->conf.interface, ctx->conf.vlan.parent, ctx->conf.vlan.id);
}

int hadc_executor_link_up(const char *ifname)
{
    struct nl_cache *lcache = NULL;
    struct rtnl_link *link;
    int rc = 0;

    hadc_maint_lock();
    if (!g_sk) {
        hadc_warn("executor: netlink socket not open");
        hadc_maint_unlock();
        return -1;
    }
    if (hadc_nl_alloc_caches(g_sk, &lcache, NULL, NULL, NULL) < 0 || !lcache) {
        hadc_warn("executor: netlink cache dump failed");
        hadc_maint_unlock();
        return -1;
    }
    link = idx_link_by_name(lcache,ifname);
    if (!link) {
        hadc_warn("executor: interface %s not found", ifname);
        nl_cache_drop(&lcache);
        hadc_maint_unlock();
        return -1;
    }
    if (!(rtnl_link_get_flags(link) & IFF_UP)) {
        if ((rc = nl_link_set_state(g_sk, rtnl_link_get_ifindex(link), true)) < 0)
            hadc_warn("executor: bringing link %s up failed: %s", ifname, nl_geterror(rc));
        else
            hadc_info("executor: link %s brought up", ifname);
    }
    rtnl_link_put(link); /* get_by_name returned a new reference */
    nl_cache_drop(&lcache);
    hadc_maint_unlock();
    return rc;
}

static void mac_format(const uint8_t mac[HADC_MAC_LEN], char *out, size_t outlen)
{
    snprintf(out, outlen, "%02x:%02x:%02x:%02x:%02x:%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

int hadc_executor_ensure_mac(const char *ifname, const uint8_t mac[HADC_MAC_LEN])
{
    struct ifreq ifr;
    uint8_t cur[HADC_MAC_LEN];
    char want[32], have[32];
    int ctl, rc = -1;

    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    ctl = socket(AF_INET, SOCK_DGRAM, 0);
    if (ctl < 0) {
        hadc_warn("executor: MAC check socket failed: %s", strerror(errno));
        return -1;
    }
    if (ioctl(ctl, SIOCGIFHWADDR, &ifr) != 0) {
        hadc_warn("executor: cannot read MAC of %s: %s", ifname, strerror(errno));
        goto out;
    }
    memcpy(cur, ifr.ifr_hwaddr.sa_data, sizeof(cur));
    if (hadc_mac_equal(cur, mac)) {
        rc = 0;
        goto out;
    }

    mac_format(cur, have, sizeof(have));
    mac_format(mac, want, sizeof(want));
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    ifr.ifr_hwaddr.sa_family = ARPHRD_ETHER;
    memcpy(ifr.ifr_hwaddr.sa_data, mac, HADC_MAC_LEN);
    if (ioctl(ctl, SIOCSIFHWADDR, &ifr) != 0) {
        hadc_warn("executor: cannot set MAC of %s to %s: %s", ifname, want, strerror(errno));
        goto out;
    }
    hadc_info("executor: set %s MAC from %s to %s", ifname, have, want);
    rc = 0;
out:
    close(ctl);
    return rc;
}

static int read_iface_mac(const char *ifname, uint8_t out[HADC_MAC_LEN])
{
    struct ifreq ifr;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0)
        return -1;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    int rc = ioctl(s, SIOCGIFHWADDR, &ifr);
    close(s);
    if (rc != 0)
        return -1;
    memcpy(out, ifr.ifr_hwaddr.sa_data, HADC_MAC_LEN);
    return 0;
}

/* Permanent (burned-in) hardware address. VLANs and other virtual links report
 * none, so callers fall back to the parent's MAC. */
static int read_perm_mac(const char *ifname, uint8_t out[HADC_MAC_LEN])
{
    struct {
        struct ethtool_perm_addr hdr;
        uint8_t data[32];
    } pa;
    struct ifreq ifr;
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0)
        return -1;
    memset(&pa, 0, sizeof(pa));
    pa.hdr.cmd = ETHTOOL_GPERMADDR;
    pa.hdr.size = sizeof(pa.data);
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", ifname);
    ifr.ifr_data = (void *)&pa;
    int rc = ioctl(s, SIOCETHTOOL, &ifr);
    close(s);
    static const uint8_t zero[HADC_MAC_LEN];
    if (rc != 0 || pa.hdr.size < HADC_MAC_LEN || !memcmp(pa.data, zero, HADC_MAC_LEN))
        return -1;
    memcpy(out, pa.data, HADC_MAC_LEN);
    return 0;
}

/* The MAC an interface had before we overrode it, per process lifetime. Lets a
 * demotion put the true default back even when we cannot re-derive it. */
#define HADC_SAVED_MAC_MAX 8
static struct {
    char ifname[HADC_IFNAME_MAX];
    uint8_t mac[HADC_MAC_LEN];
    bool valid;
} g_saved_mac[HADC_SAVED_MAC_MAX];

static void saved_mac_remember(const char *ifname, const uint8_t mac[HADC_MAC_LEN])
{
    for (int i = 0; i < HADC_SAVED_MAC_MAX; i++)
        if (g_saved_mac[i].valid && !strcmp(g_saved_mac[i].ifname, ifname))
            return; /* keep the first-seen original */
    for (int i = 0; i < HADC_SAVED_MAC_MAX; i++)
        if (!g_saved_mac[i].valid) {
            snprintf(g_saved_mac[i].ifname, sizeof(g_saved_mac[i].ifname), "%s", ifname);
            memcpy(g_saved_mac[i].mac, mac, HADC_MAC_LEN);
            g_saved_mac[i].valid = true;
            return;
        }
}

static bool saved_mac_lookup(const char *ifname, uint8_t out[HADC_MAC_LEN])
{
    for (int i = 0; i < HADC_SAVED_MAC_MAX; i++)
        if (g_saved_mac[i].valid && !strcmp(g_saved_mac[i].ifname, ifname)) {
            memcpy(out, g_saved_mac[i].mac, HADC_MAC_LEN);
            return true;
        }
    return false;
}

static bool derive_default_mac(const hadc_cluster_if_t *ci, uint8_t out[HADC_MAC_LEN])
{
    uint8_t pm[HADC_MAC_LEN];
    if (ci->vlan_set && read_iface_mac(ci->vlan_parent, pm) == 0) {
        memcpy(out, pm, HADC_MAC_LEN); /* a VLAN inherits its parent's MAC */
        return true;
    }
    if (read_perm_mac(ci->interface, out) == 0)
        return true;
    hadc_warn("executor: cannot determine default MAC for %s; leaving it unchanged",
        ci->interface);
    return false;
}

/* Master: enforce the configured VIP MAC. Slave: put the default MAC back (the
 * custom MAC is master-only, like the VIP address). No-op when the interface is
 * absent, which a slave commonly is. */
static void reconcile_cluster_mac(const hadc_cluster_if_t *ci, bool master)
{
    uint8_t cur[HADC_MAC_LEN], want[HADC_MAC_LEN];

    if (read_iface_mac(ci->interface, cur) != 0)
        return;
    if (master) {
        memcpy(want, ci->mac, HADC_MAC_LEN);
        if (memcmp(cur, want, HADC_MAC_LEN) != 0)
            saved_mac_remember(ci->interface, cur);
    } else if (!saved_mac_lookup(ci->interface, want) &&
               !derive_default_mac(ci, want)) {
        return;
    }
    if (memcmp(cur, want, HADC_MAC_LEN) == 0)
        return;
    (void)hadc_executor_ensure_mac(ci->interface, want);
}

struct default_route_scan {
    bool any;
};

static void default_route_scan_cb(struct nl_object *obj, void *p)
{
    struct default_route_scan *m = p;
    struct rtnl_route *r = (struct rtnl_route *)obj;
    struct nl_addr *dst = rtnl_route_get_dst(r);

    if (m->any)
        return;
    if (rtnl_route_get_table(r) != RT_TABLE_MAIN)
        return;
    if (rtnl_route_get_type(r) != RTN_UNICAST)
        return;
    if (!dst || nl_addr_get_family(dst) != AF_INET || nl_addr_get_len(dst) != 4 ||
        nl_addr_get_prefixlen(dst) != 0)
        return;
    if (rtnl_route_get_nnexthops(r) == 0)
        return;
    m->any = true;
}

bool hadc_executor_default_route_present(hadc_ctx_t *ctx)
{
    struct nl_cache *rcache = NULL;
    struct default_route_scan m = { .any = false };

    hadc_maint_lock();
    if (!g_sk || hadc_nl_alloc_caches(g_sk, NULL, NULL, &rcache, NULL) < 0 || !rcache) {
        hadc_maint_unlock();
        return false;
    }
    nl_cache_foreach(rcache, default_route_scan_cb, &m);
    nl_cache_drop(&rcache);
    hadc_maint_unlock();
    (void)ctx;
    return m.any;
}
