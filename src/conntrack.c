/* Conntrack sync worker (HA-DHCPC-CONNTRACK.md).
 * v1: IPv4-only, separate thread, master-initiated TCP replication, binary
 * protocol, rtnetlink local/VIP address classification cache, SIP helper
 * status cache, staged apply on slaves. Conntrack kernel export/apply uses a
 * backend hook layer (nfnetlink/libnetfilter_conntrack integration point). */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <jansson.h>
#include <limits.h>
#include <stddef.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nf_conntrack_tcp.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netfilter/nfnetlink_cthelper.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "ha-dhcpc/cluster.h"
#include "ha-dhcpc/conntrack.h"
#include "ha-dhcpc/ipv4.h"
#include "ha-dhcpc/lease.h"
#include "ha-dhcpc/log.h"
#include "internal.h"

#define HADC_CT_MAGIC0 'H'
#define HADC_CT_MAGIC1 'C'
#define HADC_CT_MAGIC2 'T'
#define HADC_CT_MAGIC3 '1'
#define HADC_CT_VER 4
#define HADC_CT_MAX_FRAME 4096 /* binary entries ~100 B; JSON control frames small */
#define HADC_CT_MAX_OWNED 128
#define HADC_CT_SHADOW_MAX 4096
#define HADC_CT_SHADOW_HASH 8192
#define HADC_CT_TXQ_MAX 1024
#define HADC_CT_BATCH_MAX 32
/* Promotion reinstalls each shadow entry with DELETE+CREATE, so allow two
 * slots per shadow entry plus headroom. */
#define HADC_CT_APPLY_PENDING_MAX (2 * HADC_CT_SHADOW_MAX + 256)
#define HADC_CT_APPLY_HASH 16384 /* power of two, >= 2 * pending slots */
#define HADC_CT_APPLY_ACK_MS 1000
#define HADC_CT_APPLY_MAX_RETRIES 3
/* Backoff before retrying a failed ctnl socket open: socket()/bind() blocks
 * in request_module (usermodehelper) for seconds when the ctnetlink subsystem
 * module is not loaded; retrying every poll cycle turns that into a stall. */
#define HADC_CT_CTNL_OPEN_RETRY_MS 5000
#define HADC_CT_DUMP_EVENT_BUF_MAX 2048 /* overflow aborts the dump and resyncs */
/* A master's DELETE may be its own local teardown during a handoff, not a
 * global flow end. Keep the replica state this long so a promoting node can
 * still install it; prune_shadow() expires it afterwards. */
#define HADC_CT_SHADOW_DEL_GRACE_MS 30000

enum {
    HADC_CT_MSG_HELLO = 1,
    HADC_CT_MSG_HELLO_ACK = 2,
    HADC_CT_MSG_SNAPSHOT_BEGIN = 3,
    HADC_CT_MSG_SNAPSHOT_ENTRY = 4,
    HADC_CT_MSG_SNAPSHOT_END = 5,
    HADC_CT_MSG_UPSERT = 6,
    HADC_CT_MSG_DELETE = 7,
    HADC_CT_MSG_RESYNC_REQ = 8,
    HADC_CT_MSG_KEEPALIVE = 9,
    HADC_CT_MSG_ERROR = 10,
};

enum {
    HADC_CT_F_RESYNC = 0x0001,
    HADC_CT_F_SNAPSHOT = 0x0002,
};

#pragma pack(push, 1)
typedef struct {
    uint8_t magic[4];
    uint8_t ver;
    uint8_t type;
    uint16_t flags;
    uint32_t len;
    uint32_t seq;
    uint32_t ack_seq;
} hadc_ct_hdr_t;

typedef struct {
    uint8_t family;   /* AF_INET */
    uint8_t addr_len; /* 4 */
    uint8_t proto;    /* IPPROTO_TCP/UDP/... */
    uint8_t tcp_state;
    uint32_t status;
    uint32_t timeout_s;
    uint32_t mark;
    uint32_t zone;
    uint32_t orig_src;
    uint32_t orig_dst;
    uint16_t orig_sport;
    uint16_t orig_dport;
    uint32_t repl_src;
    uint32_t repl_dst;
    uint16_t repl_sport;
    uint16_t repl_dport;
    uint8_t flags; /* 1=nated,2=related/helper,4=assured,8=delete,0x10=nat_src,0x20=nat_dst,0x40=seqadj_o,0x80=seqadj_r */
    uint8_t helper_id; /* 0 none, 1 sip */
    uint8_t ct_kind;  /* 0=conntrack, 1=expectation (best-effort v1) */
    uint8_t rsv;
    uint32_t nat_src_ip;
    uint32_t nat_dst_ip;
    uint16_t nat_src_port;
    uint16_t nat_dst_port;
    uint32_t seqadj_orig_correction_pos;
    int32_t  seqadj_orig_offset_before;
    int32_t  seqadj_orig_offset_after;
    uint32_t seqadj_repl_correction_pos;
    int32_t  seqadj_repl_offset_before;
    int32_t  seqadj_repl_offset_after;
} hadc_ct_entry_v1_t;
#pragma pack(pop)

typedef struct {
    uint8_t type; /* HADC_CT_MSG_* */
    uint16_t flags;
    uint32_t len;
    uint8_t data[sizeof(hadc_ct_entry_v1_t)];
} hadc_ct_txop_t;

typedef struct {
    bool in_use;
    char id[HADC_NODE_ID_MAX];
    struct in_addr addr;
    int fd;
    bool connected;
    bool hello_sent;
    bool hello_ok;
    bool accepted; /* slave accepted inbound from master */
    bool wire_v2;  /* peer negotiated network-order entry records */
    bool snapshot_active;
    bool peer_is_master;
    uint32_t tx_seq;
    uint32_t rx_seq;
    uint64_t last_connect_ms;
    uint64_t last_seen_ms;
    uint64_t last_send_ms;
    uint64_t drops;
    uint64_t resyncs;
    bool need_resync;
    hadc_ct_txop_t txq[HADC_CT_TXQ_MAX];
    size_t txq_head;
    size_t txq_tail;
    size_t txq_count;
    uint8_t tx_partial[HADC_CT_MAX_FRAME + sizeof(hadc_ct_hdr_t)];
    size_t tx_partial_len;
    size_t tx_partial_off;
    uint8_t tx_partial_type;
    bool tx_partial_counted;
    uint8_t rxbuf[HADC_CT_MAX_FRAME + sizeof(hadc_ct_hdr_t)];
    size_t rxlen;   /* end of valid bytes in rxbuf */
    size_t rxhead;  /* start of unparsed bytes; consumed frames are not shifted */
} hadc_ct_peer_t;

typedef struct {
    hadc_ct_entry_v1_t e;
    uint64_t updated_ms;
    uint64_t deleted_ms;  /* when a DELETE was received; state kept for promotion */
    bool valid;
    bool seen_in_snapshot;
    bool timer_dirty;
    bool pending_del;     /* master deleted it; retain until grace expires */
    int16_t hnext;
} hadc_ct_shadow_ent_t;

typedef struct {
    uint32_t seq;
    hadc_ct_entry_v1_t e;
    bool is_del;
    bool create;
    uint8_t retries;
    uint64_t next_retry_ms;
    bool in_use;
    int32_t seq_next; /* next slot in the seq hash bucket, -1 = end */
} hadc_ct_apply_pending_t;

typedef struct {
    uint64_t at;
    uint32_t seq;
    uint32_t slot;
} hadc_ct_retry_ent_t;

typedef struct {
    hadc_ct_entry_v1_t e;
    bool is_del;
} hadc_ct_dump_ev_t;

struct hadc_conntrack {
    pthread_mutex_t lock;
    pthread_t thread;
    bool thread_started;
    bool stop;
    bool running;
    int wakefd;
    int listen_fd;
    uint16_t listen_port;      /* port/address the listener is actually bound to */
    struct in_addr listen_addr;
    int rtnl_fd; /* NETLINK_ROUTE addr monitor/dump for IPv4 local+VIP discovery */
    int ctnl_fd; /* NFNETLINK conntrack dump/events (raw, best-effort) */
    bool ctnl_subscribed;
    bool ctnl_dump_pending;
    bool ctnl_dump_aborted;
    uint64_t ctnl_dump_start_ms;
    uint64_t ctnl_open_fail_ms;  /* backoff: last failed ctnl socket open */
    bool ctnl_open_warned;       /* one warning per failure episode */
    uint32_t ctnl_dump_seq;
    uint32_t ctnl_apply_seq;
    hadc_ct_apply_pending_t *apply_pending;
    /* O(1) pending-slot management: free stack, seq-indexed lookup and a
     * lazy min-heap of retry deadlines (stale entries are dropped on pop). */
    uint32_t *apply_free;
    size_t apply_nfree;
    int32_t *apply_by_seq;
    hadc_ct_retry_ent_t *apply_heap;
    size_t apply_heap_n;
    hadc_ct_dump_ev_t *dump_event_buf;
    size_t dump_event_count;
    bool dump_event_overflow;
    bool dump_failed; /* dump failed/overflowed: never send an empty SNAPSHOT_END */
    bool apply_shadow_pending;
    bool rx_snapshot_active;
    bool slave_resync_requested;
    bool slave_recent_master_handoff;
    hadc_ctx_t *ctx;

    /* config snapshot */
    bool enabled;
    uint16_t port;
    uint32_t max_queue_entries;
    bool snapshot_on_connect;
    uint32_t resync_interval_s;
    uint32_t timer_sync_interval_s;
    bool non_local_only;
    bool include_related;
    bool exclude_loopback;
    int sip_mode;
    uint32_t helper_cache_refresh_s;
    int slave_apply_mode;
    uint32_t max_entry_age_s;
    bool upsert_fixes;
    uint16_t debug_port;

    hadc_role_t role;
    char self[HADC_NODE_ID_MAX];
    char interface[HADC_IFNAME_MAX];
    /* Snapshot of the config/lease fields the worker reads, so it never has
     * to touch ctx (written by the main thread under other locks). */
    char managed_ifaces[HADC_CLUSTER_IF_MAX][HADC_IFNAME_MAX];
    size_t n_managed_ifaces;
    struct in_addr base_addrs[HADC_CT_MAX_OWNED];
    size_t n_base_addrs;
    struct in_addr self_sync;
    /* Large tables are heap-allocated on first enable: sync is off by default,
     * so an idle node does not reserve ~3 MB of RAM. */
    hadc_ct_peer_t *peers;
    size_t n_peers;

    /* owned/managed IPv4 set for classification (IPv4-only v1) */
    struct in_addr owned_addrs[HADC_CT_MAX_OWNED];
    size_t n_owned;
    bool addr_cache_valid;
    uint64_t last_addr_refresh_ms;

    hadc_ct_shadow_ent_t *shadow;
    size_t n_shadow;
    int16_t shadow_buckets[HADC_CT_SHADOW_HASH];
    uint32_t *shadow_free; /* stack of reusable invalid slots */
    size_t shadow_nfree;
    uint32_t shadow_evict_cursor; /* rotating cursor for bounded eviction scan */

    hadc_ct_status_t st;
    uint64_t last_helper_refresh_ms;
    uint64_t last_resync_ms;
    uint64_t last_timer_sync_ms;
    uint64_t last_prune_ms;
    uint32_t generation;

    /* last snapshot comparison vs authoritative master (slave-side) */
    bool compare_requested;
    bool compare_in_progress;
    uint64_t compare_started_ms;
    uint64_t compare_dropped_base;
    uint32_t compare_missing_on_slave;
    uint32_t compare_extra_on_slave;
    uint32_t compare_extra_kept;
    uint32_t compare_apply_failed;
    uint32_t compare_matched;
    uint32_t compare_gen;
    char compare_master[HADC_NODE_ID_MAX];
    bool compare_has_result;
    uint64_t compare_at_ms;
    uint32_t compare_last_missing;
    uint32_t compare_last_extra;
    uint32_t compare_last_extra_kept;
    uint32_t compare_last_extra_pending;
    uint32_t compare_last_removed;
    uint32_t compare_last_apply_failed;
    uint32_t compare_last_matched;
    uint32_t compare_last_gen;
    char compare_last_master[HADC_NODE_ID_MAX];

    /* filter drops by reason (diagnostics; folded into st.dropped_entries) */
    uint64_t drop_non_ipv4;
    uint64_t drop_loopback;
    uint64_t drop_local_originated;
    uint64_t drop_owned_not_forwarded;
    uint64_t drop_not_managed;
    uint64_t drop_related;
};

static void shadow_hash_init(struct hadc_conntrack *ct);
static void ct_apply_reset(struct hadc_conntrack *ct);
static void ct_tables_free(struct hadc_conntrack *ct);

/* The sync tables dominate conntrack's footprint but are unused when sync is
 * disabled (the default). Allocate them once on first enable and release on
 * shutdown; all existing indexing is unchanged because the fields are arrays
 * of pointers semantics after this conversion. */
static int ct_tables_ensure(struct hadc_conntrack *ct)
{
    if (ct->peers)
        return 0;
    ct->peers = calloc(HADC_MEMBERS_MAX, sizeof(*ct->peers));
    ct->apply_pending = calloc(HADC_CT_APPLY_PENDING_MAX, sizeof(*ct->apply_pending));
    ct->apply_free = calloc(HADC_CT_APPLY_PENDING_MAX, sizeof(*ct->apply_free));
    ct->apply_by_seq = calloc(HADC_CT_APPLY_HASH, sizeof(*ct->apply_by_seq));
    ct->apply_heap = calloc(HADC_CT_APPLY_PENDING_MAX, sizeof(*ct->apply_heap));
    ct->dump_event_buf = calloc(HADC_CT_DUMP_EVENT_BUF_MAX, sizeof(*ct->dump_event_buf));
    ct->shadow = calloc(HADC_CT_SHADOW_MAX, sizeof(*ct->shadow));
    ct->shadow_free = calloc(HADC_CT_SHADOW_MAX, sizeof(*ct->shadow_free));
    if (!ct->peers || !ct->apply_pending || !ct->apply_free || !ct->apply_by_seq ||
        !ct->apply_heap || !ct->dump_event_buf || !ct->shadow || !ct->shadow_free) {
        ct_tables_free(ct);
        return -1;
    }
    for (size_t i = 0; i < HADC_MEMBERS_MAX; i++)
        ct->peers[i].fd = -1;
    shadow_hash_init(ct);
    ct_apply_reset(ct);
    return 0;
}

static void ct_tables_free(struct hadc_conntrack *ct)
{
    free(ct->peers);
    free(ct->apply_pending);
    free(ct->apply_free);
    free(ct->apply_by_seq);
    free(ct->apply_heap);
    free(ct->dump_event_buf);
    free(ct->shadow);
    free(ct->shadow_free);
    ct->peers = NULL;
}

static void ct_wake(struct hadc_conntrack *ct)
{
    if (!ct || ct->wakefd < 0)
        return;
    uint64_t one = 1;
    (void)!write(ct->wakefd, &one, sizeof(one));
}

static void drain_wake(int fd)
{
    uint64_t v;
    while (read(fd, &v, sizeof(v)) > 0)
        ;
}

static void close_peer(hadc_ct_peer_t *p)
{
    if (!p)
        return;
    if (p->fd >= 0)
        close(p->fd);
    p->fd = -1;
    p->connected = false;
    p->hello_sent = false;
    p->hello_ok = false;
    p->accepted = false;
    p->wire_v2 = false;
    p->snapshot_active = false;
    p->rxlen = 0;
    p->rxhead = 0;
    p->txq_head = p->txq_tail = p->txq_count = 0;
    p->tx_partial_len = 0;
    p->tx_partial_off = 0;
    p->tx_partial_type = 0;
    p->tx_partial_counted = false;
}

static bool ip_in_owned(const struct hadc_conntrack *ct, uint32_t be_addr)
{
    for (size_t i = 0; i < ct->n_owned; i++) {
        if (ct->owned_addrs[i].s_addr == be_addr)
            return true;
    }
    return false;
}

static bool is_loopback_ipv4(uint32_t be_addr)
{
    uint32_t h = ntohl(be_addr);
    return (h & 0xff000000u) == 0x7f000000u;
}

static bool classify_non_local(const struct hadc_conntrack *ct, const hadc_ct_entry_v1_t *e, const char **reason)
{
    if (e->family != AF_INET || e->addr_len != 4) {
        if (reason) *reason = "non_ipv4";
        return false;
    }
    if (ct->exclude_loopback &&
        (is_loopback_ipv4(e->orig_src) || is_loopback_ipv4(e->orig_dst) ||
         is_loopback_ipv4(e->repl_src) || is_loopback_ipv4(e->repl_dst))) {
        if (reason) *reason = "loopback";
        return false;
    }

    bool nated = (e->flags & 1) || e->orig_src != e->repl_dst || e->orig_dst != e->repl_src ||
                 e->orig_sport != e->repl_dport || e->orig_dport != e->repl_sport;
    bool related = (e->flags & 2) != 0;
    bool orig_src_owned = ip_in_owned(ct, e->orig_src);
    bool repl_dst_owned = ip_in_owned(ct, e->repl_dst);
    bool owned = orig_src_owned || repl_dst_owned || ip_in_owned(ct, e->orig_dst) ||
                 ip_in_owned(ct, e->repl_src);

    if (ct->include_related && related && (owned || nated)) {
        if (reason) *reason = "related_helper";
        return true;
    }
    if (ct->non_local_only) {
        /* A NATed flow whose original source and translated source (the reply
         * destination) are both local was originated by this node: the owning
         * socket cannot move with the VIP, so replicating its conntrack state
         * is useless. Forwarded SNAT/DNAT and hairpin keep a non-local
         * original source. */
        if (nated && orig_src_owned && repl_dst_owned) {
            if (reason) *reason = "local_originated";
            return false;
        }
        if (nated && owned) {
            if (reason) *reason = "nat_managed";
            return true;
        }
        if (reason) *reason = owned ? "owned_not_forwarded" : "not_managed";
        return false;
    }
    if (owned || nated) {
        if (reason) *reason = "managed";
        return true;
    }
    if (reason) *reason = "not_managed";
    return false;
}

/* Attribute one filtered entry to its reason. Keeps dropped_entries the total
 * while making the local-connection filter tunable from ctl status. */
static void ct_note_filter_drop(struct hadc_conntrack *ct, const char *reason)
{
    if (!ct)
        return;
    ct->st.dropped_entries++;
    if (!reason)
        return;
    if (!strcmp(reason, "non_ipv4")) ct->drop_non_ipv4++;
    else if (!strcmp(reason, "loopback")) ct->drop_loopback++;
    else if (!strcmp(reason, "local_originated")) ct->drop_local_originated++;
    else if (!strcmp(reason, "owned_not_forwarded")) ct->drop_owned_not_forwarded++;
    else if (!strcmp(reason, "not_managed")) ct->drop_not_managed++;
    else if (!strcmp(reason, "related")) ct->drop_related++;
}

static void add_owned_addr_locked(struct hadc_conntrack *ct, struct in_addr a)
{
    if (a.s_addr == 0 || ct->n_owned >= HADC_CT_MAX_OWNED)
        return;
    for (size_t i = 0; i < ct->n_owned; i++)
        if (ct->owned_addrs[i].s_addr == a.s_addr)
            return;
    ct->owned_addrs[ct->n_owned++] = a;
}

static bool is_managed_ifname(const struct hadc_conntrack *ct, hadc_ctx_t *ctx, const char *ifname)
{
    (void)ctx; /* use only the config snapshot: ctx is written by the main thread */
    if (!ifname || !*ifname || !ct)
        return false;
    if (ct->interface[0] && !strcmp(ifname, ct->interface))
        return true;
    for (size_t i = 0; i < ct->n_managed_ifaces; i++)
        if (!strcmp(ifname, ct->managed_ifaces[i]))
            return true;
    return false;
}

static void rebuild_owned_base_locked(struct hadc_conntrack *ct, hadc_ctx_t *ctx)
{
    (void)ctx; /* use only the config snapshot */
    ct->n_owned = 0;
    /* VIP/cluster addresses and current lease/public address are always managed. */
    for (size_t i = 0; i < ct->n_base_addrs && ct->n_owned < HADC_CT_MAX_OWNED; i++)
        add_owned_addr_locked(ct, ct->base_addrs[i]);
}

static void refresh_owned_addrs_getifaddrs(struct hadc_conntrack *ct, hadc_ctx_t *ctx)
{
    rebuild_owned_base_locked(ct, ctx);
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) == 0) {
        for (const struct ifaddrs *ifa = ifas; ifa && ct->n_owned < HADC_CT_MAX_OWNED; ifa = ifa->ifa_next) {
            if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
                continue;
            if (!is_managed_ifname(ct, ctx, ifa->ifa_name))
                continue;
            add_owned_addr_locked(ct, ((struct sockaddr_in *)ifa->ifa_addr)->sin_addr);
        }
        freeifaddrs(ifas);
    }
    ct->addr_cache_valid = true;
    ct->last_addr_refresh_ms = (uint64_t)hadc_now_ms();
}

static int rtnl_open(struct hadc_conntrack *ct)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
    if (fd < 0)
        return -1;
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK,
                              .nl_groups = RTMGRP_IPV4_IFADDR };
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    ct->rtnl_fd = fd;
    return 0;
}

static int rtnl_dump_addrs(struct hadc_conntrack *ct)
{
    if (ct->rtnl_fd < 0)
        return -1;
    struct {
        struct nlmsghdr nh;
        struct ifaddrmsg ifa;
    } req;
    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ifaddrmsg));
    req.nh.nlmsg_type = RTM_GETADDR;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nh.nlmsg_seq = 1;
    req.ifa.ifa_family = AF_INET;
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    return sendto(ct->rtnl_fd, &req, req.nh.nlmsg_len, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0 ? -1 : 0;
}

static void handle_rtnl_addr_msg(struct hadc_conntrack *ct, hadc_ctx_t *ctx, struct nlmsghdr *nh)
{
    if (nh->nlmsg_type != RTM_NEWADDR && nh->nlmsg_type != RTM_DELADDR)
        return;
    struct ifaddrmsg *ifa = NLMSG_DATA(nh);
    if (ifa->ifa_family != AF_INET)
        return;
    char ifname[IF_NAMESIZE] = "";
    if (!if_indextoname(ifa->ifa_index, ifname))
        return;
    if (!is_managed_ifname(ct, ctx, ifname))
        return;

    int len = (int)(nh->nlmsg_len - NLMSG_LENGTH(sizeof(*ifa)));
    struct rtattr *rta = IFA_RTA(ifa);
    struct in_addr local = { 0 }, addr = { 0 };
    bool have_local = false, have_addr = false;
    for (; RTA_OK(rta, len); rta = RTA_NEXT(rta, len)) {
        if (RTA_PAYLOAD(rta) < sizeof(struct in_addr))
            continue;
        if (rta->rta_type == IFA_LOCAL) {
            memcpy(&local, RTA_DATA(rta), sizeof(local));
            have_local = true;
        } else if (rta->rta_type == IFA_ADDRESS) {
            memcpy(&addr, RTA_DATA(rta), sizeof(addr));
            have_addr = true;
        }
    }
    /* On point-to-point links (PPPoE, tunnels) IFA_ADDRESS is the peer, and the
     * kernel emits it before IFA_LOCAL: only trust it when no local address was
     * reported. Adding the peer would mark the ISP gateway as node-owned. */
    if (have_local) {
        addr = local;
    } else if (!have_addr) {
        return;
    }
    if (nh->nlmsg_type == RTM_NEWADDR)
        add_owned_addr_locked(ct, addr);
    /* deletions handled by periodic full refresh/getifaddrs rebuild */
    ct->addr_cache_valid = true;
}

static void drain_rtnl(struct hadc_conntrack *ct, hadc_ctx_t *ctx)
{
    if (ct->rtnl_fd < 0)
        return;
    uint8_t buf[8192];
    for (;;) {
        ssize_t n = recv(ct->rtnl_fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                break;
            close(ct->rtnl_fd);
            ct->rtnl_fd = -1;
            ct->addr_cache_valid = false;
            break;
        }
        if (n == 0)
            break;
        for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, (unsigned)n); nh = NLMSG_NEXT(nh, n)) {
            if (nh->nlmsg_type == NLMSG_DONE)
                break;
            if (nh->nlmsg_type == NLMSG_ERROR)
                continue;
            if (nh->nlmsg_type == RTM_NEWADDR || nh->nlmsg_type == RTM_DELADDR)
                handle_rtnl_addr_msg(ct, ctx, nh);
        }
    }
}

#define HADC_NLA_HDRLEN ((int)NLA_ALIGN(sizeof(struct nlattr)))
#define HADC_NLA_OK(nla, len) ((len) >= HADC_NLA_HDRLEN && \
    (nla)->nla_len >= sizeof(struct nlattr) && (nla)->nla_len <= (len))
#define HADC_NLA_DATA(nla) ((void *)((char *)(nla) + HADC_NLA_HDRLEN))
#define HADC_NLA_DATALEN(nla) ((int)(nla)->nla_len - HADC_NLA_HDRLEN)


/* One linear pass per nesting level replaces the many repeated nla_find()
 * walks in the per-entry parser. 128 slots cover CTA_*, CTA_EXPECT_* and all
 * nested attribute enums used here. */
#define CT_ATTR_MAP_SIZE 32 /* covers all CTA_*, CTA_EXPECT_* and nested enums used here */
typedef struct {
    struct nlattr *by_type[CT_ATTR_MAP_SIZE];
} ct_attr_map_t;

static void ct_attr_map_build(ct_attr_map_t *map, struct nlattr *head, int len)
{
    memset(map, 0, sizeof(*map));
    for (struct nlattr *n = head; HADC_NLA_OK(n, len); ) {
        uint16_t t = n->nla_type & NLA_TYPE_MASK;
        if (t < CT_ATTR_MAP_SIZE && !map->by_type[t])
            map->by_type[t] = n;
        int sz = NLA_ALIGN(n->nla_len);
        if (sz > len)
            break;
        len -= sz;
        n = (struct nlattr *)((char *)n + sz);
    }
}

static ct_attr_map_t ct_attr_map(const struct nlattr *attr, int len)
{
    ct_attr_map_t map;
    ct_attr_map_build(&map, (struct nlattr *)attr, len);
    return map;
}

static uint32_t nla_get_u32(const struct nlattr *n)
{
    uint32_t v = 0;
    if (n && HADC_NLA_DATALEN(n) >= 4)
        memcpy(&v, HADC_NLA_DATA(n), 4);
    return v;
}

static uint16_t nla_get_u16(const struct nlattr *n)
{
    uint16_t v = 0;
    if (n && HADC_NLA_DATALEN(n) >= 2)
        memcpy(&v, HADC_NLA_DATA(n), 2);
    return v;
}

static uint8_t nla_get_u8(const struct nlattr *n)
{
    uint8_t v = 0;
    if (n && HADC_NLA_DATALEN(n) >= 1)
        memcpy(&v, HADC_NLA_DATA(n), 1);
    return v;
}

static int queue_entry(struct hadc_conntrack *ct, hadc_ct_peer_t *p, uint8_t type, const hadc_ct_entry_v1_t *e);
static void stage_or_apply(struct hadc_conntrack *ct, const hadc_ct_entry_v1_t *e, bool del);
static void ct_debug_entry(const struct hadc_conntrack *ct, const char *tag, const hadc_ct_entry_v1_t *e);
static const char *ct_msg_name(uint8_t type);
static void ct_entry_log_tuple(char *buf, size_t buflen, const hadc_ct_entry_v1_t *e);

static bool same_tuple(const hadc_ct_entry_v1_t *a, const hadc_ct_entry_v1_t *b);
static int send_json_msg(struct hadc_conntrack *ct, hadc_ct_peer_t *p, uint8_t type,
                         uint16_t flags, json_t *obj);

/* Tell peers an in-progress snapshot was aborted so they don't wait forever
 * for SNAPSHOT_END or prune from an incomplete view. */
static void notify_snapshot_abort(struct hadc_conntrack *ct)
{
    for (size_t i = 0; i < ct->n_peers; i++) {
        hadc_ct_peer_t *p = &ct->peers[i];
        if (!p->snapshot_active)
            continue;
        (void)send_json_msg(ct, p, HADC_CT_MSG_ERROR, HADC_CT_F_SNAPSHOT, json_object());
    }
}
static void master_queue_entry_all(struct hadc_conntrack *ct, uint8_t type, const hadc_ct_entry_v1_t *e, const hadc_ct_peer_t *exclude);

static void ctnl_abort_dump(struct hadc_conntrack *ct)
{
    if (!ct || !ct->ctnl_dump_pending)
        return;
    notify_snapshot_abort(ct);
    for (size_t i = 0; i < ct->n_peers; i++) {
        if (ct->peers[i].snapshot_active) {
            ct->peers[i].snapshot_active = false;
            ct->peers[i].need_resync = true;
            ct->st.resync_count++;
        }
    }
    ct->ctnl_dump_pending = false;
    ct->ctnl_dump_aborted = false;
    ct->ctnl_dump_start_ms = 0;
    ct->dump_event_count = 0;
    ct->dump_event_overflow = false;
    ct->dump_failed = true; /* never let a slave prune on a partial dump */
}

static uint32_t apply_seq_hash(uint32_t seq)
{
    seq ^= seq >> 16;
    seq *= 0x7feb352du;
    seq ^= seq >> 15;
    seq *= 0x846ca68bu;
    seq ^= seq >> 16;
    return seq & (HADC_CT_APPLY_HASH - 1);
}

static void ct_apply_reset(struct hadc_conntrack *ct)
{
    if (!ct->apply_pending)
        return;
    memset(ct->apply_pending, 0, HADC_CT_APPLY_PENDING_MAX * sizeof(*ct->apply_pending));
    memset(ct->apply_by_seq, 0xff, HADC_CT_APPLY_HASH * sizeof(*ct->apply_by_seq));
    for (size_t i = 0; i < HADC_CT_APPLY_PENDING_MAX; i++)
        ct->apply_free[i] = (uint32_t)i;
    ct->apply_nfree = HADC_CT_APPLY_PENDING_MAX;
    ct->apply_heap_n = 0;
}

static void ct_apply_index_put(struct hadc_conntrack *ct, hadc_ct_apply_pending_t *ap)
{
    uint32_t b = apply_seq_hash(ap->seq);
    ap->seq_next = ct->apply_by_seq[b];
    ct->apply_by_seq[b] = (int32_t)(ap - ct->apply_pending);
}

static hadc_ct_apply_pending_t *ctnl_find_apply(struct hadc_conntrack *ct, uint32_t seq)
{
    if (!ct || seq == 0)
        return NULL;
    int32_t slot = ct->apply_by_seq[apply_seq_hash(seq)];
    while (slot >= 0) {
        hadc_ct_apply_pending_t *ap = &ct->apply_pending[slot];
        if (ap->seq == seq)
            return ap;
        slot = ap->seq_next;
    }
    return NULL;
}

static void ctnl_release_apply(struct hadc_conntrack *ct, hadc_ct_apply_pending_t *ap)
{
    if (!ap || !ap->in_use)
        return;
    uint32_t b = apply_seq_hash(ap->seq);
    int32_t *pp = &ct->apply_by_seq[b];
    while (*pp >= 0 && *pp != (int32_t)(ap - ct->apply_pending))
        pp = &ct->apply_pending[*pp].seq_next;
    if (*pp >= 0)
        *pp = ap->seq_next;
    ap->seq_next = -1;
    ap->in_use = false;
    if (ct->apply_nfree < HADC_CT_APPLY_PENDING_MAX)
        ct->apply_free[ct->apply_nfree++] = (uint32_t)(ap - ct->apply_pending);
    /* Heap entry becomes stale and is discarded when it reaches the root. */
}

static void apply_heap_push(struct hadc_conntrack *ct, uint64_t at, uint32_t seq, uint32_t slot)
{
    if (at == 0)
        return;
    if (ct->apply_heap_n >= HADC_CT_APPLY_PENDING_MAX) {
        size_t w = 0;
        for (size_t r = 0; r < ct->apply_heap_n; r++) {
            hadc_ct_retry_ent_t e = ct->apply_heap[r];
            const hadc_ct_apply_pending_t *ap = &ct->apply_pending[e.slot];
            if (ap->in_use && ap->seq == e.seq && ap->next_retry_ms == e.at)
                ct->apply_heap[w++] = e;
        }
        ct->apply_heap_n = w;
        if (ct->apply_heap_n >= HADC_CT_APPLY_PENDING_MAX)
            return; /* all entries live: keep the earliest deadlines already queued */
    }
    size_t i = ct->apply_heap_n++;
    while (i > 0) {
        size_t parent = (i - 1) / 2;
        if (ct->apply_heap[parent].at <= at)
            break;
        ct->apply_heap[i] = ct->apply_heap[parent];
        i = parent;
    }
    ct->apply_heap[i].at = at;
    ct->apply_heap[i].seq = seq;
    ct->apply_heap[i].slot = slot;
}

static hadc_ct_retry_ent_t apply_heap_pop(struct hadc_conntrack *ct)
{
    hadc_ct_retry_ent_t root = ct->apply_heap[0];
    hadc_ct_retry_ent_t last = ct->apply_heap[--ct->apply_heap_n];
    if (ct->apply_heap_n > 0) {
        size_t i = 0;
        for (;;) {
            size_t child = 2 * i + 1;
            if (child >= ct->apply_heap_n)
                break;
            if (child + 1 < ct->apply_heap_n &&
                ct->apply_heap[child + 1].at < ct->apply_heap[child].at)
                child++;
            if (last.at <= ct->apply_heap[child].at)
                break;
            ct->apply_heap[i] = ct->apply_heap[child];
            i = child;
        }
        ct->apply_heap[i] = last;
    }
    return root;
}

static void apply_schedule(struct hadc_conntrack *ct, hadc_ct_apply_pending_t *ap, uint64_t at)
{
    ap->next_retry_ms = at;
    if (at)
        apply_heap_push(ct, at, ap->seq, (uint32_t)(ap - ct->apply_pending));
}

static void ctnl_close(struct hadc_conntrack *ct)
{
    if(ct->ctnl_fd>=0) close(ct->ctnl_fd);
    ct->ctnl_fd=-1;
    ct->ctnl_subscribed = false;
    ctnl_abort_dump(ct);
    ct->ctnl_dump_aborted = false;
    ct->ctnl_dump_start_ms = 0;
    ct->dump_event_count = 0;
    ct->dump_event_overflow = false;
    ct_apply_reset(ct);
}
/* Build the ctnl socket without touching ct: socket()/bind() can block for
 * seconds in request_module when the ctnetlink subsystem module is not loaded,
 * so the worker calls this outside ct->lock and installs the fd under it. */
static int ctnl_open_fd(bool subscribe_events, int *out_fd)
{
    int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_NETFILTER);
    if(fd<0) return -1;
    uint32_t groups = 0;
    if (subscribe_events) {
        groups = (1u<<(NFNLGRP_CONNTRACK_NEW-1)) |
                 (1u<<(NFNLGRP_CONNTRACK_UPDATE-1)) |
                 (1u<<(NFNLGRP_CONNTRACK_DESTROY-1));
#ifdef NFNLGRP_CONNTRACK_EXP_NEW
        groups |= (1u<<(NFNLGRP_CONNTRACK_EXP_NEW-1));
        groups |= (1u<<(NFNLGRP_CONNTRACK_EXP_UPDATE-1));
        groups |= (1u<<(NFNLGRP_CONNTRACK_EXP_DESTROY-1));
#endif
    }
    struct sockaddr_nl sa={.nl_family=AF_NETLINK,.nl_groups=groups};
    /* Bursts (a full conntrack table churning, or a snapshot applying hundreds
     * of entries) overflow the default receive buffer and the kernel drops
     * messages: conntrack events, dump rows and apply ACKs all land here.
     * FORCE needs CAP_NET_ADMIN and bypasses rmem_max. */
    int rcvbuf = 4 * 1024 * 1024;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &rcvbuf, sizeof(rcvbuf)) != 0)
        (void)setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));
    if(bind(fd,(struct sockaddr*)&sa,sizeof(sa))!=0){close(fd);return -1;}
    *out_fd = fd;
    return 0;
}
static int ctnl_open(struct hadc_conntrack *ct, bool subscribe_events)
{
    if(ct->ctnl_fd>=0) {
        if (ct->ctnl_subscribed == subscribe_events)
            return 0;
        ctnl_close(ct);
    }
    int fd = -1;
    if (ctnl_open_fd(subscribe_events, &fd) != 0)
        return -1;
    ct->ctnl_fd=fd;
    ct->ctnl_subscribed = subscribe_events;
    ct->ctnl_apply_seq = 1;
    ct_apply_reset(ct);
    return 0;
}
static int ctnl_request_dump(struct hadc_conntrack *ct)
{
    if(ct->ctnl_fd<0) return -1;
    struct {struct nlmsghdr nh; struct nfgenmsg nf;} req; memset(&req,0,sizeof(req));
    req.nh.nlmsg_len=NLMSG_LENGTH(sizeof(req.nf));
    req.nh.nlmsg_type=(NFNL_SUBSYS_CTNETLINK<<8)|IPCTNL_MSG_CT_GET;
    req.nh.nlmsg_flags=NLM_F_REQUEST|NLM_F_DUMP; req.nh.nlmsg_seq=++ct->ctnl_dump_seq;
    req.nf.nfgen_family=AF_INET; req.nf.version=NFNETLINK_V0;
    if(send(ct->ctnl_fd,&req,req.nh.nlmsg_len,0)<0) {
        ctnl_close(ct);
        return -1;
    }
    ct->ctnl_dump_pending=true;
    ct->ctnl_dump_aborted=false;
    ct->ctnl_dump_start_ms = (uint64_t)hadc_now_ms();
    ct->dump_event_count = 0;
    ct->dump_event_overflow = false;
    ct->dump_failed = false;
    hadc_dbg("conntrack: ct dump requested seq=%u", ct->ctnl_dump_seq);
    /* best-effort: also request expectation dump on same socket/seq space logic
     * is complex to multiplex; expectations arrive as events and are treated as
     * incremental in v1. */
    return 0;
}

static int parse_tuple_v4(struct nlattr *tuple,uint32_t *sip,uint16_t *sp,uint8_t *proto,uint32_t *dip,uint16_t *dp)
{
    if(!tuple) return -1;
    uint8_t prnum = proto ? *proto : 0;
    ct_attr_map_t tm = ct_attr_map(HADC_NLA_DATA(tuple), HADC_NLA_DATALEN(tuple));
    struct nlattr *ipn = tm.by_type[CTA_TUPLE_IP], *prn = tm.by_type[CTA_TUPLE_PROTO];
    if(ipn){
        ct_attr_map_t im = ct_attr_map(HADC_NLA_DATA(ipn), HADC_NLA_DATALEN(ipn));
        const struct nlattr *v4s=im.by_type[CTA_IP_V4_SRC], *v4d=im.by_type[CTA_IP_V4_DST];
        if(v4s&&HADC_NLA_DATALEN(v4s)>=4&&sip) memcpy(sip,HADC_NLA_DATA(v4s),4);
        if(v4d&&HADC_NLA_DATALEN(v4d)>=4&&dip) memcpy(dip,HADC_NLA_DATA(v4d),4);
    }
    if(prn){
        ct_attr_map_t pm = ct_attr_map(HADC_NLA_DATA(prn), HADC_NLA_DATALEN(prn));
        const struct nlattr *num=pm.by_type[CTA_PROTO_NUM];
        if(num){ prnum = nla_get_u8(num); if(proto) *proto = prnum; }
        if(prnum==IPPROTO_ICMP){
            const struct nlattr *id=pm.by_type[CTA_PROTO_ICMP_ID], *ty=pm.by_type[CTA_PROTO_ICMP_TYPE], *co=pm.by_type[CTA_PROTO_ICMP_CODE];
            if(id&&sp) *sp=nla_get_u16(id);
            if(dp){ uint8_t t=ty?nla_get_u8(ty):0, c=co?nla_get_u8(co):0; *dp = htons((uint16_t)((t<<8)|c)); }
        } else {
            const struct nlattr *spr=pm.by_type[CTA_PROTO_SRC_PORT], *dpr=pm.by_type[CTA_PROTO_DST_PORT];
            if(spr&&sp) *sp=nla_get_u16(spr);
            if(dpr&&dp) *dp=nla_get_u16(dpr);
        }
    }
    return 0;
}

static bool parse_ct_entry_v4(const struct nlmsghdr *nh, hadc_ct_entry_v1_t *out, bool *is_del, uint32_t *ct_id)
{
    memset(out,0,sizeof(*out)); out->family=AF_INET; out->addr_len=4;
    if(is_del)*is_del=false;
    if(ct_id)*ct_id=0;
    if((int)nh->nlmsg_len < (int)NLMSG_LENGTH(sizeof(struct nfgenmsg))) return false;
    const struct nfgenmsg *nf=NLMSG_DATA(nh); if(nf->nfgen_family!=AF_INET) return false;
    uint16_t mtype = nh->nlmsg_type & 0x00ff;
    uint8_t subsys = (uint8_t)(nh->nlmsg_type >> 8);
    bool is_exp = (subsys == NFNL_SUBSYS_CTNETLINK_EXP);
    if (is_del) *is_del = is_exp ? (mtype == IPCTNL_MSG_EXP_DELETE) : (mtype == IPCTNL_MSG_CT_DELETE);
    out->ct_kind = is_exp ? 1 : 0;
    const struct nlattr *attr=(const struct nlattr*)((const char*)nf+NLMSG_ALIGN(sizeof(*nf)));
    int alen=NLMSG_PAYLOAD(nh, sizeof(*nf));

    ct_attr_map_t top = ct_attr_map(attr, alen);
    const struct nlattr *idn = top.by_type[CTA_ID];
    if (ct_id && idn) *ct_id = ntohl(nla_get_u32(idn));

    if (out->ct_kind == 1) {
        /* expectation: master/tuple/mask/timeout/helper/zone/class/flags/nat */
        struct nlattr *exp_tuple=top.by_type[CTA_EXPECT_TUPLE];
        struct nlattr *exp_mask=top.by_type[CTA_EXPECT_MASK];
        struct nlattr *exp_master=top.by_type[CTA_EXPECT_MASTER];
        const struct nlattr *exp_help=top.by_type[CTA_EXPECT_HELP_NAME];
        const struct nlattr *exp_timeout=top.by_type[CTA_EXPECT_TIMEOUT];
        const struct nlattr *exp_zone=top.by_type[CTA_EXPECT_ZONE];
        const struct nlattr *exp_class=top.by_type[CTA_EXPECT_CLASS];
        const struct nlattr *exp_flags=top.by_type[CTA_EXPECT_FLAGS];
        const struct nlattr *exp_id=top.by_type[CTA_EXPECT_ID];
        if (ct_id && exp_id) *ct_id = ntohl(nla_get_u32(exp_id));
        /* tuple is the expected flow */
        if(!exp_tuple && !exp_master) return false;
        uint8_t proto=0;
        if(exp_tuple) (void)parse_tuple_v4(exp_tuple,&out->orig_src,&out->orig_sport,&proto,&out->orig_dst,&out->orig_dport);
        if(proto==0 && exp_master) (void)parse_tuple_v4(exp_master,&out->repl_src,&out->repl_sport,&proto,&out->repl_dst,&out->repl_dport);
        out->proto = proto;
        /* preserve master tuple for context where possible */
        if(exp_master) {
            uint8_t mp = proto;
            (void)parse_tuple_v4(exp_master,&out->repl_src,&out->repl_sport,&mp,&out->repl_dst,&out->repl_dport);
            if(out->proto==0) out->proto = mp;
        } else if (exp_tuple) {
            /* no master tuple: mirror expected into reply as best-effort identity */
            out->repl_src=out->orig_src; out->repl_dst=out->orig_dst;
            out->repl_sport=out->orig_sport; out->repl_dport=out->orig_dport;
        }
        if(exp_mask) {
            /* mask not fully representable in v1 fixed record; mark helper/related */
            (void)exp_mask;
        }
        if(exp_timeout) out->timeout_s = ntohl(nla_get_u32(exp_timeout));
        if(exp_zone) out->zone = ntohs(nla_get_u16(exp_zone));
        if(exp_class) out->helper_id = (uint8_t)nla_get_u32(exp_class); /* best-effort */
        if(exp_flags) { uint32_t ef = ntohl(nla_get_u32(exp_flags)); if(ef) out->flags |= 2; }
        out->flags |= 2; /* expectations are related/helper traffic */
        if(exp_help){ int dl=HADC_NLA_DATALEN(exp_help); if(dl>0){ char nb[32]; int c=dl<31?dl:31; memcpy(nb,HADC_NLA_DATA(exp_help),c); nb[c]='\0'; if(strstr(nb,"sip")){ out->helper_id=1; } } }
        return true;
    }

    struct nlattr *orig=top.by_type[CTA_TUPLE_ORIG], *repl=top.by_type[CTA_TUPLE_REPLY];
    if(!orig||!repl) return false;
    uint8_t proto=0;
    (void)parse_tuple_v4(orig,&out->orig_src,&out->orig_sport,&proto,&out->orig_dst,&out->orig_dport);
    out->proto = proto;
    (void)parse_tuple_v4(repl,&out->repl_src,&out->repl_sport,&proto,&out->repl_dst,&out->repl_dport);
    const struct nlattr *st=top.by_type[CTA_STATUS], *to=top.by_type[CTA_TIMEOUT], *mk=top.by_type[CTA_MARK], *zn=top.by_type[CTA_ZONE];
    struct nlattr *pi=top.by_type[CTA_PROTOINFO], *hp=top.by_type[CTA_HELP];
    struct nlattr *nats=top.by_type[CTA_NAT_SRC], *natd=top.by_type[CTA_NAT_DST];
    struct nlattr *sao=top.by_type[CTA_SEQ_ADJ_ORIG], *sar=top.by_type[CTA_SEQ_ADJ_REPLY];
    if(st) out->status=ntohl(nla_get_u32(st));
    if(to) out->timeout_s=ntohl(nla_get_u32(to));
    if(mk) out->mark=ntohl(nla_get_u32(mk));
    if(zn) out->zone=ntohs(nla_get_u16(zn));
    if(pi){
        ct_attr_map_t pim = ct_attr_map(HADC_NLA_DATA(pi), HADC_NLA_DATALEN(pi));
        struct nlattr *tcp=pim.by_type[CTA_PROTOINFO_TCP];
        if(tcp){
            ct_attr_map_t tm = ct_attr_map(HADC_NLA_DATA(tcp), HADC_NLA_DATALEN(tcp));
            const struct nlattr *state=tm.by_type[CTA_PROTOINFO_TCP_STATE];
            if(state) out->tcp_state=nla_get_u8(state);
        }
    }
    if(out->status & IPS_NAT_MASK) out->flags|=1;
    if(nats || natd || sao || sar) out->flags |= 1; /* explicit NAT/seqadj implies NAT */
    if(out->status & IPS_ASSURED) out->flags|=4;
    if(hp){
        ct_attr_map_t hm = ct_attr_map(HADC_NLA_DATA(hp), HADC_NLA_DATALEN(hp));
        const struct nlattr *name=hm.by_type[CTA_HELP_NAME];
        if(name){ int dl=HADC_NLA_DATALEN(name); if(dl>0){ char nb[32]; int c=dl<31?dl:31; memcpy(nb,HADC_NLA_DATA(name),c); nb[c]='\0'; if(strstr(nb,"sip")){ out->helper_id=1; out->flags|=2; } } }
    }
    /* parse NAT manip and seqadj details for replication/apply */
    if (nats) {
        ct_attr_map_t nm = ct_attr_map(HADC_NLA_DATA(nats), HADC_NLA_DATALEN(nats));
        const struct nlattr *ip=nm.by_type[CTA_NAT_V4_MINIP];
        struct nlattr *pn=nm.by_type[CTA_NAT_PROTO];
        if (ip && HADC_NLA_DATALEN(ip)>=4) { memcpy(&out->nat_src_ip, HADC_NLA_DATA(ip), 4); out->flags |= 0x10; }
        if (pn) {
            ct_attr_map_t pm = ct_attr_map(HADC_NLA_DATA(pn), HADC_NLA_DATALEN(pn));
            const struct nlattr *pmin=pm.by_type[CTA_PROTONAT_PORT_MIN];
            if (pmin) { out->nat_src_port = nla_get_u16(pmin); out->flags |= 0x10; }
        }
    }
    if (natd) {
        ct_attr_map_t nm = ct_attr_map(HADC_NLA_DATA(natd), HADC_NLA_DATALEN(natd));
        const struct nlattr *ip=nm.by_type[CTA_NAT_V4_MINIP];
        struct nlattr *pn=nm.by_type[CTA_NAT_PROTO];
        if (ip && HADC_NLA_DATALEN(ip)>=4) { memcpy(&out->nat_dst_ip, HADC_NLA_DATA(ip), 4); out->flags |= 0x20; }
        if (pn) {
            ct_attr_map_t pm = ct_attr_map(HADC_NLA_DATA(pn), HADC_NLA_DATALEN(pn));
            const struct nlattr *pmin=pm.by_type[CTA_PROTONAT_PORT_MIN];
            if (pmin) { out->nat_dst_port = nla_get_u16(pmin); out->flags |= 0x20; }
        }
    }
    /* Kernel dumps/events on some versions omit CTA_NAT_SRC even though the
     * reply tuple is already translated.  Derive the binding from the tuples so
     * the slave can rebuild NAT on apply; explicit kernel attributes above win. */
    if (!nats && out->repl_dst != out->orig_src) {
        out->nat_src_ip = out->repl_dst;
        out->nat_src_port = out->repl_dport;
        out->flags |= 0x10;
    }
    if (!natd && out->repl_src != out->orig_dst) {
        out->nat_dst_ip = out->repl_src;
        out->nat_dst_port = out->repl_sport;
        out->flags |= 0x20;
    }
    /* HA replication only works with port-preserving NAT. A binding whose
     * translated port differs from the original source port cannot be adopted
     * on another node: that peer's connection uses the original port, so the
     * replica would be installed with a bogus reply tuple and break the flow.
     * Such entries are usually kernel-created without CTA_NAT_SRC (e.g. a
     * steered packet on a non-owner), with the port derived from a transient
     * reply tuple. Drop them instead of propagating the bad binding. */
    if ((out->flags & 0x10) && out->nat_src_port &&
        (out->proto == IPPROTO_TCP || out->proto == IPPROTO_UDP ||
         out->proto == IPPROTO_SCTP || out->proto == IPPROTO_DCCP) &&
        out->nat_src_port != out->orig_sport) {
        hadc_dbg("conntrack: skip port-changing NAT binding %u->%u",
                 ntohs(out->orig_sport), ntohs(out->nat_src_port));
        return false;
    }
    if (sao) {
        ct_attr_map_t sm = ct_attr_map(HADC_NLA_DATA(sao), HADC_NLA_DATALEN(sao));
        const struct nlattr *cp=sm.by_type[CTA_SEQADJ_CORRECTION_POS], *ob=sm.by_type[CTA_SEQADJ_OFFSET_BEFORE], *oa=sm.by_type[CTA_SEQADJ_OFFSET_AFTER];
        if (cp) out->seqadj_orig_correction_pos = ntohl(nla_get_u32(cp));
        if (ob) out->seqadj_orig_offset_before = (int32_t)ntohl(nla_get_u32(ob));
        if (oa) out->seqadj_orig_offset_after = (int32_t)ntohl(nla_get_u32(oa));
        if (cp || ob || oa) out->flags |= 0x40;
    }
    if (sar) {
        ct_attr_map_t sm = ct_attr_map(HADC_NLA_DATA(sar), HADC_NLA_DATALEN(sar));
        const struct nlattr *cp=sm.by_type[CTA_SEQADJ_CORRECTION_POS], *ob=sm.by_type[CTA_SEQADJ_OFFSET_BEFORE], *oa=sm.by_type[CTA_SEQADJ_OFFSET_AFTER];
        if (cp) out->seqadj_repl_correction_pos = ntohl(nla_get_u32(cp));
        if (ob) out->seqadj_repl_offset_before = (int32_t)ntohl(nla_get_u32(ob));
        if (oa) out->seqadj_repl_offset_after = (int32_t)ntohl(nla_get_u32(oa));
        if (cp || ob || oa) out->flags |= 0x80;
    }
    return true;
}

static bool ct_entry_significant_change(const hadc_ct_entry_v1_t *o, const hadc_ct_entry_v1_t *n)
{
    /* status/protoinfo/mark/helper/NAT flags affect forwarding; timeout/counters
     * are replicated via periodic timer sync/snapshots. */
    return o->status != n->status ||
           o->tcp_state != n->tcp_state ||
           o->mark != n->mark ||
           o->zone != n->zone ||
           o->helper_id != n->helper_id ||
           o->flags != n->flags ||
           o->ct_kind != n->ct_kind ||
           o->nat_src_ip != n->nat_src_ip || o->nat_src_port != n->nat_src_port ||
           o->nat_dst_ip != n->nat_dst_ip || o->nat_dst_port != n->nat_dst_port ||
           o->seqadj_orig_correction_pos != n->seqadj_orig_correction_pos ||
           o->seqadj_orig_offset_before != n->seqadj_orig_offset_before ||
           o->seqadj_orig_offset_after != n->seqadj_orig_offset_after ||
           o->seqadj_repl_correction_pos != n->seqadj_repl_correction_pos ||
           o->seqadj_repl_offset_before != n->seqadj_repl_offset_before ||
           o->seqadj_repl_offset_after != n->seqadj_repl_offset_after;
}


static bool same_tuple(const hadc_ct_entry_v1_t *a, const hadc_ct_entry_v1_t *b)
{
    return a->proto == b->proto &&
           a->orig_src == b->orig_src && a->orig_dst == b->orig_dst &&
           a->orig_sport == b->orig_sport && a->orig_dport == b->orig_dport &&
           a->repl_src == b->repl_src && a->repl_dst == b->repl_dst &&
           a->repl_sport == b->repl_sport && a->repl_dport == b->repl_dport &&
           a->zone == b->zone;
}

static uint32_t ct_tuple_hash(const hadc_ct_entry_v1_t *e)
{
    uint32_t h = 2166136261u;
#define CT_HASH_MIX(v) do { uint32_t _x = (uint32_t)(v); h ^= _x; h *= 16777619u; } while(0)
    CT_HASH_MIX(e->proto);
    CT_HASH_MIX(e->orig_src); CT_HASH_MIX(e->orig_dst);
    CT_HASH_MIX(e->orig_sport); CT_HASH_MIX(e->orig_dport);
    CT_HASH_MIX(e->repl_src); CT_HASH_MIX(e->repl_dst);
    CT_HASH_MIX(e->repl_sport); CT_HASH_MIX(e->repl_dport);
    CT_HASH_MIX(e->zone);
#undef CT_HASH_MIX
    return h & (HADC_CT_SHADOW_HASH - 1);
}

static void shadow_hash_init(struct hadc_conntrack *ct)
{
    if (!ct->shadow)
        return;
    for (size_t i = 0; i < HADC_CT_SHADOW_HASH; i++)
        ct->shadow_buckets[i] = -1;
    ct->n_shadow = 0;
    ct->shadow_nfree = HADC_CT_SHADOW_MAX;
    ct->shadow_evict_cursor = 0;
    for (size_t i = 0; i < HADC_CT_SHADOW_MAX; i++) {
        ct->shadow[i].hnext = -1;
        ct->shadow[i].valid = false;
        ct->shadow_free[HADC_CT_SHADOW_MAX - 1 - i] = (uint32_t)i;
    }
}

static hadc_ct_shadow_ent_t *shadow_find(struct hadc_conntrack *ct, const hadc_ct_entry_v1_t *e)
{
    uint32_t b = ct_tuple_hash(e);
    for (int16_t idx = ct->shadow_buckets[b]; idx >= 0; idx = ct->shadow[idx].hnext) {
        hadc_ct_shadow_ent_t *s = &ct->shadow[idx];
        if (s->valid && same_tuple(&s->e, e))
            return s;
    }
    return NULL;
}

static void shadow_unlink(struct hadc_conntrack *ct, hadc_ct_shadow_ent_t *s)
{
    size_t idx = (size_t)(s - ct->shadow);
    if (idx >= ct->n_shadow) return;
    uint32_t b = ct_tuple_hash(&s->e);
    int16_t *pp = &ct->shadow_buckets[b];
    while (*pp >= 0) {
        if ((size_t)*pp == idx) {
            *pp = s->hnext;
            s->hnext = -1;
            return;
        }
        pp = &ct->shadow[*pp].hnext;
    }
    s->hnext = -1;
}

static void shadow_link(struct hadc_conntrack *ct, hadc_ct_shadow_ent_t *s)
{
    size_t idx = (size_t)(s - ct->shadow);
    uint32_t b = ct_tuple_hash(&s->e);
    s->hnext = ct->shadow_buckets[b];
    ct->shadow_buckets[b] = (int16_t)idx;
}

/* Invalidate a shadow slot and make it reusable without a linear free scan. */
static void shadow_invalidate(struct hadc_conntrack *ct, hadc_ct_shadow_ent_t *s)
{
    if (!s || !s->valid)
        return;
    shadow_unlink(ct, s);
    s->valid = false;
    s->timer_dirty = false;
    if (ct->shadow_nfree < HADC_CT_SHADOW_MAX)
        ct->shadow_free[ct->shadow_nfree++] = (uint32_t)(s - ct->shadow);
}

static hadc_ct_shadow_ent_t *shadow_get_slot(struct hadc_conntrack *ct, size_t idx)
{
    hadc_ct_shadow_ent_t *s = &ct->shadow[idx];
    if (idx >= ct->n_shadow)
        ct->n_shadow = idx + 1; /* reclaim a tail slot compacted by prune_shadow */
    s->hnext = -1;
    s->pending_del = false;
    s->deleted_ms = 0;
    return s;
}

static hadc_ct_shadow_ent_t *shadow_alloc_slot(struct hadc_conntrack *ct, const hadc_ct_entry_v1_t *e)
{
    (void)e;
    if (ct->shadow_nfree > 0)
        return shadow_get_slot(ct, ct->shadow_free[--ct->shadow_nfree]);
    if (ct->n_shadow < HADC_CT_SHADOW_MAX)
        return shadow_get_slot(ct, ct->n_shadow++);

    /* Full table: scanning a bounded rotating window keeps eviction O(1)
     * amortized while still preferring old entries over recent ones. */
    uint64_t now = (uint64_t)hadc_now_ms();
    size_t victim = SIZE_MAX;
    uint64_t oldest = UINT64_MAX;
    for (size_t k = 0; k < 64; k++) {
        size_t i = (ct->shadow_evict_cursor + k) % ct->n_shadow;
        const hadc_ct_shadow_ent_t *s = &ct->shadow[i];
        if (!s->valid) { victim = i; break; }
        if (s->pending_del && now - s->deleted_ms < HADC_CT_SHADOW_DEL_GRACE_MS)
            continue;
        if (s->updated_ms < oldest) { oldest = s->updated_ms; victim = i; }
    }
    if (victim == SIZE_MAX) {
        for (size_t i = 0; i < ct->n_shadow; i++) {
            const hadc_ct_shadow_ent_t *s = &ct->shadow[i];
            if (!s->valid) { victim = i; break; }
            if (s->pending_del && now - s->deleted_ms < HADC_CT_SHADOW_DEL_GRACE_MS)
                continue;
            if (s->updated_ms < oldest) { oldest = s->updated_ms; victim = i; }
        }
    }
    if (victim == SIZE_MAX)
        return NULL;
    hadc_ct_shadow_ent_t *s = &ct->shadow[victim];
    if (s->valid) {
        shadow_unlink(ct, s);
        s->valid = false;
        ct->st.dropped_entries++;
    }
    ct->shadow_evict_cursor = (uint32_t)((victim + 1) % ct->n_shadow);
    return shadow_get_slot(ct, victim);
}

static void shadow_mark_dirty(struct hadc_conntrack *ct, const hadc_ct_entry_v1_t *e)
{
    hadc_ct_shadow_ent_t *s = shadow_find(ct, e);
    if (s) {
        s->e = *e;
        s->timer_dirty = true;
        s->updated_ms = (uint64_t)hadc_now_ms();
        s->pending_del = false;
        s->deleted_ms = 0;
        return;
    }
    s = shadow_alloc_slot(ct, e);
    if (!s) return;
    s->e = *e;
    s->updated_ms = (uint64_t)hadc_now_ms();
    s->valid = true;
    s->seen_in_snapshot = false;
    s->timer_dirty = true;
    shadow_link(ct, s);
}

static void shadow_flush_timer_dirty(struct hadc_conntrack *ct)
{
    if (!ct) return;
    uint64_t now = (uint64_t)hadc_now_ms();
    for (size_t i = 0; i < ct->n_shadow; i++) {
        hadc_ct_shadow_ent_t *s = &ct->shadow[i];
        if (!s->valid) continue;
        if (ct->max_entry_age_s > 0 && now - s->updated_ms > (uint64_t)ct->max_entry_age_s * 1000)
            continue;
        /* periodic sync: push current timeout/counters for all entries so slaves
         * stay close to master state (kernel counters not settable on apply). */
        if (s->timer_dirty || ct->timer_sync_interval_s > 0)
            master_queue_entry_all(ct, HADC_CT_MSG_UPSERT, &s->e, NULL);
        s->timer_dirty = false;
    }
}

static void master_queue_entry_all(struct hadc_conntrack *ct, uint8_t type, const hadc_ct_entry_v1_t *e, const hadc_ct_peer_t *exclude)
{
    char tag[32];
    snprintf(tag, sizeof(tag), "tx %s", ct_msg_name(type));
    ct_debug_entry(ct, tag, e);
    for (size_t i = 0; i < ct->n_peers; i++) {
        hadc_ct_peer_t *p = &ct->peers[i];
        if (!p->connected || !p->hello_ok) continue;
        if (exclude && p == exclude) continue;
        if (type == HADC_CT_MSG_SNAPSHOT_ENTRY) {
            if (!p->snapshot_active) continue;
        } else {
            if (p->need_resync) continue;
        }
        if (queue_entry(ct, p, type, e) < 0) continue;
        uint32_t cap = ct->max_queue_entries ? ct->max_queue_entries : HADC_CT_TXQ_MAX;
        if (cap > HADC_CT_TXQ_MAX) cap = HADC_CT_TXQ_MAX;
        if (p->txq_count >= cap) p->need_resync = true;
    }
}

static bool nla_put(char *buf, size_t buflen, size_t *off, uint16_t type, const void *data, size_t dlen)
{
    size_t len = NLA_HDRLEN + dlen;
    size_t alen = NLA_ALIGN(len);
    if (*off + alen > buflen) return false;
    struct nlattr *nla = (struct nlattr *)(buf + *off);
    nla->nla_len = (uint16_t)len;
    nla->nla_type = type;
    if (dlen && data) memcpy((char *)nla + NLA_HDRLEN, data, dlen);
    memset((char *)nla + len, 0, alen - len);
    *off += alen;
    return true;
}
static bool nla_put_u32(char *buf, size_t buflen, size_t *off, uint16_t type, uint32_t v)
{
    return nla_put(buf, buflen, off, type, &v, sizeof(v));
}

static bool nla_put_u16(char *buf, size_t buflen, size_t *off, uint16_t type, uint16_t v)
{
    return nla_put(buf, buflen, off, type, &v, sizeof(v));
}

static bool nla_put_u8(char *buf, size_t buflen, size_t *off, uint16_t type, uint8_t v)
{
    return nla_put(buf, buflen, off, type, &v, sizeof(v));
}

static size_t nla_nest_start(char *buf, size_t buflen, size_t *off, uint16_t type)
{
    size_t start = *off;
    if (!nla_put(buf, buflen, off, (uint16_t)(type | NLA_F_NESTED), NULL, 0)) return (size_t)-1;
    return start;
}
static void nla_nest_end(char *buf, size_t start, size_t off)
{
    struct nlattr *nla = (struct nlattr *)(buf + start);
    nla->nla_len = (uint16_t)(off - start);
}

static bool build_tuple_nla(char *buf, size_t buflen, size_t *off, uint16_t type,
                            uint32_t src, uint32_t dst, uint8_t proto, uint16_t sport, uint16_t dport)
{
    size_t t = nla_nest_start(buf, buflen, off, type);
    if (t == (size_t)-1) return false;
    size_t ip = nla_nest_start(buf, buflen, off, CTA_TUPLE_IP);
    if (ip == (size_t)-1) return false;
    if (!nla_put(buf, buflen, off, CTA_IP_V4_SRC, &src, 4)) return false;
    if (!nla_put(buf, buflen, off, CTA_IP_V4_DST, &dst, 4)) return false;
    nla_nest_end(buf, ip, *off);

    size_t pr = nla_nest_start(buf, buflen, off, CTA_TUPLE_PROTO);
    if (pr == (size_t)-1) return false;
    if (!nla_put_u8(buf, buflen, off, CTA_PROTO_NUM, proto)) return false;
    if (proto == IPPROTO_TCP || proto == IPPROTO_UDP || proto == IPPROTO_SCTP || proto == IPPROTO_UDPLITE || proto == IPPROTO_DCCP) {
        if (!nla_put_u16(buf, buflen, off, CTA_PROTO_SRC_PORT, sport)) return false;
        if (!nla_put_u16(buf, buflen, off, CTA_PROTO_DST_PORT, dport)) return false;
    } else if (proto == IPPROTO_ICMP) {
        if (!nla_put_u16(buf, buflen, off, CTA_PROTO_ICMP_ID, sport)) return false;
        if (!nla_put_u8(buf, buflen, off, CTA_PROTO_ICMP_TYPE, (uint8_t)(ntohs(dport) >> 8))) return false;
        if (!nla_put_u8(buf, buflen, off, CTA_PROTO_ICMP_CODE, (uint8_t)(ntohs(dport) & 0xff))) return false;
    }
    nla_nest_end(buf, pr, *off);
    nla_nest_end(buf, t, *off);
    return true;
}

static size_t ctnl_build_apply_msg(char *buf, size_t buflen, const hadc_ct_entry_v1_t *e, bool is_del, bool create, uint32_t seq)
{
    memset(buf, 0, buflen);
    struct nlmsghdr *nh = (struct nlmsghdr *)buf;
    struct nfgenmsg *nf = (struct nfgenmsg *)(buf + NLMSG_ALIGN(sizeof(*nh)));
    nh->nlmsg_type = (NFNL_SUBSYS_CTNETLINK << 8) | (is_del ? IPCTNL_MSG_CT_DELETE : IPCTNL_MSG_CT_NEW);
    nh->nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK | ((!is_del && create) ? NLM_F_CREATE : 0);
    nh->nlmsg_seq = seq;
    nf->nfgen_family = AF_INET;
    nf->version = NFNETLINK_V0;
    size_t off = NLMSG_ALIGN(sizeof(*nh)) + NLMSG_ALIGN(sizeof(*nf));

    if (!build_tuple_nla(buf, buflen, &off, CTA_TUPLE_ORIG,
                         e->orig_src, e->orig_dst, e->proto, e->orig_sport, e->orig_dport)) return 0;
    /* On a CREATE with source NAT, the kernel only sets IPS_SRC_NAT when the
     * NAT range actually changes the reply tuple (nf_nat_setup_info). Sending
     * the already-translated public IP here makes it a no-op that sets only
     * IPS_SRC_NAT_DONE, so outbound packets are never SNATed. Use the original
     * source address and let CTA_NAT_SRC perform the translation. */
    /* Same rule for destination NAT: repl_src holds the already-translated
     * destination, so send the original destination and let CTA_NAT_DST do the
     * translation (netfilter only sets IPS_DST_NAT when the tuple changes). */
    uint32_t reply_src = (create && (e->flags & 0x20)) ? e->orig_dst : e->repl_src;
    uint32_t reply_dst = (create && (e->flags & 0x10)) ? e->orig_src : e->repl_dst;
    if (!build_tuple_nla(buf, buflen, &off, CTA_TUPLE_REPLY,
                         reply_src, reply_dst, e->proto, e->repl_sport, e->repl_dport)) return 0;

    if (!is_del) {
        uint32_t timeout = htonl(e->timeout_s ? e->timeout_s : 120);
        uint32_t status = htonl(e->status ? e->status : (IPS_CONFIRMED | IPS_SEEN_REPLY));
        (void)nla_put_u32(buf, buflen, &off, CTA_TIMEOUT, timeout);
        (void)nla_put_u32(buf, buflen, &off, CTA_STATUS, status);
        if (e->mark) (void)nla_put_u32(buf, buflen, &off, CTA_MARK, htonl(e->mark));
        if (e->zone) (void)nla_put_u16(buf, buflen, &off, CTA_ZONE, htons((uint16_t)e->zone));
        if (e->proto == IPPROTO_TCP && e->tcp_state) {
            size_t pi = nla_nest_start(buf, buflen, &off, CTA_PROTOINFO);
            if (pi != (size_t)-1) {
                size_t ti = nla_nest_start(buf, buflen, &off, CTA_PROTOINFO_TCP);
                if (ti != (size_t)-1) {
                    (void)nla_put_u8(buf, buflen, &off, CTA_PROTOINFO_TCP_STATE, e->tcp_state);
                    nla_nest_end(buf, ti, off);
                }
                nla_nest_end(buf, pi, off);
            }
        }
        if (e->helper_id == 1 || (e->flags & 2)) {
            size_t hn = nla_nest_start(buf, buflen, &off, CTA_HELP);
            if (hn != (size_t)-1) {
                (void)nla_put(buf, buflen, &off, CTA_HELP_NAME, "sip", 4);
                nla_nest_end(buf, hn, off);
            }
        }
        /* Netfilter rejects CTA_NAT_SRC/CTA_NAT_DST on an update of an existing
         * entry with EOPNOTSUPP: NAT bindings cannot be changed in place. Keep
         * the existing binding and only refresh state/timeout/mark. NAT attrs
         * belong on the initial CREATE (and on the promotion reinstall). */
        if (create && (e->flags & 0x10)) {
            size_t nn = nla_nest_start(buf, buflen, &off, CTA_NAT_SRC);
            if (nn != (size_t)-1) {
                if (e->nat_src_ip) (void)nla_put(buf, buflen, &off, CTA_NAT_V4_MINIP, &e->nat_src_ip, 4);
                /* Only advertise an explicit port range when the replicated
                 * entry actually has one. Sending min=max=0 makes the kernel
                 * pick an arbitrary port, breaking port-preserving flows. */
                if (e->nat_src_port) {
                    size_t pn = nla_nest_start(buf, buflen, &off, CTA_NAT_PROTO);
                    if (pn != (size_t)-1) {
                        (void)nla_put_u16(buf, buflen, &off, CTA_PROTONAT_PORT_MIN, e->nat_src_port);
                        (void)nla_put_u16(buf, buflen, &off, CTA_PROTONAT_PORT_MAX, e->nat_src_port);
                        nla_nest_end(buf, pn, off);
                    }
                }
                nla_nest_end(buf, nn, off);
            }
        }
        if (create && (e->flags & 0x20)) {
            size_t nn = nla_nest_start(buf, buflen, &off, CTA_NAT_DST);
            if (nn != (size_t)-1) {
                if (e->nat_dst_ip) (void)nla_put(buf, buflen, &off, CTA_NAT_V4_MINIP, &e->nat_dst_ip, 4);
                if (e->nat_dst_port) {
                    size_t pn = nla_nest_start(buf, buflen, &off, CTA_NAT_PROTO);
                    if (pn != (size_t)-1) {
                        (void)nla_put_u16(buf, buflen, &off, CTA_PROTONAT_PORT_MIN, e->nat_dst_port);
                        (void)nla_put_u16(buf, buflen, &off, CTA_PROTONAT_PORT_MAX, e->nat_dst_port);
                        nla_nest_end(buf, pn, off);
                    }
                }
                nla_nest_end(buf, nn, off);
            }
        }
        if (e->flags & 0x40) {
            size_t sn = nla_nest_start(buf, buflen, &off, CTA_SEQ_ADJ_ORIG);
            if (sn != (size_t)-1) {
                (void)nla_put_u32(buf, buflen, &off, CTA_SEQADJ_CORRECTION_POS, htonl(e->seqadj_orig_correction_pos));
                (void)nla_put_u32(buf, buflen, &off, CTA_SEQADJ_OFFSET_BEFORE, htonl((uint32_t)e->seqadj_orig_offset_before));
                (void)nla_put_u32(buf, buflen, &off, CTA_SEQADJ_OFFSET_AFTER, htonl((uint32_t)e->seqadj_orig_offset_after));
                nla_nest_end(buf, sn, off);
            }
        }
        if (e->flags & 0x80) {
            size_t sn = nla_nest_start(buf, buflen, &off, CTA_SEQ_ADJ_REPLY);
            if (sn != (size_t)-1) {
                (void)nla_put_u32(buf, buflen, &off, CTA_SEQADJ_CORRECTION_POS, htonl(e->seqadj_repl_correction_pos));
                (void)nla_put_u32(buf, buflen, &off, CTA_SEQADJ_OFFSET_BEFORE, htonl((uint32_t)e->seqadj_repl_offset_before));
                (void)nla_put_u32(buf, buflen, &off, CTA_SEQADJ_OFFSET_AFTER, htonl((uint32_t)e->seqadj_repl_offset_after));
                nla_nest_end(buf, sn, off);
            }
        }
    }

    nh->nlmsg_len = (uint32_t)off;
    return off;
}

static int ctnl_send_apply(struct hadc_conntrack *ct, hadc_ct_apply_pending_t *ap)
{
    if (!ct || ct->ctnl_fd < 0 || !ap || !ap->in_use) return -1;
    char buf[1024];
    size_t off = ctnl_build_apply_msg(buf, sizeof(buf), &ap->e, ap->is_del, ap->create, ap->seq);
    if (off == 0) return -1;
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    return sendto(ct->ctnl_fd, buf, off, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0 ? -1 : 0;
}

static hadc_ct_apply_pending_t *ctnl_alloc_apply(struct hadc_conntrack *ct)
{
    if (ct->apply_nfree == 0)
        return NULL;
    uint32_t slot = ct->apply_free[--ct->apply_nfree];
    hadc_ct_apply_pending_t *ap = &ct->apply_pending[slot];
    memset(ap, 0, sizeof(*ap));
    ap->seq_next = -1;
    return ap;
}

static int ctnl_apply_entry(struct hadc_conntrack *ct, const hadc_ct_entry_v1_t *e, bool is_del)
{
    if (!ct || ct->ctnl_fd < 0 || !e) return -1;
    ct_debug_entry(ct, is_del ? "apply-del" : "apply", e);
    /* Expectations are not fully representable in v1 wire/apply record; do not
     * mis-apply them as conntrack entries. Keep replicated/shadowed for
     * visibility and resync, but skip kernel apply on slave. */
    if (e->ct_kind == 1) return 0;
    hadc_ct_apply_pending_t *ap = ctnl_alloc_apply(ct);
    if (!ap) {
        /* Pending table full: untracked best effort. Still send a real CREATE
         * for entries (the paired DELETE removed the kernel entry): a
         * create-less update has no NAT attributes and cannot re-install it. */
        char buf[1024];
        uint32_t seq = ++ct->ctnl_apply_seq;
        bool create = !is_del;
        size_t off = ctnl_build_apply_msg(buf, sizeof(buf), e, is_del, create, seq);
        if (!off) return -1;
        struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
        int rc = sendto(ct->ctnl_fd, buf, off, 0, (struct sockaddr *)&sa, sizeof(sa)) < 0 ? -1 : 0;
        if (rc < 0) ct->st.dropped_entries++;
        return rc; /* untracked apply: no ACK/retry, but a successful send is not a drop */
    }
    ap->in_use = true;
    ap->seq = ++ct->ctnl_apply_seq;
    ap->e = *e;
    ap->is_del = is_del;
    ap->create = !is_del; /* try create; on EEXIST resolve by replacing without CREATE */
    ap->retries = 0;
    ct_apply_index_put(ct, ap);
    /* Arm an ACK timeout: a lost ACK must not pin the slot forever. */
    apply_schedule(ct, ap, (uint64_t)hadc_now_ms() + HADC_CT_APPLY_ACK_MS);
    if (ctnl_send_apply(ct, ap) < 0) {
        ctnl_release_apply(ct, ap);
        return -1;
    }
    return 0;
}

static void ctnl_apply_retry_tick(struct hadc_conntrack *ct, uint64_t now)
{
    if (!ct || ct->ctnl_fd < 0) return;
    while (ct->apply_heap_n > 0 && ct->apply_heap[0].at <= now) {
        hadc_ct_retry_ent_t ent = apply_heap_pop(ct);
        hadc_ct_apply_pending_t *ap = &ct->apply_pending[ent.slot];
        if (!ap->in_use || ap->seq != ent.seq || ap->next_retry_ms != ent.at)
            continue; /* stale entry from an ACK that rescheduled or freed the slot */
        if (ap->retries >= HADC_CT_APPLY_MAX_RETRIES) {
            ctnl_release_apply(ct, ap);
            ct->st.dropped_entries++;
            continue;
        }
        ap->next_retry_ms = 0;
        if (ctnl_send_apply(ct, ap) < 0) {
            ctnl_release_apply(ct, ap);
            ct->st.dropped_entries++;
        } else {
            ap->retries++; /* counts resends; ACK handlers only schedule them */
            apply_schedule(ct, ap, now + HADC_CT_APPLY_ACK_MS);
        }
    }
}

/* include_pending_del is set on promotion: replica state whose master DELETE
 * arrived just before the handoff must still be installed. The deferred
 * post-promotion apply skips it so a genuinely closed flow is not resurrected. */
static void apply_shadow_all(struct hadc_conntrack *ct, bool include_pending_del)
{
    if (!ct) return;
    if (ct->ctnl_fd < 0) (void)ctnl_open(ct, ct->role == HADC_ROLE_MASTER);
    if (ct->ctnl_fd < 0) return;
    uint64_t now = (uint64_t)hadc_now_ms();
    for (size_t i = 0; i < ct->n_shadow; i++) {
        hadc_ct_shadow_ent_t *s = &ct->shadow[i];
        if (!s->valid) continue;
        if (s->pending_del && !include_pending_del)
            continue;
        if (!s->pending_del && ct->max_entry_age_s > 0 &&
            now - s->updated_ms > (uint64_t)ct->max_entry_age_s * 1000) {
            shadow_invalidate(ct, s);
            continue;
        }
        if (include_pending_del) {
            /* A slave's kernel replica can be stale (e.g. still SYN_SENT while
             * the master is ESTABLISHED): an in-place CT_NEW update is not
             * guaranteed to replace TCP state/NAT. Reinstall from scratch. */
            (void)ctnl_apply_entry(ct, &s->e, true);
        }
        (void)ctnl_apply_entry(ct, &s->e, false);
        if (s->pending_del) {
            /* Installed on the promoted node: this is now ordinary local state. */
            s->pending_del = false;
            s->deleted_ms = 0;
            s->updated_ms = now;
        }
    }
}

static void prune_shadow(struct hadc_conntrack *ct, uint64_t now)
{
    if (!ct) return;
    for (size_t i = 0; i < ct->n_shadow; i++) {
        hadc_ct_shadow_ent_t *s = &ct->shadow[i];
        if (!s->valid)
            continue;
        bool expired = s->pending_del
            ? now - s->deleted_ms > HADC_CT_SHADOW_DEL_GRACE_MS
            : (ct->max_entry_age_s > 0 &&
               now - s->updated_ms > (uint64_t)ct->max_entry_age_s * 1000);
        if (expired) {
            /* Only drop the cached state. The kernel entry is left to its own
             * timeout or to a later authoritative snapshot: deleting it here
             * can kill a flow that is still live on this node. */
            shadow_invalidate(ct, s);
            s->pending_del = false;
        }
    }
    /* compact invalid tail slots */
    while (ct->n_shadow > 0 && !ct->shadow[ct->n_shadow - 1].valid)
        ct->n_shadow--;
    /* Prune is a once-per-second sweep: rebuild the free stack so compacted
     * tail slots are retired and the lowest reusable slot is handed out first. */
    ct->shadow_nfree = 0;
    for (size_t i = HADC_CT_SHADOW_MAX; i > 0; i--) {
        size_t idx = i - 1;
        if (!ct->shadow[idx].valid)
            ct->shadow_free[ct->shadow_nfree++] = (uint32_t)idx;
    }
}

/* Conntrack multicast events carry no sequence numbers, so an overrun is the
 * only in-band signal that events were dropped. Closing and reopening the
 * socket would not repair the replica by itself: force a resync so the next
 * master dump re-establishes both its own shadow and every connected slave. */
static void ct_note_event_loss(struct hadc_conntrack *ct, const char *why)
{
    ct->st.event_losses++;
    hadc_warn("conntrack: netlink event loss (%s), forcing resync", why);
    /* The dump start (or its abort) accounts for the resync itself. */
    for (size_t i = 0; i < ct->n_peers; i++)
        ct->peers[i].need_resync = true;
    /* Slave side has no event subscription; ask for a fresh snapshot if it
     * ever sees a loss anyway. */
    if (ct->role == HADC_ROLE_SLAVE)
        ct->slave_resync_requested = true;
}

/* Classify a netlink read error. ENOBUFS means the kernel could not enqueue a
 * message to this socket (sk_rmem_alloc > sk_rcvbuf): an event, a dump row or
 * an apply ACK was dropped. The error is cleared by the read that returned it,
 * so the socket stays usable and must not be closed. Any other error does
 * close it (reopened by the worker loop). */
static void ct_handle_ctnl_error(struct hadc_conntrack *ct, int err)
{
    if (err != ENOBUFS) {
        ctnl_close(ct);
        return;
    }
    if (ct->ctnl_subscribed || ct->ctnl_dump_pending) {
        ct_note_event_loss(ct, "ENOBUFS");
    } else {
        /* Only unicast apply ACKs are outstanding: the ACK timeout retries
         * those applies, so losing one is not a state loss. */
        ct->st.ack_losses++;
        hadc_dbg("conntrack: netlink ACK loss (ENOBUFS), applies will retry");
    }
    if (ct->ctnl_dump_pending)
        ctnl_abort_dump(ct); /* a partial dump must never end a snapshot */
}

static void drain_ctnl(struct hadc_conntrack *ct)
{
    if(ct->ctnl_fd<0) return;
    char buf[16384];
    for(;;){
        ssize_t n=recv(ct->ctnl_fd,buf,sizeof(buf),MSG_DONTWAIT);
        if(n<0){
            if(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR) break;
            int err = errno;
            ct_handle_ctnl_error(ct, err);
            if (ct->ctnl_fd < 0) return;
            if (err == ENOBUFS) continue; /* error cleared: drain what is queued */
            return;
        }
        if(n==0) break;
        for(struct nlmsghdr *nh=(struct nlmsghdr*)buf; NLMSG_OK(nh,(unsigned)n); nh=NLMSG_NEXT(nh,n)){
            if(nh->nlmsg_type==NLMSG_OVERRUN){
                ct_note_event_loss(ct, "NLMSG_OVERRUN");
                continue;
            }
            if(nh->nlmsg_type==NLMSG_DONE){
                /* dump completed; if not aborted, allow snapshot_end to be sent after flush */
                hadc_dbg("conntrack: ct dump done seq=%u pending=%d", nh->nlmsg_seq, (int)ct->ctnl_dump_pending);
                if (ct->ctnl_dump_pending && !ct->ctnl_dump_aborted)
                    ct->ctnl_dump_pending = false;
                ct->ctnl_dump_aborted = false;
                ct->ctnl_dump_start_ms = 0;
                continue;
            }
            if(nh->nlmsg_type==NLMSG_ERROR){
                const struct nlmsgerr *err = (const struct nlmsgerr *)NLMSG_DATA(nh);
                int e = err ? -err->error : 0;
                uint32_t eseq = err ? err->msg.nlmsg_seq : 0;
                hadc_ct_apply_pending_t *ap = ctnl_find_apply(ct, eseq);
                if (ap) {
                    if (e == 0) {
                        ctnl_release_apply(ct, ap);
                    } else if (ap->is_del && e == ENOENT) {
                        ctnl_release_apply(ct, ap); /* already gone */
                    } else if (!ap->is_del && ap->create &&
                               (e == EEXIST || e == EOPNOTSUPP)) {
                        /* The entry already exists: NLM_F_CREATE takes the
                         * update path, which rejects CTA_NAT_* with
                         * EOPNOTSUPP. Retry without CREATE (and therefore
                         * without NAT attrs) to refresh state/timeout only. */
                        ct_debug_entry(ct, e == EOPNOTSUPP ? "retry-nat" : "retry-exists", &ap->e);
                        ap->create = false;
                        /* Retry immediately (now) without CREATE on the next
                         * retry-tick pass: a future deadline would never be
                         * due and a zero deadline would disable the retry. */
                        apply_schedule(ct, ap, (uint64_t)hadc_now_ms());
                    } else if (!ap->is_del && e == ENOENT && ap->retries < HADC_CT_APPLY_MAX_RETRIES) {
                        /* missing during replace attempt, retry as create */
                        ap->create = true;
                        apply_schedule(ct, ap, (uint64_t)hadc_now_ms() + 100);
                    } else if ((e == EBUSY || e == EAGAIN) && ap->retries < HADC_CT_APPLY_MAX_RETRIES) {
                        apply_schedule(ct, ap, (uint64_t)hadc_now_ms() + 200);
                    } else if (e == EINVAL && (ap->is_del || !ap->create)) {
                        /* Kernel rejects the message for an entry that is
                         * already there: updates of NATed entries (6.18
                         * answers EINVAL when the stored binding differs from
                         * the replicated tuple) and deletes of entries that
                         * are already gone. State converges on the next
                         * resync; drop quietly instead of warning per entry. */
                        ct->st.dropped_entries++;
                        ctnl_release_apply(ct, ap);
                    } else {
                        if (e != EEXIST && e != ENOENT && e != EBUSY) {
                            char desc[256];
                            ct_entry_log_tuple(desc, sizeof(desc), &ap->e);
                            hadc_warn("conntrack: apply %s failed (%d): %s",
                                      ap->is_del ? "delete" : "upsert", e, desc);
                            ct->st.dropped_entries++;
                        }
                        ctnl_release_apply(ct, ap);
                    }
                } else {
                    if (e != 0) {
                        if (ct->ctnl_dump_pending && (eseq == ct->ctnl_dump_seq || eseq == 0)) {
                            /* dump request failed/aborted: do not send incomplete snapshot */
                            hadc_warn("conntrack: dump nlerr %d seq=%u dump_seq=%u", e, eseq, ct->ctnl_dump_seq);
                            ctnl_abort_dump(ct);
                            continue;
                        }
                        /* benign races for best-effort sync (already exists/gone) */
                        if (e != EEXIST && e != ENOENT && e != EBUSY)
                            ct->st.dropped_entries++;
                    } else if (ct->ctnl_dump_pending && eseq == ct->ctnl_dump_seq) {
                        /* ACK for dump request; actual end signaled by NLMSG_DONE */
                    }
                }
                continue;
            }
            if(NFNL_SUBSYS_ID(nh->nlmsg_type)!=NFNL_SUBSYS_CTNETLINK) continue;
            /* Rows of an aborted dump still arrive carrying its sequence. They
             * are a partial point-in-time view, not live events: forwarding
             * them as events would replay stale state. A new dump increments
             * the sequence, so the stale rows are dropped until then. */
            if (!ct->ctnl_dump_pending && ct->ctnl_dump_seq != 0 &&
                nh->nlmsg_seq == ct->ctnl_dump_seq)
                continue;
            uint16_t mtype_raw = nh->nlmsg_type & 0x00ff;
            /* Kernel dump rows reuse IPCTNL_MSG_CT_NEW and carry the dump
             * request's seq; live multicast events carry seq 0. Treating dump
             * rows as events fills the event buffer, discards the dump and
             * sends an empty SNAPSHOT_END that wipes slave state. */
            bool dump_row = ct->ctnl_dump_pending && !ct->ctnl_dump_aborted &&
                            nh->nlmsg_seq == ct->ctnl_dump_seq;
            bool event_msg = !dump_row &&
                             (mtype_raw == IPCTNL_MSG_CT_NEW || mtype_raw == IPCTNL_MSG_CT_DELETE);
            bool is_ct_new_msg = !dump_row && mtype_raw == IPCTNL_MSG_CT_NEW;
            hadc_ct_entry_v1_t e; bool del=false; uint32_t ct_id=0;
            if(!parse_ct_entry_v4(nh,&e,&del,&ct_id)) continue;
            const char *reason=NULL;
            bool keep = true;
            if(ct->non_local_only && !classify_non_local(ct,&e,&reason)) keep=false;
            if(!ct->include_related && (e.flags&2)) { keep=false; if(!reason) reason="related"; }
            /* Never filter deletes with the create-time policy: an entry that
             * stops matching (VIP moved, lease renewed) must still be removed
             * on replicas. A delete for untracked state is a cheap no-op. */
            if(!keep && !del) {
                /* Count live events only: dump rows repeat every snapshot and
                 * would swamp the counter with the same long-lived entries. */
                if (ct->role == HADC_ROLE_MASTER && event_msg)
                    ct_note_filter_drop(ct, reason);
                continue;
            }
            if(ct->role==HADC_ROLE_MASTER){
                if (ct->ctnl_dump_pending && !ct->ctnl_dump_aborted && event_msg) {
                    /* Buffer live events during snapshot dump; replay after successful
                     * dump completion to preserve ordering (snapshot then events). */
                    if (ct->dump_event_count < HADC_CT_DUMP_EVENT_BUF_MAX) {
                        ct->dump_event_buf[ct->dump_event_count].e = e;
                        ct->dump_event_buf[ct->dump_event_count].is_del = del;
                        ct->dump_event_count++;
                    } else if (!ct->dump_event_overflow) {
                        ct->dump_event_overflow = true;
                        ct->st.dropped_entries++;
                    }
                    continue;
                }
                if (dump_row && !del) {
                    master_queue_entry_all(ct, HADC_CT_MSG_SNAPSHOT_ENTRY, &e, NULL);
                    if (ct->timer_sync_interval_s > 0) {
                        hadc_ct_shadow_ent_t *s = shadow_find(ct, &e);
                        if (s) { s->e = e; s->timer_dirty = false; s->updated_ms = (uint64_t)hadc_now_ms(); }
                        else {
                            hadc_ct_shadow_ent_t *ns = shadow_alloc_slot(ct, &e);
                            if (ns) { ns->e = e; ns->updated_ms = (uint64_t)hadc_now_ms(); ns->valid = true; ns->seen_in_snapshot = false; ns->timer_dirty = false; shadow_link(ct, ns); }
                        }
                    }
                    continue;
                }
                if (dump_row && del) {
                    e.flags |= 8;
                    master_queue_entry_all(ct, HADC_CT_MSG_DELETE, &e, NULL);
                    {
                        hadc_ct_shadow_ent_t *s = shadow_find(ct, &e);
                        if (s) shadow_invalidate(ct, s);
                    }
                    continue;
                }
                if (del) {
                    e.flags |= 8;
                    master_queue_entry_all(ct, HADC_CT_MSG_DELETE, &e, NULL);
                    {
                        hadc_ct_shadow_ent_t *s = shadow_find(ct, &e);
                        if (s) shadow_invalidate(ct, s);
                    }
                    continue;
                }
                if (ct->timer_sync_interval_s > 0 && is_ct_new_msg) {
                    /* Batch non-state-changing updates (timer refreshes). */
                    hadc_ct_shadow_ent_t *shadow = shadow_find(ct, &e);
                    if (shadow && !ct_entry_significant_change(&shadow->e, &e)) {
                        shadow->e = e;
                        shadow->timer_dirty = true;
                        shadow->updated_ms = (uint64_t)hadc_now_ms();
                        continue;
                    }
                    if (shadow) {
                        shadow->e = e;
                        shadow->timer_dirty = false;
                        shadow->updated_ms = (uint64_t)hadc_now_ms();
                    } else {
                        shadow_mark_dirty(ct, &e);
                        hadc_ct_shadow_ent_t *s2 = shadow_find(ct, &e);
                        if (s2) s2->timer_dirty = false;
                    }
                    master_queue_entry_all(ct, HADC_CT_MSG_UPSERT, &e, NULL);
                    continue;
                }
                /* timer-sync disabled or non-CT_NEW: send immediately */
                master_queue_entry_all(ct, HADC_CT_MSG_UPSERT, &e, NULL);
                continue;
            }
            /* slaves receive authoritative state over TCP; ignore local ctnl events */
        }
    }
}

static void refresh_owned_addrs_locked(struct hadc_conntrack *ct, hadc_ctx_t *ctx)
{
    /* Rebuild base (VIP/lease) + getifaddrs view. Netlink addr events keep this
     * fresh between periodic refreshes; do not request a dump on every refresh to
     * avoid rtnetlink request/response churn. */
    refresh_owned_addrs_getifaddrs(ct, ctx);
}

static bool probe_cthelper_sip(void)
{
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (fd < 0)
        return false;
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return false;
    }

    struct {
        struct nlmsghdr nh;
        struct nfgenmsg nf;
    } req;
    memset(&req, 0, sizeof(req));
    req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(req.nf));
    req.nh.nlmsg_type = (NFNL_SUBSYS_CTHELPER << 8) | NFNL_MSG_CTHELPER_GET;
    req.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    req.nh.nlmsg_seq = 1;
    req.nf.nfgen_family = AF_UNSPEC;
    req.nf.version = NFNETLINK_V0;
    if (send(fd, &req, req.nh.nlmsg_len, 0) < 0) {
        close(fd);
        return false;
    }

    bool found = false;
    uint64_t deadline = (uint64_t)hadc_now_ms() + 150;
    while ((uint64_t)hadc_now_ms() < deadline && !found) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN };
        int pr = poll(&pfd, 1, 50);
        if (pr <= 0) continue;
        char buf[4096];
        ssize_t n = recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
        if (n <= 0) break;
        for (struct nlmsghdr *nh = (struct nlmsghdr *)buf; NLMSG_OK(nh, (unsigned)n); nh = NLMSG_NEXT(nh, n)) {
            if (nh->nlmsg_type == NLMSG_DONE) { close(fd); return found; }
            if (nh->nlmsg_type == NLMSG_ERROR) continue;
            if (NFNL_SUBSYS_ID(nh->nlmsg_type) != NFNL_SUBSYS_CTHELPER) continue;
            struct nfgenmsg *nfmsg = NLMSG_DATA(nh);
            struct nlattr *attr = (struct nlattr *)((char *)nfmsg + NLMSG_ALIGN(sizeof(*nfmsg)));
            int alen = (int)nh->nlmsg_len - (int)NLMSG_SPACE(sizeof(*nfmsg));
            for (struct nlattr *a = attr; HADC_NLA_OK(a, alen); ) {
                if (a->nla_type == NFCTH_NAME) {
                    int dl = HADC_NLA_DATALEN(a);
                    if (dl > 0) {
                        char name[32];
                        int c = dl < (int)sizeof(name) - 1 ? dl : (int)sizeof(name) - 1;
                        memcpy(name, HADC_NLA_DATA(a), c);
                        name[c] = '\0';
                        if (strstr(name, "sip"))
                            found = true;
                    }
                }
                int _sz = NLA_ALIGN(a->nla_len);
                alen -= _sz;
                a = (struct nlattr *)((char *)a + _sz);
            }
        }
    }
    close(fd);
    return found;
}

typedef struct {
    bool sip_helper_on;
    bool helper_mod;
    bool conntrack_available;
} hadc_helper_probe_t;

static hadc_helper_probe_t probe_helper_files(bool enabled)
{
    hadc_helper_probe_t probe = {false, false, false};
    if (!enabled)
        return probe;

    FILE *f = fopen("/proc/sys/net/netfilter/nf_conntrack_helper", "r");
    if (f) {
        int v = 0;
        if (fscanf(f, "%d", &v) == 1)
            probe.sip_helper_on = (v != 0);
        fclose(f);
    }
    f = fopen("/proc/modules", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            if (strncmp(line, "nf_conntrack_sip", 16) == 0 ||
                strncmp(line, "nf_nat_sip", 10) == 0) {
                probe.helper_mod = true;
                break;
            }
        }
        fclose(f);
    }
    probe.conntrack_available = (access("/proc/net/nf_conntrack", R_OK) == 0);
    return probe;
}

static void refresh_helper_cache_locked(struct hadc_conntrack *ct, bool nl_helper,
                                        const hadc_helper_probe_t *probe)
{
    /* SIP/VoIP helper status cache; nfnetlink probe result supplied by caller
     * (probe can block briefly and must not run under ct->lock). */
    ct->last_helper_refresh_ms = (uint64_t)hadc_now_ms();
    if (ct->sip_mode == HADC_CT_SIP_OFF) {
        ct->st.sip_helper = HADC_CT_HELPER_UNAVAILABLE;
        snprintf(ct->st.sip_helper_reason, sizeof(ct->st.sip_helper_reason), "disabled");
        return;
    }

    if (nl_helper || probe->helper_mod || probe->sip_helper_on) {
        ct->st.sip_helper = HADC_CT_HELPER_AVAILABLE;
        snprintf(ct->st.sip_helper_reason, sizeof(ct->st.sip_helper_reason),
                 "sip helper (nl=%d mod=%d sys=%d)",
                 nl_helper ? 1 : 0, probe->helper_mod ? 1 : 0, probe->sip_helper_on ? 1 : 0);
    } else if (probe->conntrack_available) {
        ct->st.sip_helper = ct->sip_mode == HADC_CT_SIP_REQUIRE ? HADC_CT_HELPER_DEGRADED : HADC_CT_HELPER_UNKNOWN;
        snprintf(ct->st.sip_helper_reason, sizeof(ct->st.sip_helper_reason),
                 "conntrack available, sip helper not detected");
    } else {
        ct->st.sip_helper = ct->sip_mode == HADC_CT_SIP_REQUIRE ? HADC_CT_HELPER_DEGRADED : HADC_CT_HELPER_UNKNOWN;
        snprintf(ct->st.sip_helper_reason, sizeof(ct->st.sip_helper_reason),
                 "helper status unavailable (nfnetlink/proc probe)");
    }
}

static void snapshot_config_locked(struct hadc_conntrack *ct, hadc_ctx_t *ctx)
{
    ct->enabled = ctx->conf.conntrack_sync.enabled;
    if (ct->enabled && ct_tables_ensure(ct) < 0) {
        hadc_err("conntrack: cannot allocate sync tables; sync disabled");
        ct->enabled = false;
    }
    ct->port = ctx->conf.conntrack_sync.port;
    ct->max_queue_entries = ctx->conf.conntrack_sync.max_queue_entries;
    ct->snapshot_on_connect = ctx->conf.conntrack_sync.snapshot_on_connect;
    ct->resync_interval_s = ctx->conf.conntrack_sync.resync_interval_s;
    ct->timer_sync_interval_s = ctx->conf.conntrack_sync.timer_sync_interval_s;
    ct->non_local_only = ctx->conf.conntrack_sync.filter.non_local_only;
    ct->include_related = ctx->conf.conntrack_sync.filter.include_related;
    ct->exclude_loopback = ctx->conf.conntrack_sync.filter.exclude_loopback;
    ct->sip_mode = (int)ctx->conf.conntrack_sync.helpers.sip;
    ct->helper_cache_refresh_s = ctx->conf.conntrack_sync.helpers.cache_refresh_s;
    ct->slave_apply_mode = (int)ctx->conf.conntrack_sync.apply.slave_apply;
    ct->max_entry_age_s = ctx->conf.conntrack_sync.apply.max_entry_age_s;
    ct->upsert_fixes = ctx->conf.conntrack_sync.apply.upsert_fixes;
    ct->debug_port = ctx->conf.conntrack_sync.apply.debug_port;
    ct->role = ctx->role;
    snprintf(ct->self, sizeof(ct->self), "%s", ctx->conf.self);
    snprintf(ct->interface, sizeof(ct->interface), "%s", ctx->conf.interface);
    ct->n_managed_ifaces = 0;
    for (size_t i = 0; i < ctx->conf.cluster.n_ifaces && ct->n_managed_ifaces < HADC_CLUSTER_IF_MAX; i++)
        snprintf(ct->managed_ifaces[ct->n_managed_ifaces++], HADC_IFNAME_MAX, "%s",
                 ctx->conf.cluster.ifaces[i].interface);
    ct->n_base_addrs = 0;
    for (size_t i = 0; i < ctx->conf.cluster.n_ifaces && ct->n_base_addrs < HADC_CT_MAX_OWNED; i++) {
        const hadc_cluster_if_t *ci = &ctx->conf.cluster.ifaces[i];
        for (size_t j = 0; j < ci->n_addrs && ct->n_base_addrs < HADC_CT_MAX_OWNED; j++)
            ct->base_addrs[ct->n_base_addrs++] = ci->addrs[j].address;
    }
    if (ct->n_base_addrs < HADC_CT_MAX_OWNED)
        ct->base_addrs[ct->n_base_addrs++] = ctx->lease.address;
    ct->self_sync.s_addr = 0;
    for (size_t i = 0; i < ctx->conf.n_members; i++) {
        if (!strcmp(ctx->conf.members[i].id, ctx->conf.self)) {
            ct->self_sync = ctx->conf.members[i].sync_address;
            break;
        }
    }

    size_t n = 0;
    if (ct->peers) {
        for (size_t i = 0; i < ctx->conf.n_members && n < HADC_MEMBERS_MAX; i++) {
            const hadc_member_t *m = &ctx->conf.members[i];
            if (!strcmp(m->id, ctx->conf.self))
                continue;
            hadc_ct_peer_t *p = &ct->peers[n];
            bool same = p->in_use && !strcmp(p->id, m->id) && p->addr.s_addr == m->sync_address.s_addr;
            if (!same) {
                close_peer(p);
                memset(p, 0, sizeof(*p));
                p->fd = -1;
                snprintf(p->id, sizeof(p->id), "%s", m->id);
                p->addr = m->sync_address;
            }
            p->in_use = true;
            n++;
        }
        for (size_t i = n; i < HADC_MEMBERS_MAX; i++) {
            close_peer(&ct->peers[i]);
            memset(&ct->peers[i], 0, sizeof(ct->peers[i]));
            ct->peers[i].fd = -1;
        }
    }
    ct->n_peers = n;
    refresh_owned_addrs_locked(ct, ctx);
    ct->st.enabled = ct->enabled;
    ct->st.peer_count = (int)n;
    ct->st.originating = ct->enabled && ct->role == HADC_ROLE_MASTER;
    ct->st.replica = ct->enabled && ct->role == HADC_ROLE_SLAVE;
}

static int ensure_listen(struct hadc_conntrack *ct)
{
    if (!ct->enabled || ct->self_sync.s_addr == 0 || ct->port == 0)
        return -1;
    if (ct->listen_fd >= 0) {
        if (ct->listen_port == ct->port && ct->listen_addr.s_addr == ct->self_sync.s_addr)
            return 0;
        /* Reloaded port/address: rebind (runs in the worker, before the poll
         * set is rebuilt, so no stale fd is registered). */
        close(ct->listen_fd);
        ct->listen_fd = -1;
    }
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    int one = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(ct->port), .sin_addr = ct->self_sync };
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }
    ct->listen_fd = fd;
    ct->listen_port = ct->port;
    ct->listen_addr = ct->self_sync;
    {
        char abuf[INET_ADDRSTRLEN];
        hadc_info("conntrack: listening on %s:%u", hadc_ipv4_format(ct->self_sync, abuf, sizeof(abuf)), (unsigned)ct->port);
    }
    return 0;
}

static int peer_flush_partial(struct hadc_conntrack *ct, hadc_ct_peer_t *p)
{
    if (!p || p->fd < 0) return -1;
    while (p->tx_partial_off < p->tx_partial_len) {
        ssize_t w = write(p->fd, p->tx_partial + p->tx_partial_off, p->tx_partial_len - p->tx_partial_off);
        if (w < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                return 0;
            return -1;
        }
        if (w == 0) return 0;
        p->tx_partial_off += (size_t)w;
        p->last_send_ms = (uint64_t)hadc_now_ms();
    }
    if (!p->tx_partial_counted) {
        ct->st.tx_frames++;
        if (p->tx_partial_type == HADC_CT_MSG_SNAPSHOT_ENTRY ||
            p->tx_partial_type == HADC_CT_MSG_UPSERT ||
            p->tx_partial_type == HADC_CT_MSG_DELETE)
            ct->st.tx_entries++;
    }
    p->tx_partial_len = 0;
    p->tx_partial_off = 0;
    p->tx_partial_type = 0;
    p->tx_partial_counted = false;
    return 1;
}

static int send_frame(struct hadc_conntrack *ct, hadc_ct_peer_t *p, uint8_t type, uint16_t flags, const void *payload, uint32_t len)
{
    if (!p || p->fd < 0)
        return -1;
    if (len > HADC_CT_MAX_FRAME)
        return -1;
    if (p->tx_partial_len > 0) {
        int pr = peer_flush_partial(ct, p);
        if (pr <= 0) return pr; /* pending/error; cannot interleave */
    }
    hadc_ct_hdr_t h;
    memset(&h, 0, sizeof(h));
    h.magic[0] = HADC_CT_MAGIC0; h.magic[1] = HADC_CT_MAGIC1;
    h.magic[2] = HADC_CT_MAGIC2; h.magic[3] = HADC_CT_MAGIC3;
    h.ver = HADC_CT_VER;
    h.type = type;
    h.flags = htons(flags);
    h.len = htonl(len);
    h.seq = htonl(++p->tx_seq);
    h.ack_seq = htonl(p->rx_seq);
    memcpy(p->tx_partial, &h, sizeof(h));
    if (len && payload) memcpy(p->tx_partial + sizeof(h), payload, len);
    p->tx_partial_len = sizeof(h) + len;
    p->tx_partial_off = 0;
    p->tx_partial_type = type;
    p->tx_partial_counted = false;
    return peer_flush_partial(ct, p);
}

static void txq_clear(hadc_ct_peer_t *p)
{
    p->txq_head = p->txq_tail = p->txq_count = 0;
}

static int txq_push(struct hadc_conntrack *ct, hadc_ct_peer_t *p, uint8_t type, uint16_t flags,
                    const void *payload, uint32_t len)
{
    if (!p) return -1;
    if (len > sizeof(((hadc_ct_txop_t*)0)->data)) return -1;
    uint32_t cap = ct->max_queue_entries ? ct->max_queue_entries : HADC_CT_TXQ_MAX;
    if (cap > HADC_CT_TXQ_MAX) cap = HADC_CT_TXQ_MAX;
    if (p->txq_count >= HADC_CT_TXQ_MAX || p->txq_count >= cap) {
        ct->st.queue_drops++;
        p->drops++;
        p->need_resync = true;
        return -1;
    }
    hadc_ct_txop_t *op = &p->txq[p->txq_tail];
    op->type = type;
    op->flags = flags;
    op->len = len;
    if (len && payload) memcpy(op->data, payload, len);
    p->txq_tail = (p->txq_tail + 1) % HADC_CT_TXQ_MAX;
    p->txq_count++;
    return 0;
}

static void peer_flush_tx(struct hadc_conntrack *ct, hadc_ct_peer_t *p)
{
    if (!p || !p->connected) return;
    if (p->tx_partial_len > 0) {
        int pr = peer_flush_partial(ct, p);
        if (pr <= 0) {
            if (pr < 0) close_peer(p);
            return;
        }
    }
    while (p->txq_count > 0) {
        hadc_ct_txop_t *op = &p->txq[p->txq_head];
        int rc = send_frame(ct, p, op->type, op->flags, op->len ? op->data : NULL, op->len);
        if (rc < 0) { close_peer(p); return; }
        if (rc == 0) return; /* would block or partial buffered */
        p->txq_head = (p->txq_head + 1) % HADC_CT_TXQ_MAX;
        p->txq_count--;
    }
}

/* The entry record mixes host-order fields with network-order addresses and
 * ports, so a raw memcpy only works when every node shares a byte order.
 * Peers negotiate "entry_ver": 2 in the HELLO handshake; then every
 * multi-byte field is serialized in network order. Peers that do not
 * advertise it keep the legacy raw layout, so mixed-version clusters still
 * interoperate. */
static void ct_entry_encode(uint8_t *dst, const hadc_ct_entry_v1_t *e, bool v2)
{
    hadc_ct_entry_v1_t t = *e;
    if (v2) {
        t.status = htonl(t.status);
        t.timeout_s = htonl(t.timeout_s);
        t.mark = htonl(t.mark);
        t.zone = htonl(t.zone);
        t.orig_src = htonl(t.orig_src);
        t.orig_dst = htonl(t.orig_dst);
        t.orig_sport = htons(t.orig_sport);
        t.orig_dport = htons(t.orig_dport);
        t.repl_src = htonl(t.repl_src);
        t.repl_dst = htonl(t.repl_dst);
        t.repl_sport = htons(t.repl_sport);
        t.repl_dport = htons(t.repl_dport);
        t.nat_src_ip = htonl(t.nat_src_ip);
        t.nat_dst_ip = htonl(t.nat_dst_ip);
        t.nat_src_port = htons(t.nat_src_port);
        t.nat_dst_port = htons(t.nat_dst_port);
        t.seqadj_orig_correction_pos = htonl(t.seqadj_orig_correction_pos);
        t.seqadj_orig_offset_before = (int32_t)htonl((uint32_t)t.seqadj_orig_offset_before);
        t.seqadj_orig_offset_after = (int32_t)htonl((uint32_t)t.seqadj_orig_offset_after);
        t.seqadj_repl_correction_pos = htonl(t.seqadj_repl_correction_pos);
        t.seqadj_repl_offset_before = (int32_t)htonl((uint32_t)t.seqadj_repl_offset_before);
        t.seqadj_repl_offset_after = (int32_t)htonl((uint32_t)t.seqadj_repl_offset_after);
    }
    memcpy(dst, &t, sizeof(t));
}

static void ct_entry_decode(hadc_ct_entry_v1_t *out, const uint8_t *src, bool v2)
{
    memcpy(out, src, sizeof(*out));
    if (!v2)
        return;
    out->status = ntohl(out->status);
    out->timeout_s = ntohl(out->timeout_s);
    out->mark = ntohl(out->mark);
    out->zone = ntohl(out->zone);
    out->orig_src = ntohl(out->orig_src);
    out->orig_dst = ntohl(out->orig_dst);
    out->orig_sport = ntohs(out->orig_sport);
    out->orig_dport = ntohs(out->orig_dport);
    out->repl_src = ntohl(out->repl_src);
    out->repl_dst = ntohl(out->repl_dst);
    out->repl_sport = ntohs(out->repl_sport);
    out->repl_dport = ntohs(out->repl_dport);
    out->nat_src_ip = ntohl(out->nat_src_ip);
    out->nat_dst_ip = ntohl(out->nat_dst_ip);
    out->nat_src_port = ntohs(out->nat_src_port);
    out->nat_dst_port = ntohs(out->nat_dst_port);
    out->seqadj_orig_correction_pos = ntohl(out->seqadj_orig_correction_pos);
    out->seqadj_orig_offset_before = (int32_t)ntohl((uint32_t)out->seqadj_orig_offset_before);
    out->seqadj_orig_offset_after = (int32_t)ntohl((uint32_t)out->seqadj_orig_offset_after);
    out->seqadj_repl_correction_pos = ntohl(out->seqadj_repl_correction_pos);
    out->seqadj_repl_offset_before = (int32_t)ntohl((uint32_t)out->seqadj_repl_offset_before);
    out->seqadj_repl_offset_after = (int32_t)ntohl((uint32_t)out->seqadj_repl_offset_after);
}

static int queue_entry(struct hadc_conntrack *ct, hadc_ct_peer_t *p, uint8_t type, const hadc_ct_entry_v1_t *e)
{
    uint8_t buf[sizeof(*e)];
    ct_entry_encode(buf, e, p->wire_v2);
    return txq_push(ct, p, type, 0, buf, (uint32_t)sizeof(buf));
}

static int send_json_msg(struct hadc_conntrack *ct, hadc_ct_peer_t *p, uint8_t type, uint16_t flags, json_t *obj)
{
    char *txt = json_dumps(obj, JSON_COMPACT);
    json_decref(obj);
    if (!txt)
        return -1;
    int rc = send_frame(ct, p, type, flags, txt, (uint32_t)strlen(txt));
    free(txt);
    return rc;
}

static void ct_entry_log_tuple(char *buf, size_t buflen, const hadc_ct_entry_v1_t *e)
{
    if (!buf || buflen == 0) return;
    char os[INET_ADDRSTRLEN] = "", od[INET_ADDRSTRLEN] = "", rs[INET_ADDRSTRLEN] = "", rd[INET_ADDRSTRLEN] = "";
    struct in_addr a;
    a.s_addr = e->orig_src; inet_ntop(AF_INET, &a, os, sizeof(os));
    a.s_addr = e->orig_dst; inet_ntop(AF_INET, &a, od, sizeof(od));
    a.s_addr = e->repl_src; inet_ntop(AF_INET, &a, rs, sizeof(rs));
    a.s_addr = e->repl_dst; inet_ntop(AF_INET, &a, rd, sizeof(rd));
    snprintf(buf, buflen, "proto=%u orig=%s:%u->%s:%u reply=%s:%u->%s:%u zone=%u mark=0x%x",
             (unsigned)e->proto,
             os[0]?os:"0.0.0.0", (unsigned)ntohs(e->orig_sport),
             od[0]?od:"0.0.0.0", (unsigned)ntohs(e->orig_dport),
             rs[0]?rs:"0.0.0.0", (unsigned)ntohs(e->repl_sport),
             rd[0]?rd:"0.0.0.0", (unsigned)ntohs(e->repl_dport),
             (unsigned)e->zone, (unsigned)e->mark);
}

/* Debug instrumentation: at info level, log the full wire record on both sides
 * and at the kernel apply for one configured port.  Lets a failover capture
 * show whether a bad tuple originated with the sender or the applier. */
static const char *ct_msg_name(uint8_t type)
{
    switch (type) {
    case HADC_CT_MSG_SNAPSHOT_ENTRY: return "snapshot";
    case HADC_CT_MSG_UPSERT: return "upsert";
    case HADC_CT_MSG_DELETE: return "delete";
    default: return "other";
    }
}

static void ct_debug_ip(char *buf, size_t buflen, uint32_t addr)
{
    struct in_addr a = { .s_addr = addr };
    if (!addr || !inet_ntop(AF_INET, &a, buf, buflen))
        snprintf(buf, buflen, "-");
}

static void ct_debug_entry(const struct hadc_conntrack *ct, const char *tag,
                           const hadc_ct_entry_v1_t *e)
{
    if (!ct || !e || !ct->debug_port)
        return;
    uint16_t os = (uint16_t)ntohs(e->orig_sport), ds = (uint16_t)ntohs(e->orig_dport);
    uint16_t rs = (uint16_t)ntohs(e->repl_sport), rd = (uint16_t)ntohs(e->repl_dport);
    if (os != ct->debug_port && ds != ct->debug_port &&
        rs != ct->debug_port && rd != ct->debug_port)
        return;
    char desc[256];
    ct_entry_log_tuple(desc, sizeof(desc), e);
    char nsi[INET_ADDRSTRLEN], ndi[INET_ADDRSTRLEN];
    ct_debug_ip(nsi, sizeof(nsi), e->nat_src_ip);
    ct_debug_ip(ndi, sizeof(ndi), e->nat_dst_ip);
    hadc_info("conntrack debug %s: %s proto=%u ct_kind=%u flags=0x%x status=0x%x timeout=%u "
              "nat_src=%s:%u nat_dst=%s:%u seqadj_o=%d/%d",
              tag, desc, (unsigned)e->proto, (unsigned)e->ct_kind, (unsigned)e->flags,
              (unsigned)e->status, (unsigned)e->timeout_s,
              nsi, (unsigned)ntohs(e->nat_src_port),
              ndi, (unsigned)ntohs(e->nat_dst_port),
              (int)e->seqadj_orig_offset_before, (int)e->seqadj_orig_offset_after);
}

static void send_hello(struct hadc_conntrack *ct, hadc_ct_peer_t *p)
{
    if (!p || !p->connected || p->hello_sent)
        return;
    if (p->tx_partial_len > 0) {
        int pr = peer_flush_partial(ct, p);
        if (pr <= 0) { if (pr < 0) close_peer(p); return; }
    }
    json_t *o = json_pack("{s:s,s:s,s:i,s:b,s:b,s:i,s:i}", "node", ct->self,
                              "role", hadc_role_name(ct->role),
                          "gen", (int)ct->generation,
                          "snapshot", ct->snapshot_on_connect,
                          "ipv4_only", true,
                          "ver", HADC_CT_VER,
                          "entry_ver", 2);
    int rc = send_json_msg(ct, p, HADC_CT_MSG_HELLO, 0, o);
    if (rc > 0)
        p->hello_sent = true;
    else if (rc < 0)
        close_peer(p);
    /* rc==0 means buffered/blocked, retry later without marking sent */
}


static hadc_ct_peer_t *peer_by_addr(struct hadc_conntrack *ct, struct in_addr a)
{
    for (size_t i = 0; i < ct->n_peers; i++)
        if (ct->peers[i].in_use && ct->peers[i].addr.s_addr == a.s_addr)
            return &ct->peers[i];
    return NULL;
}


static void stage_or_apply(struct hadc_conntrack *ct, const hadc_ct_entry_v1_t *e, bool del)
{
    /* Shadow state kept for staged apply on promotion and as replica cache. */
    hadc_ct_shadow_ent_t *s = shadow_find(ct, e);
    if (s) {
        if (del) {
            /* Keep the replica state instead of discarding it: the master may
             * be tearing down its own flow during a handoff, and a promoting
             * node still needs these NAT/conntrack tuples. The kernel entry is
             * removed by handle_frame(); prune_shadow() expires this after the
             * grace window. */
            s->pending_del = true;
            s->deleted_ms = (uint64_t)hadc_now_ms();
            /* A delete received during a dump is part of that snapshot view;
             * without this the SNAPSHOT_END pass counts it again as extra and
             * drops the shadow entry before the delete grace expires. */
            s->seen_in_snapshot = ct->rx_snapshot_active;
            s->timer_dirty = false;
            ct->st.applied_entries++;
        } else {
            s->e = *e;
            s->updated_ms = (uint64_t)hadc_now_ms();
            s->seen_in_snapshot = ct->rx_snapshot_active;
            s->timer_dirty = false;
            s->pending_del = false;
            s->deleted_ms = 0;
            ct->st.applied_entries++;
        }
        return;
    }
    if (del)
        return;
    s = shadow_alloc_slot(ct, e);
    if (!s) { ct->st.dropped_entries++; return; }
    s->e = *e;
    s->updated_ms = (uint64_t)hadc_now_ms();
    s->valid = true;
    s->seen_in_snapshot = ct->rx_snapshot_active;
    s->timer_dirty = false;
    shadow_link(ct, s);
    ct->st.applied_entries++;
}

static void handle_frame(struct hadc_conntrack *ct, hadc_ct_peer_t *p, const hadc_ct_hdr_t *h, const uint8_t *payload)
{
    uint32_t len = ntohl(h->len);
    p->rx_seq = ntohl(h->seq);
    p->last_seen_ms = (uint64_t)hadc_now_ms();
    ct->st.rx_frames++;
    if (h->type == HADC_CT_MSG_HELLO) {
        p->hello_ok = true;
        if (payload && len > 0) {
            json_error_t jerr; json_t *jo = json_loadb((const char *)payload, len, 0, &jerr);
            if (jo) {
                const char *pr = json_string_value(json_object_get(jo, "role"));
                p->peer_is_master = pr && strcmp(pr, "master") == 0;
                json_t *ev = json_object_get(jo, "entry_ver");
                if (ev && json_is_integer(ev) && json_integer_value(ev) >= 2)
                    p->wire_v2 = true;
                json_decref(jo);
            }
        }
        json_t *o = json_pack("{s:s,s:s,s:i,s:s,s:i}", "node", ct->self,
                          "role", hadc_role_name(ct->role),
                              "gen", (int)ct->generation, "ack", "ok", "entry_ver", 2);
        (void)send_json_msg(ct, p, HADC_CT_MSG_HELLO_ACK, 0, o);
        if (ct->role == HADC_ROLE_SLAVE && ct->snapshot_on_connect)
            (void)send_json_msg(ct, p, HADC_CT_MSG_RESYNC_REQ, HADC_CT_F_RESYNC, json_object());
        return;
    }
    if (h->type == HADC_CT_MSG_HELLO_ACK) {
        p->hello_ok = true;
        if (payload && len > 0) {
            json_error_t jerr; json_t *jo = json_loadb((const char *)payload, len, 0, &jerr);
            if (jo) {
                const char *pr = json_string_value(json_object_get(jo, "role"));
                p->peer_is_master = pr && strcmp(pr, "master") == 0;
                json_t *ev = json_object_get(jo, "entry_ver");
                if (ev && json_is_integer(ev) && json_integer_value(ev) >= 2)
                    p->wire_v2 = true;
                json_decref(jo);
            }
        }
        return;
    }
    if (h->type == HADC_CT_MSG_KEEPALIVE) return;
    if (h->type == HADC_CT_MSG_ERROR && (ntohs(h->flags) & HADC_CT_F_SNAPSHOT)) {
        /* Master aborted a dump: leave snapshot state without pruning from an
         * incomplete view, and ask for a fresh one on the next opportunity. */
        if (ct->role == HADC_ROLE_SLAVE) {
            ct->rx_snapshot_active = false;
            ct->compare_in_progress = false;
            ct->compare_requested = false;
            /* need_resync is read by master-side replication; the slave's
             * resync path uses slave_resync_requested. */
            ct->slave_resync_requested = true;
            hadc_dbg("conntrack: snapshot aborted by %s; will request resync", p->id);
        }
        return;
    }
    if (h->type == HADC_CT_MSG_SNAPSHOT_BEGIN) {
        if (ct->role == HADC_ROLE_SLAVE) {
            ct->rx_snapshot_active = true;
            ct->compare_in_progress = true;
            ct->compare_started_ms = (uint64_t)hadc_now_ms();
            ct->compare_dropped_base = ct->st.dropped_entries;
            ct->compare_missing_on_slave = 0;
            ct->compare_extra_on_slave = 0;
            ct->compare_extra_kept = 0;
            ct->compare_apply_failed = 0;
            ct->compare_matched = 0;
            ct->compare_gen = ct->generation;
            snprintf(ct->compare_master, sizeof(ct->compare_master), "%s", p->id[0] ? p->id : "");
            if (payload && len > 0) {
                json_error_t jerr; json_t *jo = json_loadb((const char *)payload, len, 0, &jerr);
                if (jo) {
                    json_int_t g = json_integer_value(json_object_get(jo, "gen"));
                    if (g > 0) ct->compare_gen = (uint32_t)g;
                    json_decref(jo);
                }
            }
            for (size_t i = 0; i < ct->n_shadow; i++)
                ct->shadow[i].seen_in_snapshot = false;
        }
        return;
    }
    if (h->type == HADC_CT_MSG_SNAPSHOT_END) {
        if (ct->role == HADC_ROLE_SLAVE && ct->rx_snapshot_active) {
            bool recent_handoff = ct->slave_recent_master_handoff;
            uint32_t extra = 0;
            uint32_t extra_kept = 0;
            uint32_t extra_pending = 0;
            uint32_t removed = 0;
            for (size_t i = 0; i < ct->n_shadow; i++) {
                hadc_ct_shadow_ent_t *s = &ct->shadow[i];
                if (!s->valid || s->seen_in_snapshot)
                    continue;
                if (s->pending_del) {
                    if (recent_handoff) {
                        /* A delete may race a handoff; keep the grace state so
                         * a promotion can still install it. */
                        extra_pending++;
                        continue;
                    }
                    /* The master's complete snapshot confirms the removal, so
                     * account for it as such instead of leaving it pending. */
                    removed++;
                    shadow_invalidate(ct, s);
                    continue;
                }
                char desc[256];
                ct_entry_log_tuple(desc, sizeof(desc), &s->e);
                if (recent_handoff) {
                    /* recent master handoff: entry missing from master's snapshot */
                    extra_kept++;
                    s->seen_in_snapshot = true; /* avoid repeated reports for this snapshot cycle */
                    s->updated_ms = (uint64_t)hadc_now_ms();
                    if (ct->upsert_fixes) {
                        hadc_warn("conntrack: master snapshot missing entry, keeping and reporting fix: %s", desc);
                        if (ct->slave_apply_mode == HADC_CT_APPLY_IMMEDIATE) {
                            if (ct->ctnl_fd < 0) (void)ctnl_open(ct, ct->role == HADC_ROLE_MASTER);
                            (void)ctnl_apply_entry(ct, &s->e, false);
                        }
                        bool reported = false;
                        for (size_t pi = 0; pi < ct->n_peers; pi++) {
                            hadc_ct_peer_t *mp = &ct->peers[pi];
                            if (!mp->connected || !mp->hello_ok || !mp->peer_is_master)
                                continue;
                            uint8_t wbuf[sizeof(s->e)];
                            ct_entry_encode(wbuf, &s->e, mp->wire_v2);
                            int rc = send_frame(ct, mp, HADC_CT_MSG_UPSERT, 0, wbuf, sizeof(wbuf));
                            if (rc >= 0)
                                reported = true;
                        }
                        if (!reported)
                            ct->st.dropped_entries++;
                    } else {
                        hadc_info("conntrack: master snapshot missing entry (upsert fix disabled, not fixed): %s", desc);
                    }
                } else {
                    /* normal snapshot: master is authority, remove stale local/shadow state */
                    extra++; /* counted as an extra that this compare prunes */
                    hadc_dbg("conntrack: master snapshot omits entry, removing stale slave state: %s", desc);
                    shadow_invalidate(ct, s);
                    if (ct->slave_apply_mode == HADC_CT_APPLY_IMMEDIATE) {
                        if (ct->ctnl_fd < 0) (void)ctnl_open(ct, ct->role == HADC_ROLE_MASTER);
                        (void)ctnl_apply_entry(ct, &s->e, true);
                    }
                }
            }
            ct->compare_extra_on_slave = extra;
            ct->compare_extra_kept = extra_kept;
            /* Kernel applies can fail asynchronously (ACK error or retry
             * exhaustion) after the shadow was already updated, so fold the
             * drops observed during this compare into the result: `equal`
             * must not claim convergence while the kernel replica is stale.
             * Applies failing after SNAPSHOT_END still move dropped_entries
             * in the status JSON. */
            uint32_t apply_failed = ct->compare_apply_failed +
                (uint32_t)(ct->st.dropped_entries - ct->compare_dropped_base);
            ct->compare_has_result = true;
            ct->compare_at_ms = (uint64_t)hadc_now_ms();
            ct->compare_last_missing = ct->compare_missing_on_slave;
            ct->compare_last_extra = ct->compare_extra_on_slave;
            ct->compare_last_extra_kept = ct->compare_extra_kept;
            ct->compare_last_extra_pending = extra_pending;
            ct->compare_last_removed = removed;
            ct->compare_last_apply_failed = apply_failed;
            ct->compare_last_matched = ct->compare_matched;
            ct->compare_last_gen = ct->compare_gen;
            snprintf(ct->compare_last_master, sizeof(ct->compare_last_master), "%s", ct->compare_master);
            /* Every shadow entry the snapshot did not mention is accounted for
             * exactly once: extra_on_slave (pruned), extra_kept (retained during
             * a handoff), removed (pending delete confirmed and pruned) or
             * extra_pending (pending delete retained during a handoff). Extras
             * are ordinary conntrack churn, so only a missing entry is worth an
             * info line; the ctl caller gets the full result as JSON. */
            if (ct->compare_last_missing) {
                hadc_info("conntrack: compare vs master %s gen=%u: missing_on_slave=%u extra_on_slave=%u extra_kept=%u extra_pending=%u removed=%u apply_failed=%u matched=%u",
                          ct->compare_last_master[0] ? ct->compare_last_master : "?",
                          (unsigned)ct->compare_last_gen,
                          (unsigned)ct->compare_last_missing,
                          (unsigned)ct->compare_last_extra,
                          (unsigned)ct->compare_last_extra_kept,
                          (unsigned)ct->compare_last_extra_pending,
                          (unsigned)ct->compare_last_removed,
                          (unsigned)ct->compare_last_apply_failed,
                          (unsigned)ct->compare_last_matched);
            } else {
                hadc_dbg("conntrack: compare vs master %s gen=%u: missing_on_slave=%u extra_on_slave=%u extra_kept=%u extra_pending=%u removed=%u apply_failed=%u matched=%u",
                         ct->compare_last_master[0] ? ct->compare_last_master : "?",
                         (unsigned)ct->compare_last_gen,
                         (unsigned)ct->compare_last_missing,
                         (unsigned)ct->compare_last_extra,
                         (unsigned)ct->compare_last_extra_kept,
                         (unsigned)ct->compare_last_extra_pending,
                         (unsigned)ct->compare_last_removed,
                         (unsigned)ct->compare_last_apply_failed,
                         (unsigned)ct->compare_last_matched);
            }
            ct->compare_requested = false;
            ct->compare_in_progress = false;
            ct->rx_snapshot_active = false;
            ct->slave_recent_master_handoff = false;
        }
        return;
    }
    if (h->type == HADC_CT_MSG_RESYNC_REQ) {
        p->need_resync = true;
        p->resyncs++;
        ct->st.resync_count++;
        return;
    }
    if ((h->type == HADC_CT_MSG_SNAPSHOT_ENTRY || h->type == HADC_CT_MSG_UPSERT || h->type == HADC_CT_MSG_DELETE) &&
        ntohl(h->len) >= sizeof(hadc_ct_entry_v1_t)) {
        const hadc_ct_entry_v1_t *e = (const hadc_ct_entry_v1_t *)payload;
        hadc_ct_entry_v1_t decoded;
        if (p->wire_v2) {
            ct_entry_decode(&decoded, payload, true);
            e = &decoded;
        }
        char rxtag[HADC_NODE_ID_MAX + 24];
        snprintf(rxtag, sizeof(rxtag), "rx %s from %s", ct_msg_name(h->type), p->id[0] ? p->id : "peer");
        ct_debug_entry(ct, rxtag, e);
        const char *reason = NULL;
        bool del = (h->type == HADC_CT_MSG_DELETE) || (e->flags & 8);
        if (ct->role == HADC_ROLE_SLAVE) {
            /* The master already applied its own filter before sending, and it
             * is authoritative for what must be replicated. Re-classifying
             * with this node's address set can silently drop entries (e.g. a
             * NATed flow whose local address is currently assigned only on the
             * master). Keep the filter only for non-master senders. */
            bool ok = p->peer_is_master || ct->rx_snapshot_active ||
                      classify_non_local(ct, e, &reason) || !ct->non_local_only;
            if (ok || del) {
                char desc[256] = "";
                /* desc only feeds a DEBUG message on this per-entry path. */
                if (hadc_log_enabled(HADC_LOG_DEBUG))
                    ct_entry_log_tuple(desc, sizeof(desc), e);
                /* Only the dump rows describe the master at dump time. Events
                 * replayed during the window (live UPSERT/DELETE) and timer
                 * syncs are newer than the dump: TCP order guarantees
                 * pre-BEGIN events predate it and post-BEGIN ones follow it,
                 * so judging them against the dump would report false
                 * divergences. They are still applied below. */
                bool in_snap = ct->rx_snapshot_active;
                bool dump_row = in_snap && h->type == HADC_CT_MSG_SNAPSHOT_ENTRY;
                hadc_ct_shadow_ent_t *before = shadow_find(ct, e);
                bool existed = before && before->valid;
                if (dump_row) {
                    if (del) {
                        if (existed)
                            ct->compare_matched++; /* agreed removal */
                    } else if (existed) {
                        /* Tuple equality alone is not agreement: a same-tuple
                         * entry with different NAT/status is a divergence. */
                        if (!ct_entry_significant_change(&before->e, e))
                            ct->compare_matched++;
                        else
                            ct->compare_missing_on_slave++;
                    } else {
                        ct->compare_missing_on_slave++;
                    }
                }
                hadc_dbg("conntrack: synced %s from %s: %s",
                         h->type == HADC_CT_MSG_SNAPSHOT_ENTRY ? "snapshot" : (del ? "delete" : "upsert"),
                         p->id, desc);
                if (ct->slave_apply_mode == HADC_CT_APPLY_IMMEDIATE &&
                    !(del && existed)) {
                    /* Keep the kernel entry when its shadow state is retained:
                     * removing it lets steered packets create a no-NAT tuple
                     * that a later re-apply cannot supersede. */
                    if (ct->ctnl_fd < 0) (void)ctnl_open(ct, ct->role == HADC_ROLE_MASTER);
                    if (ctnl_apply_entry(ct, e, del) < 0 && in_snap)
                        ct->compare_apply_failed++;
                }
                stage_or_apply(ct, e, del);
                ct->st.rx_entries++;
            } else {
                ct_note_filter_drop(ct, reason);
                hadc_dbg("conntrack: drop rx entry from %s reason=%s", p->id, reason ? reason : "filtered");
            }
        } else if (ct->role == HADC_ROLE_MASTER && (h->type == HADC_CT_MSG_UPSERT || h->type == HADC_CT_MSG_DELETE)) {
            bool ok = classify_non_local(ct, e, &reason) || !ct->non_local_only;
            if (ok || del) {
                char desc[256];
                ct_entry_log_tuple(desc, sizeof(desc), e);
                bool apply_fix = ct->upsert_fixes || del;
                if (apply_fix) {
                    hadc_info("conntrack: master accepted %s fix from %s: %s",
                              del ? "delete" : "upsert", p->id, desc);
                    if (ct->ctnl_fd < 0) (void)ctnl_open(ct, ct->role == HADC_ROLE_MASTER);
                    (void)ctnl_apply_entry(ct, e, del);
                    if (del) {
                        hadc_ct_shadow_ent_t *s = shadow_find(ct, e);
                        if (s) shadow_invalidate(ct, s);
                    } else {
                        hadc_ct_shadow_ent_t *s = shadow_find(ct, e);
                        if (s) {
                            s->e = *e;
                            s->timer_dirty = false;
                            s->updated_ms = (uint64_t)hadc_now_ms();
                            s->pending_del = false;
                            s->deleted_ms = 0;
                        } else {
                            s = shadow_alloc_slot(ct, e);
                            if (s) {
                                s->e = *e;
                                s->updated_ms = (uint64_t)hadc_now_ms();
                                s->valid = true;
                                s->seen_in_snapshot = false;
                                s->timer_dirty = false;
                                shadow_link(ct, s);
                            }
                        }
                    }
                    master_queue_entry_all(ct, del ? HADC_CT_MSG_DELETE : HADC_CT_MSG_UPSERT, e, p);
                } else {
                    hadc_info("conntrack: master received upsert fix from %s (disabled, not fixed): %s", p->id, desc);
                }
                ct->st.rx_entries++;
            } else {
                ct_note_filter_drop(ct, reason);
                hadc_dbg("conntrack: drop master fix from %s reason=%s", p->id, reason ? reason : "filtered");
            }
        }
        return;
    }
}

static void peer_rx(struct hadc_conntrack *ct, hadc_ct_peer_t *p)
{
    for (;;) {
        /* Compress consumed prefix only when it is large enough to matter:
         * shifting the whole buffer after every frame was O(n^2) per read. */
        if (p->rxhead == p->rxlen) {
            p->rxhead = p->rxlen = 0;
        } else if (p->rxhead >= sizeof(p->rxbuf) / 2) {
            size_t keep = p->rxlen - p->rxhead;
            memmove(p->rxbuf, p->rxbuf + p->rxhead, keep);
            p->rxhead = 0;
            p->rxlen = keep;
        }

        size_t avail = sizeof(p->rxbuf) - p->rxlen;
        if (avail == 0) { /* a single frame larger than the buffer */
            close_peer(p);
            return;
        }
        ssize_t r = read(p->fd, p->rxbuf + p->rxlen, avail);
        if (r < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                return;
            close_peer(p);
            return;
        }
        if (r == 0) { close_peer(p); return; }
        p->rxlen += (size_t)r;

        for (;;) {
            size_t pending = p->rxlen - p->rxhead;
            if (pending < sizeof(hadc_ct_hdr_t))
                break;
            hadc_ct_hdr_t *h = (hadc_ct_hdr_t *)(p->rxbuf + p->rxhead);
            if (h->magic[0] != HADC_CT_MAGIC0 || h->magic[1] != HADC_CT_MAGIC1 ||
                h->magic[2] != HADC_CT_MAGIC2 || h->magic[3] != HADC_CT_MAGIC3 || h->ver != HADC_CT_VER) {
                close_peer(p);
                return;
            }
            uint32_t len = ntohl(h->len);
            if (len > HADC_CT_MAX_FRAME) { close_peer(p); return; }
            size_t total = sizeof(hadc_ct_hdr_t) + len;
            if (pending < total)
                break; /* wait for the rest of this frame */
            handle_frame(ct, p, h, p->rxbuf + p->rxhead + sizeof(hadc_ct_hdr_t));
            if (p->fd < 0)
                return;
            p->rxhead += total;
        }
        if (p->rxhead == p->rxlen)
            p->rxhead = p->rxlen = 0;
    }
}

static void accept_peer(struct hadc_conntrack *ct)
{
    for (;;) {
        struct sockaddr_in sa = {0}; socklen_t sl = sizeof(sa);
        int fd = accept4(ct->listen_fd, (struct sockaddr *)&sa, &sl, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (fd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                return;
            return;
        }
        hadc_ct_peer_t *p = peer_by_addr(ct, sa.sin_addr);
        if (!p) {
            close(fd);
            continue; /* only configured cluster peers */
        }
        if (p->fd >= 0)
            close_peer(p);
        p->fd = fd;
        p->connected = true;
        p->accepted = true;
        p->rxlen = 0;
        p->rxhead = 0;
        p->hello_sent = false;
        p->hello_ok = false;
        p->last_seen_ms = (uint64_t)hadc_now_ms();
        {
            char abuf[INET_ADDRSTRLEN];
            hadc_info("conntrack: accepted peer %s from %s", p->id, hadc_ipv4_format(sa.sin_addr, abuf, sizeof(abuf)));
        }
    }
}

static void ensure_master_connections(struct hadc_conntrack *ct)
{
    if (!ct->enabled || ct->role != HADC_ROLE_MASTER)
        return;
    uint64_t t = (uint64_t)hadc_now_ms();
    for (size_t i = 0; i < ct->n_peers; i++) {
        hadc_ct_peer_t *p = &ct->peers[i];
        if (!p->in_use || p->connected || p->fd >= 0)
            continue;
        if (t - p->last_connect_ms < 2000)
            continue;
        p->last_connect_ms = t;
        int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0)
            continue;
        int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(ct->port), .sin_addr = p->addr };
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) == 0 || errno == EINPROGRESS) {
            p->fd = fd;
            p->connected = (errno == 0);
        } else {
            close(fd);
        }
    }
}

static void master_maybe_send_snapshot(struct hadc_conntrack *ct, hadc_ct_peer_t *p)
{
    if (!p || !p->connected || !p->hello_ok) return;
    if (p->snapshot_active)
        return; /* let in-flight snapshot drain/end; do not restart and drop queued entries */
    if (p->tx_partial_len > 0) return; /* don't interleave markers while frame pending */
    if (!p->need_resync && !(ct->snapshot_on_connect && p->tx_seq <= 1))
        return;
    /* Avoid joining a dump mid-stream: wait for idle dump and no active snapshots */
    if (ct->ctnl_dump_pending) { p->need_resync = true; return; }
    for (size_t i = 0; i < ct->n_peers; i++) {
        if (&ct->peers[i] != p && ct->peers[i].connected && ct->peers[i].snapshot_active) {
            p->need_resync = true;
            return;
        }
    }

    if (ct->ctnl_fd < 0) (void)ctnl_open(ct, true);
    if (ct->ctnl_fd < 0) {
        hadc_warn("conntrack: snapshot cannot open ctnl for %s", p->id[0] ? p->id : "peer");
        p->need_resync = true;
        return;
    }

    txq_clear(p);
    p->need_resync = false;
    if (ctnl_request_dump(ct) < 0) {
        hadc_warn("conntrack: snapshot dump request failed for %s", p->id[0] ? p->id : "peer");
        p->need_resync = true;
        return;
    }

    int rc = send_json_msg(ct, p, HADC_CT_MSG_SNAPSHOT_BEGIN, HADC_CT_F_SNAPSHOT | HADC_CT_F_RESYNC,
                           json_pack("{s:i}", "gen", (int)ct->generation));
    if (rc < 0) {
        hadc_warn("conntrack: snapshot begin send failed for %s", p->id[0] ? p->id : "peer");
        ctnl_abort_dump(ct);
        close_peer(p);
        return;
    }
    /* rc==0 means the BEGIN frame is buffered in tx_partial and will flush in
     * order before any snapshot entry. Treat it as sent: aborting here would
     * leave the slave with a BEGIN but no END (the abort path skips peers whose
     * snapshot_active is not yet set). */
    p->snapshot_active = true;
    ct->st.resync_count++;
    hadc_dbg("conntrack: snapshot begin -> %s gen=%u connect=%s",
              p->id[0] ? p->id : "peer", ct->generation,
              (ct->snapshot_on_connect && p->tx_seq <= 1) ? "yes" : "no");
}

static void *conntrack_thread_main(void *arg)
{
    struct hadc_conntrack *ct = arg;
    hadc_info("conntrack: worker thread started (ipv4-only, binary TCP sync)");

    while (1) {
        pthread_mutex_lock(&ct->lock);
        bool stop = ct->stop;
        pthread_mutex_unlock(&ct->lock);
        if (stop)
            break;

        pthread_mutex_lock(&ct->lock);
        uint64_t now = (uint64_t)hadc_now_ms();
        if (ct->enabled && ct->rtnl_fd < 0) {
            if (rtnl_open(ct) == 0)
                rtnl_dump_addrs(ct);
        } else if (!ct->enabled && ct->rtnl_fd >= 0) {
            close(ct->rtnl_fd);
            ct->rtnl_fd = -1;
        }
        bool want_ctnl_events = (ct->enabled && ct->role == HADC_ROLE_MASTER);
        if (!ct->enabled) {
            if (ct->ctnl_fd >= 0) ctnl_close(ct);
        } else if (ct->ctnl_fd >= 0 && ct->ctnl_subscribed != want_ctnl_events && !ct->ctnl_dump_pending) {
            ctnl_close(ct);
        }
        if (ct->enabled && ct->ctnl_fd < 0) {
            /* Open outside ct->lock: socket()/bind() blocks in request_module
             * for seconds when the ctnetlink subsystem module is missing, and
             * holding the lock there stalls every ctl status behind it. Back
             * off after a failure instead of retrying every poll cycle, and
             * warn once per episode so the missing module is visible. */
            bool try_open = (now - ct->ctnl_open_fail_ms >= HADC_CT_CTNL_OPEN_RETRY_MS);
            int new_fd = -1;
            int open_err = 0;
            pthread_mutex_unlock(&ct->lock);
            if (try_open && ctnl_open_fd(want_ctnl_events, &new_fd) != 0)
                open_err = errno;
            pthread_mutex_lock(&ct->lock);
            if (try_open && open_err != 0) {
                ct->ctnl_open_fail_ms = (uint64_t)hadc_now_ms();
                if (!ct->ctnl_open_warned) {
                    ct->ctnl_open_warned = true;
                    hadc_warn("conntrack: ctnl socket open failed (%d): %s "
                              "(ctnetlink subsystem module not loaded?)",
                              open_err, strerror(open_err));
                }
            }
            if (new_fd >= 0) {
                if (ct->ctnl_fd < 0) {
                    ct->ctnl_fd = new_fd;
                    ct->ctnl_subscribed = want_ctnl_events;
                    ct->ctnl_apply_seq = 1;
                    ct_apply_reset(ct);
                    ct->ctnl_open_warned = false;
                } else {
                    close(new_fd);
                }
            }
        }
        /* if dump stuck without completion for too long, recover (best-effort) */
        if (ct->ctnl_dump_pending && ct->ctnl_fd >= 0 && ct->ctnl_dump_start_ms > 0 &&
            now - ct->ctnl_dump_start_ms > 30000) {
            hadc_info("conntrack: ct dump timeout, aborting snapshot and recovering");
            ctnl_abort_dump(ct);
            ctnl_close(ct);
        }
        if (ct->helper_cache_refresh_s &&
            now - ct->last_helper_refresh_ms >= (uint64_t)ct->helper_cache_refresh_s * 1000) {
            int sip_mode = ct->sip_mode;
            pthread_mutex_unlock(&ct->lock);
            bool sip_enabled = sip_mode != HADC_CT_SIP_OFF;
            bool nl_helper = sip_enabled ? probe_cthelper_sip() : false;
            hadc_helper_probe_t probe = probe_helper_files(sip_enabled);
            pthread_mutex_lock(&ct->lock);
            refresh_helper_cache_locked(ct, nl_helper, &probe);
        }
        if (now - ct->last_addr_refresh_ms >= 10000)
            refresh_owned_addrs_locked(ct, ct->ctx);
        /* The poll loop runs at conntrack event rate, not at its timeout: gate
         * the full shadow sweep so it runs once per second under load. */
        if (now - ct->last_prune_ms >= 1000) {
            prune_shadow(ct, now);
            ct->last_prune_ms = now;
        }
        ctnl_apply_retry_tick(ct, now);

        if (ct->enabled) {
            (void)ensure_listen(ct);
        } else {
            if (ct->listen_fd >= 0) { close(ct->listen_fd); ct->listen_fd = -1; }
            if (ct->ctnl_fd >= 0) ctnl_close(ct);
            ct->n_shadow = 0;
            shadow_hash_init(ct);
            ct->rx_snapshot_active = false;
            ct->slave_resync_requested = false;
            ct->slave_recent_master_handoff = false;
            ct->compare_in_progress = false;
            for (size_t i = 0; i < ct->n_peers; i++) {
                ct->peers[i].need_resync = false;
                if (ct->peers[i].fd >= 0 || ct->peers[i].connected)
                    close_peer(&ct->peers[i]);
            }
        }

        if (ct->apply_shadow_pending && ct->role == HADC_ROLE_MASTER) {
            ct->apply_shadow_pending = false;
            apply_shadow_all(ct, false);
        }
        if (ct->enabled && ct->role == HADC_ROLE_MASTER && ct->resync_interval_s > 0 &&
            now - ct->last_resync_ms >= (uint64_t)ct->resync_interval_s * 1000) {
            for (size_t i = 0; i < ct->n_peers; i++) ct->peers[i].need_resync = true;
            ct->last_resync_ms = now;
            ct->st.resync_count++;
        }
        if (ct->enabled && ct->role == HADC_ROLE_MASTER && ct->timer_sync_interval_s > 0 &&
            now - ct->last_timer_sync_ms >= (uint64_t)ct->timer_sync_interval_s * 1000) {
            shadow_flush_timer_dirty(ct);
            ct->last_timer_sync_ms = now;
        }

        ensure_master_connections(ct);
        for (size_t i = 0; i < ct->n_peers; i++) {
            hadc_ct_peer_t *p = &ct->peers[i];
            if (p->fd >= 0 && !p->connected) {
                int err = 0; socklen_t el = sizeof(err);
                if (getsockopt(p->fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0) {
                    p->connected = true;
                    p->last_seen_ms = now;
                } else if (err != 0 && err != EINPROGRESS) {
                    close_peer(p);
                }
            }
            if (p->connected)
                send_hello(ct, p);
            if (p->connected && p->hello_ok && ct->role == HADC_ROLE_MASTER)
                master_maybe_send_snapshot(ct, p);
            if (p->connected && p->hello_ok && ct->role == HADC_ROLE_SLAVE && ct->slave_resync_requested &&
                p->tx_partial_len == 0) {
                int rc = send_json_msg(ct, p, HADC_CT_MSG_RESYNC_REQ, HADC_CT_F_RESYNC, json_object());
                if (rc >= 0)
                    ct->slave_resync_requested = false;
            }
            if (p->connected && p->hello_ok)
                peer_flush_tx(ct, p);
            if (p->connected && p->hello_ok && p->tx_partial_len == 0 && now - p->last_send_ms > 5000)
                (void)send_json_msg(ct, p, HADC_CT_MSG_KEEPALIVE, 0, json_pack("{s:i}", "t", (int)now));
        }

        /* replay buffered live events after successful dump completion, before ending snapshots */
        if (ct->role == HADC_ROLE_MASTER && !ct->ctnl_dump_pending && !ct->ctnl_dump_aborted) {
            if (ct->dump_event_overflow) {
                /* The snapshot was partial: never end it (a slave would prune
                 * on incomplete data), but release each peer's snapshot_active
                 * so need_resync can start a fresh dump. Leaving it set would
                 * wedge the peer forever: no SNAPSHOT_END, no new dump.
                 * Notify before clearing: notify_snapshot_abort() skips peers
                 * whose snapshot_active is already false. */
                notify_snapshot_abort(ct);
                for (size_t i = 0; i < ct->n_peers; i++) {
                    hadc_ct_peer_t *p = &ct->peers[i];
                    if (p->snapshot_active) {
                        p->snapshot_active = false;
                        p->need_resync = true;
                        ct->st.resync_count++;
                    }
                }
                ct->dump_event_count = 0;
                ct->dump_event_overflow = false;
                ct->dump_failed = true; /* suppress SNAPSHOT_END: the dump was partial */
            } else if (ct->dump_event_count > 0) {
                for (size_t di = 0; di < ct->dump_event_count; di++) {
                    hadc_ct_entry_v1_t ee = ct->dump_event_buf[di].e;
                    bool del = ct->dump_event_buf[di].is_del;
                    if (del) ee.flags |= 8;
                    master_queue_entry_all(ct, del ? HADC_CT_MSG_DELETE : HADC_CT_MSG_UPSERT, &ee, NULL);
                }
                ct->dump_event_count = 0;
            }
        }
        /* if a dump finished successfully, close snapshot for peers after queued
         * entries flush; a failed/overflowed dump must never end a snapshot. */
        if (ct->role == HADC_ROLE_MASTER && !ct->ctnl_dump_pending && !ct->dump_failed) {
            for (size_t i = 0; i < ct->n_peers; i++) {
                hadc_ct_peer_t *p = &ct->peers[i];
                if (!p->connected || !p->snapshot_active) continue;
                if (p->need_resync) {
                    /* Entries were dropped while queuing this snapshot (tx
                     * queue full): abort it instead of sending END, or the
                     * slave would prune live entries missing from the
                     * incomplete snapshot. need_resync starts a fresh dump. */
                    (void)send_json_msg(ct, p, HADC_CT_MSG_ERROR, HADC_CT_F_SNAPSHOT, json_object());
                    p->snapshot_active = false;
                    ct->st.resync_count++;
                    continue;
                }
                if (p->txq_count > 0 || p->tx_partial_len > 0) continue;
                int rc = send_json_msg(ct, p, HADC_CT_MSG_SNAPSHOT_END, HADC_CT_F_SNAPSHOT,
                                       json_pack("{s:i}", "gen", (int)ct->generation));
                if (rc > 0) {
                    p->snapshot_active = false;
                    hadc_dbg("conntrack: snapshot end -> %s gen=%u", p->id[0] ? p->id : "peer", ct->generation);
                } else if (rc < 0) {
                    close_peer(p);
                } else {
                    /* partial/buffered: keep active and retry next loop */
                }
            }
        }

        int peers_connected = 0;
        for (size_t i = 0; i < ct->n_peers; i++)
            if (ct->peers[i].connected)
                peers_connected++;
        ct->st.peers_connected = peers_connected;
        ct->st.running = ct->enabled;
        pthread_mutex_unlock(&ct->lock);

        struct pollfd pfds[1 + 1 + 1 + 1 + HADC_MEMBERS_MAX];
        nfds_t nfds = 0;
        int wake_idx = -1, listen_idx = -1, rtnl_idx = -1, ctnl_idx = -1;
        int peer_idx[HADC_MEMBERS_MAX];
        for (size_t i = 0; i < HADC_MEMBERS_MAX; i++) peer_idx[i] = -1;

        pfds[nfds] = (struct pollfd){ .fd = ct->wakefd, .events = POLLIN };
        wake_idx = (int)nfds++;
        pthread_mutex_lock(&ct->lock);
        if (ct->listen_fd >= 0) { listen_idx = (int)nfds; pfds[nfds++] = (struct pollfd){ .fd = ct->listen_fd, .events = POLLIN }; }
        if (ct->rtnl_fd >= 0) { rtnl_idx = (int)nfds; pfds[nfds++] = (struct pollfd){ .fd = ct->rtnl_fd, .events = POLLIN }; }
        if (ct->ctnl_fd >= 0) { ctnl_idx = (int)nfds; pfds[nfds++] = (struct pollfd){ .fd = ct->ctnl_fd, .events = POLLIN }; }
        for (size_t i = 0; i < ct->n_peers; i++) {
            if (ct->peers[i].fd >= 0) {
                short ev = POLLIN | POLLERR | POLLHUP;
                if (ct->peers[i].txq_count > 0 || ct->peers[i].tx_partial_len > 0) ev |= POLLOUT;
                peer_idx[i] = (int)nfds;
                pfds[nfds++] = (struct pollfd){ .fd = ct->peers[i].fd, .events = ev };
            }
        }
        pthread_mutex_unlock(&ct->lock);

        int prc = poll(pfds, nfds, 250);
        if (prc < 0 && errno != EINTR)
            continue;
        if (wake_idx >= 0 && (pfds[wake_idx].revents & POLLIN))
            drain_wake(ct->wakefd);

        pthread_mutex_lock(&ct->lock);
        if (ct->rtnl_fd >= 0 && rtnl_idx >= 0 && (pfds[rtnl_idx].revents & POLLIN))
            drain_rtnl(ct, ct->ctx);
        if (ct->ctnl_fd >= 0 && ctnl_idx >= 0 && (pfds[ctnl_idx].revents & POLLIN))
            drain_ctnl(ct);
        if (ct->listen_fd >= 0 && listen_idx >= 0 && (pfds[listen_idx].revents & POLLIN))
            accept_peer(ct);
        /* try to flush queued snapshot/updates after drain or wakeups */
        for (size_t i = 0; i < ct->n_peers; i++) {
            hadc_ct_peer_t *p = &ct->peers[i];
            if (p->connected && p->hello_ok && (p->txq_count > 0 || p->tx_partial_len > 0))
                peer_flush_tx(ct, p);
        }
        for (size_t i = 0; i < ct->n_peers; i++) {
            hadc_ct_peer_t *p = &ct->peers[i];
            if (p->fd < 0 || peer_idx[i] < 0)
                continue;
            short rev = pfds[peer_idx[i]].revents;
            if (!rev)
                continue;
            if ((rev & POLLOUT) && p->connected)
                peer_flush_tx(ct, p);
            if ((rev & POLLIN) && p->connected)
                peer_rx(ct, p);
            if ((rev & (POLLERR | POLLHUP | POLLNVAL)) && p->fd >= 0)
                close_peer(p);
        }
        pthread_mutex_unlock(&ct->lock);
    }

    pthread_mutex_lock(&ct->lock);
    if (ct->listen_fd >= 0) { close(ct->listen_fd); ct->listen_fd = -1; }
    if (ct->rtnl_fd >= 0) { close(ct->rtnl_fd); ct->rtnl_fd = -1; }
    ctnl_close(ct);
    for (size_t i = 0; i < ct->n_peers; i++)
        close_peer(&ct->peers[i]);
    ct->running = false;
    ct->st.running = false;
    ct->st.originating = false;
    ct->st.replica = false;
    ct->st.peers_connected = 0;
    pthread_mutex_unlock(&ct->lock);
    hadc_info("conntrack: worker thread stopped");
    return NULL;
}

int hadc_conntrack_init(hadc_ctx_t *ctx)
{
    if (!ctx)
        return -1;
    struct hadc_conntrack *ct = calloc(1, sizeof(*ct));
    if (!ct)
        return -1;
    ct->ctx = ctx;
    ct->wakefd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    ct->listen_fd = -1;
    ct->rtnl_fd = -1;
    ct->ctnl_fd = -1;
    ct->apply_shadow_pending = false;
    if (ct->wakefd < 0) {
        free(ct);
        return -1;
    }
    pthread_mutex_init(&ct->lock, NULL);
    /* Tables (and their peer fd init) are set up by ct_tables_ensure() when
     * sync is actually enabled via snapshot_config_locked() below. */
    ct->apply_shadow_pending = false;
    ct->generation = 1;
    ct->last_resync_ms = (uint64_t)hadc_now_ms();
    ct->last_timer_sync_ms = (uint64_t)hadc_now_ms();
    bool sip_enabled = ctx->conf.conntrack_sync.helpers.sip != HADC_CT_SIP_OFF;
    bool nl_init = sip_enabled ? probe_cthelper_sip() : false;
    hadc_helper_probe_t probe = probe_helper_files(sip_enabled);
    pthread_mutex_lock(&ct->lock);
    snapshot_config_locked(ct, ctx);
    refresh_helper_cache_locked(ct, nl_init, &probe);
    pthread_mutex_unlock(&ct->lock);
    ctx->conntrack = ct;
    return 0;
}

/* Startup module check: conntrack sync needs the netfilter netlink stack.
 * A missing module makes every ctnl socket() block for seconds in
 * request_module (and fail outright when the .ko is absent), which used to
 * stall the worker's retry loop; load what is missing up front and report
 * what could not be loaded. */
static const char *const ct_required_modules[] = {
    "nfnetlink", "nf_conntrack", "nf_conntrack_netlink",
};

static bool ct_module_loaded(const char *name)
{
    char path[80];
    snprintf(path, sizeof(path), "/sys/module/%s", name);
    return access(path, F_OK) == 0;
}

static void ct_ensure_modules(void)
{
    for (size_t i = 0; i < sizeof(ct_required_modules) / sizeof(*ct_required_modules); i++) {
        const char *m = ct_required_modules[i];
        if (ct_module_loaded(m))
            continue;
        char cmd[96];
        snprintf(cmd, sizeof(cmd), "modprobe -q %s 2>/dev/null", m);
        int rc = system(cmd);
        if (ct_module_loaded(m))
            hadc_info("conntrack: loaded missing module %s", m);
        else
            hadc_err("conntrack: module %s not loaded and modprobe failed (rc=%d)", m, rc);
    }
}

int hadc_conntrack_start(hadc_ctx_t *ctx)
{
    struct hadc_conntrack *ct = ctx ? ctx->conntrack : NULL;
    if (!ct)
        return 0;
    pthread_mutex_lock(&ct->lock);
    bool need = ct->enabled && !ct->thread_started;
    pthread_mutex_unlock(&ct->lock);
    if (!need)
        return 0;
    ct_ensure_modules();
    if (pthread_create(&ct->thread, NULL, conntrack_thread_main, ct) != 0) {
        hadc_err("conntrack: failed to start worker thread: %s", strerror(errno));
        return -1;
    }
    pthread_mutex_lock(&ct->lock);
    ct->thread_started = true;
    pthread_mutex_unlock(&ct->lock);
    return 0;
}

void hadc_conntrack_stop(hadc_ctx_t *ctx)
{
    struct hadc_conntrack *ct = ctx ? ctx->conntrack : NULL;
    if (!ct)
        return;
    pthread_mutex_lock(&ct->lock);
    ct->stop = true;
    bool started = ct->thread_started;
    pthread_mutex_unlock(&ct->lock);
    ct_wake(ct);
    if (started)
        pthread_join(ct->thread, NULL);
    pthread_mutex_lock(&ct->lock);
    ct->thread_started = false;
    pthread_mutex_unlock(&ct->lock);
}

void hadc_conntrack_shutdown(hadc_ctx_t *ctx)
{
    struct hadc_conntrack *ct = ctx ? ctx->conntrack : NULL;
    if (!ct)
        return;
    hadc_conntrack_stop(ctx);
    if (ct->wakefd >= 0)
        close(ct->wakefd);
    pthread_mutex_destroy(&ct->lock);
    ct_tables_free(ct);
    free(ct);
    ctx->conntrack = NULL;
}

void hadc_conntrack_notify_role(hadc_ctx_t *ctx, hadc_role_t old_role, hadc_role_t new_role)
{
    struct hadc_conntrack *ct = ctx ? ctx->conntrack : NULL;
    if (!ct)
        return;
    pthread_mutex_lock(&ct->lock);
    snapshot_config_locked(ct, ctx);
    ct->role = new_role;
    ct->st.originating = ct->enabled && new_role == HADC_ROLE_MASTER;
    ct->st.replica = ct->enabled && new_role == HADC_ROLE_SLAVE;
    if (new_role == HADC_ROLE_MASTER) {
        ct->generation++;
        ct->slave_resync_requested = false;
        ct->rx_snapshot_active = false;
        ct->slave_recent_master_handoff = false;
        /* Both the handshake takeover and the dead-master promotion arrive
         * here as PROMOTING->MASTER (the SLAVE->PROMOTING hook ran earlier);
         * the graceful finalize may also report SLAVE->MASTER. Either way the
         * replicated table must be applied before we own conntrack. */
        if (old_role == HADC_ROLE_SLAVE || old_role == HADC_ROLE_PROMOTING)
            ct->apply_shadow_pending = true; /* deferred to worker */
    } else {
        ct->ctnl_dump_pending = false;
        /* Events buffered as master are stale once we are no longer master;
         * a later re-promotion must not replay them as authoritative. */
        ct->dump_event_count = 0;
        ct->dump_event_overflow = false;
        ct->slave_resync_requested = true; /* validate/fix against new master */
        ct->slave_recent_master_handoff = true; /* first snapshot after handoff may fix */
        for (size_t i = 0; i < ct->n_peers; i++)
            ct->peers[i].snapshot_active = false;
    }
    pthread_mutex_unlock(&ct->lock);
    hadc_info("conntrack: role %s -> %s", hadc_role_name(old_role), hadc_role_name(new_role));
    ct_wake(ct);
}

void hadc_conntrack_notify_config(hadc_ctx_t *ctx)
{
    struct hadc_conntrack *ct = ctx ? ctx->conntrack : NULL;
    if (!ct)
        return;
    bool sip_enabled = ctx->conf.conntrack_sync.helpers.sip != HADC_CT_SIP_OFF;
    bool nl_cfg = sip_enabled ? probe_cthelper_sip() : false;
    hadc_helper_probe_t probe = probe_helper_files(sip_enabled);
    pthread_mutex_lock(&ct->lock);
    snapshot_config_locked(ct, ctx);
    refresh_helper_cache_locked(ct, nl_cfg, &probe);
    pthread_mutex_unlock(&ct->lock);
    ct_wake(ct);
}

void hadc_conntrack_notify_vip(hadc_ctx_t *ctx)
{
    hadc_conntrack_notify_config(ctx);
}

/* Lease change: refresh the worker's owned-address snapshot without probing
 * helper caches again (that is only needed on config reload). */
void hadc_conntrack_notify_lease(hadc_ctx_t *ctx)
{
    struct hadc_conntrack *ct = ctx ? ctx->conntrack : NULL;
    if (!ct)
        return;
    pthread_mutex_lock(&ct->lock);
    snapshot_config_locked(ct, ctx);
    pthread_mutex_unlock(&ct->lock);
    ct_wake(ct);
}

/* Synchronously push the replicated shadow table into the kernel.  Used by a
 * promoting node before it signals the old master: steering traffic can arrive
 * before the GARP/ack, so the NAT/conntrack state must already be installed. */
void hadc_conntrack_apply_shadow(hadc_ctx_t *ctx)
{
    struct hadc_conntrack *ct = ctx ? ctx->conntrack : NULL;
    if (!ct || !ct->enabled)
        return;
    pthread_mutex_lock(&ct->lock);
    ct->apply_shadow_pending = false;
    apply_shadow_all(ct, true);
    pthread_mutex_unlock(&ct->lock);
}

int hadc_conntrack_resync(hadc_ctx_t *ctx)
{
    struct hadc_conntrack *ct = ctx ? ctx->conntrack : NULL;
    if (!ct || !ct->enabled)
        return -1;
    pthread_mutex_lock(&ct->lock);
    if (ct->role == HADC_ROLE_MASTER) {
        for (size_t i = 0; i < ct->n_peers; i++)
            ct->peers[i].need_resync = true;
    } else {
        ct->slave_resync_requested = true;
    }
    ct->st.resync_count++;
    ct->last_resync_ms = (uint64_t)hadc_now_ms();
    pthread_mutex_unlock(&ct->lock);
    ct_wake(ct);
    return 0;
}

int hadc_conntrack_compare(hadc_ctx_t *ctx)
{
    struct hadc_conntrack *ct = ctx ? ctx->conntrack : NULL;
    if (!ct || !ct->enabled)
        return -1;
    pthread_mutex_lock(&ct->lock);
    if (ct->role != HADC_ROLE_SLAVE) {
        pthread_mutex_unlock(&ct->lock);
        return -1;
    }
    ct->compare_requested = true;
    ct->compare_has_result = false;
    ct->compare_started_ms = (uint64_t)hadc_now_ms();
    ct->slave_resync_requested = true;
    ct->st.resync_count++;
    ct->last_resync_ms = (uint64_t)hadc_now_ms();
    pthread_mutex_unlock(&ct->lock);
    ct_wake(ct);
    return 0;
}

bool hadc_conntrack_compare_done(const hadc_ctx_t *ctx)
{
    struct hadc_conntrack *ct = ctx ? ctx->conntrack : NULL;
    if (!ct)
        return false;
    pthread_mutex_lock((pthread_mutex_t *)&ct->lock);
    bool done = ct->compare_has_result && !ct->compare_in_progress && !ct->compare_requested;
    pthread_mutex_unlock((pthread_mutex_t *)&ct->lock);
    return done;
}

char *hadc_conntrack_compare_json(const hadc_ctx_t *ctx)
{
    struct hadc_conntrack *ct = ctx ? ctx->conntrack : NULL;
    if (!ct)
        return NULL;
    pthread_mutex_lock((pthread_mutex_t *)&ct->lock);
    json_t *cmp = json_object();
    json_object_set_new(cmp, "requested", json_boolean(ct->compare_requested));
    json_object_set_new(cmp, "in_progress", json_boolean(ct->compare_in_progress));
    json_object_set_new(cmp, "has_result", json_boolean(ct->compare_has_result));
    if (ct->compare_has_result) {
        json_object_set_new(cmp, "at_ms", json_integer((json_int_t)ct->compare_at_ms));
        json_object_set_new(cmp, "master", json_string(ct->compare_last_master));
        json_object_set_new(cmp, "gen", json_integer((json_int_t)ct->compare_last_gen));
        json_object_set_new(cmp, "missing_on_slave", json_integer((json_int_t)ct->compare_last_missing));
        json_object_set_new(cmp, "extra_on_slave", json_integer((json_int_t)ct->compare_last_extra));
        json_object_set_new(cmp, "extra_kept_on_slave", json_integer((json_int_t)ct->compare_last_extra_kept));
        json_object_set_new(cmp, "extra_pending_on_slave", json_integer((json_int_t)ct->compare_last_extra_pending));
        json_object_set_new(cmp, "removed_on_slave", json_integer((json_int_t)ct->compare_last_removed));
        json_object_set_new(cmp, "apply_failed_on_slave", json_integer((json_int_t)ct->compare_last_apply_failed));
        json_object_set_new(cmp, "matched", json_integer((json_int_t)ct->compare_last_matched));
        json_object_set_new(cmp, "equal", json_boolean(ct->compare_last_missing == 0 && ct->compare_last_extra == 0 &&
                                                       ct->compare_last_extra_kept == 0 &&
                                                       ct->compare_last_apply_failed == 0));
    }
    pthread_mutex_unlock((pthread_mutex_t *)&ct->lock);
    char *txt = json_dumps(cmp, JSON_PRESERVE_ORDER | JSON_COMPACT);
    json_decref(cmp);
    return txt;
}

void hadc_conntrack_get_status(const hadc_ctx_t *ctx, hadc_ct_status_t *out)
{
    struct hadc_conntrack *ct = ctx ? ctx->conntrack : NULL;
    if (!out)
        return;
    memset(out, 0, sizeof(*out));
    if (!ct)
        return;
    pthread_mutex_lock((pthread_mutex_t *)&ct->lock);
    *out = ct->st;
    uint32_t sh = 0;
    for (size_t i = 0; i < ct->n_shadow; i++)
        if (ct->shadow[i].valid) sh++;
    out->shadow_entries = sh;
    pthread_mutex_unlock((pthread_mutex_t *)&ct->lock);
}

char *hadc_conntrack_status_json(const hadc_ctx_t *ctx)
{
    hadc_ct_status_t st;
    struct hadc_conntrack *ct = ctx ? ctx->conntrack : NULL;
    hadc_conntrack_get_status(ctx, &st);
    const char *sip = st.sip_helper == HADC_CT_HELPER_AVAILABLE ? "available"
                    : st.sip_helper == HADC_CT_HELPER_UNAVAILABLE ? "unavailable"
                    : st.sip_helper == HADC_CT_HELPER_DEGRADED ? "degraded" : "unknown";
    json_t *o = json_pack(
        "{s:b,s:b,s:b,s:b,s:i,s:i,s:I,s:I,s:I,s:I,s:I,s:I,s:I,s:I,s:I,s:I,s:i,s:s,s:s}",
        "enabled", st.enabled, "running", st.running, "originating", st.originating,
        "replica", st.replica, "peer_count", st.peer_count, "peers_connected", st.peers_connected,
        "tx_frames", (json_int_t)st.tx_frames, "rx_frames", (json_int_t)st.rx_frames,
        "tx_entries", (json_int_t)st.tx_entries, "rx_entries", (json_int_t)st.rx_entries,
        "applied_entries", (json_int_t)st.applied_entries, "dropped_entries", (json_int_t)st.dropped_entries,
        "event_losses", (json_int_t)st.event_losses, "ack_losses", (json_int_t)st.ack_losses,
        "resync_count", (json_int_t)st.resync_count, "queue_drops", (json_int_t)st.queue_drops,
        "shadow_entries", (int)st.shadow_entries,
        "sip_helper", sip, "sip_helper_reason", st.sip_helper_reason);
    if (o && ct) {
        pthread_mutex_lock((pthread_mutex_t *)&ct->lock);
        json_t *cmp = json_object();
        json_object_set_new(cmp, "requested", json_boolean(ct->compare_requested));
        json_object_set_new(cmp, "in_progress", json_boolean(ct->compare_in_progress));
        json_object_set_new(cmp, "has_result", json_boolean(ct->compare_has_result));
        if (ct->compare_has_result) {
            json_object_set_new(cmp, "at_ms", json_integer((json_int_t)ct->compare_at_ms));
            json_object_set_new(cmp, "master", json_string(ct->compare_last_master));
            json_object_set_new(cmp, "gen", json_integer((json_int_t)ct->compare_last_gen));
            json_object_set_new(cmp, "missing_on_slave", json_integer((json_int_t)ct->compare_last_missing));
            json_object_set_new(cmp, "extra_on_slave", json_integer((json_int_t)ct->compare_last_extra));
            json_object_set_new(cmp, "extra_kept_on_slave", json_integer((json_int_t)ct->compare_last_extra_kept));
            json_object_set_new(cmp, "extra_pending_on_slave", json_integer((json_int_t)ct->compare_last_extra_pending));
            json_object_set_new(cmp, "removed_on_slave", json_integer((json_int_t)ct->compare_last_removed));
            json_object_set_new(cmp, "apply_failed_on_slave", json_integer((json_int_t)ct->compare_last_apply_failed));
            json_object_set_new(cmp, "matched", json_integer((json_int_t)ct->compare_last_matched));
            json_object_set_new(cmp, "equal", json_boolean(ct->compare_last_missing == 0 && ct->compare_last_extra == 0 &&
                                                           ct->compare_last_extra_kept == 0 &&
                                                           ct->compare_last_apply_failed == 0));
        }
        json_t *dr = json_object();
        json_object_set_new(dr, "non_ipv4", json_integer((json_int_t)ct->drop_non_ipv4));
        json_object_set_new(dr, "loopback", json_integer((json_int_t)ct->drop_loopback));
        json_object_set_new(dr, "local_originated", json_integer((json_int_t)ct->drop_local_originated));
        json_object_set_new(dr, "owned_not_forwarded", json_integer((json_int_t)ct->drop_owned_not_forwarded));
        json_object_set_new(dr, "not_managed", json_integer((json_int_t)ct->drop_not_managed));
        json_object_set_new(dr, "related", json_integer((json_int_t)ct->drop_related));
        pthread_mutex_unlock((pthread_mutex_t *)&ct->lock);
        json_object_set_new(o, "compare", cmp);
        json_object_set_new(o, "drop_reasons", dr);
    }
    char *txt = json_dumps(o, JSON_PRESERVE_ORDER | JSON_COMPACT);
    json_decref(o);
    return txt;
}
