/* Minimal native OSPFv2 speaker (edge-only, Area 0 backbone).
 * Implements Hello exchange, neighbor tracking, and self-originated Router-LSA
 * construction/refresh for locally owned prefixes. No transit/redistribution of
 * non-local routes. Interoperable packet formats (RFC 2328 basics). */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "ha-dhcpc/log.h"
#include "ha-dhcpc/ipv4.h"
#include "ha-dhcpc/util.h"
#include "internal.h"
#include <jansson.h>
#include "ospf.h"

#define OSPF_PROTO 89
#define OSPF_VERSION 2
#define OSPF_HELLO 1
#define OSPF_DBDESC 2
#define OSPF_LSREQ 3
#define OSPF_LSUPDATE 4
#define OSPF_LSACK 5

#define OSPF_LSA_ROUTER 1
#define OSPF_LSA_NETWORK 2
#define OSPF_LSA_SUMMARY 3
#define OSPF_LSA_AS_EXTERNAL 5
#define OSPF_LSA_OPAQUE_LINK 9 /* link-local opaque scope (RFC 2370) */

/* Grace-LSA (RFC 3623): an opaque link-local LSA, Opaque Type 3, Opaque ID 0. */
#define OSPF_OPAQUE_GRACE 3
#define OSPF_GRACE_TLV_PERIOD 1
#define OSPF_GRACE_TLV_REASON 2
#define OSPF_GRACE_REASON_UNKNOWN 0
#define OSPF_GRACE_REASON_SW_RESTART 1
#define OSPF_GRACE_REASON_SW_UPGRADE 2
#define OSPF_GRACE_MAX_S 1800

#define OSPF_AREA_BACKBONE 0
#define OSPF_LSA_REFRESH 1800
#define OSPF_LSA_MAXAGE 3600
#define OSPF_INITIAL_SEQ 0x80000001u
#define OSPF_MAXSEQ 0x7fffffff

#define OSPF_ALLSPFROUTERS "224.0.0.5"
#define OSPF_ALLDRouters   "224.0.0.6"

#define OSPF_MAX_IFACES HADC_CLUSTER_IF_MAX
#define OSPF_MAX_NEIGHBORS 32 /* cluster max 16 + room for external OSPF peers */
#define OSPF_MAX_LSAS 128
#define OSPF_LSA_HASH_SIZE 256 /* power of two, >= 2 * OSPF_MAX_LSAS */
#define OSPF_MTU 1500
#define OSPF_MAX_LSRX 64
#define OSPF_MAX_LSREQ 64
#define OSPF_RXMT_INTERVAL 5
#define OSPF_FULL_TIMEOUT_S 3

#define HADC_OSPF_MAX_LEARNED_ROUTES 128

typedef enum {
    NSTATE_DOWN = 0,
    NSTATE_INIT,
    NSTATE_2WAY,
    NSTATE_EXSTART,
    NSTATE_EXCHANGE,
    NSTATE_LOADING,
    NSTATE_FULL,
} nbr_state_t;

typedef struct {
    char name[HADC_IFNAME_MAX];
    unsigned ifindex;
    unsigned joined_ifindex; /* interface last joined to the AllSPFRouters group */
    struct in_addr addr;
    struct in_addr mask;
    struct in_addr network;
    bool up;
} ospf_if_t;

typedef struct {
    uint16_t age;
    uint8_t options;
    uint8_t type;
    uint32_t id;
    uint32_t adv_router;
    uint32_t seq;
    uint16_t checksum;
    uint16_t length;
} __attribute__((packed)) ospf_lsa_hdr_t;

typedef struct {
    ospf_lsa_hdr_t hdr;
    time_t last_sent;
    bool in_use;
} ospf_lsrx_t;

typedef struct {
    uint8_t type;
    uint32_t id;
    uint32_t adv_router;
    time_t last_sent;
    bool in_use;
} ospf_lsreq_t;


typedef struct {
    uint32_t router_id; /* host order */
    struct in_addr ip;
    struct in_addr netmask;
    uint8_t priority;
    uint32_t dr;
    uint32_t bdr;
    nbr_state_t state;
    time_t last_hello;
    time_t dead_at;
    time_t helper_until; /* RFC 3623 helper mode: keep this neighbor's LSAs and
                          * do not let its dead timer flush them until then */
    time_t adjacency_since;
    bool adjacency_warned;
    bool in_use;
    bool lsa_sync_sent;
    unsigned ifindex;
    /* DBD/LSR/LSA exchange state */
    uint32_t dd_seq;
    uint32_t dd_last_recv_seq;
    bool dd_master;
    bool dd_needs_headers; /* first header-bearing DBD from master still expected */
    size_t dd_tx_offset; /* next LSDB index to advertise in a DBD page */
    time_t last_dbdesc_sent;
    time_t last_lsreq_sent;
    uint8_t last_dbd[OSPF_MTU];
    size_t last_dbd_len;
    uint8_t last_dbd_flags;
    bool last_dbd_has_headers;
    ospf_lsrx_t ls_rxmt[OSPF_MAX_LSRX];
    size_t n_ls_rxmt;
    ospf_lsreq_t ls_req[OSPF_MAX_LSREQ];
    size_t n_ls_req;
} ospf_neighbor_t;


typedef struct {
    ospf_lsa_hdr_t hdr;
    uint8_t *body;
    size_t body_len;
    time_t originated;
    bool self;
    bool valid;
} ospf_lsa_t;

typedef struct {
    bool enabled;
    int fd;
    uint32_t router_id; /* host order for logic, net order in packets */
    uint16_t hello_interval;
    uint32_t dead_interval;
    ospf_if_t ifaces[OSPF_MAX_IFACES];
    size_t n_ifaces;
    ospf_neighbor_t nbrs[OSPF_MAX_NEIGHBORS];
    ospf_lsa_t lsdb[OSPF_MAX_LSAS];
    size_t n_lsas;
    /* Topology generation: bumped on every LSDB, neighbor or fabric change.
     * The find_lsa index and the SPF next-hop cache are rebuilt lazily from it. */
    uint64_t topo_gen;
    uint64_t lsa_index_gen;
    uint64_t spf_gen;
    uint32_t lsa_index[OSPF_LSA_HASH_SIZE]; /* slot + 1, 0 = empty */
    struct {
        uint32_t rid; /* host order */
        struct in_addr nh;
    } spf_cache[OSPF_MAX_LSAS + OSPF_MAX_NEIGHBORS + 1];
    size_t spf_ncache;
    /* Self-originated prefixes, rebuilt with the SPF cache per generation. */
    struct { uint32_t pfx, mask; } self_prefixes[1024];
    size_t n_self_prefixes;
    uint64_t self_prefix_gen;
    uint32_t lsa_seq;
    time_t last_hello_sent;
    time_t last_self_orig;
    uint32_t last_orig_hash;
    int last_role;    /* role at last origination; a role change bypasses the
                       * hash gate so promotion/demotion refloods immediately */
    time_t start_time; /* for the post-startup LSA grace window */
    hadc_ctx_t *ctx;
    pthread_mutex_t lock; /* guards g_ospf; held across RX/tick/FSM/LSDB/SPF on the
                           * OSPF thread and across the main-loop entry points */
    pthread_t thread;
    bool thread_started;
    int pipe[2]; /* [0] read by the poll loop, [1] written by shutdown to wake it */
    bool persist_dirty;
    volatile sig_atomic_t stop; /* set by shutdown to end the poll loop */
} ospf_state_t;

static ospf_state_t g_ospf;
static json_t *g_ospf_status_snapshot;
static pthread_mutex_t g_ospf_snap_lock = PTHREAD_MUTEX_INITIALIZER;

/* Guards g_ospf. The OSPF thread holds it across RX/tick/FSM/LSDB/SPF; the
 * main-loop entry points (originate/default_candidates/learned_routes/status/
 * shutdown) hold it across their critical sections. Keep critical sections tight
 * and never lock across a call that itself locks. */
#define OSPF_LOCK()   pthread_mutex_lock(&g_ospf.lock)
#define OSPF_UNLOCK() pthread_mutex_unlock(&g_ospf.lock)

#define OSPF_TICK_MS 1000 /* poll timeout == the tick cadence the main loop used */

/* All bumps are made under g_ospf.lock; the public generation accessor may be
 * called from other threads without it, so use an atomic RMW/read pair. */
static void ospf_topo_bump(void)
{
    __atomic_fetch_add(&g_ospf.topo_gen, 1, __ATOMIC_RELAXED);
}

/* Fletcher checksum for OSPF LSAs (RFC 2328, excluding age field). Sums run
 * over the whole LSA with the checksum field (offsets 16-17 in this
 * implementation's header layout) zeroed; the closed form solves the Fletcher
 * identity for a field at that position:
 *   b1 = ((len-17)*c0 - c1) mod 255, b2 = (c1 - (len-16)*c0) mod 255.
 * Changing this formula changes the on-wire checksum bytes: upgrade all
 * cluster nodes together or they will reject each other's LSAs. */
static void lsa_fletcher(const uint8_t *lsa, size_t len, uint8_t *b1_out, uint8_t *b2_out)
{
    /* The checksum field (offsets 16-17) is treated as zero; skipping it lets
     * verification run on the received bytes without a mutable copy. len is
     * bounded by OSPF_MTU, so the unreduced accumulators cannot overflow
     * 32 bits and both sums are reduced once at the end. */
    uint32_t c0 = 0, c1 = 0;
    for (size_t i = 2; i < len; i++) {
        uint8_t v = (i == 16 || i == 17) ? 0 : lsa[i];
        c0 += v;
        c1 += c0;
    }
    c0 %= 255;
    c1 %= 255;
    uint32_t p16 = (uint32_t)(((uint64_t)(len - 16) * c0) % 255);
    uint32_t p17 = (uint32_t)(((uint64_t)(len - 17) * c0) % 255);
    *b1_out = (uint8_t)((p17 + 255 - c1) % 255);
    *b2_out = (uint8_t)((c1 + 255 - p16) % 255);
}

static uint16_t lsa_checksum(uint8_t *lsa, size_t len)
{
    if (len < 18)
        return 0;
    lsa_fletcher(lsa, len, &lsa[16], &lsa[17]);
    return (uint16_t)((lsa[16] << 8) | lsa[17]);
}

static bool lsa_checksum_ok(const uint8_t *lsa, size_t len)
{
    if (len < 18)
        return false;
    uint8_t b1, b2;
    lsa_fletcher(lsa, len, &b1, &b2);
    return lsa[16] == b1 && lsa[17] == b2;
}

static uint32_t rid_to_u32(const char *s)
{
    struct in_addr a = {0};
    if (inet_pton(AF_INET, s, &a) == 1)
        return ntohl(a.s_addr);
    return 0;
}

static void u32_to_rid(uint32_t v, char *out, size_t outlen)
{
    struct in_addr a; a.s_addr = htonl(v);
    inet_ntop(AF_INET, &a, out, outlen);
}

static int join_multicast(int fd, unsigned ifindex);
static void ospf_drain_rx_locked(void);
static void ospf_tick_locked(void);
static void *ospf_thread_main(void *arg);
static size_t flush_lsas_maxage_adv(uint32_t adv_net);
static void send_grace_lsa(uint32_t grace_s, uint8_t reason);

static void refresh_ifaces(const hadc_ctx_t *ctx)
{
    struct ifaddrs *ifas = NULL, *ifa;
    ospf_if_t prev[OSPF_MAX_IFACES];
    size_t n_prev = g_ospf.n_ifaces;

    memcpy(prev, g_ospf.ifaces, sizeof(prev));

    g_ospf.n_ifaces = 0;
    for (size_t i = 0; i < ctx->conf.ospf.n_interfaces && g_ospf.n_ifaces < OSPF_MAX_IFACES; i++) {
        ospf_if_t *oi = &g_ospf.ifaces[g_ospf.n_ifaces];
        memset(oi, 0, sizeof(*oi));
        snprintf(oi->name, sizeof(oi->name), "%s", ctx->conf.ospf.interfaces[i]);
        /* Always resolve the index: a deleted/recreated interface can keep its
         * name but change ifindex, and reusing the stale index blackholes
         * hellos/floods. Preserve the joined index for membership handling. */
        unsigned joined = 0;
        for (size_t j = 0; j < n_prev; j++) {
            if (prev[j].name[0] && strcmp(prev[j].name, oi->name) == 0) {
                joined = prev[j].joined_ifindex;
                break;
            }
        }
        oi->joined_ifindex = joined;
        oi->ifindex = if_nametoindex(oi->name);
        if (oi->ifindex && oi->ifindex != joined && g_ospf.fd >= 0) {
            if (joined) {
                struct ip_mreqn drop;
                memset(&drop, 0, sizeof(drop));
                inet_pton(AF_INET, OSPF_ALLSPFROUTERS, &drop.imr_multiaddr);
                drop.imr_ifindex = (int)joined;
                (void)setsockopt(g_ospf.fd, IPPROTO_IP, IP_DROP_MEMBERSHIP, &drop, sizeof(drop));
            }
            if (join_multicast(g_ospf.fd, oi->ifindex) == 0)
                oi->joined_ifindex = oi->ifindex;
        }
        if (oi->ifindex)
            g_ospf.n_ifaces++;
    }

    if (g_ospf.n_ifaces == 0) {
        /* All interfaces gone: the fabric changed if we had any before. */
        if (n_prev)
            ospf_topo_bump();
        return;
    }
    if (getifaddrs(&ifas) != 0) {
        /* Cannot refresh addresses: keep the previous facts for interfaces we
         * still track instead of pretending they all went down. */
        for (size_t i = 0; i < g_ospf.n_ifaces; i++) {
            for (size_t j = 0; j < n_prev; j++) {
                if (!strcmp(prev[j].name, g_ospf.ifaces[i].name)) {
                    g_ospf.ifaces[i].up = prev[j].up;
                    g_ospf.ifaces[i].addr = prev[j].addr;
                    g_ospf.ifaces[i].mask = prev[j].mask;
                    g_ospf.ifaces[i].network = prev[j].network;
                    break;
                }
            }
        }
    } else {
        for (size_t i = 0; i < g_ospf.n_ifaces; i++) {
            ospf_if_t *oi = &g_ospf.ifaces[i];
            oi->up = false;
            oi->addr.s_addr = 0;
            oi->mask.s_addr = 0;
            oi->network.s_addr = 0;
            for (ifa = ifas; ifa; ifa = ifa->ifa_next) {
                if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
                    continue;
                if (strcmp(ifa->ifa_name, oi->name) != 0)
                    continue;
                oi->addr = ((struct sockaddr_in *)ifa->ifa_addr)->sin_addr;
                if (ifa->ifa_netmask)
                    oi->mask = ((struct sockaddr_in *)ifa->ifa_netmask)->sin_addr;
                oi->up = true;
                oi->network.s_addr = oi->addr.s_addr & oi->mask.s_addr;
                break;
            }
        }
        freeifaddrs(ifas);
    }

    /* The local fabric can change here (addresses, mask, up state); cached
     * SPF results and cached LSA indexes depend on it. Bump only on an actual
     * change: an unconditional bump every refresh tick would force a full
     * Dijkstra and LSA rescan every few seconds for nothing. */
    bool changed = g_ospf.n_ifaces != n_prev;
    for (size_t i = 0; !changed && i < g_ospf.n_ifaces; i++)
        changed = strcmp(prev[i].name, g_ospf.ifaces[i].name) != 0 ||
            prev[i].ifindex != g_ospf.ifaces[i].ifindex ||
            prev[i].up != g_ospf.ifaces[i].up ||
            prev[i].addr.s_addr != g_ospf.ifaces[i].addr.s_addr ||
            prev[i].mask.s_addr != g_ospf.ifaces[i].mask.s_addr ||
            prev[i].network.s_addr != g_ospf.ifaces[i].network.s_addr;
    if (changed)
        ospf_topo_bump();
}

static int join_multicast(int fd, unsigned ifindex)
{
    struct ip_mreqn mreq;
    memset(&mreq, 0, sizeof(mreq));
    if (inet_pton(AF_INET, OSPF_ALLSPFROUTERS, &mreq.imr_multiaddr) != 1)
        return -1;
    mreq.imr_address.s_addr = htonl(INADDR_ANY);
    mreq.imr_ifindex = (int)ifindex;
    return setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &mreq, sizeof(mreq));
}

int hadc_ospf_init(hadc_ctx_t *ctx)
{
    memset(&g_ospf, 0, sizeof(g_ospf));
    g_ospf.lsa_index_gen = UINT64_MAX;
    g_ospf.spf_gen = UINT64_MAX;
    g_ospf.self_prefix_gen = UINT64_MAX;
    g_ospf.fd = -1;
    g_ospf.ctx = ctx;
    g_ospf.enabled = ctx->conf.routing.enabled;
    g_ospf.router_id = rid_to_u32(ctx->conf.ospf.router_id);
    g_ospf.hello_interval = (uint16_t)ctx->conf.ospf.hello_interval_s;
    g_ospf.dead_interval = (uint32_t)ctx->conf.ospf.dead_interval_s;
    g_ospf.lsa_seq = OSPF_INITIAL_SEQ;
    g_ospf.start_time = time(NULL);
    /* Startup restore: re-adopt persisted self LSAs exactly (sequence and age
     * continue); the reconcile grace window then holds them so a daemon
     * restart never moves the LSDB or the routes learned from it. */
    if (ctx->persist_ospf_seq)
        g_ospf.lsa_seq = (uint32_t)ctx->persist_ospf_seq;
    json_t *saved = (json_t *)ctx->persist_ospf_lsas;
    if (saved && json_is_array(saved)) {
        json_t *e;
        size_t idx;
        json_array_foreach(saved, idx, e) {
            if (!json_is_object(e) || g_ospf.n_lsas >= OSPF_MAX_LSAS)
                break;
            json_t *jt = json_object_get(e, "type"), *ji = json_object_get(e, "id"),
                   *js = json_object_get(e, "seq"), *ja = json_object_get(e, "age"),
                   *jb = json_object_get(e, "body_hex");
            if (!jt || !ji || !js || !ja || !jb || !json_is_string(jb) ||
                !json_is_integer(jt) || !json_is_integer(ji) ||
                !json_is_integer(js) || !json_is_integer(ja))
                continue;
            json_int_t age = json_integer_value(ja);
            /* A negative or out-of-range age would make originated land in the
             * future and keep the LSA "fresh" forever. */
            if (age < 0 || age > OSPF_LSA_MAXAGE ||
                json_integer_value(jt) < 0 || json_integer_value(jt) > 255 ||
                json_integer_value(js) < 0 || json_integer_value(js) > UINT32_MAX ||
                json_integer_value(ji) < 0 || json_integer_value(ji) > UINT32_MAX)
                continue;
            const char *hx = json_string_value(jb);
            size_t hxlen = strlen(hx);
            /* full[] below holds hdr + body; a larger body would overflow it */
            if (hxlen % 2 || hxlen / 2 > OSPF_MTU - sizeof(ospf_lsa_hdr_t))
                continue;
            size_t blen = hxlen / 2;
            bool bad_hex = false;
            for (size_t k = 0; k < hxlen; k++) {
                char ch = hx[k];
                if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') ||
                      (ch >= 'A' && ch <= 'F'))) {
                    bad_hex = true;
                    break;
                }
            }
            if (bad_hex)
                continue;
            ospf_lsa_t *ls = &g_ospf.lsdb[g_ospf.n_lsas];
            memset(ls, 0, sizeof(*ls));
            ls->hdr.type = (uint8_t)json_integer_value(jt);
            ls->hdr.id = htonl((uint32_t)json_integer_value(ji));
            ls->hdr.seq = htonl((uint32_t)json_integer_value(js));
            ls->hdr.age = htons((uint16_t)json_integer_value(ja));
            ls->hdr.options = 0x02; /* E */
            ls->hdr.adv_router = htonl(g_ospf.router_id);
            if (blen) {
                ls->body = malloc(blen);
                if (!ls->body)
                    break;
                for (size_t k = 0; k < blen; k++) {
                    unsigned b;
                    if (sscanf(hx + 2 * k, "%2x", &b) != 1) {
                        free(ls->body);
                        ls->body = NULL;
                        blen = 0;
                        break;
                    }
                    ls->body[k] = (uint8_t)b;
                }
            }
            ls->body_len = blen;
            ls->hdr.length = htons((uint16_t)(sizeof(ospf_lsa_hdr_t) + blen));
            uint8_t full[OSPF_MTU];
            memcpy(full, &ls->hdr, sizeof(ls->hdr));
            if (blen)
                memcpy(full + sizeof(ls->hdr), ls->body, blen);
            lsa_checksum(full, sizeof(ls->hdr) + blen);
            ls->hdr.checksum = htons((uint16_t)((full[16] << 8) | full[17]));
            ls->originated = time(NULL) - (time_t)json_integer_value(ja);
            ls->self = true;
            ls->valid = true;
            g_ospf.n_lsas++;
            ospf_topo_bump();
        }
        json_decref(saved); /* adopted entries own their copied bodies now */
        ctx->persist_ospf_lsas = NULL;
    }
    g_ospf.pipe[0] = g_ospf.pipe[1] = -1;
    if (pthread_mutex_init(&g_ospf.lock, NULL) != 0) {
        g_ospf.enabled = false;
        return 0;
    }
    if (!g_ospf.enabled)
        return 0;

    g_ospf.fd = socket(AF_INET, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, OSPF_PROTO);
    if (g_ospf.fd < 0) {
        hadc_warn("ospf: raw socket(IPPROTO_OSPF) failed: %s (need CAP_NET_RAW)", strerror(errno));
        g_ospf.enabled = false;
        return 0;
    }
    int one = 1;
    setsockopt(g_ospf.fd, IPPROTO_IP, IP_MULTICAST_TTL, &one, sizeof(one));
    unsigned char loop = 0;
    setsockopt(g_ospf.fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof(loop));
    /* We build IP header ourselves not required; easier let kernel build, but for
     * multicast per-interface we use IP_MULTICAST_IF on send. Keep IP_HDRINCL off. */

    refresh_ifaces(ctx);
    for (size_t i = 0; i < g_ospf.n_ifaces; i++) {
        if (g_ospf.ifaces[i].ifindex &&
            g_ospf.ifaces[i].joined_ifindex != g_ospf.ifaces[i].ifindex &&
            join_multicast(g_ospf.fd, g_ospf.ifaces[i].ifindex) == 0)
            g_ospf.ifaces[i].joined_ifindex = g_ospf.ifaces[i].ifindex;
        {
            char abuf[INET_ADDRSTRLEN];
            hadc_info("ospf: interface %s idx=%u addr=%s (router-id %s)",
                      g_ospf.ifaces[i].name, g_ospf.ifaces[i].ifindex,
                      hadc_ipv4_format(g_ospf.ifaces[i].addr, abuf, sizeof(abuf)), ctx->conf.ospf.router_id);
        }
    }

    if (pipe2(g_ospf.pipe, O_NONBLOCK | O_CLOEXEC) != 0) {
        hadc_warn("ospf: pipe2 failed: %s", strerror(errno));
        g_ospf.pipe[0] = g_ospf.pipe[1] = -1;
    }

    if (ctx->conf.ospf.auth.type == 2)
        hadc_warn("ospf: md5 auth configured but not implemented; OSPF packets will be rejected (use plaintext or none)");

    hadc_info("ospf: started (area 0, %zu interfaces, router-id %s)",
              g_ospf.n_ifaces, ctx->conf.ospf.router_id);
    return 0;
}

void hadc_ospf_shutdown(hadc_ctx_t *ctx)
{
    /* Stop the OSPF thread (set stop, wake its poll, join) before freeing state.
     * The mutex is left intact so a later init/spawn cycle stays valid. */
    if (g_ospf.thread_started) {
        g_ospf.stop = 1;
        if (g_ospf.pipe[1] >= 0) {
            char w = 1;
            ssize_t ignored = write(g_ospf.pipe[1], &w, 1);
            (void)ignored;
        }
        pthread_join(g_ospf.thread, NULL);
        g_ospf.thread_started = false;
    }
    /* Thread joined: sole writer, no lock needed. Announce our death to the
     * area by flushing self LSAs with MaxAge so peers reconverge now instead
     * of waiting out the dead interval (ospf.announce_death: auto = on in a
     * cluster, off standalone). Skipped during graceful restart, where the
     * LSDB must not move (the restart re-adopts it exactly). */
    int ad = ctx ? ctx->conf.ospf.announce_death : -1;
    bool announce = (ad == 1) || (ad < 0 && ctx && ctx->conf.n_members > 0);
    if (g_ospf.enabled && g_ospf.fd >= 0 && hadc_cluster_graceful_active(ctx)) {
        /* Planned restart (RFC 3623): signal helpers instead of announcing
         * death. They keep our LSAs and the routes derived from them for the
         * grace period while we come back and re-sync. */
        uint32_t grace = ctx->conf.ospf.grace_period_s > 0
            ? (uint32_t)ctx->conf.ospf.grace_period_s : 120;
        send_grace_lsa(grace, OSPF_GRACE_REASON_SW_UPGRADE);
        usleep(200000); /* let the Grace-LSA leave the NIC */
    } else if (g_ospf.enabled && g_ospf.fd >= 0 && announce) {
        size_t flushed = flush_lsas_maxage_adv(htonl(g_ospf.router_id));
        if (flushed) {
            hadc_info("ospf: announcing death, flushed %zu self LSA(s) with MaxAge", flushed);
            /* let the flush leave the NIC before the socket closes */
            usleep(1000000);
        }
    }
    if (g_ospf.fd >= 0) {
        close(g_ospf.fd);
        g_ospf.fd = -1;
    }
    if (g_ospf.pipe[0] >= 0) {
        close(g_ospf.pipe[0]);
        close(g_ospf.pipe[1]);
        g_ospf.pipe[0] = g_ospf.pipe[1] = -1;
    }
    for (size_t i = 0; i < g_ospf.n_lsas; i++) {
        free(g_ospf.lsdb[i].body);
        g_ospf.lsdb[i].body = NULL;
    }
    pthread_mutex_lock(&g_ospf_snap_lock);
    if (g_ospf_status_snapshot) {
        json_decref(g_ospf_status_snapshot);
        g_ospf_status_snapshot = NULL;
    }
    pthread_mutex_unlock(&g_ospf_snap_lock);
    pthread_mutex_destroy(&g_ospf.lock);
    memset(&g_ospf, 0, sizeof(g_ospf));
    g_ospf.fd = -1;
    g_ospf.pipe[0] = g_ospf.pipe[1] = -1;
    pthread_mutex_init(&g_ospf.lock, NULL);
}

/* ---- packet helpers ---- */

typedef struct {
    uint8_t version;
    uint8_t type;
    uint16_t length;
    uint32_t router_id;
    uint32_t area_id;
    uint16_t checksum;
    uint16_t autype;
    uint64_t auth;
} __attribute__((packed)) ospf_hdr_t;

/* RFC 2328 excludes the 64-bit Authentication field (header bytes 16..23)
 * from the OSPF checksum. With plaintext auth the field is filled only after
 * the checksum is computed over the two surrounding segments. */
static uint16_t ospf_checksum_no_auth(const uint8_t *buf, size_t len)
{
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < 16; i += 2) {
        uint16_t w;
        memcpy(&w, buf + i, sizeof(w));
        sum += w;
    }
    for (size_t i = 24; i + 1 < len; i += 2) {
        uint16_t w;
        memcpy(&w, buf + i, sizeof(w));
        sum += w;
    }
    if (len & 1)
        sum += buf[len - 1];
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return (uint16_t)~sum;
}

static void finalize_ospf_packet(uint8_t *buf, size_t len, ospf_hdr_t *h)
{
    hadc_ctx_t *ctx = g_ospf.ctx;
    bool plaintext = ctx && ctx->conf.ospf.auth.type == 1;
    h->autype = htons(plaintext ? 1 : 0);
    h->auth = 0;
    h->checksum = 0;
    h->checksum = plaintext ? ospf_checksum_no_auth(buf, len)
                            : hadc_checksum_host(buf, len);
    if (plaintext) {
        uint8_t key[8] = {0};
        size_t klen = strnlen(ctx->conf.ospf.auth.key, sizeof(key));
        memcpy(key, ctx->conf.ospf.auth.key, klen);
        memcpy(&h->auth, key, 8); /* excluded from the checksum above */
    }
}

static bool verify_auth(const ospf_hdr_t *h, hadc_ctx_t *ctx)
{
    if (!ctx)
        return true;
    uint16_t at = ntohs(h->autype);
    if (ctx->conf.ospf.auth.type == 0)
        return at == 0;
    if (ctx->conf.ospf.auth.type == 1) {
        if (at != 1) return false;
        uint8_t key[8] = {0};
        size_t klen = strnlen(ctx->conf.ospf.auth.key, sizeof(key));
        memcpy(key, ctx->conf.ospf.auth.key, klen);
        return memcmp(&h->auth, key, 8) == 0;
    }
    /* md5 not implemented: accept as best-effort interop? better reject to be safe */
    return false;
}

typedef struct {
    uint32_t network_mask;
    uint16_t hello_interval;
    uint8_t options;
    uint8_t priority;
    uint32_t dead_interval;
    uint32_t dr;
    uint32_t bdr;
    /* followed by neighbor router IDs */
} __attribute__((packed)) ospf_hello_t;

static void send_to(struct in_addr dst, unsigned ifindex, const uint8_t *pkt, size_t len)
{
    if (g_ospf.fd < 0 || len == 0)
        return;
    struct sockaddr_in da;
    memset(&da, 0, sizeof(da));
    da.sin_family = AF_INET;
    da.sin_addr = dst;

    if (ifindex) {
        for (size_t i = 0; i < g_ospf.n_ifaces; i++) {
            if (g_ospf.ifaces[i].ifindex == ifindex && g_ospf.ifaces[i].up) {
                static unsigned last_ifindex;
                static uint32_t last_addr;
                if (last_ifindex != ifindex || last_addr != g_ospf.ifaces[i].addr.s_addr) {
                    struct ip_mreqn mreq;
                    memset(&mreq, 0, sizeof(mreq));
                    mreq.imr_address = g_ospf.ifaces[i].addr;
                    mreq.imr_ifindex = (int)ifindex;
                    (void)setsockopt(g_ospf.fd, IPPROTO_IP, IP_MULTICAST_IF, &mreq, sizeof(mreq));
                    last_ifindex = ifindex;
                    last_addr = g_ospf.ifaces[i].addr.s_addr;
                }
                break;
            }
        }
    }
    ssize_t n = sendto(g_ospf.fd, pkt, len, 0, (struct sockaddr *)&da, sizeof(da));
    if (n < 0) {
        char dbuf[INET_ADDRSTRLEN];
        hadc_dbg("ospf: send to %s failed: %s", hadc_ipv4_format(dst, dbuf, sizeof(dbuf)), strerror(errno));
    }
}

static void send_allspfrouters(const uint8_t *pkt, size_t len)
{
    struct in_addr dst;
    if (inet_pton(AF_INET, OSPF_ALLSPFROUTERS, &dst) != 1)
        return;
    for (size_t i = 0; i < g_ospf.n_ifaces; i++) {
        if (g_ospf.ifaces[i].up && g_ospf.ifaces[i].ifindex)
            send_to(dst, g_ospf.ifaces[i].ifindex, pkt, len);
    }
}

/* Effective LSA age now (stored age at last refresh + time since). A backward
 * clock step must not wrap the unsigned delta and instantly expire the LSA. */
static uint32_t lsa_effective_age(const ospf_lsa_t *e, time_t now)
{
    time_t adv = now > e->originated ? now - e->originated : 0;
    return (uint32_t)ntohs(e->hdr.age) + (uint32_t)adv;
}

static bool lsa_same(const ospf_lsa_hdr_t *a, const ospf_lsa_hdr_t *b)
{
    return a->type == b->type && a->id == b->id && a->adv_router == b->adv_router;
}

static bool lsa_more_recent(const ospf_lsa_hdr_t *a, const ospf_lsa_hdr_t *b)
{
    int32_t sa = (int32_t)ntohl(a->seq);
    int32_t sb = (int32_t)ntohl(b->seq);
    if (sa != sb)
        return sa > sb;
    if (a->checksum != b->checksum)
        return ntohs(a->checksum) > ntohs(b->checksum);
    uint16_t aa = ntohs(a->age) == OSPF_LSA_MAXAGE ? OSPF_LSA_MAXAGE : 0;
    uint16_t ab = ntohs(b->age) == OSPF_LSA_MAXAGE ? OSPF_LSA_MAXAGE : 0;
    if (aa != ab)
        return aa > ab;
    return false;
}

static uint32_t lsa_hash_key(const ospf_lsa_hdr_t *h)
{
    uint32_t x = (uint32_t)h->type;
    x ^= h->id;
    x ^= h->adv_router;
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    x ^= x >> 16;
    return x & (OSPF_LSA_HASH_SIZE - 1);
}

/* Rebuilt only when the topology generation changes. LSDB mutations use
 * swap-removal, so keeping a persistent index would need re-keying at every
 * removal; rebuilding <=128 entries is cheaper and always exact. */
static void lsa_index_rebuild_locked(void)
{
    memset(g_ospf.lsa_index, 0, sizeof(g_ospf.lsa_index));
    for (size_t i = 0; i < g_ospf.n_lsas; i++) {
        if (!g_ospf.lsdb[i].valid)
            continue;
        uint32_t slot = lsa_hash_key(&g_ospf.lsdb[i].hdr);
        while (g_ospf.lsa_index[slot])
            slot = (slot + 1) & (OSPF_LSA_HASH_SIZE - 1);
        g_ospf.lsa_index[slot] = (uint32_t)i + 1;
    }
    g_ospf.lsa_index_gen = g_ospf.topo_gen;
}

static ospf_lsa_t *find_lsa(const ospf_lsa_hdr_t *h)
{
    if (g_ospf.lsa_index_gen != g_ospf.topo_gen)
        lsa_index_rebuild_locked();
    uint32_t slot = lsa_hash_key(h);
    while (g_ospf.lsa_index[slot]) {
        ospf_lsa_t *e = &g_ospf.lsdb[g_ospf.lsa_index[slot] - 1];
        if (e->valid && lsa_same(&e->hdr, h))
            return e;
        slot = (slot + 1) & (OSPF_LSA_HASH_SIZE - 1);
    }
    return NULL;
}

/* ---- RFC 3623 graceful restart: helper side ---- */

/* True when we are in helper mode for adv_rid and the grace period has not
 * expired; its LSAs and the routes derived from them are protected. */
static bool helper_holding(uint32_t adv_rid)
{
    time_t now = time(NULL);
    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
        const ospf_neighbor_t *n = &g_ospf.nbrs[i];
        if (n->in_use && n->router_id == adv_rid && n->helper_until > now)
            return true;
    }
    return false;
}

/* Enter helper mode for a restarting neighbor: hold its LSAs (and the routes
 * derived from them) for grace_s instead of flushing them when its dead timer
 * expires. Only a neighbor we are actually adjacent with is helped. */
static void helper_start(uint32_t adv_rid, uint32_t grace_s)
{
    if (grace_s == 0)
        return;
    if (grace_s > OSPF_GRACE_MAX_S)
        grace_s = OSPF_GRACE_MAX_S;
    time_t now = time(NULL);
    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
        ospf_neighbor_t *n = &g_ospf.nbrs[i];
        if (!n->in_use || n->router_id != adv_rid)
            continue;
        if (n->state < NSTATE_2WAY)
            return; /* not adjacent: nothing to help with */
        if (n->helper_until > now)
            return; /* already helping */
        n->helper_until = now + (time_t)grace_s;
        char rid[INET_ADDRSTRLEN];
        u32_to_rid(adv_rid, rid, sizeof(rid));
        hadc_info("ospf: helper mode for restarting neighbor %s, holding its LSAs for %us",
                  rid, grace_s);
        return;
    }
}

static void helper_stop(uint32_t adv_rid, const char *why)
{
    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
        ospf_neighbor_t *n = &g_ospf.nbrs[i];
        if (!n->in_use || n->router_id != adv_rid || !n->helper_until)
            continue;
        n->helper_until = 0;
        char rid[INET_ADDRSTRLEN];
        u32_to_rid(adv_rid, rid, sizeof(rid));
        hadc_info("ospf: helper mode for %s ended (%s)", rid, why);
    }
}

/* Parse the TLV portion of a received Grace-LSA body and start helping. */
static void helper_grace_from_lsa(uint32_t adv_rid, uint16_t lsa_age,
                                  const uint8_t *tlv, size_t len)
{
    uint32_t grace = 0;
    size_t off = 0;
    while (off + 4 <= len) {
        uint16_t t = (uint16_t)((tlv[off] << 8) | tlv[off + 1]);
        uint16_t l = (uint16_t)((tlv[off + 2] << 8) | tlv[off + 3]);
        off += 4;
        if (off + l > len)
            break;
        if (t == OSPF_GRACE_TLV_PERIOD && l == 4) {
            uint32_t g;
            memcpy(&g, tlv + off, 4);
            grace = ntohl(g);
        }
        off += l;
    }
    /* A copy flooded long after the announced window is stale: helping it
     * would hold LSAs for a restart that is over (and repeat every hour as
     * the orphaned LSA ages out and is reflooded). */
    if (grace == 0 || lsa_age >= grace)
        return;
    helper_start(adv_rid, grace);
}

static void remove_lsa_at(size_t i)
{
    free(g_ospf.lsdb[i].body);
    g_ospf.lsdb[i] = g_ospf.lsdb[--g_ospf.n_lsas];
    ospf_topo_bump();
}

static bool install_lsa(const uint8_t *lsapkt, size_t lsalen)
{
    if (lsalen < sizeof(ospf_lsa_hdr_t))
        return false;
    const ospf_lsa_hdr_t *h = (const ospf_lsa_hdr_t *)lsapkt;
    uint16_t len = ntohs(h->length);
    if (len < sizeof(*h) || len > lsalen)
        return false;

    bool is_self = (ntohl(h->adv_router) == g_ospf.router_id);
    bool maxage = (ntohs(h->age) == OSPF_LSA_MAXAGE);
    bool grace_lsa = h->type == OSPF_LSA_OPAQUE_LINK &&
                     len >= sizeof(*h) + 5 &&
                     lsapkt[sizeof(*h)] == OSPF_OPAQUE_GRACE;
    uint32_t adv_rid = ntohl(h->adv_router);
    ospf_lsa_t *old = find_lsa(h);

    /* If we receive a newer instance of our own LSA, advance seq on next originate */
    if (is_self) {
        if (!old)
            return false;
        if (lsa_more_recent(h, &old->hdr)) {
            uint32_t seq = ntohl(h->seq);
            if (seq >= g_ospf.lsa_seq)
                g_ospf.lsa_seq = seq + 1;
            /* force reoriginate soon */
            g_ospf.last_orig_hash = 0;
        }
        return false;
    }
    /* Graceful restart freezes the LSDB: ignore MaxAge withdrawals from peers
     * until the window ends, so no learned route is lost mid-restart. */
    if (maxage && hadc_cluster_graceful_active(g_ospf.ctx))
        return false;
    /* RFC 3623 helper mode protects a restarting neighbor's LSAs from MaxAge
     * withdrawals anywhere in the area; only the adjacency check is per node. */
    if (maxage && helper_holding(adv_rid))
        return false;

    if (old) {
        if (!lsa_more_recent(h, &old->hdr) && ntohl(h->seq) == ntohl(old->hdr.seq) &&
            h->checksum == old->hdr.checksum && ntohs(h->age) == ntohs(old->hdr.age))
            return false; /* duplicate: no re-flood, no re-processing */
        /* An older instance must never replace a newer one. MaxAge is the
         * newest instance for its sequence, so allow a same/newer-seq flush
         * whose age-only change makes lsa_more_recent() compare checksums. */
        if (!lsa_more_recent(h, &old->hdr) &&
            !(maxage && ntohl(h->seq) >= ntohl(old->hdr.seq)))
            return false;
    } else if (maxage) {
        return false; /* do not install unknown MaxAge */
    }

    size_t body_len = len - sizeof(*h);
    /* Allocate first: on OOM the previously valid LSA must stay intact. */
    uint8_t *new_body = body_len ? malloc(body_len) : NULL;
    if (body_len && !new_body) {
        hadc_warn("ospf: out of memory installing LSA, ignoring");
        return false;
    }

    if (old) {
        if (maxage) {
            /* remove learned MaxAge LSA */
            free(old->body);
            old->body = NULL;
            old->valid = false;
            for (size_t i = 0; i < g_ospf.n_lsas; i++) {
                if (&g_ospf.lsdb[i] == old) { remove_lsa_at(i); break; }
            }
            free(new_body);
            return true;
        }
        free(old->body);
        old->body = new_body;
    } else {
        if (g_ospf.n_lsas >= OSPF_MAX_LSAS) {
            free(new_body);
            return false;
        }
        old = &g_ospf.lsdb[g_ospf.n_lsas++];
        memset(old, 0, sizeof(*old));
        old->body = new_body;
    }

    old->hdr = *h;
    if (body_len)
        memcpy(old->body, lsapkt + sizeof(*h), body_len);
    old->body_len = body_len;
    old->originated = time(NULL);
    old->self = false;
    old->valid = true;
    ospf_topo_bump();

    char rid[INET_ADDRSTRLEN]; u32_to_rid(ntohl(h->adv_router), rid, sizeof(rid));
    hadc_dbg("ospf: LSDB install type=%u id=%08x adv=%s seq=0x%08x", h->type,
             ntohl(h->id), rid, ntohl(h->seq));
    /* RFC 3623: a Grace-LSA starts helper mode; any other fresh LSA from a
     * neighbor we are helping means it has restarted and re-originated. */
    if (grace_lsa)
        helper_grace_from_lsa(adv_rid, ntohs(h->age), lsapkt + sizeof(*h) + 4,
                              body_len - 4);
    else
        helper_stop(adv_rid, "restarting neighbor re-originated its LSAs");
    return true;
}


static void nbr_clear_lsreq(ospf_neighbor_t *n)
{
    n->n_ls_req = 0;
    memset(n->ls_req, 0, sizeof(n->ls_req));
}

static void nbr_clear_lsrx(ospf_neighbor_t *n)
{
    n->n_ls_rxmt = 0;
    memset(n->ls_rxmt, 0, sizeof(n->ls_rxmt));
}

static void nbr_reset_exchange(ospf_neighbor_t *n)
{
    nbr_clear_lsreq(n);
    nbr_clear_lsrx(n);
    n->last_dbd_len = 0;
    n->last_dbd_has_headers = false;
    n->dd_last_recv_seq = 0;
    n->dd_needs_headers = false;
    n->dd_tx_offset = 0;
}

static const char *ospf_ifname(unsigned ifindex)
{
    for (size_t i = 0; i < g_ospf.n_ifaces; i++)
        if (g_ospf.ifaces[i].ifindex == ifindex)
            return g_ospf.ifaces[i].name;
    return "?";
}

static const char *nbr_state_name(nbr_state_t s)
{
    switch (s) {
    case NSTATE_DOWN:     return "Down";
    case NSTATE_INIT:     return "Init";
    case NSTATE_2WAY:     return "2-Way";
    case NSTATE_EXSTART:  return "ExStart";
    case NSTATE_EXCHANGE: return "Exchange";
    case NSTATE_LOADING:  return "Loading";
    case NSTATE_FULL:     return "Full";
    }
    return "?";
}

static void nbr_set_state(ospf_neighbor_t *n, nbr_state_t next)
{
    nbr_state_t old = n->state;
    if (old == next)
        return;
    n->state = next;
    if (old >= NSTATE_2WAY || next >= NSTATE_2WAY)
        ospf_topo_bump();

    if (next == NSTATE_EXSTART) {
        n->adjacency_since = time(NULL);
        n->adjacency_warned = false;
    } else if (next == NSTATE_FULL || next == NSTATE_DOWN) {
        n->adjacency_since = 0;
        n->adjacency_warned = false;
    }

    char ridbuf[INET_ADDRSTRLEN], ipbuf[INET_ADDRSTRLEN];
    u32_to_rid(n->router_id, ridbuf, sizeof(ridbuf));
    hadc_ipv4_format(n->ip, ipbuf, sizeof(ipbuf));
    if (next == NSTATE_FULL)
        hadc_info("ospf: neighbor %s (%s) on %s -> %s", ridbuf, ipbuf,
                  ospf_ifname(n->ifindex), nbr_state_name(next));
    else
        hadc_dbg("ospf: neighbor %s (%s) on %s -> %s", ridbuf, ipbuf,
                 ospf_ifname(n->ifindex), nbr_state_name(next));
}

static void nbr_lsrx_add(ospf_neighbor_t *n, const ospf_lsa_hdr_t *h)
{
    for (size_t i = 0; i < OSPF_MAX_LSRX; i++) {
        if (n->ls_rxmt[i].in_use && lsa_same(&n->ls_rxmt[i].hdr, h)) {
            n->ls_rxmt[i].hdr = *h;
            n->ls_rxmt[i].last_sent = time(NULL);
            return;
        }
    }
    for (size_t i = 0; i < OSPF_MAX_LSRX; i++) {
        if (!n->ls_rxmt[i].in_use) {
            n->ls_rxmt[i].in_use = true;
            n->ls_rxmt[i].hdr = *h;
            n->ls_rxmt[i].last_sent = time(NULL);
            n->n_ls_rxmt++;
            return;
        }
    }
}

static void nbr_lsrx_ack(ospf_neighbor_t *n, const ospf_lsa_hdr_t *ack)
{
    for (size_t i = 0; i < OSPF_MAX_LSRX; i++) {
        if (!n->ls_rxmt[i].in_use) continue;
        if (!lsa_same(&n->ls_rxmt[i].hdr, ack)) continue;
        /* ack is sufficient if not older than what we have on rxmt list */
        if (!lsa_more_recent(&n->ls_rxmt[i].hdr, ack)) {
            n->ls_rxmt[i].in_use = false;
            if (n->n_ls_rxmt) n->n_ls_rxmt--;
        }
        return;
    }
}

static void nbr_lsreq_add(ospf_neighbor_t *n, const ospf_lsa_hdr_t *h)
{
    for (size_t i = 0; i < OSPF_MAX_LSREQ; i++) {
        if (n->ls_req[i].in_use && n->ls_req[i].type == h->type &&
            n->ls_req[i].id == h->id && n->ls_req[i].adv_router == h->adv_router)
            return;
    }
    for (size_t i = 0; i < OSPF_MAX_LSREQ; i++) {
        if (!n->ls_req[i].in_use) {
            n->ls_req[i].in_use = true;
            n->ls_req[i].type = h->type;
            n->ls_req[i].id = h->id;
            n->ls_req[i].adv_router = h->adv_router;
            n->ls_req[i].last_sent = 0;
            n->n_ls_req++;
            return;
        }
    }
}

static void nbr_lsreq_remove(ospf_neighbor_t *n, const ospf_lsa_hdr_t *h)
{
    for (size_t i = 0; i < OSPF_MAX_LSREQ; i++) {
        if (!n->ls_req[i].in_use) continue;
        if (n->ls_req[i].type == h->type && n->ls_req[i].id == h->id &&
            n->ls_req[i].adv_router == h->adv_router) {
            n->ls_req[i].in_use = false;
            if (n->n_ls_req) n->n_ls_req--;
            return;
        }
    }
}

static bool nbr_has_lsreq(const ospf_neighbor_t *n)
{
    for (size_t i = 0; i < OSPF_MAX_LSREQ; i++)
        if (n->ls_req[i].in_use) return true;
    return false;
}


static void build_lsack(const ospf_lsa_hdr_t *hdrs, size_t count, uint8_t *buf, size_t *outlen)
{
    memset(buf, 0, OSPF_MTU);
    ospf_hdr_t *h = (ospf_hdr_t *)buf;
    h->version = OSPF_VERSION;
    h->type = OSPF_LSACK;
    h->router_id = htonl(g_ospf.router_id);
    h->area_id = htonl(OSPF_AREA_BACKBONE);
    size_t off = sizeof(*h);
    for (size_t i = 0; i < count && off + sizeof(ospf_lsa_hdr_t) <= OSPF_MTU; i++) {
        memcpy(buf + off, &hdrs[i], sizeof(ospf_lsa_hdr_t));
        off += sizeof(ospf_lsa_hdr_t);
    }
    h->length = htons((uint16_t)off);
    finalize_ospf_packet(buf, off, h);
    *outlen = off;
}

static size_t lsa_wire_len(ospf_lsa_t *e)
{
    if (!e || !e->valid) return 0;
    size_t l = ntohs(e->hdr.length);
    if (l < sizeof(ospf_lsa_hdr_t) || l != sizeof(ospf_lsa_hdr_t) + e->body_len)
        l = sizeof(ospf_lsa_hdr_t) + e->body_len;
    return l;
}

/* Build one LS Update starting at LSDB index start. *next is the first index
 * not included; returns 1 when more sendable LSAs remain, so callers can page
 * the whole LSDB across several packets instead of silently dropping entries
 * that exceed one MTU-sized packet. */
static int build_lsupdate(uint8_t *buf, size_t *outlen, bool self_only,
                          size_t start, size_t *next)
{
    memset(buf, 0, OSPF_MTU);
    ospf_hdr_t *h = (ospf_hdr_t *)buf;
    h->version = OSPF_VERSION;
    h->type = OSPF_LSUPDATE;
    h->router_id = htonl(g_ospf.router_id);
    h->area_id = htonl(OSPF_AREA_BACKBONE);
    size_t base = sizeof(*h) + 4; /* + #lsas */
    size_t max_lsa = OSPF_MTU - base;
    size_t off = base;
    uint32_t nlsas = 0;
    size_t i = start;
    for (; i < g_ospf.n_lsas; i++) {
        ospf_lsa_t *e = &g_ospf.lsdb[i];
        if (!e->valid || (self_only && !e->self))
            continue;
        size_t l = lsa_wire_len(e);
        if (l > max_lsa)
            continue; /* cannot fit in any packet */
        if (off + l > OSPF_MTU)
            break;
        memcpy(buf + off, &e->hdr, sizeof(e->hdr));
        if (e->body_len && e->body)
            memcpy(buf + off + sizeof(e->hdr), e->body, e->body_len);
        /* Refresh the age in the packet copy. A learned LSA's stored header
         * age never advances, so flooding it verbatim would keep it young
         * forever on every peer (an orphaned Grace-LSA would then be
         * reinstalled each time a copy aged out, re-entering helper mode).
         * The Fletcher checksum excludes the age field, so the stored
         * checksum stays valid and needs no recompute. */
        {
            uint32_t eff = e->self ? 0 : lsa_effective_age(e, time(NULL));
            if (eff > OSPF_LSA_MAXAGE)
                eff = OSPF_LSA_MAXAGE;
            ((ospf_lsa_hdr_t *)(buf + off))->age = htons((uint16_t)eff);
        }
        off += l;
        nlsas++;
    }
    *next = i;
    int more = 0;
    for (size_t j = i; j < g_ospf.n_lsas; j++) {
        ospf_lsa_t *e = &g_ospf.lsdb[j];
        if (e->valid && (!self_only || e->self) && lsa_wire_len(e) <= max_lsa) {
            more = 1;
            break;
        }
    }
    uint32_t nl = htonl(nlsas);
    memcpy(buf + sizeof(*h), &nl, 4);
    h->length = htons((uint16_t)off);
    finalize_ospf_packet(buf, off, h);
    *outlen = off;
    return more;
}

/* Send one built LS Update page to n, adding its LSAs to n's retransmit list. */
static void send_lsupdate_page(ospf_neighbor_t *n, const uint8_t *pkt, size_t len, uint32_t nlsas)
{
    size_t off = sizeof(ospf_hdr_t) + 4;
    for (uint32_t k = 0; k < nlsas && off + sizeof(ospf_lsa_hdr_t) <= len; k++) {
        const ospf_lsa_hdr_t *lh = (const ospf_lsa_hdr_t *)(pkt + off);
        uint16_t llen = ntohs(lh->length);
        if (llen < sizeof(*lh) || off + llen > len) break;
        nbr_lsrx_add(n, lh);
        off += llen;
    }
    send_to(n->ip, n->ifindex, pkt, len);
}

/* Flood the LSDB (or only self LSAs) in MTU-sized LS Update pages. With only
 * == NULL every adjacent neighbor gets each page; otherwise just that
 * neighbor. Pages are built once and shared, so flooding N neighbors no
 * longer rebuilds the LSDB N times. */
static void flood_lsas_pages(bool self_only, ospf_neighbor_t *only)
{
    if (!only) {
        bool any = false;
        for (size_t i = 0; i < OSPF_MAX_NEIGHBORS && !any; i++)
            any = g_ospf.nbrs[i].in_use && g_ospf.nbrs[i].state >= NSTATE_2WAY;
        if (!any)
            return; /* nothing to send to: skip building the pages */
    }
    uint8_t pkt[OSPF_MTU];
    size_t cursor = 0;
    for (;;) {
        size_t len = 0, next = cursor;
        int more = build_lsupdate(pkt, &len, self_only, cursor, &next);
        if (next <= cursor && more)
            break; /* no progress: avoid spinning on an unsendable entry */
        cursor = next;
        if (len <= sizeof(ospf_hdr_t) + 4) {
            if (!more)
                break;
            continue;
        }
        uint32_t nlsas = 0;
        memcpy(&nlsas, pkt + sizeof(ospf_hdr_t), 4);
        nlsas = ntohl(nlsas);
        if (only) {
            send_lsupdate_page(only, pkt, len, nlsas);
            char nbuf[INET_ADDRSTRLEN];
            hadc_dbg("ospf: sent LS Update (%s, %u lsas) to %s", self_only ? "self" : "lsdb",
                     nlsas, hadc_ipv4_format(only->ip, nbuf, sizeof(nbuf)));
        } else {
            size_t peers = 0;
            for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
                ospf_neighbor_t *n = &g_ospf.nbrs[i];
                if (!n->in_use || n->state < NSTATE_2WAY)
                    continue;
                send_lsupdate_page(n, pkt, len, nlsas);
                peers++;
            }
            hadc_dbg("ospf: sent LS Update (%s, %u lsas) to %zu peer(s)", self_only ? "self" : "lsdb",
                     nlsas, peers);
        }
        if (!more)
            break;
    }
}

static void flood_lsas_to_neighbor(ospf_neighbor_t *n, bool self_only)
{
    flood_lsas_pages(self_only, n);
}

static void flood_self_lsas_to_neighbor(ospf_neighbor_t *n)
{
    flood_lsas_pages(true, n);
}

/* Flush every LSA originated by adv_net (net order) with MaxAge (RFC 2328: a
 * self-originated LSA deleted from the LSDB is flushed at MaxAge) so peers
 * age it out now instead of waiting for the dead timer or MaxAge aging.
 * Caller must hold the OSPF lock or be the sole writer (thread joined). */
static size_t flush_lsas_maxage_adv(uint32_t adv_net)
{
    size_t flushed = 0;
    for (size_t i = 0; i < g_ospf.n_lsas; ) {
        ospf_lsa_t *e = &g_ospf.lsdb[i];
        if (!e->valid || e->hdr.adv_router != adv_net) {
            i++;
            continue;
        }
        size_t l = lsa_wire_len(e);
        if (l == 0 || l > OSPF_MTU) {
            i++;
            continue;
        }
        size_t plen = sizeof(ospf_hdr_t) + 4 + l;
        uint8_t *pkt = calloc(1, plen);
        if (!pkt) {
            i++;
            continue;
        }
        ospf_hdr_t *oh = (ospf_hdr_t *)pkt;
        oh->version = OSPF_VERSION;
        oh->type = OSPF_LSUPDATE;
        oh->router_id = htonl(g_ospf.router_id);
        oh->area_id = htonl(OSPF_AREA_BACKBONE);
        uint32_t nl = htonl(1);
        memcpy(pkt + sizeof(ospf_hdr_t), &nl, 4);
        uint8_t *lp = pkt + sizeof(ospf_hdr_t) + 4;
        memcpy(lp, &e->hdr, sizeof(e->hdr));
        if (e->body_len && e->body)
            memcpy(lp + sizeof(e->hdr), e->body, e->body_len);
        ((ospf_lsa_hdr_t *)lp)->age = htons(OSPF_LSA_MAXAGE); /* seq: last instance */
        /* Age is excluded from the Fletcher checksum: stored checksum is valid. */
        oh->length = htons((uint16_t)plen);
        finalize_ospf_packet(pkt, plen, oh);
        for (size_t k = 0; k < OSPF_MAX_NEIGHBORS; k++) {
            if (g_ospf.nbrs[k].in_use && g_ospf.nbrs[k].state >= NSTATE_2WAY)
                send_to(g_ospf.nbrs[k].ip, g_ospf.nbrs[k].ifindex, pkt, plen);
        }
        free(pkt);
        flushed++;
        /* A MaxAge flush withdraws the LSA locally as well. Keeping it in the
         * LSDB would let the periodic full flood re-announce the dead peer's
         * route after the neighbors had already removed it. */
        remove_lsa_at(i);
        /* remove_lsa_at swaps the last entry into i; inspect it next. */
    }
    return flushed;
}

/* Build a Grace-LSA (RFC 3623) into out; returns its total wire length. */
static size_t build_grace_lsa(uint8_t *out, size_t outsz, uint32_t grace_s, uint8_t reason)
{
    uint8_t body[4 + 8 + 5];
    size_t bl = 0;
    body[bl++] = OSPF_OPAQUE_GRACE; /* Opaque Type */
    body[bl++] = 0;                 /* Opaque ID (24-bit) */
    body[bl++] = 0;
    body[bl++] = 0;
    body[bl++] = 0; body[bl++] = OSPF_GRACE_TLV_PERIOD; /* Grace Period TLV */
    body[bl++] = 0; body[bl++] = 4;
    uint32_t g = htonl(grace_s);
    memcpy(body + bl, &g, 4); bl += 4;
    body[bl++] = 0; body[bl++] = OSPF_GRACE_TLV_REASON; /* Reason TLV */
    body[bl++] = 0; body[bl++] = 1;
    body[bl++] = reason;

    size_t total = sizeof(ospf_lsa_hdr_t) + bl;
    if (total > outsz)
        return 0;
    memset(out, 0, total);
    ospf_lsa_hdr_t *lh = (ospf_lsa_hdr_t *)out;
    lh->age = htons(0);
    lh->options = 0x02;
    lh->type = OSPF_LSA_OPAQUE_LINK;
    lh->id = 0;
    lh->adv_router = htonl(g_ospf.router_id);
    lh->seq = htonl(g_ospf.lsa_seq++);
    if (g_ospf.lsa_seq == 0x80000000u)
        g_ospf.lsa_seq = OSPF_INITIAL_SEQ;
    lh->length = htons((uint16_t)total);
    memcpy(out + sizeof(*lh), body, bl);
    lsa_checksum(out, total);
    return total;
}

/* Send a Grace-LSA to every adjacent neighbor just before a planned restart. */
static void send_grace_lsa(uint32_t grace_s, uint8_t reason)
{
    uint8_t lsa[sizeof(ospf_lsa_hdr_t) + 64];
    size_t lsalen = build_grace_lsa(lsa, sizeof(lsa), grace_s, reason);
    if (!lsalen)
        return;
    uint8_t pkt[OSPF_MTU];
    memset(pkt, 0, sizeof(pkt));
    ospf_hdr_t *h = (ospf_hdr_t *)pkt;
    h->version = OSPF_VERSION;
    h->type = OSPF_LSUPDATE;
    h->router_id = htonl(g_ospf.router_id);
    h->area_id = htonl(OSPF_AREA_BACKBONE);
    uint32_t nl = htonl(1);
    memcpy(pkt + sizeof(*h), &nl, 4);
    memcpy(pkt + sizeof(*h) + 4, lsa, lsalen);
    size_t plen = sizeof(*h) + 4 + lsalen;
    h->length = htons((uint16_t)plen);
    finalize_ospf_packet(pkt, plen, h);
    size_t sent = 0;
    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
        ospf_neighbor_t *n = &g_ospf.nbrs[i];
        if (!n->in_use || n->state < NSTATE_2WAY)
            continue;
        send_to(n->ip, n->ifindex, pkt, plen);
        sent++;
    }
    hadc_info("ospf: sent Grace-LSA (grace %us, reason %u) to %zu peer(s)",
              grace_s, reason, sent);
}

/* Fast-convergence entry point (main-loop callers): flush every LSA originated
 * by rid_host (host order) with MaxAge so the area reconverges without waiting
 * out the OSPF dead timer. Driven by the cluster heartbeat's fast failure
 * detector; router-id == member sync_address (the config fallback default). */
void hadc_ospf_flush_lsas_of_rid(uint32_t rid_host)
{
    if (!g_ospf.enabled || rid_host == 0 || rid_host == g_ospf.router_id)
        return;
    OSPF_LOCK();
    size_t flushed = flush_lsas_maxage_adv(htonl(rid_host));
    if (flushed) {
        char ridbuf[INET_ADDRSTRLEN];
        u32_to_rid(rid_host, ridbuf, sizeof(ridbuf));
        hadc_info("ospf: peer %s declared dead, flushed %zu LSA(s) with MaxAge", ridbuf, flushed);
    }
    OSPF_UNLOCK();
}

void hadc_ospf_flush_lsas_of_peer(struct in_addr peer_ip)
{
    if (!g_ospf.enabled || peer_ip.s_addr == 0)
        return;
    OSPF_LOCK();
    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
        const ospf_neighbor_t *n = &g_ospf.nbrs[i];
        if (!n->in_use || n->state < NSTATE_2WAY || n->ip.s_addr != peer_ip.s_addr)
            continue;
        uint32_t rid = n->router_id;
        if (rid && rid != g_ospf.router_id)
            flush_lsas_maxage_adv(htonl(rid));
        break;
    }
    OSPF_UNLOCK();
}



static void build_hello(uint8_t *buf, size_t *outlen, ospf_if_t *iface)
{
    memset(buf, 0, OSPF_MTU);
    ospf_hdr_t *h = (ospf_hdr_t *)buf;
    ospf_hello_t *hello = (ospf_hello_t *)(buf + sizeof(*h));
    h->version = OSPF_VERSION;
    h->type = OSPF_HELLO;
    h->router_id = htonl(g_ospf.router_id);
    h->area_id = htonl(OSPF_AREA_BACKBONE);
    hello->network_mask = iface->mask.s_addr;
    hello->hello_interval = htons(g_ospf.hello_interval);
    hello->options = 0x02; /* E-bit */
    hello->priority = 1;
    hello->dead_interval = htonl(g_ospf.dead_interval);
    hello->dr = 0;
    hello->bdr = 0;

    size_t off = sizeof(*h) + sizeof(*hello);
    time_t now = time(NULL);
    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
        ospf_neighbor_t *n = &g_ospf.nbrs[i];
        if (!n->in_use || n->dead_at <= now)
            continue;
        /* neighbor seen on this interface/network */
        if ((n->ip.s_addr & iface->mask.s_addr) != iface->network.s_addr)
            continue;
        if (off + 4 > OSPF_MTU)
            break;
        uint32_t nr = htonl(n->router_id);
        memcpy(buf + off, &nr, 4);
        off += 4;
    }
    h->length = htons((uint16_t)off);
    finalize_ospf_packet(buf, off, h);
    *outlen = off;
}

static void send_hello_on(ospf_if_t *iface)
{
    if (g_ospf.fd < 0 || !iface->up || !iface->ifindex)
        return;
    uint8_t pkt[OSPF_MTU];
    size_t len = 0;
    build_hello(pkt, &len, iface);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    inet_pton(AF_INET, OSPF_ALLSPFROUTERS, &dst.sin_addr);

    struct ip_mreqn mreq;
    memset(&mreq, 0, sizeof(mreq));
    mreq.imr_address = iface->addr;
    mreq.imr_ifindex = (int)iface->ifindex;
    setsockopt(g_ospf.fd, IPPROTO_IP, IP_MULTICAST_IF, &mreq, sizeof(mreq));

    ssize_t n = sendto(g_ospf.fd, pkt, len, 0, (struct sockaddr *)&dst, sizeof(dst));
    if (n < 0) {
        hadc_dbg("ospf: hello send on %s failed: %s", iface->name, strerror(errno));
    } else {
        hadc_dbg("ospf: hello sent on %s (%zu bytes, %zu neighbors listed)", iface->name, len,
                 (len - sizeof(ospf_hdr_t) - sizeof(ospf_hello_t)) / 4);
    }
}

static ospf_neighbor_t *find_or_add_neighbor(uint32_t rid, struct in_addr ip)
{
    ospf_neighbor_t *free_slot = NULL;
    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
        ospf_neighbor_t *n = &g_ospf.nbrs[i];
        if (n->in_use && n->router_id == rid)
            return n;
        if (!n->in_use && !free_slot)
            free_slot = n;
    }
    if (!free_slot)
        return NULL;
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->in_use = true;
    free_slot->router_id = rid;
    free_slot->ip = ip;
    free_slot->state = NSTATE_DOWN;
    ospf_topo_bump();
    return free_slot;
}


#define OSPF_DD_FLAG_MS 0x01
#define OSPF_DD_FLAG_M  0x02
#define OSPF_DD_FLAG_I  0x04

typedef struct {
    uint16_t mtu;
    uint8_t options;
    uint8_t flags;
    uint32_t seq;
} __attribute__((packed)) ospf_dbdesc_t;

/* Build one DBD page. `offset` is advanced to the next LSDB index; `more`
 * reports whether another page is needed (and drives the M flag). */
static void build_dbdesc(uint8_t *buf, size_t *outlen, uint8_t flags, uint32_t seq,
                         bool include_headers, size_t *offset, bool *more)
{
    memset(buf, 0, OSPF_MTU);
    ospf_hdr_t *h = (ospf_hdr_t *)buf;
    ospf_dbdesc_t *dd = (ospf_dbdesc_t *)(buf + sizeof(*h));
    h->version = OSPF_VERSION;
    h->type = OSPF_DBDESC;
    h->router_id = htonl(g_ospf.router_id);
    h->area_id = htonl(OSPF_AREA_BACKBONE);
    dd->mtu = htons(0);
    dd->options = 0x02; /* E */
    dd->seq = htonl(seq);
    size_t off = sizeof(*h) + sizeof(*dd);
    bool remaining = false;
    if (include_headers) {
        for (size_t i = *offset; i < g_ospf.n_lsas && off + sizeof(ospf_lsa_hdr_t) <= OSPF_MTU; i++) {
            if (!g_ospf.lsdb[i].valid) continue;
            memcpy(buf + off, &g_ospf.lsdb[i].hdr, sizeof(ospf_lsa_hdr_t));
            off += sizeof(ospf_lsa_hdr_t);
            *offset = i + 1;
        }
        for (size_t i = *offset; i < g_ospf.n_lsas; i++)
            if (g_ospf.lsdb[i].valid) { remaining = true; break; }
        if (remaining)
            flags |= OSPF_DD_FLAG_M;
    }
    dd->flags = flags;
    if (more)
        *more = remaining;
    h->length = htons((uint16_t)off);
    finalize_ospf_packet(buf, off, h);
    *outlen = off;
}


static void nbr_send_dbdesc(ospf_neighbor_t *n, uint8_t flags, uint32_t seq, bool include_headers)
{
    uint8_t out[OSPF_MTU]; size_t olen = 0;
    bool more = false;
    build_dbdesc(out, &olen, flags, seq, include_headers, &n->dd_tx_offset, &more);
    send_to(n->ip, n->ifindex, out, olen);
    n->last_dbdesc_sent = time(NULL);
    n->last_dbd_flags = out[sizeof(ospf_hdr_t) + offsetof(ospf_dbdesc_t, flags)];
    n->last_dbd_has_headers = include_headers;
    n->last_dbd_len = olen;
    memcpy(n->last_dbd, out, olen);
}

static void nbr_send_lsreq(ospf_neighbor_t *n)
{
    if (!nbr_has_lsreq(n))
        return;
    time_t now = time(NULL);
    bool has_unsent = false;
    for (size_t i = 0; i < OSPF_MAX_LSREQ; i++) {
        if (n->ls_req[i].in_use && n->ls_req[i].last_sent == 0) {
            has_unsent = true;
            break;
        }
    }
    if (!has_unsent && n->last_lsreq_sent != 0 && now - n->last_lsreq_sent < OSPF_RXMT_INTERVAL)
        return;
    uint8_t out[OSPF_MTU];
    memset(out, 0, sizeof(out));
    ospf_hdr_t *oh = (ospf_hdr_t *)out;
    oh->version = OSPF_VERSION; oh->type = OSPF_LSREQ;
    oh->router_id = htonl(g_ospf.router_id); oh->area_id = htonl(OSPF_AREA_BACKBONE);
    size_t ooff = sizeof(*oh);
    size_t nreq = 0;
    for (size_t i = 0; i < OSPF_MAX_LSREQ && ooff + 12 <= OSPF_MTU; i++) {
        if (!n->ls_req[i].in_use) continue;
        uint32_t t = htonl(n->ls_req[i].type), id = n->ls_req[i].id, adv = n->ls_req[i].adv_router;
        memcpy(out + ooff, &t, 4); memcpy(out + ooff + 4, &id, 4); memcpy(out + ooff + 8, &adv, 4);
        ooff += 12; nreq++;
        n->ls_req[i].last_sent = now;
    }
    if (!nreq)
        return;
    oh->length = htons((uint16_t)ooff);
    finalize_ospf_packet(out, ooff, oh);
    send_to(n->ip, n->ifindex, out, ooff);
    n->last_lsreq_sent = now;
    {
        char nbuf[INET_ADDRSTRLEN];
        hadc_dbg("ospf: sent LS Request (%zu) to %s", nreq, hadc_ipv4_format(n->ip, nbuf, sizeof(nbuf)));
    }
}


static void send_lsreq_missing(ospf_neighbor_t *n, const uint8_t *pkt, size_t len)
{
    /* pkt is DBD; request any listed LSA headers we don't have or that are newer */
    if (len < sizeof(ospf_hdr_t) + sizeof(ospf_dbdesc_t))
        return;
    size_t off = sizeof(ospf_hdr_t) + sizeof(ospf_dbdesc_t);
    bool added = false;
    while (off + sizeof(ospf_lsa_hdr_t) <= len) {
        const ospf_lsa_hdr_t *lh = (const ospf_lsa_hdr_t *)(pkt + off);
        off += sizeof(ospf_lsa_hdr_t);
        if (ntohl(lh->adv_router) == g_ospf.router_id)
            continue;
        ospf_lsa_t *have = find_lsa(lh);
        if (have && have->valid && !lsa_more_recent(lh, &have->hdr))
            continue;
        nbr_lsreq_add(n, lh);
        added = true;
    }
    if (added) {
        if (n->state == NSTATE_EXCHANGE)
            nbr_set_state(n, NSTATE_LOADING);
        nbr_send_lsreq(n);
    }
}

static void handle_hello(const uint8_t *pkt, size_t len, struct in_addr src, ospf_if_t *iface)
{
    if (len < sizeof(ospf_hdr_t) + sizeof(ospf_hello_t))
        return;
    const ospf_hdr_t *h = (const ospf_hdr_t *)pkt;
    const ospf_hello_t *hello = (const ospf_hello_t *)(pkt + sizeof(*h));
    if (h->version != OSPF_VERSION || h->type != OSPF_HELLO)
        return;
    if (ntohl(h->area_id) != OSPF_AREA_BACKBONE)
        return;
    uint32_t rid = ntohl(h->router_id);
    if (rid == g_ospf.router_id)
        return; /* our own */
    if (iface) {
        if (hello->network_mask != iface->mask.s_addr)
            return;
        if (ntohs(hello->hello_interval) != g_ospf.hello_interval)
            return;
        if (ntohl(hello->dead_interval) != g_ospf.dead_interval)
            return;
    }

    ospf_neighbor_t *n = find_or_add_neighbor(rid, src);
    if (!n)
        return;

    /* Check if our router-id is listed in hello's neighbor list */
    bool see_self = false;
    size_t ncount = (ntohs(h->length) - sizeof(*h) - sizeof(*hello)) / 4;
    const uint8_t *p = pkt + sizeof(*h) + sizeof(*hello);
    for (size_t i = 0; i < ncount; i++, p += 4) {
        uint32_t nr; memcpy(&nr, p, 4);
        if (ntohl(nr) == g_ospf.router_id) { see_self = true; break; }
    }

    if (n->ip.s_addr != src.s_addr)
        ospf_topo_bump();
    n->ip = src;
    n->netmask.s_addr = hello->network_mask;
    n->priority = hello->priority;
    n->dr = ntohl(hello->dr);
    n->bdr = ntohl(hello->bdr);
    n->ifindex = iface ? iface->ifindex : n->ifindex;
    n->last_hello = time(NULL);
    uint32_t dead = ntohl(hello->dead_interval);
    if (dead == 0) dead = g_ospf.dead_interval;
    n->dead_at = n->last_hello + (time_t)dead;

    if (see_self) {
        if (n->state < NSTATE_2WAY) {
            nbr_reset_exchange(n);
            nbr_set_state(n, NSTATE_EXSTART);
            n->dd_seq = (uint32_t)time(NULL);
            n->dd_master = (g_ospf.router_id > n->router_id);
            nbr_send_dbdesc(n, OSPF_DD_FLAG_I | OSPF_DD_FLAG_M | OSPF_DD_FLAG_MS,
                            n->dd_seq, false);
        }
    } else {
        nbr_reset_exchange(n);
        nbr_set_state(n, NSTATE_INIT);
        n->dd_seq = 0;
        n->lsa_sync_sent = false;
    }

    if (n->state >= NSTATE_2WAY && !n->lsa_sync_sent && n->state != NSTATE_EXSTART) {
        flood_lsas_to_neighbor(n, false);
        n->lsa_sync_sent = true;
    }
    if (n->state < NSTATE_2WAY)
        n->lsa_sync_sent = false;
}

static ospf_if_t *iface_for_src(struct in_addr src)
{
    for (size_t i = 0; i < g_ospf.n_ifaces; i++) {
        ospf_if_t *oi = &g_ospf.ifaces[i];
        if (!oi->up) continue;
        if ((src.s_addr & oi->mask.s_addr) == oi->network.s_addr)
            return oi;
    }
    return g_ospf.n_ifaces ? &g_ospf.ifaces[0] : NULL;
}

/* Flood only the LSAs just installed from a received update, instead of
 * echoing the whole packet (which re-floods duplicates and fills every
 * neighbor's retransmit list). offs/lens index the original packet. */
static void flood_installed_lsas(const uint8_t *pkt,
                                 const size_t *offs, const uint16_t *lens, size_t count,
                                 struct in_addr src)
{
    uint8_t out[OSPF_MTU];
    size_t idx = 0;
    while (idx < count) {
        memset(out, 0, sizeof(out));
        ospf_hdr_t *oh = (ospf_hdr_t *)out;
        oh->version = OSPF_VERSION;
        oh->type = OSPF_LSUPDATE;
        oh->router_id = htonl(g_ospf.router_id);
        oh->area_id = htonl(OSPF_AREA_BACKBONE);
        size_t poff = sizeof(*oh) + 4;
        uint32_t nl = 0;
        while (idx < count) {
            uint16_t llen = lens[idx];
            if (poff + llen > sizeof(out))
                break;
            memcpy(out + poff, pkt + offs[idx], llen);
            poff += llen;
            nl++;
            idx++;
        }
        if (nl == 0) {
            idx++; /* single LSA larger than any packet: unsendable, skip */
            continue;
        }
        uint32_t nlbe = htonl(nl);
        memcpy(out + sizeof(*oh), &nlbe, 4);
        oh->length = htons((uint16_t)poff);
        finalize_ospf_packet(out, poff, oh);
        for (size_t ni = 0; ni < OSPF_MAX_NEIGHBORS; ni++) {
            ospf_neighbor_t *nb = &g_ospf.nbrs[ni];
            if (!nb->in_use || nb->state < NSTATE_2WAY)
                continue;
            if (nb->ip.s_addr == src.s_addr)
                continue;
            size_t roff = sizeof(*oh) + 4;
            for (uint32_t k = 0; k < nl; k++) {
                const ospf_lsa_hdr_t *fh = (const ospf_lsa_hdr_t *)(out + roff);
                nbr_lsrx_add(nb, fh);
                roff += ntohs(fh->length);
            }
            send_to(nb->ip, nb->ifindex, out, poff);
        }
    }
}

static void handle_lsupdate(const uint8_t *pkt, size_t len, struct in_addr src, const ospf_if_t *iface)
{
    if (len < sizeof(ospf_hdr_t) + 4)
        return;
    const ospf_hdr_t *h = (const ospf_hdr_t *)pkt;
    (void)h;
    uint32_t nlsas = 0;
    memcpy(&nlsas, pkt + sizeof(ospf_hdr_t), 4);
    nlsas = ntohl(nlsas);
    size_t off = sizeof(ospf_hdr_t) + 4;
    ospf_lsa_hdr_t acks[OSPF_MAX_LSAS];
    size_t nack = 0;
    /* Byte ranges of LSAs that were actually installed (new/changed), so the
     * flood below forwards only those instead of the whole received packet. */
    size_t fwd_off[OSPF_MAX_LSAS];
    uint16_t fwd_len[OSPF_MAX_LSAS];
    size_t n_fwd = 0;
    for (uint32_t i = 0; i < nlsas && off + sizeof(ospf_lsa_hdr_t) <= len; i++) {
        const ospf_lsa_hdr_t *lh = (const ospf_lsa_hdr_t *)(pkt + off);
        uint16_t llen = ntohs(lh->length);
        if (llen < sizeof(*lh) || off + llen > len)
            break;
        if (lsa_checksum_ok(pkt + off, llen)) {
            if (ntohl(lh->adv_router) != g_ospf.router_id) {
                if (install_lsa(pkt + off, llen)) {
                    if (n_fwd < OSPF_MAX_LSAS) {
                        fwd_off[n_fwd] = off;
                        fwd_len[n_fwd] = llen;
                        n_fwd++;
                    }
                }
            }
            if (nack < OSPF_MAX_LSAS)
                acks[nack++] = *lh;
        } else {
            char sbuf[INET_ADDRSTRLEN];
            hadc_dbg("ospf: bad LSA checksum from %s (type %u adv %08x)", hadc_ipv4_format(src, sbuf, sizeof(sbuf)), lh->type, ntohl(lh->adv_router));
        }
        off += llen;
    }
    if (nack) {
        size_t acked = 0;
        while (acked < nack) {
            uint8_t ackpkt[OSPF_MTU];
            size_t alen = 0;
            build_lsack(acks + acked, nack - acked, ackpkt, &alen);
            size_t nthis = (alen - sizeof(ospf_hdr_t)) / sizeof(ospf_lsa_hdr_t);
            if (!nthis)
                break;
            acked += nthis;
            if (iface && iface->ifindex)
                send_to(src, iface->ifindex, ackpkt, alen);
            else
                send_allspfrouters(ackpkt, alen);
        }
    }
    /* remove satisfied requests from sender and advance Loading->Full */
    ospf_neighbor_t *sender = NULL;
    for (size_t ni = 0; ni < OSPF_MAX_NEIGHBORS; ni++) {
        if (g_ospf.nbrs[ni].in_use && g_ospf.nbrs[ni].ip.s_addr == src.s_addr) { sender = &g_ospf.nbrs[ni]; break; }
    }
    if (sender) {
        size_t off2 = sizeof(ospf_hdr_t) + 4;
        for (uint32_t i = 0; i < nlsas && off2 + sizeof(ospf_lsa_hdr_t) <= len; i++) {
            const ospf_lsa_hdr_t *lh = (const ospf_lsa_hdr_t *)(pkt + off2);
            uint16_t llen = ntohs(lh->length);
            if (llen < sizeof(*lh) || off2 + llen > len) break;
            nbr_lsreq_remove(sender, lh);
            off2 += llen;
        }
        if (sender->state == NSTATE_LOADING && !nbr_has_lsreq(sender)) {
            nbr_set_state(sender, NSTATE_FULL);
            sender->lsa_sync_sent = true;
        }
    }

    if (n_fwd) {
        flood_installed_lsas(pkt, fwd_off, fwd_len, n_fwd, src);
        char sbuf[INET_ADDRSTRLEN];
        hadc_dbg("ospf: LSDB updated/flooded from %s (%zu of %u lsas)",
                 hadc_ipv4_format(src, sbuf, sizeof(sbuf)), n_fwd, nlsas);
    }
}

static void handle_lsack(const uint8_t *pkt, size_t len, struct in_addr src)
{
    if (len < sizeof(ospf_hdr_t) + sizeof(ospf_lsa_hdr_t))
        return;
    ospf_neighbor_t *sender = NULL;
    for (size_t ni = 0; ni < OSPF_MAX_NEIGHBORS; ni++) {
        if (g_ospf.nbrs[ni].in_use && g_ospf.nbrs[ni].ip.s_addr == src.s_addr) { sender = &g_ospf.nbrs[ni]; break; }
    }
    if (!sender)
        return;
    size_t off = sizeof(ospf_hdr_t);
    while (off + sizeof(ospf_lsa_hdr_t) <= len) {
        const ospf_lsa_hdr_t *lh = (const ospf_lsa_hdr_t *)(pkt + off);
        nbr_lsrx_ack(sender, lh);
        off += sizeof(ospf_lsa_hdr_t);
    }
}

static void handle_lsreq(const uint8_t *pkt, size_t len, struct in_addr src, const ospf_if_t *iface)
{
    if (len < sizeof(ospf_hdr_t) + 12)
        return;
    size_t req = sizeof(ospf_hdr_t);
    for (;;) {
        uint8_t out[OSPF_MTU];
        memset(out, 0, sizeof(out));
        ospf_hdr_t *oh = (ospf_hdr_t *)out;
        oh->version = OSPF_VERSION;
        oh->type = OSPF_LSUPDATE;
        oh->router_id = htonl(g_ospf.router_id);
        oh->area_id = htonl(OSPF_AREA_BACKBONE);
        size_t ooff = sizeof(ospf_hdr_t) + 4;
        uint32_t nlsas = 0;
        while (req + 12 <= len) {
            uint32_t type, id, adv;
            memcpy(&type, pkt + req, 4);
            memcpy(&id, pkt + req + 4, 4);
            memcpy(&adv, pkt + req + 8, 4);
            req += 12;
            ospf_lsa_hdr_t key = {0};
            key.type = (uint8_t)ntohl(type);
            key.id = id;
            key.adv_router = adv;
            const ospf_lsa_t *e = find_lsa(&key);
            if (!e || !e->valid)
                continue;
            size_t l = sizeof(ospf_lsa_hdr_t) + e->body_len;
            if (ooff + l > OSPF_MTU) {
                req -= 12; /* retry this request in the next packet */
                break;
            }
            memcpy(out + ooff, &e->hdr, sizeof(e->hdr));
            if (e->body_len && e->body)
                memcpy(out + ooff + sizeof(e->hdr), e->body, e->body_len);
            /* Stored header carries a valid checksum: no recompute needed. */
            ooff += l;
            nlsas++;
        }
        if (nlsas) {
            uint32_t nl = htonl(nlsas);
            memcpy(out + sizeof(ospf_hdr_t), &nl, 4);
            oh->length = htons((uint16_t)ooff);
            finalize_ospf_packet(out, ooff, oh);
            if (iface && iface->ifindex)
                send_to(src, iface->ifindex, out, ooff);
            else
                send_to(src, 0, out, ooff);
            char sbuf[INET_ADDRSTRLEN];
            hadc_dbg("ospf: replied LS Update with %u LSA(s) to LS Request from %s",
                     nlsas, hadc_ipv4_format(src, sbuf, sizeof(sbuf)));
        }
        if (req + 12 > len || !nlsas)
            break; /* done, or no progress possible */
    }
}


static void handle_dbdesc(const uint8_t *pkt, size_t len, struct in_addr src, ospf_if_t *iface)
{
    if (len < sizeof(ospf_hdr_t) + sizeof(ospf_dbdesc_t))
        return;
    const ospf_dbdesc_t *dd = (const ospf_dbdesc_t *)(pkt + sizeof(ospf_hdr_t));
    ospf_neighbor_t *n = NULL;
    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
        if (g_ospf.nbrs[i].in_use && g_ospf.nbrs[i].ip.s_addr == src.s_addr) { n = &g_ospf.nbrs[i]; break; }
    }
    if (!n) return;
    n->ifindex = iface ? iface->ifindex : n->ifindex;
    uint8_t flags = dd->flags;
    uint32_t seq = ntohl(dd->seq);

    if (n->state < NSTATE_2WAY) {
        flood_self_lsas_to_neighbor(n);
        return;
    }

    /* Initial DBD from peer claiming master. The election is decided by
     * router-ID: only the loser adopts the peer as master here; the winner
     * stays master and drives the exchange from the negotiation below, so
     * both sides can never end up adopting each other and looping. */
    if ((flags & OSPF_DD_FLAG_I) && (flags & OSPF_DD_FLAG_M) && (flags & OSPF_DD_FLAG_MS) &&
        g_ospf.router_id < n->router_id) {
        nbr_reset_exchange(n);
        nbr_set_state(n, NSTATE_EXCHANGE);
        n->dd_master = false;
        n->dd_seq = seq;
        n->dd_last_recv_seq = seq;
        /* The master replies with its own header-bearing DBD at this same
         * sequence: accept it once even though the seq looks like a duplicate. */
        n->dd_needs_headers = true;
        send_lsreq_missing(n, pkt, len);
        nbr_send_dbdesc(n, 0, seq, true);
        if (!(flags & OSPF_DD_FLAG_M) && !nbr_has_lsreq(n)) {
            nbr_set_state(n, NSTATE_FULL);
            n->lsa_sync_sent = true;
        } else {
            nbr_set_state(n, nbr_has_lsreq(n) ? NSTATE_LOADING : NSTATE_EXCHANGE);
        }
        return;
    }

    /* ExStart negotiation: determine master/slave when both sent initial */
    if (n->state == NSTATE_EXSTART) {
        if (!(flags & OSPF_DD_FLAG_I) && !(flags & OSPF_DD_FLAG_MS) && seq == n->dd_seq &&
            g_ospf.router_id > n->router_id) {
            /* peer accepted us as master */
            n->dd_master = true;
            nbr_set_state(n, NSTATE_EXCHANGE);
            n->dd_last_recv_seq = seq;
            send_lsreq_missing(n, pkt, len);
            nbr_send_dbdesc(n, OSPF_DD_FLAG_MS, n->dd_seq, true);
            if (!(flags & OSPF_DD_FLAG_M) && !nbr_has_lsreq(n)) {
                nbr_set_state(n, NSTATE_FULL);
                n->lsa_sync_sent = true;
            } else if (!(flags & OSPF_DD_FLAG_M)) {
                nbr_set_state(n, NSTATE_LOADING);
            }
            return;
        } else if (!(flags & OSPF_DD_FLAG_I) && (flags & OSPF_DD_FLAG_MS) &&
                   g_ospf.router_id < n->router_id) {
            /* peer is master */
            n->dd_master = false;
            n->dd_seq = seq;
            nbr_set_state(n, NSTATE_EXCHANGE);
            /* fall through to exchange handling as slave receiving master's DBD */
        } else {
            /* negotiation mismatch/duplicate; retransmit handled by timer */
            return;
        }
    }

    if (n->state == NSTATE_EXCHANGE || n->state == NSTATE_LOADING) {
        /* duplicate: retransmit on timer, not per packet. The first DBD after
         * the initial exchange carries the master's LSA headers at the same
         * sequence the slave just echoed; accept it once so its LSDB is synced
         * from DBD instead of waiting for a slow periodic flood. */
        if (seq == n->dd_last_recv_seq && !n->dd_needs_headers)
            return;
        n->dd_needs_headers = false;

        send_lsreq_missing(n, pkt, len);
        n->dd_last_recv_seq = seq;

        if (n->dd_master) {
            /* master expects slave ack with our seq */
            if (seq != n->dd_seq) {
                /* sequence mismatch; ignore for simplicity */
                return;
            }
            if (!(flags & OSPF_DD_FLAG_M)) {
                if (!nbr_has_lsreq(n)) {
                    nbr_set_state(n, NSTATE_FULL);
                    n->lsa_sync_sent = true;
                } else {
                    nbr_set_state(n, NSTATE_LOADING);
                }
            } else {
                n->dd_seq++;
                nbr_send_dbdesc(n, OSPF_DD_FLAG_MS, n->dd_seq, true);
                nbr_set_state(n, nbr_has_lsreq(n) ? NSTATE_LOADING : NSTATE_EXCHANGE);
            }
        } else {
            /* slave: reply echoing peer seq; we send our full summary in one DBD (M=0) */
            nbr_send_dbdesc(n, 0, seq, true);
            if (!(flags & OSPF_DD_FLAG_M) && !nbr_has_lsreq(n)) {
                nbr_set_state(n, NSTATE_FULL);
                n->lsa_sync_sent = true;
            } else if (!(flags & OSPF_DD_FLAG_M)) {
                nbr_set_state(n, NSTATE_LOADING);
            } else {
                nbr_set_state(n, nbr_has_lsreq(n) ? NSTATE_LOADING : NSTATE_EXCHANGE);
            }
        }
        return;
    }

    if (n->state == NSTATE_FULL) {
        /* Duplicate: the slave resends its ack so a master whose retransmit
         * timer is still running hears it; the master ignores, or the two
         * echo forever. Non-duplicate DBD in Full is a sequence mismatch:
         * restart adjacency. */
        if (seq == n->dd_last_recv_seq) {
            if (!n->dd_master)
                nbr_send_dbdesc(n, 0, seq, true);
            return;
        }
        nbr_reset_exchange(n);
        nbr_set_state(n, NSTATE_EXSTART);
        n->dd_seq = (uint32_t)time(NULL);
        n->dd_master = (g_ospf.router_id > n->router_id);
        nbr_send_dbdesc(n, OSPF_DD_FLAG_I | OSPF_DD_FLAG_M | OSPF_DD_FLAG_MS, n->dd_seq, false);
        return;
    }

    flood_self_lsas_to_neighbor(n);
}

static void ospf_drain_rx_locked(void)
{
    uint8_t buf[2048];
    for (;;) {
        struct sockaddr_in src = {0};
        socklen_t slen = sizeof(src);
        ssize_t n = recvfrom(g_ospf.fd, buf, sizeof(buf), 0, (struct sockaddr *)&src, &slen);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
                break;
            break;
        }
        if (n < (ssize_t)sizeof(struct iphdr))
            continue;
        const struct iphdr *ip = (const struct iphdr *)buf;
        size_t ihl = (size_t)ip->ihl * 4;
        if (ihl < sizeof(struct iphdr) || (size_t)n < ihl + sizeof(ospf_hdr_t))
            continue;
        const uint8_t *pkt = buf + ihl;
        size_t pktlen = (size_t)n - ihl;
        const ospf_hdr_t *h = (const ospf_hdr_t *)pkt;
        if (h->version != OSPF_VERSION)
            continue;
        uint16_t plen = ntohs(h->length);
        if (plen < sizeof(ospf_hdr_t) || plen > pktlen)
            continue;
        if (ntohl(h->area_id) != OSPF_AREA_BACKBONE)
            continue;
        /* RFC 2328: the header checksum covers the packet except the 64-bit
         * auth field. Recomputing over a packet that already carries its
         * checksum folds to zero when it is valid. */
        if (ospf_checksum_no_auth(pkt, plen) != 0) {
            char sbuf[INET_ADDRSTRLEN];
            hadc_dbg("ospf: bad packet checksum from %s, dropping", hadc_ipv4_format(src.sin_addr, sbuf, sizeof(sbuf)));
            continue;
        }
        if (!verify_auth(h, g_ospf.ctx)) {
            char sbuf[INET_ADDRSTRLEN];
            hadc_dbg("ospf: auth mismatch from %s, dropping", hadc_ipv4_format(src.sin_addr, sbuf, sizeof(sbuf)));
            continue;
        }
        ospf_if_t *iface = iface_for_src(src.sin_addr);
        switch (h->type) {
        case OSPF_HELLO:
            handle_hello(pkt, (size_t)plen, src.sin_addr, iface);
            break;
        case OSPF_LSUPDATE:
            handle_lsupdate(pkt, (size_t)plen, src.sin_addr, iface);
            break;
        case OSPF_LSACK:
            handle_lsack(pkt, (size_t)plen, src.sin_addr);
            break;
        case OSPF_LSREQ:
            handle_lsreq(pkt, (size_t)plen, src.sin_addr, iface);
            break;
        case OSPF_DBDESC:
            handle_dbdesc(pkt, (size_t)plen, src.sin_addr, iface);
            {
                char sbuf[INET_ADDRSTRLEN];
                hadc_dbg("ospf: rx DBD from %s on %s (len %u)", hadc_ipv4_format(src.sin_addr, sbuf, sizeof(sbuf)),
                         iface ? iface->name : "?", plen);
            }
            break;
        default:
            break;
        }
    }
}

static void expire_neighbors(void)
{
    time_t now = time(NULL);
    /* A graceful restart must not move the LSDB. The restarting peer's
     * adjacency drops here, but flushing its LSAs with MaxAge would withdraw
     * the routes learned from it (locally via remove_lsa_at and across the
     * area via the flood). The cluster heartbeat fast-failure path applies the
     * same guard (cluster.c); keep the OSPF dead-timer path consistent. */
    bool graceful = hadc_cluster_graceful_active(g_ospf.ctx);
    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
        ospf_neighbor_t *n = &g_ospf.nbrs[i];
        if (!n->in_use)
            continue;
        if (n->dead_at > 0 && now >= n->dead_at) {
            /* RFC 3623 helper mode: the restarting neighbor is expected to be
             * silent; keep its LSAs/routes and the neighbor entry alive until
             * the grace period ends or it comes back. */
            if (n->helper_until > now) {
                n->dead_at = now + (time_t)(g_ospf.dead_interval ? g_ospf.dead_interval : 3);
                continue;
            }
            if (n->helper_until)
                n->helper_until = 0; /* grace expired: fall through and flush */
            char ridbuf[INET_ADDRSTRLEN], nbuf[INET_ADDRSTRLEN];
            u32_to_rid(n->router_id, ridbuf, sizeof(ridbuf));
            hadc_info("ospf: neighbor %s (%s) dead -> Down", ridbuf, hadc_ipv4_format(n->ip, nbuf, sizeof(nbuf)));
            bool flush = n->state >= NSTATE_2WAY;
            uint32_t adv = htonl(n->router_id);
            nbr_reset_exchange(n);
            n->in_use = false;
            n->state = NSTATE_DOWN;
            ospf_topo_bump();
            /* Standard: flush a dead neighbor's LSAs (we were adjacent). Skip
             * during a graceful restart so the LSDB and its routes stay put. */
            if (flush && !graceful)
                flush_lsas_maxage_adv(adv);
        }
    }
}

/* ---- self-originated Router LSA ---- */


static uint32_t orig_hash(bool want_pub, struct in_addr pub, bool want_def, hadc_ctx_t *c)
{
    uint32_t h = 2166136261u;
    #define FNV(x) do { h ^= (uint32_t)(x); h *= 16777619u; } while(0)
    FNV(want_pub);
    FNV(pub.s_addr);
    FNV(want_def);
    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
        const ospf_neighbor_t *n = &g_ospf.nbrs[i];
        if (n->in_use && n->state >= NSTATE_2WAY)
            FNV(n->router_id);
    }
    if (c && c->conf.routing.advertise.vip_subnets && (hadc_role_claims_master(c->role))) {
        for (size_t i = 0; i < c->conf.cluster.n_ifaces; i++) {
            const hadc_cluster_if_t *ci = &c->conf.cluster.ifaces[i];
            for (size_t j = 0; j < ci->n_addrs; j++) {
                unsigned pl = ci->addrs[j].prefixlen;
                uint32_t mask = hadc_ipv4_prefix_mask(pl).s_addr;
                FNV(ci->addrs[j].address.s_addr & mask);
                FNV(mask);
            }
        }
    }
    #undef FNV
    return h;
}


static void ospf_originate_locked(hadc_ctx_t *ctx,
                                  const struct in_addr *public_ip32, bool want_pub,
                                  bool want_default_route,
                                  const void *vip_prefixes, size_t vip_prefix_count)
{
    (void)vip_prefixes; (void)vip_prefix_count;
    if (!g_ospf.enabled)
        return;
    g_ospf.ctx = ctx;

    struct in_addr pub = public_ip32 ? *public_ip32 : (struct in_addr){0};
    if (!want_pub) pub.s_addr = 0;
    uint32_t h = orig_hash(want_pub, pub, want_default_route, ctx);
    time_t now = time(NULL);
    bool refresh = (g_ospf.last_self_orig != 0 && now - g_ospf.last_self_orig >= OSPF_LSA_REFRESH);
    bool role_changed = ctx && (int)ctx->role != g_ospf.last_role;
    if (h == g_ospf.last_orig_hash && !refresh && !role_changed)
        return;

    /* Grace window (startup restore or graceful restart active): hold the LSDB
     * exactly as restored; no rebuild, no flush of withdrawn self LSAs — a
     * daemon restart must not move the LSDB or the routes learned from it. */
    if (ctx && (hadc_cluster_graceful_active(ctx) ||
                (ctx->conf.ospf.grace_period_s > 0 &&
                 now - g_ospf.start_time < (time_t)ctx->conf.ospf.grace_period_s)))
        return;

    /* Snapshot current self LSAs to detect withdrawals (flush as MaxAge). */
    ospf_lsa_t old_self[OSPF_MAX_LSAS];
    size_t n_old_self = 0;
    for (size_t i = 0; i < g_ospf.n_lsas && n_old_self < OSPF_MAX_LSAS; i++) {
        if (g_ospf.lsdb[i].valid && g_ospf.lsdb[i].self) {
            old_self[n_old_self] = g_ospf.lsdb[i];
            old_self[n_old_self].body = NULL;
            if (g_ospf.lsdb[i].body_len && g_ospf.lsdb[i].body) {
                old_self[n_old_self].body = malloc(g_ospf.lsdb[i].body_len);
                if (old_self[n_old_self].body)
                    memcpy(old_self[n_old_self].body, g_ospf.lsdb[i].body, g_ospf.lsdb[i].body_len);
                else
                    old_self[n_old_self].body_len = 0;
            }
            n_old_self++;
        }
    }

    /* Check capacity before touching the LSDB. Removing self LSAs first and
     * then returning on a full LSDB would make this node disappear from the
     * area with no MaxAge withdrawal. Even with a saturated LSDB the existing
     * self LSAs must stay installed. */
    size_t n_self = 0;
    for (size_t i = 0; i < g_ospf.n_lsas; i++)
        if (g_ospf.lsdb[i].self)
            n_self++;
    if (n_self > g_ospf.n_lsas || g_ospf.n_lsas - n_self >= OSPF_MAX_LSAS) {
        for (size_t i = 0; i < n_old_self; i++) free(old_self[i].body);
        return;
    }

    /* Build a single self Router-LSA with stub links for originated prefixes. */
    /* remove self from lsdb (bodies freed); snapshots above own copies */
    for (size_t i = 0; i < g_ospf.n_lsas; ) {
        if (g_ospf.lsdb[i].self) {
            free(g_ospf.lsdb[i].body);
            g_ospf.lsdb[i].body = NULL;
            g_ospf.lsdb[i] = g_ospf.lsdb[--g_ospf.n_lsas];
            continue;
        }
        i++;
    }

    typedef struct { uint32_t id; uint32_t data; uint8_t type; uint8_t tos; uint16_t metric; } __attribute__((packed)) rlink_t;
    rlink_t links[64];
    size_t nlinks = 0;

    /* stub link for public /32 */
    if (want_pub && public_ip32 && public_ip32->s_addr) {
        links[nlinks].id = public_ip32->s_addr;
        links[nlinks].data = htonl(0xffffffff); /* /32 mask */
        links[nlinks].type = 3; /* stub */
        links[nlinks].tos = 0;
        links[nlinks].metric = htons(1);
        nlinks++;
    }
    /* VIP subnets from config as stub network links (master-owned) */
    hadc_ctx_t *c = g_ospf.ctx ? g_ospf.ctx : ctx;
    if (c && c->conf.routing.advertise.vip_subnets && (hadc_role_claims_master(c->role))) {
        for (size_t i = 0; i < c->conf.cluster.n_ifaces && nlinks < 64; i++) {
            const hadc_cluster_if_t *ci = &c->conf.cluster.ifaces[i];
            for (size_t j = 0; j < ci->n_addrs && nlinks < 64; j++) {
                unsigned pl = ci->addrs[j].prefixlen;
                uint32_t mask = hadc_ipv4_prefix_mask(pl).s_addr;
                links[nlinks].id = ci->addrs[j].address.s_addr & mask;
                links[nlinks].data = mask;
                links[nlinks].type = 3;
                links[nlinks].tos = 0;
                links[nlinks].metric = htons(1);
                nlinks++;
            }
        }
    }

    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS && nlinks < 64; i++) {
        ospf_neighbor_t *nb = &g_ospf.nbrs[i];
        if (!nb->in_use || nb->state < NSTATE_2WAY)
            continue;
        uint32_t local = 0;
        for (size_t j = 0; j < g_ospf.n_ifaces; j++) {
            if (g_ospf.ifaces[j].ifindex == nb->ifindex) {
                local = g_ospf.ifaces[j].addr.s_addr;
                break;
            }
        }
        if (!local)
            continue;
        links[nlinks].id = htonl(nb->router_id);
        links[nlinks].data = local;
        links[nlinks].type = 1;
        links[nlinks].tos = 0;
        links[nlinks].metric = htons(1);
        nlinks++;
    }

    /* Router LSA (always originate to identify self) */
    {
        size_t body_len = 4 + nlinks * sizeof(rlink_t);
        size_t total = sizeof(ospf_lsa_hdr_t) + body_len;
        uint8_t *buf = calloc(1, total);
        if (buf && g_ospf.n_lsas < OSPF_MAX_LSAS) {
            ospf_lsa_hdr_t *lh = (ospf_lsa_hdr_t *)buf;
            lh->age = htons(0);
            lh->options = 0x02; /* E */
            lh->type = OSPF_LSA_ROUTER;
            lh->id = htonl(g_ospf.router_id);
            lh->adv_router = htonl(g_ospf.router_id);
            lh->seq = htonl(g_ospf.lsa_seq++);
            if (g_ospf.lsa_seq == 0x80000000u) g_ospf.lsa_seq = OSPF_INITIAL_SEQ;
            lh->length = htons((uint16_t)total);
            uint8_t *b = buf + sizeof(*lh);
            b[0] = 0; b[1] = 0;
            uint16_t nl = htons((uint16_t)nlinks);
            memcpy(b + 2, &nl, 2);
            if (nlinks)
                memcpy(b + 4, links, nlinks * sizeof(rlink_t));
            lsa_checksum(buf, total);
            lh->checksum = htons((uint16_t)((buf[16] << 8) | buf[17]));
            uint8_t *copy = malloc(body_len);
            if (!copy) {
                hadc_warn("ospf: out of memory originating router LSA");
            } else {
                ospf_lsa_t *e = &g_ospf.lsdb[g_ospf.n_lsas++];
                memset(e, 0, sizeof(*e));
                e->hdr = *lh;
                e->body = copy;
                memcpy(e->body, b, body_len);
                e->body_len = body_len;
                e->originated = time(NULL);
                e->self = true;
                e->valid = true;
            }
        }
        free(buf);
    }

    /* AS-external LSA for default route 0.0.0.0/0 (primary healthy path only). */
    if (want_default_route && g_ospf.n_lsas < OSPF_MAX_LSAS) {
        size_t body_len = 16; /* network mask + metric(E,TOS)=4 + fwd addr + ext route tag */
        size_t total = sizeof(ospf_lsa_hdr_t) + body_len;
        uint8_t *buf = calloc(1, total);
        if (buf) {
            ospf_lsa_hdr_t *lh = (ospf_lsa_hdr_t *)buf;
            lh->age = htons(0);
            lh->options = 0x02; /* E */
            lh->type = OSPF_LSA_AS_EXTERNAL;
            lh->id = 0; /* 0.0.0.0 */
            lh->adv_router = htonl(g_ospf.router_id);
            lh->seq = htonl(g_ospf.lsa_seq++);
            if (g_ospf.lsa_seq == 0x80000000u) g_ospf.lsa_seq = OSPF_INITIAL_SEQ;
            lh->length = htons((uint16_t)total);
            uint8_t *b = buf + sizeof(*lh);
            memset(b, 0, body_len);
            /* network mask 0.0.0.0 */
            uint32_t metric = htonl(0x0000000a); /* E-bit 0, metric 10 (type 1) */
            memcpy(b + 4, &metric, 4);
            /* forwarding address 0.0.0.0, tag 0 */
            lsa_checksum(buf, total);
            lh->checksum = htons((uint16_t)((buf[16] << 8) | buf[17]));
            uint8_t *copy = malloc(body_len);
            if (!copy) {
                hadc_warn("ospf: out of memory originating external LSA");
            } else {
                ospf_lsa_t *e = &g_ospf.lsdb[g_ospf.n_lsas++];
                memset(e, 0, sizeof(*e));
                e->hdr = *lh;
                e->body = copy;
                memcpy(e->body, b, body_len);
                e->body_len = body_len;
                e->originated = time(NULL);
                e->self = true;
                e->valid = true;
            }
        }
        free(buf);
    }

    /* Withdraw (MaxAge) any previously self-originated LSA no longer present. */
    for (size_t i = 0; i < n_old_self; i++) {
        bool still = false;
        for (size_t j = 0; j < g_ospf.n_lsas; j++) {
            if (!g_ospf.lsdb[j].valid || !g_ospf.lsdb[j].self) continue;
            if (lsa_same(&g_ospf.lsdb[j].hdr, &old_self[i].hdr)) { still = true; break; }
        }
        if (!still) {
            /* flush with MaxAge */
            size_t l = sizeof(ospf_lsa_hdr_t) + old_self[i].body_len;
            uint8_t *pkt = calloc(1, sizeof(ospf_hdr_t) + 4 + l);
            if (pkt) {
                ospf_hdr_t *oh = (ospf_hdr_t *)pkt;
                oh->version = OSPF_VERSION; oh->type = OSPF_LSUPDATE;
                oh->router_id = htonl(g_ospf.router_id); oh->area_id = htonl(OSPF_AREA_BACKBONE);
                uint32_t nl = htonl(1);
                memcpy(pkt + sizeof(ospf_hdr_t), &nl, 4);
                uint8_t *lp = pkt + sizeof(ospf_hdr_t) + 4;
                memcpy(lp, &old_self[i].hdr, sizeof(old_self[i].hdr));
                if (old_self[i].body_len && old_self[i].body)
                    memcpy(lp + sizeof(old_self[i].hdr), old_self[i].body, old_self[i].body_len);
                ((ospf_lsa_hdr_t *)lp)->age = htons(OSPF_LSA_MAXAGE);
                ((ospf_lsa_hdr_t *)lp)->seq = old_self[i].hdr.seq;
                /* Age/seq unchanged in the checksum sense: header is valid. */
                size_t plen = sizeof(ospf_hdr_t) + 4 + l;
                oh->length = htons((uint16_t)plen);
                finalize_ospf_packet(pkt, plen, oh);
                for (size_t k = 0; k < OSPF_MAX_NEIGHBORS; k++) {
                    if (g_ospf.nbrs[k].in_use && g_ospf.nbrs[k].state >= NSTATE_2WAY)
                        send_to(g_ospf.nbrs[k].ip, g_ospf.nbrs[k].ifindex, pkt, plen);
                }
                hadc_info("ospf: flushed withdrawn self LSA type %u id %08x", old_self[i].hdr.type, ntohl(old_self[i].hdr.id));
                free(pkt);
            }
        }
        free(old_self[i].body);
    }

    g_ospf.last_orig_hash = h;
    g_ospf.last_self_orig = now;
    if (ctx)
        g_ospf.last_role = (int)ctx->role;

    char ridbuf[INET_ADDRSTRLEN]; u32_to_rid(g_ospf.router_id, ridbuf, sizeof(ridbuf));
    hadc_dbg("ospf: originated self LSAs (rid %s, %zu stub links, default=%s%s)",
             ridbuf, nlinks, want_default_route ? "yes" : "no",
             role_changed ? ", role change" : "");

    flood_lsas_pages(true, NULL);
    ospf_topo_bump(); /* self LSAs were replaced; invalidate LSA/SPF caches */
    g_ospf.persist_dirty = true;
}

bool hadc_ospf_persist_dirty(hadc_ctx_t *ctx)
{
    (void)ctx;
    OSPF_LOCK();
    bool dirty = g_ospf.persist_dirty;
    g_ospf.persist_dirty = false;
    OSPF_UNLOCK();
    return dirty;
}

void hadc_ospf_persist_mark_dirty(void)
{
    OSPF_LOCK();
    g_ospf.persist_dirty = true;
    OSPF_UNLOCK();
}

void hadc_ospf_originate(hadc_ctx_t *ctx,
                         const struct in_addr *public_ip32, bool want_pub,
                         bool want_default_route,
                         const void *vip_prefixes, size_t vip_prefix_count)
{
    OSPF_LOCK();
    g_ospf.ctx = ctx;
    ospf_originate_locked(ctx, public_ip32, want_pub, want_default_route,
                          vip_prefixes, vip_prefix_count);
    OSPF_UNLOCK();
}

static void ospf_tick_locked(void)
{
    hadc_ctx_t *ctx = g_ospf.ctx;
    if (!g_ospf.enabled || g_ospf.fd < 0)
        return;
    g_ospf.hello_interval = (uint16_t)ctx->conf.ospf.hello_interval_s;
    g_ospf.dead_interval = (uint32_t)ctx->conf.ospf.dead_interval_s;

    time_t now = time(NULL);
    /* getifaddrs() + per-interface name resolution is a syscall-heavy dump:
     * 5 s is frequent enough to recover interface churn without doing it on
     * every 1 s tick (external address changes also wake the executor monitor). */
    static time_t last_if_refresh;
    if (last_if_refresh == 0 || now - last_if_refresh >= 5) {
        refresh_ifaces(ctx);
        last_if_refresh = now;
    }
    expire_neighbors();

    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
        ospf_neighbor_t *n = &g_ospf.nbrs[i];
        if (!n->in_use || n->state < NSTATE_EXSTART || n->state >= NSTATE_FULL)
            continue;
        if (n->adjacency_since == 0 || n->adjacency_warned ||
            now - n->adjacency_since < OSPF_FULL_TIMEOUT_S)
            continue;
        char ridbuf[INET_ADDRSTRLEN], ipbuf[INET_ADDRSTRLEN];
        u32_to_rid(n->router_id, ridbuf, sizeof(ridbuf));
        hadc_warn("ospf: neighbor %s (%s) on %s still in %s after %d s, not Full",
                  ridbuf, hadc_ipv4_format(n->ip, ipbuf, sizeof(ipbuf)),
                  ospf_ifname(n->ifindex), nbr_state_name(n->state), OSPF_FULL_TIMEOUT_S);
        n->adjacency_warned = true;
    }

    if (now - g_ospf.last_hello_sent >= g_ospf.hello_interval) {
        for (size_t i = 0; i < g_ospf.n_ifaces; i++)
            send_hello_on(&g_ospf.ifaces[i]);
        g_ospf.last_hello_sent = now;
    }

    /* Age out learned LSAs; self LSAs are refreshed by originate/reconcile.
     * A graceful restart freezes the LSDB: don't expire learned LSAs mid-window
     * even if they were already near MaxAge, or routes would be lost. */
    bool graceful = hadc_cluster_graceful_active(ctx);
    for (size_t i = 0; i < g_ospf.n_lsas; ) {
        if (!g_ospf.lsdb[i].valid) { remove_lsa_at(i); continue; }
        if (!g_ospf.lsdb[i].self && !graceful) {
            uint16_t age = ntohs(g_ospf.lsdb[i].hdr.age);
            unsigned adv = now > g_ospf.lsdb[i].originated
                ? (unsigned)(now - g_ospf.lsdb[i].originated) : 0;
            if (age + adv >= OSPF_LSA_MAXAGE) {
                remove_lsa_at(i);
                continue;
            }
        }
        i++;
    }

    /* Periodically reflood LSAs and retransmit adjacency/LSA packets */
    static time_t last_flood, last_full_flood, last_rxmt;
    if (now - last_rxmt >= OSPF_RXMT_INTERVAL) {
        for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
            ospf_neighbor_t *n = &g_ospf.nbrs[i];
            if (!n->in_use) continue;

            /* retransmit last DBD if waiting */
            if ((n->state == NSTATE_EXSTART || n->state == NSTATE_EXCHANGE) &&
                n->last_dbd_len > 0 && now - n->last_dbdesc_sent >= OSPF_RXMT_INTERVAL) {
                send_to(n->ip, n->ifindex, n->last_dbd, n->last_dbd_len);
                n->last_dbdesc_sent = now;
            }

            /* retransmit pending LS requests */
            if ((n->state == NSTATE_EXCHANGE || n->state == NSTATE_LOADING) && nbr_has_lsreq(n) &&
                now - n->last_lsreq_sent >= OSPF_RXMT_INTERVAL) {
                nbr_send_lsreq(n);
                if (n->state == NSTATE_EXCHANGE)
                    nbr_set_state(n, NSTATE_LOADING);
            }

            /* retransmit unacked LSAs (simple: resend individual updates) */
            for (size_t r = 0; r < OSPF_MAX_LSRX; r++) {
                if (!n->ls_rxmt[r].in_use) continue;
                if (now - n->ls_rxmt[r].last_sent < OSPF_RXMT_INTERVAL) continue;
                ospf_lsa_t *e = find_lsa(&n->ls_rxmt[r].hdr);
                if (!e || !e->valid) { n->ls_rxmt[r].in_use = false; if (n->n_ls_rxmt) n->n_ls_rxmt--; continue; }
                /* if DB copy is newer than rxmt, update rxmt header */
                n->ls_rxmt[r].hdr = e->hdr;
                uint8_t pkt[OSPF_MTU];
                memset(pkt, 0, sizeof(pkt));
                ospf_hdr_t *oh = (ospf_hdr_t *)pkt;
                oh->version = OSPF_VERSION; oh->type = OSPF_LSUPDATE;
                oh->router_id = htonl(g_ospf.router_id); oh->area_id = htonl(OSPF_AREA_BACKBONE);
                uint32_t nl = htonl(1);
                memcpy(pkt + sizeof(*oh), &nl, 4);
                size_t l = lsa_wire_len(e);
                if (sizeof(*oh) + 4 + l > OSPF_MTU) continue;
                memcpy(pkt + sizeof(*oh) + 4, &e->hdr, sizeof(e->hdr));
                if (e->body_len && e->body)
                    memcpy(pkt + sizeof(*oh) + 4 + sizeof(e->hdr), e->body, e->body_len);
                {
                    /* Same as build_lsupdate: send the effective age, not the
                     * frozen age stored when the LSA was installed. */
                    uint32_t eff = e->self ? 0 : lsa_effective_age(e, now);
                    if (eff > OSPF_LSA_MAXAGE)
                        eff = OSPF_LSA_MAXAGE;
                    ((ospf_lsa_hdr_t *)(pkt + sizeof(*oh) + 4))->age =
                        htons((uint16_t)eff);
                }
                /* Age is excluded from the checksum: stored one stays valid. */
                size_t plen = sizeof(*oh) + 4 + l;
                oh->length = htons((uint16_t)plen);
                finalize_ospf_packet(pkt, plen, oh);
                send_to(n->ip, n->ifindex, pkt, plen);
                n->ls_rxmt[r].last_sent = now;
            }

            if (n->state == NSTATE_LOADING && !nbr_has_lsreq(n)) {
                nbr_set_state(n, NSTATE_FULL);
                n->lsa_sync_sent = true;
            }
            if (n->state == NSTATE_EXSTART && now - n->last_dbdesc_sent >= OSPF_RXMT_INTERVAL && n->last_dbd_len == 0) {
                nbr_send_dbdesc(n, OSPF_DD_FLAG_I | OSPF_DD_FLAG_M | OSPF_DD_FLAG_MS, n->dd_seq, false);
            }
        }
        last_rxmt = now;
    }

    if (now - last_flood >= 30) {
        flood_lsas_pages(true, NULL);
        last_flood = now;
    }
    if (now - last_full_flood >= 300) {
        flood_lsas_pages(false, NULL);
        last_full_flood = now;
    }
}

void hadc_ospf_tick(hadc_ctx_t *ctx)
{
    OSPF_LOCK();
    g_ospf.ctx = ctx;
    ospf_tick_locked();
    OSPF_UNLOCK();
}

uint64_t hadc_ospf_generation(void)
{
    return __atomic_load_n(&g_ospf.topo_gen, __ATOMIC_ACQUIRE);
}

bool hadc_ospf_neighbor_reachable(struct in_addr ip)
{
    bool found = false;
    OSPF_LOCK();
    for (size_t i = 0; i < g_ospf.n_ifaces && !found; i++) {
        const ospf_if_t *oi = &g_ospf.ifaces[i];
        if (oi->addr.s_addr == ip.s_addr) {
            found = true; /* myself */
            break;
        }
    }
    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS && !found; i++) {
        const ospf_neighbor_t *n = &g_ospf.nbrs[i];
        if (n->in_use && n->state >= NSTATE_2WAY && n->ip.s_addr == ip.s_addr)
            found = true;
    }
    OSPF_UNLOCK();
    return found;
}


static struct in_addr nbr_nexthop_for(uint32_t adv_router)
{
    struct in_addr gw = {0};
    for (size_t ni = 0; ni < OSPF_MAX_NEIGHBORS; ni++) {
        ospf_neighbor_t *nb = &g_ospf.nbrs[ni];
        if (!nb->in_use || nb->state < NSTATE_2WAY)
            continue;
        if (nb->router_id == adv_router)
            return nb->ip;
    }
    return gw;
}

typedef struct {
    uint32_t rid;
    uint32_t dist;
    struct in_addr nexthop;
    const ospf_lsa_t *rlsa;
    bool known;
    bool visited;
} spf_node_t;

static bool nexthop_on_fabric(struct in_addr nh)
{
    if (nh.s_addr == 0)
        return false;
    for (size_t i = 0; i < g_ospf.n_ifaces; i++) {
        const ospf_if_t *oi = &g_ospf.ifaces[i];
        if (!oi->up || oi->mask.s_addr == 0)
            continue;
        if ((nh.s_addr & oi->mask.s_addr) == oi->network.s_addr)
            return true;
    }
    return false;
}

static int spf_add_node(spf_node_t *nodes, size_t max, size_t *nn, uint32_t rid)
{
    for (size_t i = 0; i < *nn; i++)
        if (nodes[i].rid == rid)
            return (int)i;
    if (*nn >= max)
        return -1;
    memset(&nodes[*nn], 0, sizeof(nodes[*nn]));
    nodes[*nn].rid = rid;
    nodes[*nn].dist = UINT32_MAX;
    return (int)(*nn)++;
}

/* Minimal intra-area SPF (Dijkstra) over Router-LSAs. Seeds with directly
 * adjacent neighbors as first hops and traverses point-to-point router links
 * (type 1); transit/network links are not modeled in this edge-only speaker.
 * The full Dijkstra is run once per topology generation and the resolved
 * first-hops are cached, instead of re-running SPF for every LSA/prefix. */
static void spf_rebuild_cache_locked(void)
{
    spf_node_t nodes[OSPF_MAX_LSAS + OSPF_MAX_NEIGHBORS + 1] = {0};
    size_t nn = 0;
    const size_t nodes_max = sizeof(nodes) / sizeof(nodes[0]);

    g_ospf.spf_ncache = 0;

    int self_idx = spf_add_node(nodes, nodes_max, &nn, g_ospf.router_id);
    if (self_idx >= 0) {
        nodes[self_idx].known = true;
        nodes[self_idx].dist = 0;
    }

    /* seed direct neighbors */
    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
        const ospf_neighbor_t *nb = &g_ospf.nbrs[i];
        if (!nb->in_use || nb->state < NSTATE_2WAY)
            continue;
        int ni = spf_add_node(nodes, nodes_max, &nn, nb->router_id);
        if (ni < 0) continue;
        if (!nexthop_on_fabric(nb->ip)) continue;
        if (1 < nodes[ni].dist) {
            nodes[ni].dist = 1;
            nodes[ni].nexthop = nb->ip;
            nodes[ni].known = true;
        }
    }

    /* add all router-LSA vertices, remembering the LSA for each vertex so the
     * Dijkstra loop never needs a linear find_router_lsa() scan */
    for (size_t i = 0; i < g_ospf.n_lsas; i++) {
        if (!g_ospf.lsdb[i].valid || g_ospf.lsdb[i].hdr.type != OSPF_LSA_ROUTER)
            continue;
        int vi = spf_add_node(nodes, nodes_max, &nn, ntohl(g_ospf.lsdb[i].hdr.adv_router));
        if (vi >= 0 && nodes[vi].rlsa == NULL)
            nodes[vi].rlsa = &g_ospf.lsdb[i];
    }

    for (;;) {
        int u = -1;
        for (size_t i = 0; i < nn; i++) {
            if (!nodes[i].known || nodes[i].visited) continue;
            if (u < 0 || nodes[i].dist < nodes[u].dist) u = (int)i;
        }
        if (u < 0) break;
        nodes[u].visited = true;

        const ospf_lsa_t *rlsa = nodes[u].rlsa;
        if (!rlsa || rlsa->body_len < 4) continue;
        uint16_t nlinks = 0;
        memcpy(&nlinks, rlsa->body + 2, 2);
        nlinks = ntohs(nlinks);
        size_t off = 4;
        for (uint16_t li = 0; li < nlinks && off + 12 <= rlsa->body_len; li++, off += 12) {
            uint8_t ltype = rlsa->body[off + 8];
            if (ltype != 1) continue; /* point-to-point */
            uint32_t nbr_rid = 0; memcpy(&nbr_rid, rlsa->body + off, 4); nbr_rid = ntohl(nbr_rid);
            uint16_t lm = 0; memcpy(&lm, rlsa->body + off + 10, 2);
            uint32_t cost = ntohs(lm);
            if (cost == 0) cost = 1;
            int vi = spf_add_node(nodes, nodes_max, &nn, nbr_rid);
            if (vi < 0) continue;
            uint32_t nd = nodes[u].dist + cost;
            if (!nodes[vi].known || nd < nodes[vi].dist) {
                nodes[vi].dist = nd;
                nodes[vi].nexthop = nodes[u].nexthop; /* first-hop from root */
                nodes[vi].known = (nodes[u].nexthop.s_addr != 0);
            }
        }
    }

    for (size_t i = 0; i < nn; i++) {
        if (nodes[i].rid == g_ospf.router_id) continue;
        if (!nodes[i].known || nodes[i].nexthop.s_addr == 0 ||
            !nexthop_on_fabric(nodes[i].nexthop))
            continue;
        g_ospf.spf_cache[g_ospf.spf_ncache].rid = nodes[i].rid;
        g_ospf.spf_cache[g_ospf.spf_ncache].nh = nodes[i].nexthop;
        if (++g_ospf.spf_ncache >= sizeof(g_ospf.spf_cache) / sizeof(g_ospf.spf_cache[0]))
            break;
    }
    g_ospf.spf_gen = g_ospf.topo_gen;
}

static bool spf_nexthop_to_router(uint32_t dest_rid, struct in_addr *out_nh)
{
    if (out_nh) out_nh->s_addr = 0;
    if (dest_rid == 0 || dest_rid == g_ospf.router_id)
        return false;
    if (g_ospf.spf_gen != g_ospf.topo_gen)
        spf_rebuild_cache_locked();
    for (size_t i = 0; i < g_ospf.spf_ncache; i++) {
        if (g_ospf.spf_cache[i].rid == dest_rid) {
            if (out_nh) *out_nh = g_ospf.spf_cache[i].nh;
            return true;
        }
    }
    return false;
}


static size_t ospf_default_candidates_locked(hadc_ctx_t *ctx, hadc_routing_default_candidate_t *out, size_t max)
{
    time_t now = time(NULL);
    size_t n = 0;
    if (!g_ospf.enabled || !out || max == 0)
        return 0;
    for (size_t i = 0; i < g_ospf.n_lsas && n < max; i++) {
        ospf_lsa_t *e = &g_ospf.lsdb[i];
        if (!e->valid || e->self)
            continue;
        if (e->hdr.type != OSPF_LSA_AS_EXTERNAL)
            continue;
        if (ntohl(e->hdr.id) != 0)
            continue; /* only default route */
        if (e->body_len < 16)
            continue;
        /* body: mask(4), metric(4, includes E/TOS), fwd addr(4), tag(4) */
        uint32_t mask = 0, metric = 0, fwd = 0;
        memcpy(&mask, e->body, 4);
        memcpy(&metric, e->body + 4, 4);
        memcpy(&fwd, e->body + 8, 4);
        if (mask != 0)
            continue; /* not 0.0.0.0/0 */

        struct in_addr gw = {0};
        if (fwd != 0) {
            gw.s_addr = fwd;
            if (!nexthop_on_fabric(gw))
                continue; /* forwarding address is not reachable on our fabric */
        } else {
            /* forwarding addr 0.0.0.0 => traffic to ASBR; resolve via adjacent
             * neighbor or intra-area SPF path to advertising router. */
            gw = nbr_nexthop_for(ntohl(e->hdr.adv_router));
            if (gw.s_addr == 0)
                (void)spf_nexthop_to_router(ntohl(e->hdr.adv_router), &gw);
            if (gw.s_addr == 0 || !nexthop_on_fabric(gw))
                continue; /* nexthop unknown/unreachable on local fabric */
        }

        hadc_routing_default_candidate_t *c = &out[n++];
        memset(c, 0, sizeof(*c));
        c->gateway = gw;
        c->scope = HADC_ROUTE_SCOPE_REMOTE_MASTER;
        c->valid = true;
        char rid[INET_ADDRSTRLEN];
        u32_to_rid(ntohl(e->hdr.adv_router), rid, sizeof(rid));
        snprintf(c->origin, sizeof(c->origin), "%s", rid);
        c->age_s = lsa_effective_age(e, now);
        if (ctx) {
            for (size_t m = 0; m < ctx->conf.n_members; m++) {
                if (ctx->conf.members[m].sync_address.s_addr == e->hdr.adv_router) {
                    snprintf(c->origin, sizeof(c->origin), "%s", ctx->conf.members[m].id);
                    break;
                }
            }
            /* remote cluster masters may be external OSPF peers; keep scope remote
             * here (local-master attribution is cluster/heartbeat-derived). */
        }
    }
    return n;
}

size_t hadc_ospf_default_candidates(hadc_ctx_t *ctx, hadc_routing_default_candidate_t *out, size_t max)
{
    OSPF_LOCK();
    size_t r = ospf_default_candidates_locked(ctx, out, max);
    OSPF_UNLOCK();
    return r;
}

static void ospf_self_prefixes_rebuild_locked(void)
{
    g_ospf.n_self_prefixes = 0;
    for (size_t i = 0; i < g_ospf.n_lsas; i++) {
        const ospf_lsa_t *e = &g_ospf.lsdb[i];
        if (!e->valid || !e->self)
            continue;
        if (e->hdr.type == OSPF_LSA_ROUTER && e->body_len >= 4) {
            uint16_t nlinks = 0;
            memcpy(&nlinks, e->body + 2, 2);
            nlinks = ntohs(nlinks);
            size_t off = 4;
            for (uint16_t li = 0; li < nlinks && off + 12 <= e->body_len; li++, off += 12) {
                if (e->body[off + 8] != 3) continue;
                if (g_ospf.n_self_prefixes >= sizeof(g_ospf.self_prefixes) /
                    sizeof(g_ospf.self_prefixes[0]))
                    break;
                memcpy(&g_ospf.self_prefixes[g_ospf.n_self_prefixes].pfx,
                       e->body + off, 4);
                memcpy(&g_ospf.self_prefixes[g_ospf.n_self_prefixes].mask,
                       e->body + off + 4, 4);
                g_ospf.n_self_prefixes++;
            }
        } else if (e->hdr.type == OSPF_LSA_AS_EXTERNAL && e->body_len >= 8 &&
                   g_ospf.n_self_prefixes < sizeof(g_ospf.self_prefixes) /
                   sizeof(g_ospf.self_prefixes[0])) {
            g_ospf.self_prefixes[g_ospf.n_self_prefixes].pfx = e->hdr.id;
            memcpy(&g_ospf.self_prefixes[g_ospf.n_self_prefixes].mask, e->body, 4);
            g_ospf.n_self_prefixes++;
        }
    }
    g_ospf.self_prefix_gen = __atomic_load_n(&g_ospf.topo_gen, __ATOMIC_ACQUIRE);
}

static bool is_self_originated_prefix(struct in_addr pfx, struct in_addr mask)
{
    if (g_ospf.self_prefix_gen != __atomic_load_n(&g_ospf.topo_gen, __ATOMIC_ACQUIRE))
        ospf_self_prefixes_rebuild_locked();
    for (size_t i = 0; i < g_ospf.n_self_prefixes; i++)
        if (g_ospf.self_prefixes[i].pfx == pfx.s_addr &&
            g_ospf.self_prefixes[i].mask == mask.s_addr)
            return true;
    return false;
}

static size_t ospf_learned_routes_locked(hadc_ctx_t *ctx, hadc_ospf_learned_route_t *out, size_t max)
{
    (void)ctx;
    time_t now = time(NULL);
    size_t n = 0;
    if (!g_ospf.enabled || !out || max == 0)
        return 0;
    for (size_t i = 0; i < g_ospf.n_lsas && n < max; i++) {
        ospf_lsa_t *e = &g_ospf.lsdb[i];
        if (!e->valid || e->self)
            continue;

        struct in_addr pfx = {0}, mask = {0};
        struct in_addr nh = nbr_nexthop_for(ntohl(e->hdr.adv_router));
        if (nh.s_addr == 0)
            (void)spf_nexthop_to_router(ntohl(e->hdr.adv_router), &nh);
        uint32_t metric = 0;
        bool ok = false;

        if (e->hdr.type == OSPF_LSA_ROUTER && e->body_len >= 4) {
            uint16_t nlinks = 0;
            memcpy(&nlinks, e->body + 2, 2);
            nlinks = ntohs(nlinks);
            size_t off = 4;
            for (uint16_t li = 0; li < nlinks && off + 12 <= e->body_len && n < max; li++, off += 12) {
                if (e->body[off + 8] != 3)
                    continue;
                memcpy(&pfx, e->body + off, 4);
                memcpy(&mask, e->body + off + 4, 4);
                uint16_t m = 0; memcpy(&m, e->body + off + 10, 2); metric = ntohs(m);
                if (nh.s_addr == 0 || !nexthop_on_fabric(nh))
                    continue;
                if (is_self_originated_prefix(pfx, mask))
                    continue;
                hadc_ospf_learned_route_t *r = &out[n++];
                memset(r, 0, sizeof(*r));
                r->prefix = pfx; r->mask = mask; r->nexthop = nh; r->metric = metric;
                r->lsa_type = e->hdr.type; r->valid = true; r->age_s = lsa_effective_age(e, now);
                r->prefixlen = hadc_ipv4_netmask_prefix(mask);
                u32_to_rid(ntohl(e->hdr.adv_router), r->origin, sizeof(r->origin));
            }
            continue;
        } else if (e->hdr.type == OSPF_LSA_AS_EXTERNAL && e->body_len >= 16) {
            pfx.s_addr = e->hdr.id;
            memcpy(&mask, e->body, 4);
            memcpy(&metric, e->body + 4, 4);
            metric = ntohl(metric) & 0x00ffffffu;
            uint32_t fwd = 0; memcpy(&fwd, e->body + 8, 4);
            if (fwd != 0) {
                struct in_addr fwdnh; fwdnh.s_addr = fwd;
                if (nexthop_on_fabric(fwdnh)) nh = fwdnh;
                else { (void)spf_nexthop_to_router(ntohl(e->hdr.adv_router), &nh); }
            }
            /* skip default route here (handled as backup candidate/policy) */
            if (pfx.s_addr == 0 && mask.s_addr == 0)
                continue;
            ok = (nh.s_addr != 0 && nexthop_on_fabric(nh));
        } else if ((e->hdr.type == OSPF_LSA_SUMMARY || e->hdr.type == 4) && e->body_len >= 8) {
            pfx.s_addr = e->hdr.id;
            memcpy(&mask, e->body, 4);
            memcpy(&metric, e->body + 4, 4);
            metric = ntohl(metric) & 0x00ffffffu;
            if (pfx.s_addr == 0 && mask.s_addr == 0)
                continue;
            ok = (nh.s_addr != 0 && nexthop_on_fabric(nh));
        }
        if (!ok)
            continue;
        if (is_self_originated_prefix(pfx, mask))
            continue;
        hadc_ospf_learned_route_t *r = &out[n++];
        memset(r, 0, sizeof(*r));
        r->prefix = pfx; r->mask = mask; r->nexthop = nh; r->metric = metric;
        r->lsa_type = e->hdr.type; r->valid = true; r->age_s = lsa_effective_age(e, now);
        r->prefixlen = hadc_ipv4_netmask_prefix(mask);
        u32_to_rid(ntohl(e->hdr.adv_router), r->origin, sizeof(r->origin));
    }

    /* The freshest LSA wins when several advertise the same prefix. */
    for (size_t i = 0; i < n; i++) {
        if (!out[i].valid)
            continue;
        for (size_t j = i + 1; j < n; j++) {
            if (!out[j].valid)
                continue;
            if (out[i].prefix.s_addr == out[j].prefix.s_addr &&
                out[i].mask.s_addr == out[j].mask.s_addr) {
                if (out[i].age_s <= out[j].age_s)
                    out[j].valid = false;
                else {
                    out[i].valid = false;
                    break;
                }
            }
        }
    }
    size_t kept = 0;
    for (size_t i = 0; i < n; i++)
        if (out[i].valid)
            out[kept++] = out[i];
    return kept;
}

size_t hadc_ospf_learned_routes(hadc_ctx_t *ctx, hadc_ospf_learned_route_t *out, size_t max)
{
    OSPF_LOCK();
    size_t r = ospf_learned_routes_locked(ctx, out, max);
    OSPF_UNLOCK();
    return r;
}


static void append_learned_prefix(json_t *arr, struct in_addr pfx, struct in_addr mask,
                                  const char *origin, const char *nexthop, const char *source, uint8_t lsa_type)
{
    char p[INET_ADDRSTRLEN], m[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &pfx, p, sizeof(p));
    inet_ntop(AF_INET, &mask, m, sizeof(m));
    int plen = (int)hadc_ipv4_netmask_prefix(mask);
    json_array_append_new(arr, json_pack("{s:s,s:i,s:s,s:s,s:s,s:s,s:i}",
                                         "prefix", p, "prefixlen", plen, "mask", m,
                                         "origin", origin, "nexthop", nexthop, "source", source,
                                         "lsa_type", (int)lsa_type));
}

static json_t *ospf_status_locked(hadc_ctx_t *ctx)
{
    (void)ctx;
    json_t *nbrs = json_array();
    int nfullish = 0;
    time_t now = time(NULL);
    for (size_t i = 0; i < OSPF_MAX_NEIGHBORS; i++) {
        ospf_neighbor_t *n = &g_ospf.nbrs[i];
        if (!n->in_use)
            continue;
        char rid[INET_ADDRSTRLEN], ip[INET_ADDRSTRLEN];
        u32_to_rid(n->router_id, rid, sizeof(rid));
        inet_ntop(AF_INET, &n->ip, ip, sizeof(ip));
        const char *sn = n->state == NSTATE_DOWN ? "down" :
                         n->state == NSTATE_INIT ? "init" :
                         n->state == NSTATE_2WAY ? "2way" :
                         n->state == NSTATE_EXSTART ? "exstart" :
                         n->state == NSTATE_EXCHANGE ? "exchange" :
                         n->state == NSTATE_LOADING ? "loading" : "full";
        if (n->state >= NSTATE_2WAY) nfullish++;
        json_array_append_new(nbrs, json_pack("{s:s,s:s,s:s,s:i,s:i}", "router_id", rid,
                                              "ip", ip, "state", sn,
                                              "dead_in", (int)(n->dead_at > now ? n->dead_at - now : 0),
                                              "helper_in", (int)(n->helper_until > now ? n->helper_until - now : 0)));
    }
    json_t *learned = json_array();
    int self_lsas = 0, other_lsas = 0;
    for (size_t i = 0; i < g_ospf.n_lsas; i++) {
        ospf_lsa_t *e = &g_ospf.lsdb[i];
        if (!e->valid) continue;
        if (e->self) { self_lsas++; continue; }
        other_lsas++;
        char origin[INET_ADDRSTRLEN];
        u32_to_rid(ntohl(e->hdr.adv_router), origin, sizeof(origin));
        struct in_addr nh = nbr_nexthop_for(ntohl(e->hdr.adv_router));
        if (nh.s_addr == 0)
            (void)spf_nexthop_to_router(ntohl(e->hdr.adv_router), &nh);
        char nhs[INET_ADDRSTRLEN] = "";
        if (nh.s_addr) inet_ntop(AF_INET, &nh, nhs, sizeof(nhs));

        if (e->hdr.type == OSPF_LSA_ROUTER && e->body_len >= 4) {
            /* parse stub links (type 3) */
            uint16_t nlinks = 0;
            memcpy(&nlinks, e->body + 2, 2);
            nlinks = ntohs(nlinks);
            size_t off = 4;
            for (uint16_t li = 0; li < nlinks && off + 12 <= e->body_len; li++, off += 12) {
                uint8_t ltype = e->body[off + 8];
                if (ltype != 3) continue; /* stub only */
                struct in_addr id, data;
                memcpy(&id, e->body + off, 4);
                memcpy(&data, e->body + off + 4, 4);
                /* id=network, data=mask for stub */
                append_learned_prefix(learned, id, data, origin, nhs, "router-stub", e->hdr.type);
            }
        } else if (e->hdr.type == OSPF_LSA_AS_EXTERNAL && e->body_len >= 8) {
            struct in_addr mask, pfx, fwd;
            pfx.s_addr = e->hdr.id;
            memcpy(&mask, e->body, 4);
            memcpy(&fwd, e->body + 8, 4);
            char enhs[INET_ADDRSTRLEN] = "";
            if (fwd.s_addr != 0) inet_ntop(AF_INET, &fwd, enhs, sizeof(enhs));
            else if (nh.s_addr) snprintf(enhs, sizeof(enhs), "%s", nhs);
            append_learned_prefix(learned, pfx, mask, origin, enhs, "as-external", e->hdr.type);
        } else if ((e->hdr.type == OSPF_LSA_SUMMARY || e->hdr.type == 4) && e->body_len >= 8) {
            struct in_addr mask, pfx;
            pfx.s_addr = e->hdr.id;
            memcpy(&mask, e->body, 4);
            append_learned_prefix(learned, pfx, mask, origin, nhs, "summary", e->hdr.type);
        }
    }
    return json_pack("{s:b,s:i,s:i,s:i,s:i,s:i,s:o,s:o}",
                     "enabled", g_ospf.enabled,
                     "neighbors", (int)json_array_size(nbrs),
                     "neighbors_2way", nfullish,
                     "lsdb_self", self_lsas,
                     "lsdb_other", other_lsas,
                     "lsdb_total", self_lsas + other_lsas,
                     "neighbor_list", nbrs,
                     "learned_prefixes", learned);
}

/* Last successful status snapshot so a busy OSPF thread never makes the ctl
 * path wait: when the lock is busy we serve the snapshot marked stale. */

json_t *hadc_ospf_status(hadc_ctx_t *ctx)
{
    if (pthread_mutex_trylock(&g_ospf.lock) == 0) {
        json_t *r = ospf_status_locked(ctx);
        pthread_mutex_lock(&g_ospf_snap_lock);
        if (g_ospf_status_snapshot)
            json_decref(g_ospf_status_snapshot);
        /* Cache an independent copy: callers add their own fields to the
         * returned object (routing status augments the OSPF section), which
         * would otherwise pollute the snapshot served to later stale reads. */
        g_ospf_status_snapshot = r ? json_deep_copy(r) : NULL;
        pthread_mutex_unlock(&g_ospf_snap_lock);
        OSPF_UNLOCK();
        return r;
    }
    pthread_mutex_lock(&g_ospf_snap_lock);
    json_t *r = g_ospf_status_snapshot ? json_deep_copy(g_ospf_status_snapshot) : NULL;
    if (r)
        json_object_set_new(r, "stale", json_true());
    pthread_mutex_unlock(&g_ospf_snap_lock);
    return r;
}

/* OSPF thread: owns the raw socket fd and the protocol cadence (RX processing,
 * hello send, neighbor FSM/LSDB/SPF) so a stall is a real process-wide stop, not
 * main-loop contention. poll() wakes promptly on RX and on the shutdown pipe; the
 * 1 s timeout preserves the old tick cadence. RX/tick run under the g_ospf lock;
 * the lock is not held across poll(). */
static void *ospf_thread_main(void *arg)
{
    (void)arg;
    while (!g_ospf.stop) {
        struct pollfd pfd[2];
        nfds_t nfd = 0;
        pfd[nfd].fd = g_ospf.fd;
        pfd[nfd].events = POLLIN;
        pfd[nfd].revents = 0;
        nfd++;
        if (g_ospf.pipe[0] >= 0) {
            pfd[nfd].fd = g_ospf.pipe[0];
            pfd[nfd].events = POLLIN;
            pfd[nfd].revents = 0;
            nfd++;
        }
        int r = poll(pfd, nfd, OSPF_TICK_MS);
        if (g_ospf.stop)
            break;
        if (r > 0) {
            for (nfds_t i = 0; i < nfd; i++) {
                if (!(pfd[i].revents & POLLIN) || pfd[i].fd == g_ospf.fd)
                    continue;
                /* wake-up pipe: drain it, no packets to process */
                char b;
                while (read(pfd[i].fd, &b, 1) == 1) {}
            }
        }
        OSPF_LOCK();
        if (r > 0) {
            for (nfds_t i = 0; i < nfd; i++) {
                if ((pfd[i].revents & POLLIN) && pfd[i].fd == g_ospf.fd)
                    ospf_drain_rx_locked();
            }
        }
        ospf_tick_locked();
        OSPF_UNLOCK();
    }
    return NULL;
}

int hadc_ospf_spawn(hadc_ctx_t *ctx)
{
    g_ospf.ctx = ctx;
    if (!g_ospf.enabled || g_ospf.fd < 0 || g_ospf.thread_started)
        return 0;
    if (pthread_create(&g_ospf.thread, NULL, ospf_thread_main, NULL) != 0) {
        hadc_warn("ospf: pthread_create failed (OSPF thread disabled)");
        return -1;
    }
    g_ospf.thread_started = true;
    return 0;
}

void hadc_ospf_lock(void)
{
    pthread_mutex_lock(&g_ospf.lock);
}

void hadc_ospf_unlock(void)
{
    pthread_mutex_unlock(&g_ospf.lock);
}

/* Persist hooks (called by persist.c from the main loop; arr is a json array). */
void hadc_ospf_collect_self_lsas(void *arr)
{
    json_t *a = (json_t *)arr;
    if (!a || !json_is_array(a))
        return;
    pthread_mutex_lock(&g_ospf.lock);
    for (size_t i = 0; i < g_ospf.n_lsas; i++) {
        if (!g_ospf.lsdb[i].valid || !g_ospf.lsdb[i].self)
            continue;
        char hx[2 * OSPF_MTU + 1];
        size_t n = g_ospf.lsdb[i].body_len;
        hadc_hex_encode(g_ospf.lsdb[i].body, n, hx, sizeof(hx));
        json_array_append_new(a, json_pack("{s:I, s:I, s:I, s:I, s:s}", "type",
                                           (json_int_t)g_ospf.lsdb[i].hdr.type, "id",
                                           (json_int_t)ntohl(g_ospf.lsdb[i].hdr.id), "seq",
                                           (json_int_t)ntohl(g_ospf.lsdb[i].hdr.seq), "age",
                                           (json_int_t)ntohs(g_ospf.lsdb[i].hdr.age),
                                           "body_hex", hx));
    }
    pthread_mutex_unlock(&g_ospf.lock);
}

uint64_t hadc_ospf_next_seq(void)
{
    uint32_t s;
    pthread_mutex_lock(&g_ospf.lock);
    s = g_ospf.lsa_seq;
    pthread_mutex_unlock(&g_ospf.lock);
    return (uint64_t)s;
}
