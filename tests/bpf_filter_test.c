/* Integration test for the kernel BPF program installed on DHCP receive
 * sockets. The exact program used by lpf-linux.c is attached to a socketpair
 * (no CAP_NET_RAW needed) and synthetic Ethernet frames are pushed through the
 * kernel filter. This verifies that DHCP renew/offer traffic is not dropped. */

#include <arpa/inet.h>
#include <linux/filter.h>
#include <net/ethernet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dhcpd.h"

static int failures;

static void add16(uint8_t *p, uint16_t v) { p[0] = v >> 8; p[1] = v & 0xff; }
static void add32(uint8_t *p, uint32_t v) { add16(p, v >> 16); add16(p + 2, v); }

/* Build an Ethernet (+ optional 802.1Q tag) / IPv4 / UDP frame. */
static size_t build_frame(uint8_t *f, bool vlan, unsigned ihl_words,
                          uint8_t ip_proto, uint16_t dport, uint16_t sport)
{
    uint8_t *p = f;
    memset(f, 0, 2048);
    memset(p, 0xff, 6);            /* broadcast destination */
    memset(p + 6, 0x02, 6);        /* local source */
    p += 12;
    if (vlan) {
        add16(p, ETH_P_8021Q);
        add16(p + 2, 100);
        p += 4;
    }
    add16(p, ETH_P_IP);
    p += 2;
    unsigned ihl = ihl_words * 4;
    *p++ = 0x40 | ihl_words;
    *p++ = 0;
    add16(p, ihl + 8 + 240); p += 2;
    add16(p, 0x1234); p += 2;
    add16(p, 0); p += 2;
    *p++ = 64;                     /* TTL */
    *p = ip_proto; p++;
    add16(p, 0); p += 2;           /* IP checksum (not checked by the filter) */
    add32(p, inet_addr("10.0.0.1")); p += 4;
    add32(p, inet_addr("255.255.255.255")); p += 4;
    uint8_t *u = f + (vlan ? 18 : 14) + ihl;
    add16(u, sport);
    add16(u + 2, dport);
    add16(u + 4, 8 + 240);
    add16(u + 6, 0);
    return (size_t)(p - f) + 8 + 240;
}

static void check(const char *name, const uint8_t *frame, size_t len, bool expect)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, sv) < 0) {
        perror("socketpair");
        failures++;
        return;
    }
    struct sock_fprog *prog = (struct sock_fprog *)lpf_dhcp_filter();
    if (setsockopt(sv[0], SOL_SOCKET, SO_ATTACH_FILTER, prog, sizeof(*prog)) < 0) {
        perror("SO_ATTACH_FILTER");
        failures++;
        close(sv[0]); close(sv[1]);
        return;
    }
    if (send(sv[1], frame, len, 0) != (ssize_t)len) {
        perror("send");
        failures++;
    } else {
        uint8_t buf[2048];
        ssize_t n = recv(sv[0], buf, sizeof(buf), MSG_DONTWAIT);
        bool passed = n > 0;
        if (n > 0 && (size_t)n != len) {
            printf("bpf_filter_test: FAIL %s (truncated packet: %zd of %zu)\n", name, n, len);
            failures++;
        } else if (passed != expect) {
            printf("bpf_filter_test: FAIL %s (passed=%d, expected=%d)\n",
                   name, passed, expect);
            failures++;
        }
    }
    close(sv[0]);
    close(sv[1]);
}

int main(void)
{
    uint8_t f[2048];
    size_t n;

    n = build_frame(f, false, 5, IPPROTO_UDP, 68, 68);
    check("dhcp renew (plain IPv4, dport 68)", f, n, true);

    n = build_frame(f, false, 5, IPPROTO_UDP, 68, 67);
    check("dhcp offer (server sport 67)", f, n, true);

    n = build_frame(f, true, 5, IPPROTO_UDP, 68, 67);
    check("dhcp offer (single VLAN tag)", f, n, true);

    n = build_frame(f, false, 6, IPPROTO_UDP, 68, 67);
    check("dhcp packet with IP options", f, n, true);

    n = build_frame(f, true, 6, IPPROTO_UDP, 68, 67);
    check("VLAN dhcp packet with IP options", f, n, true);

    n = build_frame(f, false, 5, IPPROTO_UDP, 67, 68);
    check("wrong destination port 67", f, n, false);

    n = build_frame(f, false, 5, IPPROTO_TCP, 68, 67);
    check("TCP to port 68", f, n, false);

    n = build_frame(f, false, 5, IPPROTO_ICMP, 68, 67);
    check("ICMP", f, n, false);

    memset(f, 0, sizeof(f));
    add16(f + 12, ETH_P_IPV6);
    check("IPv6 ethertype", f, 128, false);

    memset(f, 0, sizeof(f));
    add16(f + 12, ETH_P_ARP);
    check("ARP ethertype", f, 60, false);

    memset(f, 0, sizeof(f));
    add16(f + 12, ETH_P_IP);
    check("truncated IPv4 frame", f, 20, false);

    if (failures) {
        printf("bpf_filter_test: %d failure(s)\n", failures);
        return 1;
    }
    printf("bpf_filter_test: OK\n");
    return 0;
}
