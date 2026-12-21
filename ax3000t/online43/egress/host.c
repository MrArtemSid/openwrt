// SPDX-License-Identifier: GPL-2.0-only
/* Синтетические skb. Код наблюдателя и вызов берутся из применённого патча. */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>
#include <arpa/inet.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>

typedef uint8_t u8;
typedef uint32_t u32;
typedef unsigned long long u64;
typedef int spinlock_t;
#define READ_ONCE(v) (v)
#define WRITE_ONCE(v, n) ((v) = (n))
#define spin_lock_bh(p) assert((*(p))++ == 0)
#define spin_unlock_bh(p) assert(--(*(p)) == 0)
#define BIT(n) (1U << (n))
#define IS_ENABLED(x) 1
#define IS_ERR_OR_NULL(p) (!(p))
#define unlikely(v) (v)
#define ARRAY_SIZE(x) (sizeof(x) / sizeof((x)[0]))
#define BUILD_BUG_ON(x) _Static_assert(!(x), #x)
#define NSEC_PER_SEC 1000000000ULL
#define IP_DF 0x4000
#define ENCAP_TYPE_IPPROTO 1
#define CHECKSUM_NONE 0
#define CHECKSUM_PARTIAL 3
#define DSA_TAG_PROTO_MTK 9
#define CAP_NET_ADMIN 12
#define __user
#define s6_addr32 __in6_u.__u6_addr32
static int init_net, foreign, admin = 1, locked, copies, fault, fail_user;
static u64 clock_ns = 100;
static void (*during_copy)(void);
static struct nsproxy { int *net_ns; } proxy = { &init_net };
static struct task { struct nsproxy *nsproxy; } task = { &proxy }, *current = &task;
static struct dsa_device_ops { int proto; } tags = { DSA_TAG_PROTO_MTK };
struct net_device { int *net; struct dsa_port *dsa_ptr; unsigned mtu; bool up, carrier, bridge; };
struct dsa_port { int index, ds; struct dsa_port *cpu_dp; struct net_device *conduit;
                  bool cpu_port_in_lag; struct dsa_device_ops *tag_ops; };
static struct dsa_port cpu, port;
static struct net_device dev, wan;
static struct net_device *dev_get_by_name_rcu(int *net, const char *name)
{
    assert(locked && net == &init_net && !strcmp(name, "wan"));
    return &wan;
}
#define dsa_port_from_netdev(d) ((d)->dsa_ptr)
#define netif_running(d) ((d)->up)
#define netif_carrier_ok(d) ((d)->carrier)
#define netif_is_bridge_port(d) ((d)->bridge)
#define dev_net(d) ((d)->net)
#define rcu_read_lock() assert(!locked++)
#define rcu_read_unlock() assert(!--locked)
#define ktime_get_boottime_ns() clock_ns
#define capable(c) ((c) == CAP_NET_ADMIN && admin)
struct seq_file { void *private; char buf[2048]; size_t len; };
struct inode { void *i_private; };
struct file { struct seq_file *private_data; };
#define seq_printf(m, ...) ((m)->len += snprintf((m)->buf + (m)->len, sizeof((m)->buf) - (m)->len, __VA_ARGS__))
static int single_open(struct file *f, int (*show)(struct seq_file *, void *), void *priv)
{
    f->private_data->private = priv;
    return 0;
}
static int seq_read(struct file *f, char *buf, size_t count, loff_t *pos) { return 7; }
#define copy_from_user(dst, src, n) (fail_user ? 1 : (memcpy(dst, src, n), 0))
struct sk_buff {
    struct net_device *dev;
    unsigned len, data_len, frag_len, nr_frags, head, mac_header, network_header, inner_network_header;
    unsigned transport_header, inner_transport_header, csum_start, csum_offset;
    int inner_protocol_type, inner_ipproto, ip_summed, protocol;
    bool gso, encapsulation, vlan, unreadable, list, csum_not_inet;
    u8 linear[1600], frag[1600];
};
#define skb_headroom(s) ((s)->head)
#define skb_headlen(s) ((s)->len - (s)->data_len)
#define skb_shinfo(s) (s)
#define MAX_SKB_FRAGS 17
#define skb_pagelen(s) (skb_headlen(s) + (s)->frag_len)
#define skb_mac_header_was_set(s) ((s)->mac_header != 0xffff)
#define skb_transport_header_was_set(s) ((s)->transport_header != 0xffff)
#define skb_network_offset(s) ((s)->network_header - (s)->head)
#define skb_checksum_start_offset(s) ((s)->csum_start - (s)->head)
#define skb_is_nonlinear(s) (!!(s)->data_len)
#define skb_is_gso(s) ((s)->gso)
#define skb_vlan_tag_present(s) ((s)->vlan)
#define skb_frags_readable(s) (!(s)->unreadable)
#define skb_has_frag_list(s) ((s)->list)
#define eth_type_vlan(t) ((t) == htons(ETH_P_8021Q) || (t) == htons(ETH_P_8021AD))
static unsigned get_unaligned_be16(const u8 *p) { return p[0] * 256u + p[1]; }
static bool memchr_inv(const u8 *p, int value, unsigned n)
{
    while (n--) if (*p++ != value) return true;
    return false;
}
static bool is_valid_ether_addr(const u8 *p) { return !(p[0] & 1) && memchr_inv(p, 0, 6); }
static int skb_copy_bits(const struct sk_buff *s, unsigned off, void *to, unsigned n)
{
    unsigned cut = skb_headlen(s);
    if (during_copy) { void (*fn)(void) = during_copy; during_copy = NULL; fn(); }
    if (++copies == fault || off > s->len || n > s->len - off) return -1;
    for (unsigned i = 0; i < n; i++, off++)
        ((u8 *)to)[i] = off < cut ? s->linear[off] : s->frag[off - cut];
    return 0;
}
static unsigned sum(const void *src, unsigned n)
{
    const u8 *p = src;
    unsigned x = 0;
    while (n >= 2) { x += get_unaligned_be16(p); p += 2; n -= 2; }
    return x + (n ? *p * 256u : 0);
}
static unsigned fold(unsigned x)
{
    while (x >> 16) x = (x & 65535) + (x >> 16);
    return x ^ 65535;
}
#define ip_fast_csum(p, n) fold(sum(p, (n) * 4))
static unsigned skb_checksum(const struct sk_buff *s, unsigned off, unsigned n, unsigned seed)
{
    u8 buf[1600];
    assert(n <= sizeof(buf) && !skb_copy_bits(s, off, buf, n));
    return sum(buf, n) + seed;
}
static unsigned csum_ipv6_magic(const struct in6_addr *a, const struct in6_addr *b,
                                unsigned len, unsigned proto, unsigned x)
{
    return fold(sum(a, 16) + sum(b, 16) + len + proto + x);
}
/* The two fields required by the hook, without mirroring the driver. */
#include "state.h"
struct mtk_eth { struct net_device *netdev[1]; struct mtk_online43 online43; };
#include "observer.h"

static struct mtk_eth eth = { .netdev = { &dev } };
static struct mtk_online43 *o = &eth.online43;
static struct seq_file seq;
static struct file file = { &seq };
static struct inode node = { &eth.online43 };
static loff_t pos;
static struct sk_buff packet;
static unsigned tested;
#define L2 packet.linear
#define V4 (L2 + 18)
#define V6 (V4 + 20)
#define TCP (V6 + 40)
static void put(u8 *p, unsigned x) { p[0] = x >> 8; p[1] = x; }
static void checksums(void)
{
    unsigned n = packet.len - 78;
    put(V4 + 10, 0); put(V4 + 10, fold(sum(V4, 20)));
    put(TCP + 16, 0); put(TCP + 16, fold(sum(V6 + 8, 32) + n + 6 + sum(TCP, n)));
}
static void fixture(unsigned n)
{
    fault = copies = 0;
    tags.proto = DSA_TAG_PROTO_MTK;
    cpu = (struct dsa_port){ .conduit = &dev, .tag_ops = &tags };
    port = (struct dsa_port){ .cpu_dp = &cpu };
    dev = (struct net_device){ &init_net, &cpu, 1504, true, true, false };
    wan = (struct net_device){ &init_net, &port, 1500, true, true, false };
    packet = (struct sk_buff){ .dev = &dev, .head = 90, .mac_header = 90, .len = 78 + n,
        .network_header = 108, .inner_network_header = 128, .transport_header = 168,
        .inner_transport_header = 168, .inner_protocol_type = 1, .inner_ipproto = 41,
        .protocol = htons(ETH_P_IP), .csum_start = 168, .csum_offset = 16 };
    L2[0] = 2; L2[6] = 4; L2[13] = 1; L2[16] = 8;
    V4[0] = 0x45; put(V4 + 2, n + 60); V4[6] = 0x40; V4[8] = 64; V4[9] = 41;
    /* Синтетические значения; сокетов и отправки нет. */
    memset(V4 + 12, 0x11, 4); memset(V4 + 16, 0x22, 4);
    V6[0] = 0x60; put(V6 + 4, n); V6[6] = 6; V6[7] = 63;
    assert(inet_pton(AF_INET6, "2001:470::1", V6 + 8) == 1);
    assert(inet_pton(AF_INET6, "2606:4700::6810:7b60", V6 + 24) == 1);
    put(TCP, 49061); put(TCP + 2, 443); TCP[12] = 0x50; TCP[13] = 0x10;
    checksums();
}
static void split(unsigned cut)
{
    packet.data_len = packet.len - cut;
    packet.frag_len = packet.data_len;
    packet.nr_frags = !!packet.data_len;
    memcpy(packet.frag, L2 + cut, packet.data_len);
    memset(L2 + cut, 0xa5, packet.data_len);
}
static ssize_t cmd(const char *p, size_t n) { return online43_write(&file, p, n, &pos); }
static void run(void)
{
    struct sk_buff saved = packet;
    entry(&eth, &dev, &packet);
    assert(!memcmp(&saved, &packet, sizeof(saved)) && !locked && !o->lock);
}
static void expect(enum online43_result r, int line)
{
    struct online43_counts prev = o->counts;
    run();
    if (o->counts.seen != prev.seen + 1 || o->counts.candidate != prev.candidate + (r == O43_OK) ||
        (r != O43_OK && o->counts.reject[r] != prev.reject[r] + 1)) {
        fprintf(stderr, "line %d: wanted %d; reject_mask=%#x\n", line, r, o->counts.reject_mask);
        assert(0);
    }
    tested++;
}
#define CASE(reason, ...) do { fixture(32); __VA_ARGS__; expect(O43_##reason, __LINE__); } while (0)
static void expire(void) { clock_ns = o->until; }
static void rearm(void) { assert(cmd("0\n", 2) == 2 && cmd("1\n", 2) == 2); }
static void denied(void)
{
    assert(online43_open(&node, &file) == -EPERM);
    assert(online43_read(&file, NULL, 1, &pos) == -EPERM);
    assert(cmd("1\n", 2) == -EPERM && !o->until);
}
int main(void)
{
    fixture(32); run(); assert(!copies && !o->until && !o->counts.seen);
    assert(!online43_open(&node, &file));
    admin = 0; denied(); admin = 1; proxy.net_ns = &foreign; denied();
    proxy.net_ns = &init_net; current->nsproxy = NULL; denied(); current->nsproxy = &proxy;
    assert(online43_read(&file, NULL, 1, &pos) == 7);
    assert(cmd("1", 1) == -EINVAL && cmd("1\n\0", 3) == -EINVAL && cmd("1\0", 2) == -EINVAL);
    assert(cmd("2\n", 2) == -EINVAL && cmd("\n1", 2) == -EINVAL);
    pos = 1; assert(cmd("1\n", 2) == -EINVAL); pos = 0;
    fail_user = 1; assert(cmd("1\n", 2) == -EFAULT && !o->until); fail_user = 0;
    assert(cmd("1\n", 2) == 2 && o->until == clock_ns + 15 * NSEC_PER_SEC);
    u64 deadline = o->until;
    clock_ns++; assert(cmd("1\n", 2) == -EBUSY && deadline == o->until);
    dev.net = &foreign; run(); dev.net = &init_net;
    packet.dev = &wan; run(); packet.dev = &dev;
    eth.netdev[0] = &wan; run(); eth.netdev[0] = &dev;
    assert(!copies && !o->counts.seen);
    clock_ns = deadline - 1; run(); assert(o->counts.candidate == 1);
    clock_ns++; copies = 0; run(); assert(!copies && !o->until && o->counts.seen == 1);
    rearm(); during_copy = expire; run(); assert(!o->counts.seen && !o->until);
    rearm(); during_copy = rearm; run(); assert(!o->counts.seen && o->until);
    assert(cmd("0\n", 2) == 2); run(); assert(!o->counts.seen);
    rearm(); expire(); assert(!online43_show(&seq, NULL) && !strncmp(seq.buf, "active 0\n", 9));
    rearm(); puts("PASS off, permissions, strict commands, expiry, overlap and stop/rearm");
    CASE(OK, );
    assert(o->counts.tuple == 1 && o->counts.wan41 == 1 && o->counts.bytes == 110 && o->counts.df == 1);
    CASE(OK, packet.encapsulation = true; split(46));
    CASE(GSO, packet.gso = true; packet.ip_summed = 3);
    assert(o->counts.tuple_any == 15 && !o->counts.tuple_all && o->counts.tuple == 3);
    assert(o->counts.nonlinear == 1 && o->counts.encap == 1 && o->counts.data == 2);
    rearm();
    CASE(PARTIAL, packet.ip_summed = 3; packet.encapsulation = true);
    CASE(PARTIAL, packet.ip_summed = 3; packet.encapsulation = true; split(100));
    assert(o->counts.tuple_all == 10 && o->counts.tuple_any == 11 && !o->counts.candidate);
    CASE(OFFSET, packet.ip_summed = 3);
    CASE(OFFSET, packet.ip_summed = 3; packet.encapsulation = true; packet.csum_start++);
    CASE(OFFSET, packet.ip_summed = 3; packet.encapsulation = true; packet.csum_offset++);
    CASE(OFFSET, packet.ip_summed = 3; packet.encapsulation = true; split(94));
    CASE(OFFSET, packet.ip_summed = 3; packet.encapsulation = true; packet.csum_not_inet = true);
    CASE(CSUM, packet.ip_summed = 1); CASE(CSUM, packet.ip_summed = 2);
    CASE(CSUM, TCP[31] ^= 1); CASE(IPV4, V4[10] ^= 1);
    CASE(PATH, port.index = 1); CASE(PATH, port.cpu_dp = NULL); CASE(PATH, wan.dsa_ptr = NULL);
    CASE(PATH, tags.proto++); CASE(PATH, cpu.tag_ops = NULL); CASE(PATH, dev.dsa_ptr = NULL);
    CASE(PATH, cpu.conduit = &wan); CASE(PATH, wan.up = false); CASE(PATH, wan.carrier = false);
    CASE(PATH, wan.bridge = true); CASE(PATH, port.cpu_port_in_lag = true); CASE(PATH, port.ds++);
    CASE(VLAN, packet.vlan = true); CASE(VLAN, L2[12] = 1); CASE(VLAN, L2[12] = 2);
    CASE(VLAN, put(L2 + 12, ETH_P_8021Q)); CASE(VLAN, put(L2 + 16, ETH_P_8021AD));
    CASE(VLAN, packet.protocol = htons(ETH_P_8021Q));
    for (int i = 0; i < 256; i++) if (i != 1) { CASE(L2, L2[13] = i); }
    CASE(L2, L2[14]++); CASE(L2, L2[15]++); CASE(L2, L2[12] = 3);
    CASE(L2, L2[0] |= 1); CASE(L2, L2[6] = 0);
    CASE(OTHER, put(L2 + 16, ETH_P_IPV6)); CASE(OTHER, packet.protocol = htons(ETH_P_IPV6));
    CASE(OTHER, V4[9] = 6; checksums()); CASE(IPV4, V4[0] = 0x65; checksums());
    CASE(IPV4, V4[0] = 0x46; checksums()); CASE(IPV4, V4[8] = 0; checksums());
    CASE(IPV4, V4[6] = 0x20; checksums()); CASE(IPV4, V4[6] = 0x80; checksums());
    CASE(IPV4, V4[7]++; checksums()); CASE(IPV4, V4[3]--; checksums());
    CASE(IPV4, V4[3]++; checksums()); CASE(IPV6, V6[5]++; checksums());
    CASE(IPV6, V6[5]--; checksums()); CASE(IPV6, V6[7] = 0; checksums());
    CASE(IPV6, V6[0] = 0x40; checksums()); CASE(IPV6, V6[6] = 44; checksums());
    CASE(IPV6, V6[6] = 17; checksums()); CASE(IPV6, V6[6] = 0; checksums());
    CASE(SCOPE, memcpy(V4 + 16, V4 + 12, 4); checksums());
    const unsigned excluded[] = {0, 0x0affffff, 0x64400000, 0x647fffff, 0x7f000001, 0xa9fe0000,
        0xac100000, 0xac1fffff, 0xc0a80000, 0xc0000001, 0xc0000201, 0xc0586301, 0xc6120000,
        0xc613ffff, 0xc6336401, 0xcb007101, 0xe0000000, 0xffffffff};
    for (unsigned i = 0; i < ARRAY_SIZE(excluded); i++) for (int j = 12; j <= 16; j += 4) {
        CASE(SCOPE, put(V4 + j, excluded[i] >> 16); put(V4 + j + 2, excluded[i]); checksums());
    }
    for (int i = 0; i < 16; i++) {
        CASE(SCOPE, V6[24 + i] ^= 1; checksums());
        if (i < 4) { CASE(SCOPE, V6[8 + i] ^= 1; checksums()); }
        else { CASE(OK, V6[8 + i] ^= 1; checksums()); }
    }
    CASE(SCOPE, put(TCP, 49060); checksums()); CASE(SCOPE, put(TCP, 49062); checksums());
    CASE(SCOPE, put(TCP + 2, 444); checksums()); CASE(SCOPE, put(TCP, 443); put(TCP + 2, 49061); checksums());
    CASE(TCP, TCP[12] = 0x40; checksums()); CASE(TCP, TCP[12] = 0xf0; checksums());
    CASE(TCP, TCP[12] |= 1; checksums()); CASE(TCP, TCP[13] = 3; checksums());
    CASE(TCP, TCP[13] = 0; checksums()); CASE(TCP, TCP[13] = 6; checksums());
    CASE(TCP, TCP[12] = 0x60; TCP[20] = 8; TCP[21] = 4; checksums());
    CASE(TCP, TCP[12] = 0x60; TCP[20] = 2; TCP[21] = 5; checksums());
    CASE(TCP, TCP[12] = 0x60; TCP[23] = 1; checksums());
    CASE(OK, TCP[12] = 0x80; TCP[20] = 1; TCP[21] = 1; TCP[22] = 8; TCP[23] = 10; checksums());
    CASE(OFFSET, packet.mac_header++); CASE(OFFSET, packet.network_header -= 4);
    CASE(OFFSET, packet.network_header = 0xffff); CASE(OFFSET, packet.network_header = 1);
    CASE(OFFSET, packet.transport_header = 0xffff); CASE(OFFSET, packet.inner_ipproto++);
    CASE(OFFSET, packet.inner_protocol_type = 0); CASE(OFFSET, packet.inner_network_header++);
    CASE(OFFSET, packet.inner_transport_header--); CASE(OFFSET, packet.transport_header++);
    CASE(GSO, packet.gso = true); CASE(MTU, wan.mtu = 91); CASE(MTU, dev.mtu = 95);
    CASE(MTU, fixture(1441); wan.mtu = 1600; dev.mtu = 1604); CASE(OK, fixture(1440));
    CASE(COPY, packet.data_len = packet.len + 1); CASE(COPY, packet.unreadable = true);
    CASE(COPY, split(99); packet.frag_len--);
    CASE(COPY, split(99); packet.nr_frags = MAX_SKB_FRAGS + 1);
    CASE(COPY, packet.list = true); CASE(COPY, packet.len = 0xffffffff);
    for (int i = 1; i <= 5; i++) { CASE(COPY, TCP[12] = 0x80; checksums(); fault = i); }
    for (unsigned i = 0; i < 110; i++) {
        fixture(32); packet.len = i; expect(i < 38 ? O43_COPY : O43_IPV4, __LINE__);
        CASE(OK, split(i));
    }
    CASE(OK, fixture(21); TCP[20] = 0x98; checksums(); split(97));
    CASE(OK, fixture(20); TCP[13] = 2; checksums()); CASE(OK, TCP[13] = 0x11; checksums());
    CASE(OK, TCP[13] = 4; checksums());
    assert(o->counts.syn == 1 && o->counts.fin == 1 && o->counts.rst == 1);
    u64 total = o->counts.candidate;
    for (unsigned i = 0; i < O43_OK; i++) { assert(o->counts.reject[i]); total += o->counts.reject[i]; }
    assert(total == o->counts.seen && o->counts.reject_mask == BIT(O43_OK) - 1);
    seq.len = 0;
    assert(!online43_show(&seq, NULL) && !strncmp(seq.buf, "active 1\n", 9));
    assert(seq.len < sizeof(seq.buf) && strstr(seq.buf, "reject_mask 0x3fff\n"));
    assert(!strstr(seq.buf, "49061") && !strstr(seq.buf, "2001:") && !strstr(seq.buf, "2606:"));
    printf("PASS %u packet cases; all %u reject bits; immutable skb; aggregate accounting\n", tested, O43_OK);
    return 0;
}
