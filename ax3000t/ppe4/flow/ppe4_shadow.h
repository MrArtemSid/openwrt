/* SPDX-License-Identifier: GPL-2.0-only */
/* Private to ONE observer site. No flow ownership, refs or packet writes. */
#ifndef PPE4_SHADOW_H
#define PPE4_SHADOW_H

#include <linux/debugfs.h>
#include <linux/if_arp.h>
#include <linux/if_vlan.h>
#include <linux/netfilter.h>
#include <linux/seq_file.h>
#include <linux/tcp.h>
#include <net/ip_tunnels.h>
#include <net/ipv6.h>
#include <net/netfilter/nf_conntrack_extend.h>
#include <net/netfilter/nf_conntrack_zones.h>
#include <net/rtnetlink.h>

#if IS_ENABLED(CONFIG_NF_CONNTRACK) && IS_ENABLED(CONFIG_IPV6_SIT) && \
    IS_ENABLED(CONFIG_NFT_FLOW_OFFLOAD) && defined(CONFIG_DEBUG_FS)

enum ppe4_sample {
	PPE4_SKIP,
	PPE4_TUNNEL,
	PPE4_PACKET,
	PPE4_CT,
	PPE4_OWNED,
	PPE4_LIBERAL,
	PPE4_TUPLE,
	PPE4_CANDIDATE,
	PPE4_MAX,
};

static atomic_t ppe4_enabled = ATOMIC_INIT(0);
static atomic64_t ppe4_counts[PPE4_MAX];
static struct dentry *ppe4_dir;

static bool ppe4_endpoint(__be32 addr)
{
	u8 first = ntohl(addr) >> 24;

	return first && first != 127 && first < 224;
}

/* Snapshot under caller's RCU read lock, not a coherent RTNL validation. */
static bool ppe4_static_sit(const struct net_device *dev)
{
	const struct rtnl_link_ops *ops = READ_ONCE(dev->rtnl_link_ops);
	const struct ip_tunnel *tun;
	__be32 local, peer;

	if (!ops || !ops->kind || strcmp(ops->kind, "sit") ||
	    ops->priv_size != sizeof(*tun) || !netif_running(dev) ||
	    !(READ_ONCE(dev->flags) & IFF_POINTOPOINT) ||
	    (dev->priv_flags & IFF_ISATAP))
		return false;

	tun = netdev_priv(dev);
	if (tun->dev != dev || tun->net != &init_net ||
	    READ_ONCE(tun->collect_md) || READ_ONCE(tun->fwmark) ||
	    READ_ONCE(tun->encap.type) || READ_ONCE(tun->hlen) ||
	    READ_ONCE(tun->parms.iph.protocol) != IPPROTO_IPV6)
		return false;
	local = READ_ONCE(tun->parms.iph.saddr);
	peer = READ_ONCE(tun->parms.iph.daddr);
	return ppe4_endpoint(local) && ppe4_endpoint(peer) && local != peer;
}

/* Intentionally narrower than nft: plain original-direction TCP ACKs only. */
static enum ppe4_sample ppe4_classify(const struct sk_buff *skb,
				       const struct nf_hook_state *state)
{
	const unsigned long required = IPS_CONFIRMED | IPS_SEEN_REPLY | IPS_ASSURED;
	const struct net_device *out = state->out;
	const struct nf_conntrack_tuple *tuple;
	const struct nf_conntrack_zone *zone;
	const struct dst_entry *dst;
	const struct nf_conn *ct;
	enum ip_conntrack_info info;
	const struct ipv6hdr *ip;
	const struct tcphdr *th;
	struct tcphdr buf;
	unsigned long status;

	if (state->pf != NFPROTO_IPV6 || state->hook != NF_INET_FORWARD ||
	    state->net != &init_net || state->sk || !state->in || !out ||
	    out->type != ARPHRD_SIT || state->in->type != ARPHRD_ETHER ||
	    dev_net(out) != &init_net || dev_net(state->in) != &init_net)
		return PPE4_SKIP;
	dst = skb_dst(skb);
	if (!dst || dst_dev(dst) != out || dst->error || dst_xfrm(dst) ||
	    dst->lwtstate || !ppe4_static_sit(out))
		return PPE4_TUNNEL;
	if (skb->protocol != htons(ETH_P_IPV6) || skb_network_offset(skb) ||
	    skb_headlen(skb) < sizeof(*ip) || skb_sec_path(skb) || skb->mark ||
	    skb_is_gso(skb) || skb_vlan_tag_present(skb) ||
	    (IP6CB(skb)->flags & ~IP6SKB_FORWARDED) ||
	    skb->len > READ_ONCE(out->mtu))
		return PPE4_PACKET;
	ip = ipv6_hdr(skb);
	if (ip->version != 6 || ip->nexthdr != IPPROTO_TCP || !ip->hop_limit ||
	    sizeof(*ip) + ntohs(ip->payload_len) != skb->len ||
	    ntohs(ip->payload_len) < sizeof(*th))
		return PPE4_PACKET;
	th = skb_header_pointer(skb, sizeof(*ip), sizeof(buf), &buf);
	if (!th || !th->ack || th->syn || th->fin || th->rst ||
	    th->doff < 5 || th->doff * 4 > ntohs(ip->payload_len))
		return PPE4_PACKET;

	ct = nf_ct_get(skb, &info);
	if (!ct || info != IP_CT_ESTABLISHED || nf_ct_net(ct) != &init_net ||
	    nf_ct_l3num(ct) != NFPROTO_IPV6 || nf_ct_protonum(ct) != IPPROTO_TCP)
		return PPE4_CT;
	status = READ_ONCE(ct->status);
	if (status & (IPS_OFFLOAD | IPS_HW_OFFLOAD))
		return PPE4_OWNED;
	zone = nf_ct_zone(ct);
	if ((status & required) != required || (status & ~(required | IPS_NAT_DONE_MASK)) ||
	    zone->id || zone->flags || zone->dir != NF_CT_DEFAULT_ZONE_DIR ||
#ifdef CONFIG_NF_CONNTRACK_MARK
	    READ_ONCE(ct->mark) ||
#endif
	    nf_ct_ext_exist(ct, NF_CT_EXT_HELPER) || nf_ct_is_expired(ct) ||
	    READ_ONCE(ct->proto.tcp.state) != TCP_CONNTRACK_ESTABLISHED)
		return PPE4_CT;
	if ((READ_ONCE(ct->proto.tcp.seen[0].flags) |
	     READ_ONCE(ct->proto.tcp.seen[1].flags)) & IP_CT_TCP_FLAG_BE_LIBERAL)
		return PPE4_LIBERAL;
	tuple = nf_ct_tuple(ct, IP_CT_DIR_ORIGINAL);
	if (tuple->src.u.tcp.port != th->source || tuple->dst.u.tcp.port != th->dest ||
	    !ipv6_addr_equal(&tuple->src.u3.in6, &ip->saddr) ||
	    !ipv6_addr_equal(&tuple->dst.u3.in6, &ip->daddr))
		return PPE4_TUPLE;
	return PPE4_CANDIDATE;
}

static void ppe4_observe(const struct sk_buff *skb, const struct nf_hook_state *state)
{
	enum ppe4_sample reason;

	if (unlikely(atomic_read(&ppe4_enabled) == 1)) {
		reason = ppe4_classify(skb, state);
		if (reason != PPE4_SKIP)
			atomic64_inc(&ppe4_counts[reason]);
	}
}

static int ppe4_stats_show(struct seq_file *m, void *unused)
{
	static const char * const names[PPE4_MAX] = {
		[PPE4_TUNNEL] = "tunnel_reject", [PPE4_PACKET] = "packet_reject",
		[PPE4_CT] = "ct_reject", [PPE4_OWNED] = "already_offloaded",
		[PPE4_LIBERAL] = "already_liberal", [PPE4_TUPLE] = "tuple_mismatch",
		[PPE4_CANDIDATE] = "candidate",
	};
	int i;

	for (i = PPE4_SKIP + 1; i < PPE4_MAX; i++)
		seq_printf(m, "%s %lld\n", names[i], (long long)atomic64_read(&ppe4_counts[i]));
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(ppe4_stats);

static int __init ppe4_shadow_init(void)
{
	ppe4_dir = debugfs_create_dir(PPE4_SITE, NULL);
	if (!IS_ERR_OR_NULL(ppe4_dir)) {
		debugfs_create_file("stats", 0400, ppe4_dir, NULL, &ppe4_stats_fops);
		debugfs_create_atomic_t("enabled", 0600, ppe4_dir, &ppe4_enabled);
	}
	return 0;
}

#ifdef MODULE
static void ppe4_shadow_exit(void)
{
	debugfs_remove_recursive(ppe4_dir);
}
#else
late_initcall(ppe4_shadow_init);
#endif
#else
static inline void ppe4_observe(const struct sk_buff *skb, const struct nf_hook_state *s) {}
static inline int ppe4_shadow_init(void) { return 0; }
static inline void ppe4_shadow_exit(void) {}
#endif
#endif
