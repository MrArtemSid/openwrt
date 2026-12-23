// SPDX-License-Identifier: GPL-2.0-only
/* Host test of the exact af_netlink.c nftables batch-begin predicate.
 * The predicate is extracted verbatim by netlink_test.py; skb data is a
 * synthetic boundary (linear or paged).  No netlink socket or hardware.
 */
#include <assert.h>
#include <arpa/inet.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint16_t __be16;
#define __force
#define NLMSG_HDRLEN 16
#define NFNL_SUBSYS_NFTABLES 10
#define NFNL_MSG_BATCH_BEGIN 0x10

struct nlmsghdr {
	u32 nlmsg_len;
	u16 nlmsg_type;
	u16 nlmsg_flags;
	u32 nlmsg_seq;
	u32 nlmsg_pid;
};

struct nfgenmsg {
	u8 nfgen_family;
	u8 version;
	__be16 res_id;
};

struct sk_buff {
	u8 data[64];
	unsigned int len;
	unsigned int headlen;
};

static bool skb_mutated;

void *skb_header_pointer(const struct sk_buff *skb, int offset, int len,
			 void *buffer)
{
	if (offset < 0 || len < 0 || (unsigned int)offset > skb->len ||
	    (unsigned int)len > skb->len - (unsigned int)offset)
		return NULL;
	/* model both linear and paged data without touching the skb */
	memcpy(buffer, skb->data + offset, len);
	return buffer;
}

#include "pred.inc"

static struct sk_buff build(u16 type, u32 nlmsg_len, __be16 res_id,
			    unsigned int len, unsigned int headlen)
{
	struct sk_buff skb = {};
	struct nlmsghdr nlh = {
		.nlmsg_len = nlmsg_len,
		.nlmsg_type = type,
		.nlmsg_flags = 1,
	};
	struct nfgenmsg gen = { .nfgen_family = 2, .version = 0, .res_id = res_id };

	memcpy(skb.data, &nlh, sizeof(nlh));
	memcpy(skb.data + NLMSG_HDRLEN, &gen, sizeof(gen));
	skb.len = len;
	skb.headlen = headlen;
	return skb;
}

int main(void)
{
	struct sk_buff good = build(NFNL_MSG_BATCH_BEGIN, 20,
				    htons(NFNL_SUBSYS_NFTABLES), 20, 20);
	struct sk_buff old = build(NFNL_MSG_BATCH_BEGIN, 20,
				   (__be16)NFNL_SUBSYS_NFTABLES, 20, 20);
	struct sk_buff non_nft = build(NFNL_MSG_BATCH_BEGIN, 20,
				       htons(1), 20, 20);
	struct sk_buff wrong_type = build(NFNL_MSG_BATCH_BEGIN + 2, 20,
					  htons(NFNL_SUBSYS_NFTABLES), 20, 20);
	struct sk_buff zero_len = build(NFNL_MSG_BATCH_BEGIN, 0,
					htons(NFNL_SUBSYS_NFTABLES), 20, 20);
	struct sk_buff short_msg = build(NFNL_MSG_BATCH_BEGIN, 12,
					 htons(NFNL_SUBSYS_NFTABLES), 20, 20);
	struct sk_buff over_msg = build(NFNL_MSG_BATCH_BEGIN, 24,
					htons(NFNL_SUBSYS_NFTABLES), 20, 20);
	struct sk_buff short_skb = build(NFNL_MSG_BATCH_BEGIN, 20,
					 htons(NFNL_SUBSYS_NFTABLES), 17, 17);
	struct sk_buff nonlinear = build(NFNL_MSG_BATCH_BEGIN, 20,
					 htons(NFNL_SUBSYS_NFTABLES), 21, 8);
	struct sk_buff nonlin_short = build(NFNL_MSG_BATCH_BEGIN, 20,
					    htons(NFNL_SUBSYS_NFTABLES), 17, 8);
	struct sk_buff nonlin_bad = build(NFNL_MSG_BATCH_BEGIN, 0,
					  htons(NFNL_SUBSYS_NFTABLES), 21, 8);

	assert(nf_netlink_nft_batch_begin(NULL) == false);
	assert(nf_netlink_nft_batch_begin(&good) == true);
	assert(nf_netlink_nft_batch_begin(&old) == true);
	assert(nf_netlink_nft_batch_begin(&non_nft) == false);
	assert(nf_netlink_nft_batch_begin(&wrong_type) == false);
	assert(nf_netlink_nft_batch_begin(&zero_len) == false);
	assert(nf_netlink_nft_batch_begin(&short_msg) == false);
	assert(nf_netlink_nft_batch_begin(&over_msg) == false);
	assert(nf_netlink_nft_batch_begin(&short_skb) == false);
	assert(nf_netlink_nft_batch_begin(&nonlinear) == true);
	assert(nf_netlink_nft_batch_begin(&nonlin_short) == false);
	assert(nf_netlink_nft_batch_begin(&nonlin_bad) == false);
	assert(!skb_mutated);
	puts("PASS nftables batch predicate: linear/old-nft/nonlinear accepted; "
	     "other subsys, wrong type, zero/short/overflow nlmsg_len, short/nonlinear rejected");
	return 0;
}
