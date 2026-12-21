#!/usr/bin/env python3
"""Compile actual PPE matcher and lab transform against the driver layouts."""
from pathlib import Path
import sys, subprocess, tempfile
root = Path(sys.argv[1]) / 'drivers/net/ethernet/mediatek'
h = (root/'mtk_ppe.h').read_text()
c = (root/'mtk_ppe.c').read_text()
def part(a,b): return c[c.index(a):c.index(b,c.index(a))]
src = r"""
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <stdbool.h>
#define ETH_ALEN 6
#define BIT(i) (1U<<(i))
#define GENMASK(a,b) ((~0U>>(31-(a))) & (~0U<<(b)))
#define FIELD_GET(m,x) (((x)&(m))>>__builtin_ctz(m))
#define FIELD_PREP(m,x) (((x)<<__builtin_ctz(m))&(m))
typedef uint32_t u32; typedef uint16_t u16; typedef uint8_t u8;
struct mtk_eth {int version;};
struct hlist_node {void *next, *prev;}; struct rhash_head {void *p;};
struct hlist_head {void *p;}; typedef uint64_t u64; typedef int8_t s8;
""" + h[h.index('#define MTK_PPE_ENTRIES_SHIFT'):h.index('struct mtk_mib_entry {')] + r"""
#define mtk_get_ib1_pkt_type_mask(e) ((e)->version==2?MTK_FOE_IB1_PACKET_TYPE_V2:MTK_FOE_IB1_PACKET_TYPE)
#define mtk_get_ib1_pkt_type(e,x) FIELD_GET(mtk_get_ib1_pkt_type_mask(e),x)
""" + part('static int\nmtk_flow_entry_match_len','static void\n__mtk_foe_entry_clear') + r"""

#include <netinet/in.h>
#include <errno.h>
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86dd
#define PSE_GDM1_PORT 1
#define is_multicast_ether_addr(p) ((p)[0]&1)
#define ether_addr_copy(d,s) memcpy(d,s,6)
#define get_unaligned_be32(p) (((u32)(p)[0]<<24)|((p)[1]<<16)|((p)[2]<<8)|(p)[3])
#define get_unaligned_be16(p) (((p)[0]<<8)|(p)[1])
#define mtk_is_netsys_v2_or_greater(e) 1
#define mtk_get_ib2_multicast_mask(e) BIT(13)
#define mtk_get_ib1_vlan_layer_mask(e) GENMASK(16,14)
#define mtk_get_ib1_vlan_tag_mask(e) BIT(18)
#define mtk_prep_ib1_vlan_layer(e,v) ((v)<<14)
""" + part('static inline struct mtk_foe_mac_info *','int mtk_foe_entry_set_pse_port').replace('eth->soc->offload_version','2') + part('int mtk_foe_entry_set_dsa','int mtk_foe_entry_set_vlan') + part('int mtk_foe_entry_set_queue','static int\nmtk_flow_entry_match_len') + r"""
struct mtk_ppe { struct mtk_eth *eth; struct hlist_head foe_flow[1]; struct mtk_foe_entry slots[4]; };
#define mtk_ppe_hash_entry(e,o) 0U
#define mtk_foe_get_entry(p,i) (&(p)->slots[i])
#define hlist_empty(h) (!(h)->p)
#define READ_ONCE(v) (v)
#define dma_rmb() ((void)0)
""" + part('static int mtk_6rd_build','/* Keep the writer').replace('eth->soc->hash_offset','4') + r"""
int main(void) {
 struct mtk_eth eth={2}; struct mtk_flow_entry f={0}; struct mtk_foe_entry d={0};
 f.data.ib1=d.ib1=5U<<23;
 #define match() mtk_flow_entry_match(&eth,&f,&d,mtk_flow_entry_match_len(&eth,&d))
 assert(match()); d.ib1 |= BIT(30); assert(!match()); puts("native and UDP controls OK");
 d.ib1=7U<<23; assert(!match()); f.data=d; assert(match());
 d.ipv6_6rd.tunnel_src_ip++; assert(!match()); f.data=d;
 d.ipv6_6rd.tunnel_dest_ip++; assert(!match());
 puts("6RD type and outer endpoint isolation OK");
 assert(!mtk_6rd_build(&eth,&d,false));
 assert(d.ipv6_6rd.tunnel_src_ip==0xc0000201 && d.ipv6_6rd.tunnel_dest_ip==0xc0000202);
 assert(d.ipv6.src_port==48080 && d.ipv6.dest_port==8080);
 assert(d.ipv6_6rd.hdr_csum==0x492e && d.ipv6_6rd.ttl==64);
 assert(d.data[12]==0x10002 && !(d.ib1&BIT(21)) && d.ipv6.l2.etype==1);
 assert(!mtk_6rd_build(&eth,&d,true));
 assert(d.ipv6_6rd.tunnel_src_ip==0xc0000202 && d.ipv6_6rd.tunnel_dest_ip==0xc0000201);
 assert(d.ipv6.src_port==8080 && d.ipv6.dest_port==48080);
 assert(d.ipv6.l2.etype==2 && (d.ib1&BIT(21)) && !d.data[12]);
 assert(mtk_get_ib1_pkt_type(&eth,d.ib1)==7 && d.ipv6.src_ip[1]==0x20000);
 puts("6RD TX/RX images OK");
 struct mtk_ppe p={.eth=&eth};
 for (int rx=0;rx<2;rx++) {
  memset(p.slots,0,sizeof(p.slots));
  assert(!mtk_6rd_build(&eth,&d,rx));
  assert(mtk_6rd_slot(&p,&d,rx)==-ENOENT);
  p.slots[2]=d;
  assert(mtk_6rd_slot(&p,&d,rx)==-EAGAIN);
  p.slots[2].ib1=BIT(28)|((rx?7U:5U)<<23)|(3U<<8);
  assert(mtk_6rd_slot(&p,&d,rx)==2 && ((d.ib1>>8)&15)==3);
  p.slots[2].ib1^=BIT(24); assert(mtk_6rd_slot(&p,&d,rx)==-EAGAIN);
  p.slots[2].ib1^=BIT(24);
  if(rx){p.slots[2].ipv6_6rd.tunnel_src_ip++; assert(mtk_6rd_slot(&p,&d,rx)==-EAGAIN);p.slots[2].ipv6_6rd.tunnel_src_ip--;}
  p.slots[1]=p.slots[2]; assert(mtk_6rd_slot(&p,&d,rx)==-EAGAIN);
  p.foe_flow[0].p=&d; assert(mtk_6rd_slot(&p,&d,rx)==-EBUSY); p.foe_flow[0].p=NULL;
 }
 puts("slot selection, SP, duplicate and foreign peer controls OK");
}
"""
with tempfile.TemporaryDirectory() as d:
 exe=Path(d)/'probe'
 subprocess.run(['cc','-Wall','-Werror','-x','c','-o',exe,'-'],input=src,text=True,check=True)
 sys.exit(subprocess.run(['stdbuf','-o0',exe],cwd=d).returncode)
