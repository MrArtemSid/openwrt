#!/usr/bin/env python3
"""Usage: python3 ppe3/src/test-ppe3.py ppe3/src linux-6.12.112 (host only)."""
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
struct soc {int hash_offset;}; struct mtk_eth {int version; struct mtk_ppe *ppe[2]; struct soc *soc;};
struct hlist_node {void *next, *prev;}; struct rhash_head {void *p;};
struct hlist_head {void *p;}; typedef uint64_t u64; typedef int8_t s8;
""" + h[h.index('#define MTK_PPE_ENTRIES_SHIFT'):h.index('struct mtk_mib_entry {')] + r"""
#define mtk_get_ib1_pkt_type_mask(e) ((e)->version==2?MTK_FOE_IB1_PACKET_TYPE_V2:MTK_FOE_IB1_PACKET_TYPE)
#define mtk_get_ib1_pkt_type(e,x) FIELD_GET(mtk_get_ib1_pkt_type_mask(e),x)
""" + part('static int\nmtk_flow_entry_match_len','static void\n__mtk_foe_entry_clear') + r"""

#include <netinet/in.h>
#include <errno.h>
#include <arpa/inet.h>
#define PSE_WDMA0_PORT 8
#define be16_to_cpu ntohs
#define fallthrough __attribute__((fallthrough))
#define WARN_ON_ONCE(x) assert(!(x))
#define ipv6_addr_be32_to_cpu(d,s) do { for (int i=0;i<4;i++) (d)[i]=ntohl((s)[i]); } while(0)
#define ipv6_addr_set(a,b,c,d,e) (*(a)=(struct in6_addr){.s6_addr32={b,c,d,e}})
typedef uint32_t __be32; typedef uint16_t __be16;
struct flowi6 {struct in6_addr saddr,daddr; int flowi6_proto; __be16 fl6_sport,fl6_dport;};
struct completion {int done;}; struct timer_list {int timer;};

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
""" + part('static inline struct mtk_foe_mac_info *','int mtk_foe_entry_set_pse_port').replace('eth->soc->offload_version','2') + part('int mtk_foe_entry_set_ipv6_tuple','int mtk_foe_entry_set_vlan') + part('int mtk_foe_entry_set_queue','static int\nmtk_flow_entry_match_len') + r"""
struct mtk_ppe { struct mtk_eth *eth; struct hlist_head foe_flow[1]; struct mtk_foe_entry slots[4], lab_entry[2]; int lab_slot[2],lab_ready,lab_active; };
#define mtk_ppe_hash_entry(e,o) 0U
#define mtk_foe_get_entry(p,i) (&(p)->slots[i])
#define hlist_empty(h) (!(h)->p)
#define READ_ONCE(v) (v)
#define WRITE_ONCE(v,x) ((v)=(x))
#define dma_rmb() ((void)0)
#define dma_wmb() ((void)0)
#define lockdep_assert_held(x) ((void)0)
#define dev_err(...) assert(0)
#define complete(c) ((c)->done++)
#define mtk_ppe_cache_clear(p) (clears++)
static int clears;
""" + part('#define MTK_6RD_SP_V2','/* Inspect only') + part('struct mtk_6rd_lease {','static void mtk_6rd_timeout') + r"""
int main(void) {
 struct soc soc={4};struct mtk_eth eth={.version=2,.soc=&soc}; struct mtk_flow_entry f={0}; struct mtk_foe_entry d={0};
 f.data.ib1=d.ib1=5U<<23;
 #define match() mtk_flow_entry_match(&eth,&f,&d,mtk_flow_entry_match_len(&eth,&d))
 assert(match()); d.ib1 |= BIT(30); assert(!match()); puts("native and UDP controls OK");
 d.ib1=7U<<23; assert(!match()); f.data=d; assert(match());
 d.ipv6_6rd.tunnel_src_ip++; assert(!match()); f.data=d;
 d.ipv6_6rd.tunnel_dest_ip++; assert(!match());
 puts("6RD type and outer endpoint isolation OK");
 struct mtk_6rd_probe probe={.local=htonl(0xc0000201),.peer=htonl(0xc0000202)};
 struct in6_addr client;
 assert(inet_pton(AF_INET6,"2001:470:aa:bb::c",&client)==1);
 mtk_6rd_flow(&probe.flow,&client);
 u8 src[]={2,3,4,5,6,7},dst[]={2,8,9,10,11,12};
 assert(!mtk_6rd_build(&eth,&d,&probe,src,dst));
 assert(d.ipv6.src_port==49061 && d.ipv6.dest_port==443);
 assert(d.ipv6.dest_ip[0]==0x26064700 && d.ipv6.dest_ip[3]==0x68107b60);
 assert(!d.ipv6.dest_ip[1] && !d.ipv6.dest_ip[2] && d.ipv6.src_ip[1]==0xaa00bb);
 assert(d.ipv6_6rd.tunnel_src_ip==0xc0000201 && d.ipv6_6rd.tunnel_dest_ip==0xc0000202);
 assert(d.ipv6_6rd.hdr_csum==0x492e && d.ipv6_6rd.ttl==64 && d.data[12]==0x10002);
 assert(!(d.ib1&BIT(21)) && d.ipv6.l2.etype==1 && d.ipv6.l2.src_mac_hi==0x02030405);
 assert(d.ipv6.l2.dest_mac_hi==0x0208090a && (d.ipv6.ib2 & 127)==3);
 puts("TX only: exact TCP tuple, endpoints, checksum, MAC, DSA and queue OK");
 struct mtk_ppe pp[2]={{.eth=&eth,.lab_ready=1},{.eth=&eth,.lab_ready=1}};
 eth.ppe[0]=&pp[0];eth.ppe[1]=&pp[1];
 for (int w=0; w<2; w++) {
  struct mtk_ppe *p=&pp[w], *other=&pp[1-w]; struct mtk_foe_entry *hw=&p->slots[2];
  struct mtk_foe_entry e=d;
  #define slot() mtk_6rd_slot(&eth,&e,w)
  assert(slot()==-ENOENT); *hw=d; assert(slot()==-EAGAIN);
  u32 ok=BIT(28)|(5U<<23)|((8U+w)<<8); hw->ib1=ok;
  assert(slot()==2 && FIELD_GET(MTK_6RD_SP_V2,e.ib1)==8U+w);
  assert(mtk_6rd_slot(&eth,&e,1-w)==-EAGAIN);
  unsigned reject[]={31,30,29,24,22,21,20,8,11};
  for(int m=0;m<sizeof(reject)/sizeof(*reject);m++){hw->ib1=ok^BIT(reject[m]);assert(slot()<0);}
  hw->ib1=ok;hw->ipv6.src_port++; assert(slot()==-ENOENT);hw->ipv6.src_port--;
  p->slots[3]=*hw;assert(slot()==-EAGAIN);p->slots[3].ib1=0;
  other->slots[1]=*hw;assert(slot()==-EAGAIN);other->slots[1].ib1=0;
  other->lab_ready=0;assert(slot()==-EBUSY);other->lab_ready=1;
  p->foe_flow[0].p=&d;assert(slot()==-EBUSY);p->foe_flow[0].p=NULL;
  assert(slot()==2); p->lab_active=1;assert(slot()==-EBUSY);
  p->lab_slot[0]=2; p->lab_entry[0]=*hw=e;
  struct mtk_6rd_lease lease={.ppe=p};mtk_6rd_owner=&lease;
  hw->ib1 ^= 33; assert(mtk_6rd_owned(p));
  mtk_6rd_clear(&lease,-EINTR); assert(!hw->ib1 && !p->lab_active && lease.result==-EINTR);
  mtk_6rd_clear(&lease,0); assert(lease.done.done==1);
  p->lab_active=1;*hw=e; hw->ipv6_6rd.tunnel_dest_ip++;
  mtk_6rd_clear(&lease,0);assert(hw->ib1 && lease.result==-ESTALE); hw->ib1=0;
  mtk_6rd_owner=NULL;
 }
 assert(clears==4); puts("PPE0/PPE1 exclusion, invalid candidates, teardown and foreign replacement OK");
}
"""
# Exercise the debugfs write handler and Linux's real IPv4/IPv6 parsers.
utils = (Path(sys.argv[2])/'net/core/utils.c').read_text()
debug = (root/'mtk_ppe_debugfs.c').read_text()
assert 'lab-only-5s' not in debug and 'if (!index &&' in debug
parser = r"""
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <sys/types.h>
typedef uint8_t u8; typedef uint32_t __be32;
#define __user
#define EXPORT_SYMBOL(x)
static int hex_to_bin(char c){return c>='0'&&c<='9'?c-'0':(c|32)>='a'&&(c|32)<='f'?(c|32)-'a'+10:-1;}
struct file {void *private_data;};
static int admin=1, init_net, count;
static struct ns {int *net_ns;} ns={&init_net};
static struct task {struct ns *nsproxy;} task={&ns}, *current=&task;
#define capable(x) admin
#define copy_from_user(d,s,l) (memcpy(d,s,l),0)
static int mtk_ppe_6rd_trial(void *unused, struct in6_addr *ip, __be32 local, __be32 peer) {
 assert(ntohl(ip->s6_addr32[0])==0x20010470 && ntohl(ip->s6_addr32[3])==7);
 assert(ntohl(local)==0xc0000201 && ntohl(peer)==0xc0000202); count++;return 0;
}
""" + utils[utils.index('#define IN6PTON_XDIGIT'):utils.index('EXPORT_SYMBOL(in6_pton)')] + debug[debug.index('static ssize_t mtk_6rd_write'):debug.index('static const struct file_operations mtk_6rd_fops')] + r"""
int main(void) {
 struct file f={0};
 #define sendcmd(x) mtk_6rd_write(&f,x,sizeof(x)-1,NULL)
 #define GOOD "tx-3s 2001:470:ab::7 192.0.2.1 192.0.2.2\n"
 admin=0;assert(sendcmd(GOOD)==-EPERM);admin=1;ns.net_ns=NULL;assert(sendcmd(GOOD)==-EPERM);ns.net_ns=&init_net;
 assert(sendcmd("lab-only-5s\n")==-EINVAL);
 assert(sendcmd("tx-3s 2001:471::7 192.0.2.1 192.0.2.2\n")==-EINVAL);
 assert(sendcmd("tx-3s 2001:470::7 192.0.2.1 0.0.0.0\n")==-EINVAL);
 assert(sendcmd("tx-3s 2001:470::7 192.0.2.1 192.0.2.1\n")==-EINVAL);
 assert(sendcmd("tx-3s 2001:470::7 192.0.2.1 192.0.2.2 0\n")==-EINVAL);
 assert(sendcmd(GOOD "\0\n")==-EINVAL);assert(sendcmd(GOOD GOOD)==-EINVAL);
 assert(!count && sendcmd(GOOD)==sizeof(GOOD)-1 && count==1);puts("debugfs syntax, privilege, netns and rejection controls OK");
}
"""
with tempfile.TemporaryDirectory() as d:
 exe=Path(d)/'parser'
 subprocess.run(['cc','-Wall','-Werror','-x','c','-o',exe,'-'],input=parser,text=True,check=True)
 subprocess.run([exe],cwd=d,check=True)
with tempfile.TemporaryDirectory() as d:
 exe=Path(d)/'probe'
 subprocess.run(['cc','-Wall','-Werror','-x','c','-o',exe,'-'],input=src,text=True,check=True)
 sys.exit(subprocess.run(['stdbuf','-o0',exe],cwd=d).returncode)