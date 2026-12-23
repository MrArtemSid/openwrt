// SPDX-License-Identifier: GPL-2.0-only
// Synthetic dissector / kernel container boundary, up to four TC cookies at once.
#include <netinet/ip.h>
#include <pthread.h>
#define be32_to_cpu ntohl
#define cpu_to_be16 htons
#define ETH_P_8021Q 0x8100
#define __be16 u16
#define WARN_ON WARN_ON_ONCE
#define ARRAY_SIZE(x) (sizeof(x)/sizeof(*(x)))
#define GFP_KERNEL 0
#define GFP_ATOMIC 0
#define kzalloc(n,gfp) calloc(1,n)
#undef kfree
#define kfree free
struct ethhdr {u8 h_dest[6],h_source[6];u16 h_proto;};
struct mtk_mac { unsigned ppe_idx; };
static struct mtk_mac imac;
#define netdev_priv(dev) (&imac)
#define __dev_get_by_index(n,i) ((i)?netdev:NULL)
#define mtk_flow_is_valid_idev(eth,dev) ((dev)!=NULL)
#define mtk_flow_set_output_device(e,f,d,mac,w) ((d)==netdev+1?0:-ENODEV)
#define mtk_wed_flow_add(i) (abort(),-1)
#define mtk_wed_flow_remove(i) abort()
#define mtk_foe_entry_set_vlan(...) abort()
#define mtk_foe_entry_set_pppoe(...) abort()
struct flow_action_entry {
    int id; struct {u32 htype,offset,mask,val;} mangle; struct net_device *dev;
    struct {u16 vid,proto;} vlan; struct {u16 sid;} pppoe;
};
enum {FLOW_ACTION_REDIRECT,FLOW_ACTION_MANGLE,FLOW_ACTION_CSUM,FLOW_ACTION_VLAN_PUSH,
      FLOW_ACTION_VLAN_POP,FLOW_ACTION_PPPOE_PUSH,FLOW_ACT_MANGLE_HDR_TYPE_ETH,
      FLOW_ACT_MANGLE_HDR_TYPE_TCP,FLOW_ACT_MANGLE_HDR_TYPE_UDP,FLOW_ACT_MANGLE_HDR_TYPE_IP4};
enum {FLOW_CLS_REPLACE,FLOW_CLS_DESTROY,FLOW_CLS_STATS};
enum {FLOW_DISSECTOR_KEY_META=1,FLOW_DISSECTOR_KEY_BASIC,FLOW_DISSECTOR_KEY_CONTROL,
      FLOW_DISSECTOR_KEY_ETH_ADDRS,FLOW_DISSECTOR_KEY_PORTS,FLOW_DISSECTOR_KEY_VLAN,
      FLOW_DISSECTOR_KEY_IPV4_ADDRS,FLOW_DISSECTOR_KEY_IPV6_ADDRS};
#define match(name,...) struct key_##name {__VA_ARGS__;}; struct flow_match_##name {struct key_##name *key,*mask;}
match(meta,int ingress_ifindex);
match(basic,u8 ip_proto);
match(control,u16 addr_type; int flags);
match(eth_addrs,u8 src[6],dst[6]);
match(vlan,u16 vlan_tpid,vlan_id);
match(ports,u16 src,dst);
match(ipv4_addrs,u32 src,dst);
match(ipv6_addrs,struct in6_addr src,dst);
struct flow_rule {
    struct key_meta meta; struct key_control control; struct key_basic basic;
    struct key_vlan vlan; struct key_eth_addrs eth_addrs; struct key_ports ports;
    struct key_ipv4_addrs ipv4_addrs; struct key_ipv6_addrs ipv6_addrs;
    struct {int n;struct flow_action_entry a[6];} action;
};
#define keyfn(name) static void flow_rule_match_##name(struct flow_rule *r,struct flow_match_##name *m){m->key=m->mask=&r->name;}
keyfn(meta) keyfn(control) keyfn(basic) keyfn(ports) keyfn(vlan) keyfn(eth_addrs) keyfn(ipv4_addrs) keyfn(ipv6_addrs)
static bool flow_rule_match_key(struct flow_rule *r,int id){
    if(id==FLOW_DISSECTOR_KEY_PORTS) return r->control.addr_type!=0;
    return id!=FLOW_DISSECTOR_KEY_VLAN;
}
#define flow_rule_has_control_flags(flags,extack) (flags)
#define flow_action_for_each(i,act,list) for(i=0; i<(list)->n && ((act)=&(list)->a[i]); ++i)
struct flow_cls_offload {int command;unsigned long cookie;struct flow_rule rule;struct {u64 pkts,bytes,lastused;} stats;};
#define flow_cls_offload_flow_rule(f) (&(f)->rule)
#define MAX_ACTIVE 4
static struct mtk_flow_entry *actives[MAX_ACTIVE];
static int nactives;
static struct mtk_flow_entry *active;
static int fail_insert;
static u64 expect_live, expect_ack;
static void witness(void){
    assert(tc && ppe515.live==expect_live && ppe515.withdrawn==expect_ack);
    if(!expect_live) assert(!ppe515.eth && !ppe515.domain.count);
}
static struct mtk_flow_entry *by_cookie(u64 cookie)
{
    int i;
    for(i=0;i<nactives;i++)
        if(actives[i] && actives[i]->cookie==cookie)
            return actives[i];
    return NULL;
}
static struct mtk_flow_entry *lookup_cookie(u64 cookie)
{
    struct mtk_flow_entry *e=by_cookie(cookie);
    if(!e && active && active->cookie==cookie)
        e=active;
    return e;
}
static int insert(struct rhash_head *n){
    int i;
    witness();
    if(fail_insert) return -ENOMEM;
    assert(nactives<MAX_ACTIVE);
    struct mtk_flow_entry *e=(void *)((char *)n - offsetof(struct mtk_flow_entry,node));
    for(i=0;i<nactives;i++) assert(actives[i]->cookie!=e->cookie);
    actives[nactives++]=e; active=e;
    eth.flow_table.nelems++;return 0;
}
static void erase(struct rhash_head *n){
    int i, found=-1;
    witness();
    for(i=0;i<nactives;i++)
        if(&actives[i]->node==n) found=i;
    if(found>=0){
        struct mtk_flow_entry *e=actives[found];
        for(i=found;i+1<nactives;i++) actives[i]=actives[i+1];
        actives[--nactives]=NULL;
        if(active==e) active=nactives?actives[nactives-1]:NULL;
        eth.flow_table.nelems--;return;
    }
    assert(active && &active->node==n);
    active=NULL;eth.flow_table.nelems--;
}
#define rhashtable_lookup(t,c,p) lookup_cookie(*(c))
#define rhashtable_insert_fast(t,n,p) insert(n)
#undef rhashtable_remove_fast
#define rhashtable_remove_fast(t,n,p) erase(n)
static void add(struct hlist_node *n,int *head){
    assert(ppe_lock); witness(); assert(!*head);*head=1;n->prev=head;
}
static void del(struct hlist_node *n){
    assert(ppe_lock); witness(); if(n->prev){assert(*(int*)n->prev==1);*(int*)n->prev=0;n->prev=NULL;}
}
#define hlist_add_head(n,h) add(n,h)
#undef hlist_del_init
#define hlist_del_init(n) del(n)
static int mtk_foe_entry_commit_l2(struct mtk_ppe *e,struct mtk_flow_entry *f){
    witness(); f->type=MTK_FLOW_TYPE_L2; e->l2_flows.nelems++; return 0;
}
#define mtk_foe_entry_get_stats(p,e,i) (*(i)=0)
#undef mutex_unlock
#undef mutex_trylock
#define mutex_trylock(m) (pthread_mutex_trylock(m)==0 && ++tc==1)
#define mutex_lock(m) do {assert(!pthread_mutex_lock(m));assert(++tc==1);}while(0)
#define mutex_unlock(m) do {assert(--tc==0);assert(!pthread_mutex_unlock(m));}while(0)
static pthread_mutex_t mtk_flow_offload_mutex=PTHREAD_MUTEX_INITIALIZER;
#include "tc.inc"
