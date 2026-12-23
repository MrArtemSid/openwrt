// SPDX-License-Identifier: GPL-2.0-only
// Synthetic kernel boundary. Driver code comes from test.py, not a model.
#include <assert.h>
#include <arpa/inet.h>
#include <errno.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nf_conntrack_tcp.h>
#include <linux/netfilter/nf_conntrack_tuple_common.h>

typedef uint32_t u32;
typedef uint16_t u16;
typedef uint8_t u8;
#define ETH_ALEN 6
#define ETH_HLEN 14
#define ETH_P_IPV6 0x86dd
#define ARPHRD_SIT 776
#define NFPROTO_IPV6 10
#define NF_INET_POST_ROUTING 4
#define NF_IP6_PRI_LAST INT32_MAX
#define NF_ACCEPT 1
#define NF_CT_DEFAULT_ZONE_DIR 3
#define HZ 100
#define BIT(n) (1U << (n))
#define GENMASK(h,l) ((~0U << (l)) & (~0U >> (31-(h))))
#define FIELD_GET(m,x) (((x)&(m)) >> __builtin_ctz(m))
#define FIELD_PREP(m,x) (((u32)(x) << __builtin_ctz(m)) & (m))
#define READ_ONCE(v) (*(volatile __typeof__(v) *)&(v))
#define fallthrough __attribute__((fallthrough))
static bool WARN_ON_ONCE(bool x) {assert(!x); return x;}
#define be16_to_cpu ntohs
#define ipv6_addr_be32_to_cpu(d,s) do { for (int k_=0;k_<4;k_++) (d)[k_]=ntohl((s)[k_]); } while(0)
#define ipv6_addr_set(a,b,c,d,e) (*(a)=(struct in6_addr){.s6_addr32={b,c,d,e}})
#define ipv6_addr_equal(a,b) (!memcmp(a,b,16))
#define ether_addr_copy(a,b) memcpy(a,b,6)
#define ether_addr_equal(a,b) (!memcmp(a,b,6))
#define is_valid_ether_addr(a) (!((a)[0] & 1) && memcmp((a), "\0\0\0\0\0\0", 6))
#define test_bit(bit,ptr) (*(ptr) != 0)
#define hlist_empty(p) (!*(p))
#define atomic64_inc(p) (++*(p))
typedef int spinlock_t;
static int ppe_lock;
struct nf_tcp_net { int tcp_loose, tcp_be_liberal, tcp_ignore_invalid_rst; };
struct net {struct {int sysctl_checksum;} ct; struct nf_tcp_net tcp;};
static struct net init_net;
#define nf_tcp_pernet(n) (&(n)->tcp)
#define spin_lock_init(p) (*(p)=0)
static bool contended, null_event;
static uint64_t event_seq;
/* On a failed trylock the generation must change BEFORE waiting on the publisher. */
#define spin_lock_bh(p) do { if (contended) { assert(event_seq==1); contended=false; } \
    assert(++*(p)==1); } while (0)
#define spin_trylock_bh(p) (!contended && !*(p) && ++*(p)==1)
#define spin_unlock_bh(p) assert(--*(p)==0)
#define lockdep_assert_held(p) assert(*(p)==1)
struct completion { int done; };
#define complete_all(p) ((p)->done=1)
#define init_completion(p) ((p)->done=0)
struct mtk_soc_data { int version, hash_offset, ppe_num, foe_entry_size, offload_version; };
struct table { int nelems; };
struct hlist_node { void *p, *prev; };
struct rhash_head { void *p; };
struct hlist_head { void *p; };
typedef int8_t s8;
typedef uint64_t u64;
#define __packed __attribute__((packed))
#include "layout.inc"
struct mtk_ppe {
    struct mtk_foe_entry lab_entry[2];
    u16 lab_slot[2];
    struct table l2_flows;
    int accounting;
    struct mtk_6rd_tap *pair_tap;
    struct mtk_eth *eth;
    int dev, lab_ready, lab_active, lab_busy, *foe_flow;
    void *foe_table;
    int pair_candidate, pair_miss, pair_reject, pair_path;
};
struct mtk_eth { struct table flow_table; struct mtk_ppe *ppe[2]; struct mtk_soc_data *soc; int state; };
#define mtk_is_netsys_v2_or_greater(e) ((e)->soc->version>=2)
static u32 tick;
static u32 mtk_r32(struct mtk_eth *eth, u32 reg) { assert(eth && reg==0x10); return tick; }
static void dma_rmb(void);
struct flowi6 { struct in6_addr saddr,daddr; u16 fl6_sport, fl6_dport; u32 flowlabel,flowi6_proto; };
struct endpoint { struct {struct in6_addr in6;} u3; struct { struct {u16 port;} tcp; } u; int l3num,protonum,dir; };
struct nf_conntrack_tuple { struct endpoint src,dst; };
struct nf_conn {
    unsigned long status;
    struct net *net; int master, ct_general, helper, expires;
    u32 mark;
    struct {int id,flags,dir;} zone;
    struct {struct {struct {u8 flags;} seen[2]; int state;} tcp;} proto;
    struct nf_conntrack_tuple tuple[2];
};
#define nf_ct_net(c) ((c)->net)
#define nf_ct_ext_exist(c,k) ((c)->helper)
#define nf_ct_tuple(c,i) (&(c)->tuple[i])
#define nf_ct_expires(c) ((c)->expires)
#define nf_conntrack_get(p) (++*(p))
#define nf_conntrack_put(p) (--*(p))
#define atomic_read(x) (*(x))
#define ETH_P_IP 0x0800
#define is_multicast_ether_addr(p) ((p)[0]&1)
#define get_unaligned_be32(p) (((u32)(p)[0]<<24)|((p)[1]<<16)|((p)[2]<<8)|(p)[3])
#define get_unaligned_be16(p) (((p)[0]<<8)|(p)[1])
#define hlist_del_init(p) abort()
#define kfree(p) abort()
#define rhashtable_remove_fast(...) abort()
#define hlist_for_each_entry_safe(e,t,h,m) for((t)=NULL; (t)!=NULL; (t)=NULL)
#define mtk_ppe_mib_entry_read(p,h) (abort(),(struct mtk_foe_accounting *)0)
static void record(struct mtk_ppe *ppe);
#define mtk_ppe_cache_clear(p) record(p)
static int nwmb, ndma;
#define wmb() (++nwmb)
#define dma_wmb() (++ndma)
static int tc, busy, pending, mode, calls, events;
static unsigned long jiffies;
static char trace[10];
static unsigned long trace_at[10];
struct timer_list { void (*fn)(struct timer_list *); unsigned long expires; };
static struct timer_list *armed;
#define from_timer(v,t,f) ((struct ppe53_lease *)(t))
#define timer_setup_on_stack(t,cb,f) ((t)->fn=cb)
#define mod_timer(t,d) do {assert(!armed && ppe_lock); armed=(t); armed->expires=(d);}while(0)
#define timer_shutdown_sync(t) do {assert(!ppe_lock && (!armed || (t)==armed)); armed=NULL;}while(0)
#define destroy_timer_on_stack(t) assert(!armed)
#define time_after_eq(a,b) ((long)((a)-(b))>=0)
#define msecs_to_jiffies(ms) ((ms)/10)
#define signal_pending(c) pending
static void schedule_timeout_interruptible(int);

#define WRITE_ONCE(x,v) ((x)=(v))
#define smp_load_acquire(p) (*(p))
#define device_is_bound(p) 1
#define ASSERT_RTNL() assert(rtnl)
static int rtnl=1, gen4, gen6, en, dis, hw_lock, ext, nbar;
#define rt_genid_ipv4(n) gen4
#define rt_genid_ipv6(n) gen6
#define rcu_access_pointer(p) (p)
struct net_device {int nf_hooks_ingress, ifindex; struct net *net;} netdev[2];
#define dev_net(d) ((d)->net)
struct neigh_table {int family; unsigned key_len;};
static struct neigh_table arp_tbl={AF_INET,4}, nd_tbl={AF_INET6,16};
struct neighbour {struct neigh_table *tbl; struct net_device *dev; u8 primary_key[16];};
struct notifier_block;
#define NOTIFY_DONE 0
#define __ro_after_init
typedef u64 atomic64_t;
#define ATOMIC64_INIT(v) (v)
#define atomic64_read_acquire(p) (*(p))
#define atomic64_inc_return(p) (++*(p))
#define for_each_netdev(n,d) for ((d)=netdev; (d)<netdev+2; (d)++)
struct mtk_wed_device {
    struct mtk_wed_hw *hw;
    int running;
    struct {int (*offload_enable)(struct mtk_wed_device *); void (*offload_disable)(struct mtk_wed_device *);} wlan;
};
struct mtk_wed_hw { struct mtk_eth *eth; int index,num_flows; struct mtk_wed_device *wed_dev; };
static struct mtk_wed_hw *hw_list[2], wedhw;
static struct mtk_wed_device weddev;
static bool ppe53_wed_ready[2];
#define mtk_wed_is_v2(h) true
#define mutex_trylock(m) (!*(m) && ++*(m))
#define mutex_unlock(m) assert(--*(m)==0)
#define mtk_wed_set_ext_int(dev,v) do {assert(!ppe_lock && hw_lock && (v)); ext++;} while (0)
static bool ppe53_live(u64 epoch, u64 seq);
#include "driver.inc"
static bool ppe53_live(u64 epoch, u64 seq) {return epoch == 1 && seq == ppe53_events_seq();}
bool ppe53_tc_trylock(void) {return !busy && ++tc==1;}
void ppe53_tc_unlock(void) {assert(!hw_lock && --tc==0);}
static int enable(struct mtk_wed_device *dev) {
    assert(hw_lock && tc && !ppe_lock && !armed); en++;
    if(mode==16) ppe53_wed_down(dev);
    return mode==17 ? 1 : 0;
}
static void disable(struct mtk_wed_device *dev) {assert(!ppe_lock && !armed && hw_lock && tc);dis++;}
static struct ppe53_input in;
static struct ppe53_route route;
static struct neighbour update;
// Fixed, independently encoded little-endian v2 rows at nonzero ways.
#define TX 5314
#define RX 7363
static u32 ram[2][16384][24], before[2][16384][24];
static int owners[2][4096];
static struct mtk_ppe engines[2];
static struct mtk_eth eth;
static struct mtk_soc_data soc;
static struct nf_conn ct;
static u32 *tx,*rx;
static int cases;
static u32 *racing;
static void dma_rmb(void) {
    assert(ppe_lock);
    if (++nbar==2 && mode==30) tx[0]^=0x1000;
    if (mode==35 && nbar==5) *racing |= 1u<<28;
}
static void setup(int path)
{
    events_registered=true; event_seq=0;
    assert(!ppe53_owner && !tc && !armed && !hw_lock && !ppe_lock);
    ppe53_quarantine=0; /* new synthetic boot */
    memset(netdev,0,sizeof(netdev)); memset(ram,0,sizeof(ram)); memset(owners,0,sizeof(owners));
    soc=(struct mtk_soc_data){2,4,2,96,2};
    eth=(struct mtk_eth){.soc=&soc,.ppe={engines,engines+1}};
    en=dis=ext=gen4=gen6=nbar=calls=mode=events=busy=pending=nwmb=ndma=0;
    memset(trace,0,sizeof(trace)); jiffies=1000; init_net=(struct net){.ct.sysctl_checksum=1}; tick=12;
    memset(trace_at,0,sizeof(trace_at));
    tx=ram[path==1][TX]; rx=ram[0][RX];
    ct=(struct nf_conn){.status=IPS_CONFIRMED|IPS_ASSURED|IPS_SEEN_REPLY|IPS_NAT_DONE_MASK,
        .zone.dir=3,.proto.tcp.state=TCP_CONNTRACK_ESTABLISHED,.net=&init_net,
        .mark=0x36524435,.expires=500};
    struct in6_addr ip[2];
    assert(inet_pton(AF_INET6,"2001:db8:1::2",&ip[0])==1);
    assert(inet_pton(AF_INET6,"2001:db8:2::2",&ip[1])==1);
    for (int i=0;i<2;i++) {
        engines[i]=(struct mtk_ppe){.eth=&eth,.lab_ready=1,.accounting=1,.foe_table=ram[i],.foe_flow=owners[i]};
        u16 sport=htons(i?443:49061),dport=htons(i?49061:443);
        ct.tuple[i]=(struct nf_conntrack_tuple){.src.u3.in6=ip[i],.dst.u3.in6=ip[!i],
            .src.u.tcp.port=sport,.dst.u.tcp.port=dport,.src.l3num=10,.dst.protonum=6,.dst.dir=i};
        u32 *row=i?rx:tx;
        row[0]=(1u<<28)|((i?7u:5u)<<23)|(2u<<12)|(1u<<8)|11;
        row[1]=row[5]=0x20010db8; row[2]=i?0x20000:0x10000; row[6]=i?0x10000:0x20000;
        row[4]=row[8]=2; row[9]=i?((443u<<16)|49061):((49061u<<16)|443);
    }
    rx[10]=0xc6336402; rx[11]=0xc0000201;
    in=(struct ppe53_input){.flow={.saddr=ip[0],.daddr=ip[1],.fl6_sport=htons(49061),.fl6_dport=htons(443),.flowi6_proto=6},
        .ct=&ct,.epoch=1,.lan=4,.sit=5,.client_mac={0,0,0x5e,0,0x53,1},.tx=true,.rx=true};
    route=(struct ppe53_route){.wan=10,.port=11,.path=path,.local=htonl(0xc0000201),.peer=htonl(0xc6336402),
        .gateway=htonl(0xc00002fe),.wan_mac={0,0,0x5e,0,0x53,3},.gateway_mac={0,0,0x5e,0,0x53,4},.lan_mac={0,0,0x5e,0,0x53,2}};
    if (path<2) {
        route.wcid=380;route.bss=5;route.queue=2;
        tx[0]=(tx[0]&~0xf00u)|((8+path)<<8);
        wedhw=(struct mtk_wed_hw){&eth,path,0,&weddev};
        hw_list[path]=&wedhw; ppe53_wed_ready[path]=true;
        weddev=(struct mtk_wed_device){&wedhw,1,{enable,disable}};
    }
}
static void he(void)
{
    setup(1);
    ct.mark=0x36524436;
    in.flow.saddr.s6_addr32[0]=ct.tuple[0].src.u3.in6.s6_addr32[0]=
      ct.tuple[1].dst.u3.in6.s6_addr32[0]=htonl(0x20010470);
    memcpy(ram[1][13250],tx,96);memcpy(ram[0][15303],rx,96);
    tx=ram[1][13250];rx=ram[0][15303];tx[1]=rx[5]=0x20010470;
}
static int resolve(struct mtk_eth *e,const struct ppe53_input *p,struct ppe53_route *r)
{
    assert(e==&eth && p==&in && tc && !ppe_lock && ppe53_engine_busy());
    calls++; *r=route;
    if (mode==4 && calls==3) r->gateway_mac[5]++;
    if (mode==14 && calls==2) ppe53_engine_revoke(NULL,-ECANCELED);
    if (mode==31) ppe53_engine_revoke(&eth,-ECANCELED);
    if (mode==32) return -ENETUNREACH;
    if (mode==37 && calls==2)
        assert(ppe53_netevent(NULL,NETEVENT_NEIGH_UPDATE,&update)==NOTIFY_DONE);
    return 0;
}
static void record(struct mtk_ppe *ppe)
{
    assert(ppe_lock && tc && rtnl && armed && armed->expires==1010);
    assert(events<8 && ndma==events+1 && nwmb>=1);
    if (events < 10) trace_at[events] = jiffies;
    u32 tximage[24]={0x23d0410c,0x20010db8,65536,0,2,0x20010db8,131072,0,2,
        (49061u<<16)|443,0xc0000201,0xc6336402,0x4000b161,0x10002,0xf08303,
        0x10000,0x00005e00,0x53040000,0x00005e00,0x53030000};
    u32 rximage[24]={0x23f0410c,0x20010db8,131072,0,2,0x20010db8,65536,0,2,
        (443u<<16)|49061,0xc6336402,0xc0000201,0,0,0xf08304,
        0x20000,0x00005e00,0x53010000,0x00005e00,0x53020000};

    if (ct.mark==0x36524436) tximage[1]=rximage[5]=0x20010470;
    if (route.path<2) {
        assert(hw_lock && wedhw.num_flows==1 && en==1 && !dis);
        tximage[0]=0x23d0480c+(route.path<<8);
        rximage[0]=0x23f0010c; rximage[14]=0xfc9000+(route.path<<9);
        rximage[15]=0x86dd0000; rximage[20]=0x5f050000;
    }
    if (!events) {
        assert(ppe==engines+(route.path==1) && nwmb==1 && !memcmp(tx,tximage,96) && (rx[0]>>28)==1);
        trace[events++]='T';
        if (mode==1) rx[10]++;
        if (mode==8) jiffies=1010;
        if (mode==9) ct.status|=IPS_OFFLOAD;
        if (mode==11) tx[23]++;
        if (mode==27) gen6++;
        if (mode==28) ram[0][RX ^ 1][0]=1;
    } else if ((rx[0]>>28)==2 && events==1) {
        assert(ppe==engines && nwmb==2 && !memcmp(rx,rximage,96));
        trace[events++]='R';
        if (mode==10) rx[12]++;
    } else if (!(tx[0]>>28)) trace[events++]='t';
    else if (!(rx[0]>>28)) { trace[events++]='r'; if(mode==20) rx[0]|=1u<<28; }
    else abort();
}
static void schedule_timeout_interruptible(int t)
{
    assert(t==1 && !ppe_lock && tc && rtnl && armed && jiffies<1011);
    assert(ppe53_engine_busy() && engines[0].lab_active && engines[1].lab_busy);
    jiffies++;
    if (mode==2) pending=1;
    if (mode==3) ct.proto.tcp.seen[0].flags |= IP_CT_TCP_FLAG_BE_LIBERAL;
    if (mode==5) {eth.state=1; mtk_6rd_disable(&engines[1]);}
    if (mode==6) tx[0]|=1u<<28;
    if (mode==7) tx[23]=1;
    if (mode==12) tx[0]^=1;
    if (mode==15) ppe53_wed_down(&weddev);
    if (mode==18) {ppe53_engine_revoke(NULL,-ECANCELED);ppe53_engine_revoke(&eth,-EINTR);}
    if (mode==19) {struct mtk_eth foreign={};ppe53_engine_revoke(&foreign,-ESTALE);}
    if (mode==21) owners[0][RX/4]=1;
    if (mode==34) {
        spin_lock_bh(&ppe_lock);
        for (int j=0;j<2;j++) {
            for (int i=0;i<2;i++) for(int k=0;k<4;k++) {
                assert(ppe54_reserved(&engines[j],(ppe53_owner->leg[i].hit.slot&~3)+k));
                assert(ppe54_reserved(&engines[j],ppe53_owner->leg[i].alt+k));
            }
            assert(!ppe54_reserved(&engines[j],28));
        }
        spin_unlock_bh(&ppe_lock);
    }
    if (mode==33) event_seq++;
    if (mode>=36 && mode<=41 && mode!=37 && jiffies==1001) {
        unsigned long ev=mode==40 ? NETEVENT_REDIRECT : NETEVENT_NEIGH_UPDATE;
        contended=mode==38;
        assert(ppe53_netevent(NULL,ev,null_event ? NULL : &update)==NOTIFY_DONE);
        if (mode==38) assert(!contended);
        if (mode==41) {
            assert(ppe53_engine_busy() && !event_seq && events==2);
            update.primary_key[15]^=1;
            assert(ppe53_netevent(NULL,NETEVENT_NEIGH_UPDATE,&update)==NOTIFY_DONE);
            assert(!ppe53_engine_busy() && event_seq==1 && events==4);
        }
    }
    if (mode==22) gen4++;
    if (mode==23) netdev[1].nf_hooks_ingress=1;
    if (mode==24) init_net.tcp.tcp_loose=1;
    if (mode==25) ct.status |= IPS_HW_OFFLOAD;
    if (mode==26) {ct.mark=0;jiffies=armed->expires;}
    if (mode==29) {ppe53_engine_revoke(NULL,0);armed->fn(armed);}
    if (mode>=42 && jiffies==1001) {
        if (mode==42 || mode==45 || mode==46 || mode==48)
            ct.proto.tcp.state=TCP_CONNTRACK_FIN_WAIT;
        if (mode==43) ct.proto.tcp.state=TCP_CONNTRACK_CLOSE;
        if (mode==44) ct.proto.tcp.state=TCP_CONNTRACK_SYN_SENT;
        if (mode==45)
            tx[0]=(tx[0]&~MTK_FOE_IB1_STATE)|
                  FIELD_PREP(MTK_FOE_IB1_STATE,MTK_FOE_STATE_FIN);
    }
    if (mode==46 && jiffies==1002)
        ppe53_engine_revoke(NULL,-ESHUTDOWN);
    if (mode==48 && jiffies==1002)
        ct.proto.tcp.seen[0].flags |= IP_CT_TCP_FLAG_BE_LIBERAL;
    if (jiffies==armed->expires && mode!=13) armed->fn(armed);
}
static void check(const char *name,int expected,const char *order)
{
    memcpy(before,ram,sizeof(ram));
    const char *why="missing", *detail="missing";
#ifdef PPE57_DIAG
    struct ppe57_diag diag={}; in.diag=&diag;
#endif
    int rc=ppe53_engine_run(&eth,&in,resolve);
#ifdef PPE57_DIAG
    why=diag.reason ?: "none";detail=diag.detail ?: "none";
#endif
    if (!strcmp(name,"W10")) assert(!strcmp(why,"lookup_rx_failed") && !strcmp(detail,"outer_tuple"));
    if (!strcmp(name,"stale")) assert(!strcmp(why,"lookup_tx_failed") && !strcmp(detail,"age"));
    if (!strcmp(name,"bucket owner")) assert(!strcmp(why,"bucket_conflict"));
    if (mode==4) assert(!strcmp(why,"route_changed"));
    if (mode==7) assert(!strcmp(why,"ownership_lost"));
    if (mode==11) assert(!strcmp(why,"publish_failed"));
    if (mode==30) assert(!strcmp(why,"entry_changed"));
    if (!rc) assert(!strcmp(why,"none"));
    if (mode>=36 && mode<=41) {
        assert(diag.neigh_filtered==(expected==0 || mode==41));
        assert(!!diag.neigh_revoke==(expected==-EHOSTUNREACH));
    }
    if (mode>=36 && mode<=41 && expected==-EHOSTUNREACH) {
        const char *want=mode==37 ? "unscoped" : mode==38 ? "contended" :
            mode==39 ? "unknown" : update.tbl==&nd_tbl ? "ndp_client" : "arp_gateway";
        if (strcmp(why,"revoked") || strcmp(detail,want)) {
            fprintf(stderr,"%s reason=%s detail=%s expected=%s\n",name,why,detail,want);
            abort();
        }
    }
    if (!strcmp(name,"retired alias")) assert(diag.retired && !diag.bucket);
    if (!strcmp(name,"live alias") || !strcmp(name,"static alias") || mode==35) {
        assert(!strcmp(why,"bucket_conflict") && !strcmp(diag.bucket,"alias_3t"));
        assert(!diag.tc_owner && diag.slot<16384 && diag.engine<2);
        assert(diag.ib1==before[diag.engine][diag.slot][0]);
    }
    if (!strcmp(name,"owned alias")) assert(diag.tc_owner && !strcmp(diag.bucket,"alias_3t"));
    if (rc!=expected || strcmp(trace,order)) {
        fprintf(stderr,"%s mode=%d rc=%d expected=%d trace=%s expected=%s\n",name,mode,rc,expected,trace,order);abort();
    }
    if (mode==42 || mode==43 || mode==45) {
        assert(trace_at[2]==1003 && trace_at[3]==1003);
        assert(!strcmp(why,"revoked") && !strcmp(detail,"teardown_drain"));
    }
    if (mode==44 || mode==46 || mode==48) {
        assert(trace_at[2]==(mode==44?1001:1002));
        assert(trace_at[3]==trace_at[2]);
    }
    assert(!ppe_lock && !tc && !armed && !hw_lock && !ppe53_owner && en==dis);
    assert(!engines[0].lab_busy && !engines[1].lab_busy && !engines[0].lab_active && !engines[1].lab_active);
    assert(ppe53_engine_busy()==(expected==-EUCLEAN));
    if (rc==-EUCLEAN) {
        assert(!engines[0].lab_ready && !engines[1].lab_ready);
        ppe53_engine_revoke(NULL,-ECANCELED); assert(ppe53_engine_busy());
    }
    if (!events && mode!=30 && mode!=35) assert(!memcmp(before,ram,sizeof(ram)) && !nwmb && !ndma);
    if (mode==7 || mode==11) assert(tx[23]==1 && (tx[0]>>28)==2);
    if (mode==10 || mode==21) assert((rx[0]>>28)==2);
    if (mode==17 || mode==16) assert(en==1 && !ext);
#ifndef HOST_FAULTS
    assert(!en && !ext && !events);
#endif
    printf("PASS %s path=%u mode=%d rc=%d order=%s\n",name,route.path,mode,rc,trace);
    cases++;
}
#define DENY(label,err,...) do {setup(2);__VA_ARGS__;check(label,-err,"");} while(0)
#define RUN(p,n,err,order) do {setup(p);mode=n;check(#n,err,order);} while(0)
static unsigned alias_slot(int leg)
{
    struct ppe53_lease l={.eth=&eth,.in=&in};
    assert(!ppe53_build(&l,&route));
    return l.leg[leg].alt+2;
}
static void alias_3t_row(int leg,u32 *row,bool live,bool stat)
{
    struct ppe53_lease l={.eth=&eth,.in=&in};
    assert(!ppe53_build(&l,&route));
    row[0]=(l.leg[leg].key.ib1 & MTK_FOE_IB1_PACKET_TYPE_V2) |
           (live ? (1u<<28) : 0) | (stat ? MTK_FOE_IB1_STATIC : 0);
    memcpy(&row[1],l.leg[leg].key.data,8*sizeof(u32));
}
#include "../tests/neigh.inc"
int main(void)
{
#ifndef HOST_FAULTS
    ppe56_lab_armed = 0;
    for (int i=0;i<3;i++) RUN(i,0,-EOPNOTSUPP,"");
    he(); check("HE WED1",-EOPNOTSUPP,"");
    he(); ct.mark=0x36524435; check("HE wrong ct mark",-EINVAL,"");
    setup(1); engines[1].lab_busy=1; assert(ppe53_engine_run(&eth,&in,resolve)==-EBUSY);
    assert(engines[1].lab_busy && !calls && !events && !ppe53_engine_busy());
    DENY("missing ack",EINVAL,in.tx=false);
    DENY("conflict",EINVAL,in.conflict=true);
    DENY("changed event sequence",EBUSY,in.event_seq=1);
    DENY("changed epoch",EBUSY,in.epoch=2);
    DENY("epoch",EINVAL,in.epoch=0);
    DENY("zone",EINVAL,ct.zone.id=1);
    DENY("reverse tuple",EINVAL,ct.tuple[1].dst.dir=0);
    DENY("reply port",EINVAL,ct.tuple[1].dst.u.tcp.port++);
    DENY("reply liberal",EINVAL,ct.proto.tcp.seen[1].flags|=IP_CT_TCP_FLAG_BE_LIBERAL);
    DENY("net liberal",EINVAL,init_net.tcp.tcp_be_liberal=1);
    DENY("checksum",EINVAL,init_net.ct.sysctl_checksum=0);
    DENY("loose without SYN",EINVAL,init_net.tcp.tcp_loose=1);
    he(); init_net.tcp.tcp_loose=1; in.saw_syn=true;
    check("loose with witnessed SYN",-EOPNOTSUPP,"");
    he(); init_net.tcp.tcp_loose=1; in.saw_syn=true;
    ct.proto.tcp.seen[0].flags|=IP_CT_TCP_FLAG_BE_LIBERAL;
    check("picked up connection",-EINVAL,"");
    DENY("invalid rst",EINVAL,init_net.tcp.tcp_ignore_invalid_rst=1);
    DENY("SW flow",EINVAL,ct.status|=IPS_OFFLOAD);
    DENY("hw flow",EINVAL,ct.status|=IPS_HW_OFFLOAD);
    DENY("mark",EINVAL,ct.mark=0);
    setup(2); eth.flow_table.nelems=1; owners[0][7]=1;
    check("unrelated TC owner",-EOPNOTSUPP,"");
    setup(2); eth.flow_table.nelems=1; owners[1][TX/4]=1;
    check("conflicting TC owner",-ESTALE,"");
    DENY("bridge owner",EBUSY,engines[1].l2_flows.nelems=1);
    DENY("ingress flowtable",EBUSY,netdev[1].nf_hooks_ingress=1);
    DENY("shared mutex",EBUSY,busy=1);
    DENY("reset",EBUSY,eth.state=1);
    DENY("unready",EBUSY,engines[1].lab_ready=0);
    DENY("stride",EBUSY,soc.foe_entry_size=128);
    DENY("bucket owner",ESTALE,owners[1][TX/4]=1);
    DENY("duplicate",ESTALE,memcpy(ram[1][TX],tx,96));
    DENY("prebind",ESTALE,tx[0]|=1<<22);
    DENY("SP",ESTALE,rx[0]^=0x100);
    DENY("W10",ESTALE,rx[10]++);
    DENY("W11",ESTALE,rx[11]++);
    DENY("stale",ESTALE,tick=14);
    DENY("bad index",EINVAL,route.path=3);
    DENY("sentinel",EINVAL,route.path=0;route.wcid=1023);
    RUN(2,30,-ESTALE,""); RUN(2,31,-ECANCELED,""); RUN(2,32,-ENETUNREACH,"");
    printf("TOTAL %d PASS real interlock, no writes\n",cases);
#else
    ppe56_lab_armed = 1;
    for (int i=0;i<3;i++) RUN(i,0,0,"TRrt");
    he(); check("HE WED1",0,"TRrt");
    setup(2); eth.flow_table.nelems=1; owners[0][7]=1;
    check("unrelated TC active",0,"TRrt"); assert(owners[0][7]==1);
    RUN(1,1,-ESTALE,"Tt"); RUN(0,2,-EINTR,"TRrt"); RUN(2,3,-ESTALE,"TRrt");
    RUN(2,4,-ESTALE,"TRrt"); RUN(1,5,-ESHUTDOWN,"TRrt"); RUN(2,6,-ESTALE,"TRrt");
    RUN(1,7,-EUCLEAN,"TRr"); RUN(2,8,-ESTALE,"Tt"); RUN(2,9,-ESTALE,"Tt");
    RUN(0,10,-EUCLEAN,"TRt"); RUN(2,11,-EUCLEAN,"T"); RUN(1,12,0,"TRrt");
    RUN(2,13,0,"TRrt"); RUN(1,14,-ECANCELED,""); RUN(1,15,-ESHUTDOWN,"TRrt");
    RUN(0,16,-ESHUTDOWN,""); RUN(1,17,-ETIMEDOUT,""); RUN(0,18,-ECANCELED,"TRrt");
    RUN(2,19,0,"TRrt"); RUN(2,20,-EUCLEAN,"TRrt"); RUN(0,21,-EUCLEAN,"TRt");
    RUN(0,22,-ESTALE,"TRrt"); RUN(0,23,-EBUSY,"TRrt"); RUN(1,24,-ESTALE,"TRrt");
    RUN(1,25,-ESTALE,"TRrt"); RUN(1,26,-ESTALE,"TRrt"); RUN(2,27,-ESTALE,"Tt");
    RUN(2,28,-ESTALE,"Tt"); RUN(1,29,-ECANCELED,"TRrt");
    for(int leg=0;leg<2;leg++) for(int engine=0;engine<2;engine++) {
        setup(2);unsigned a=alias_slot(leg);
        assert(a/4!=TX/4 && a/4!=RX/4);
        u32 *row=ram[engine][a];row[0]=0x23d0417a & ~MTK_FOE_IB1_STATE; row[9]=42;
        check("retired alias",0,"TRrt"); assert(row[0]==0x03d0417a && row[9]==42);
        for(int state=1;state<=3;state++) {
            setup(2);row=ram[engine][a];alias_3t_row(leg,row,false,false);
            row[0]=(row[0]&~MTK_FOE_IB1_STATE)|((u32)state<<28);
            check("live alias",-ESTALE,"");
        }
        setup(2);mode=35;racing=row;row[0]=0x03d0417a;
        check("changing alias",-ESTALE,"");assert(row[0]==0x13d0417a && !events);
        setup(2);row=ram[engine][a];alias_3t_row(leg,row,false,true);
        check("static alias",-ESTALE,"");
        setup(2);row=ram[engine][a];row[0]=0x13d0417a;row[9]=42;
        check("unrelated alias",0,"TRrt");assert(row[0]==0x13d0417a && row[9]==42);
        setup(2);owners[engine][a/4]=1;check("owned alias",-ESTALE,"");
    }
    RUN(1,34,0,"TRrt");
    RUN(1,33,-ESTALE,"TRrt");
    /* Bounded teardown drain: CT FIN/CLOSE never admits a new lease, keeps
     * the published entries for the drain window (incl. hardware FIN state),
     * and still fails closed on non-teardown states or external revoke. */
    DENY("closing admission fin_wait",EINVAL,ct.proto.tcp.state=TCP_CONNTRACK_FIN_WAIT);
    DENY("closing admission close",EINVAL,ct.proto.tcp.state=TCP_CONNTRACK_CLOSE);
    RUN(1,42,-EBUSY,"TRrt");
    RUN(1,43,-EBUSY,"TRrt");
    RUN(1,45,-EBUSY,"TRrt");
    RUN(1,44,-EBUSY,"TRrt");
    RUN(1,46,-ESHUTDOWN,"TRrt");
    RUN(1,48,-EBUSY,"TRrt");
    neigh_cases();
    printf("TOTAL %d PASS userspace-only injected boundary, private RAM\n",cases);
#endif
    return 0;
}
