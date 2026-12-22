// SPDX-License-Identifier: GPL-2.0-only
#include "fixture.inc"
#include "tc_boundary.h"
static bool shadow(void)
{
    struct mtk_6rd_probe p={.tx=true,.rx=true,.flow=in.flow,.ct=&ct,.local=route.local,.peer=route.peer};
    spin_lock_bh(&ppe_lock);
    struct ppe515_domain d={};
    bool ok=mtk_6rd_pair(&eth,&p,route.path,&d);
    spin_unlock_bh(&ppe_lock);
    return ok;
}
static u64 reserve(void)
{
    u64 t=ppe515.serial;
    struct mtk_6rd_probe p={.tx=true,.rx=true,.flow=in.flow,.ct=&ct,.local=route.local,.peer=route.peer};
    int rc=ppe515_reserve(&eth,&p,route.path,&t,nf_ingress_diag_epoch());
    assert(!ppe_lock && !tc && !ppe56_lab_armed && !ppe53_owner && !armed);
    assert(!events && !ndma && !nwmb && !en && !ext);
    if(rc) { assert(rc==-ESTALE || rc==-EBUSY); return 0; }
    assert(t && t==ppe515.live && ppe515.eth==&eth);
    return t;
}
static void ack(u64 t, int reason)
{
    assert(!ppe515.live && !ppe515.domain.count && !ppe515.eth);
    assert(t && ppe515.withdrawn==t && ppe515.reason==reason);
    assert(!tc && !ppe_lock && !events && !nwmb && !ndma && !ppe53_owner && !armed);
}
static void end(u64 t)
{
    assert(!ppe515_finish(&eth,t,0));ack(t,0);
}
static struct flow_cls_offload cls;
static u16 ports[2][4096];
static void keys(int v6)
{
    struct flow_rule *r=&cls.rule;
    cls=(struct flow_cls_offload){.cookie=421};
    r->control.addr_type=v6?FLOW_DISSECTOR_KEY_IPV6_ADDRS:FLOW_DISSECTOR_KEY_IPV4_ADDRS;
    r->basic.ip_proto=v6?IPPROTO_TCP:IPPROTO_UDP;
    r->ipv4_addrs=(struct key_ipv4_addrs){htonl(0xc0000201),htonl(0xc6010201)};
    assert(inet_pton(AF_INET6,"2001:db8:3::11",&r->ipv6_addrs.src)==1);
    assert(inet_pton(AF_INET6,"2001:db8:3::45",&r->ipv6_addrs.dst)==1);
    r->ports.src=htons(49123);
    u8 macs[12]={2,1,2,3,4,5,2,7,8,9,10,11};
    for(int i=0;i<3;i++) {
        struct flow_action_entry *a=&r->action.a[r->action.n++];
        a->id=FLOW_ACTION_MANGLE; a->mangle.htype=FLOW_ACT_MANGLE_HDR_TYPE_ETH;
        a->mangle.offset=i*4; memcpy(&a->mangle.val,&macs[i*4],4);
    }
    if(!v6){
        struct flow_action_entry *a=&r->action.a[r->action.n++];
        a->id=FLOW_ACTION_MANGLE; a->mangle.htype=FLOW_ACT_MANGLE_HDR_TYPE_IP4;
        a->mangle.offset=offsetof(struct iphdr,saddr);a->mangle.val=htonl(0xcb007101);
    }
    r->action.a[r->action.n++]=(struct flow_action_entry){.id=FLOW_ACTION_REDIRECT,.dev=netdev+1};
    struct mtk_foe_entry e={};
    e.ib1=FIELD_PREP(MTK_FOE_IB1_PACKET_TYPE_V2,v6?MTK_PPE_PKT_TYPE_IPV6_ROUTE_5T:MTK_PPE_PKT_TYPE_IPV4_HNAPT);
    for(int i=1;i<=4096;i++) {
        if(v6) assert(!mtk_foe_entry_set_ipv6_tuple(&eth,&e,r->ipv6_addrs.src.s6_addr32,r->ports.src,r->ipv6_addrs.dst.s6_addr32,htons(i)));
        else assert(!mtk_foe_entry_set_ipv4_tuple(&eth,&e,false,r->ipv4_addrs.src,r->ports.src,r->ipv4_addrs.dst,htons(i)));
        ports[v6][mtk_ppe_hash_entry(&eth,&e)/4]=i;
    }
    for(int i=0;i<4096;i++) assert(ports[v6][i]);
}
static int command(int cmd,int engine)
{
    cls.command=cmd;
    imac.ppe_idx=engine;
    return mtk_flow_offload_cmd(&eth,&cls,cls.rule.meta.ingress_ifindex?!engine:engine);
}
static void arm_tc(u64 t,bool conflict)
{
    expect_live=conflict?0:t;expect_ack=conflict?t:ppe515.withdrawn;
}
static void sweep(bool split)
{
    if(split) he(); else setup(2);
    memcpy(before,ram,sizeof(ram));
    u64 t=reserve();assert(t);
    struct ppe515_domain d=ppe515.domain;
    assert(d.count==(split?4:3));
    assert(ppe515_contains(&d,split?13250:TX) && ppe515_contains(&d,split?15303:RX));
    assert(ppe515_contains(&d,alias_slot(0)) && ppe515_contains(&d,alias_slot(1)));
    end(t);
    int refusals=0, disjoint[2]={}, revoke[2]={};
    for(int pe=0;pe<2;pe++) for(int b=0;b<d.count;b++) {
        unsigned base=d.base[b];
        owners[pe][base/4]=1;assert(!reserve());owners[pe][base/4]=0;refusals++;
        for(int w=0;w<4;w++) {
            u32 *row=ram[pe][base+w]; u32 old=row[0];
            for(int state=1;state<=3;state++) {
                row[0]=FIELD_PREP(MTK_FOE_IB1_STATE,state)|0x101;
                assert(!reserve());assert(row[0]==(FIELD_PREP(MTK_FOE_IB1_STATE,state)|0x101));refusals++;
            }
            row[0]=MTK_FOE_IB1_STATIC; assert(!reserve()); row[0]=old;refusals++;
            t=reserve();assert(t);spin_lock_bh(&ppe_lock);ppe515_bind_locked(eth.ppe[pe],base+w);spin_unlock_bh(&ppe_lock);
            ack(t,-EADDRINUSE);
        }
    }
    for(int v6=0;v6<2;v6++) {
        keys(v6);
        for(int pe=0;pe<2;pe++) for(int i=0;i<4096;i++) {
            bool hit=ppe515_contains(&d,4*i);
            t=reserve();assert(t);arm_tc(t,hit);
            cls.rule.meta.ingress_ifindex=i%2;cls.rule.ports.dst=htons(ports[v6][i]);
            assert(!command(FLOW_CLS_REPLACE,pe));
            assert(active && active->ppe_index==pe && active->hash==0xffff && owners[pe][i]);
            assert(mtk_ppe_hash_entry(&eth,&active->data)==4*i);
            if(!v6) assert(active->data.ipv4.new.src_ip==0xcb007101 && active->data.ipv4.orig.src_ip==0xc0000201);
            assert(command(FLOW_CLS_REPLACE,pe)==-EEXIST);
            assert(!command(FLOW_CLS_STATS,!pe));
            if(hit){
                ack(t,-EADDRINUSE);assert(!reserve());revoke[v6]++;
                assert(ppe515_finish(&eth,t,0)==-EADDRINUSE);
            }else{
                assert(ppe515.live==t);end(t);assert(owners[pe][i]);
                // Pre-existing ordinary BND: shadow must not disturb any
                // byte, including the tail. No call to a hardware writer.
                u32 *row=ram[pe][4*i+1];
                memcpy(row,&active->data,96);row[23]=0x1234fedc;
                u32 saved[24];memcpy(saved,row,96);
                t=reserve();assert(t);arm_tc(t,false);disjoint[v6]++;
                spin_lock_bh(&ppe_lock);
                assert(!ppe54_reserved(&engines[pe],4*i+1));
                int len=mtk_flow_entry_match_len(&eth,&active->data);
                struct mtk_foe_entry key={};memcpy(&key,row,len);
                assert(mtk_flow_entry_match(&eth,active,&key,len));
                spin_unlock_bh(&ppe_lock);
                end(t);assert(!memcmp(saved,row,96) && owners[pe][i]);
                memset(row,0,96);
                t=reserve();assert(t);arm_tc(t,false);
            }
            assert(!command(FLOW_CLS_DESTROY,!pe));
            assert(!active && !eth.flow_table.nelems && !owners[pe][i]);
            assert(command(FLOW_CLS_DESTROY,pe)==-ENOENT);
            if(hit) ack(t,-EADDRINUSE);else end(t);
        }
        assert(revoke[v6]==2*d.count && disjoint[v6]==2*(4096-d.count));
    }
    assert(!memcmp(before,ram,sizeof(ram)) && refusals==2*d.count*17);
    printf("PASS buckets/PPE=%u occupied=%d disjoint IPv4-SNAT=%d IPv6=%d revoked IPv4=%d IPv6=%d full-RAM=unchanged\n",d.count,refusals,disjoint[0],disjoint[1],revoke[0],revoke[1]);
}
// Drive the actual sampler with a detached CT fixture; worker(s) execute
// real FLOW_CLS commands during its unlocked observation interval.
struct mtk_6rd_tap {struct mtk_6rd_probe *probe;};
static struct mtk_6rd_tap tap;
static int locked, during, waits;
#define device_trylock(dev) (!locked && ++locked)
#define device_unlock(dev) assert(!--locked)
#define mtk_6rd_attach(ppe) (((ppe)->pair_tap=&tap),0)
#define rcu_assign_pointer(p,v) ((p)=(v))
#define RCU_INIT_POINTER(p,v) ((p)=(v))
#define synchronize_net() assert(!tap.probe)
#define rtnl_trylock() (!rtnl && ++rtnl)
#define rtnl_unlock() assert(!--rtnl)
#define mtk_6rd_path(eth,p) route.path
static int observed(void)
{
    assert(tap.probe && locked && !rtnl && !ppe_lock && !tc);
    if(during==6) return 0;
    if(during==5){mtk_6rd_disable(&engines[1]);engines[1].lab_ready=1;}
    tap.probe->tx=tap.probe->rx=true;
    tap.probe->ct=tap.probe->syn_ct=&ct;ct.ct_general+=2;
    return 1;
}
#define wait_for_completion_interruptible_timeout(c,h) observed()
static void *async_tc(void *unused)
{
    u64 t=ppe515.live; assert(t && locked && !rtnl && !tc);
    if(during==1 || during==2){
        bool overlap=during==1;
        int bucket=overlap?alias_slot(1)/4:3;
        cls.rule.ports.dst=htons(ports[1][bucket]);arm_tc(t,overlap);
        assert(!command(FLOW_CLS_REPLACE,1));
        if(overlap) ack(t,-EADDRINUSE); else assert(ppe515.live==t);
        assert(!command(FLOW_CLS_DESTROY,0));
        if(overlap) ack(t,-EADDRINUSE); else assert(ppe515.live==t);
    } else if(during==3){
        mtk_6rd_disable(engines);ack(t,-ESHUTDOWN);
    } else if(during==4) pending=1;
    return NULL;
}
static void wait_shadow(int timeout)
{
    assert(timeout==10 && !rtnl && !tc && !ppe_lock && ppe515.live);
    assert(!tap.probe && ct.ct_general==2);waits++;
    pthread_t thread;assert(!pthread_create(&thread,NULL,async_tc,NULL));
    assert(!pthread_join(thread,NULL));
}
#define schedule_timeout_interruptible(t) wait_shadow(t)
#include "sample.inc"
static void lifecycle(void)
{
    int rc[]={0,-EADDRINUSE,0,-ESHUTDOWN,-EINTR,-ESTALE,-ENODATA};
    for(during=0;during<7;during++){
        setup(2);keys(1);rtnl=0;waits=0;
        u64 old=ppe515.withdrawn;
        memcpy(before,ram,sizeof(ram));
        assert(mtk_ppe_6rd_sample(&engines[0],true)==rc[during]);
        assert(!rtnl && !tc && !locked && !tap.probe && !ct.ct_general && !ppe515.live);
        assert(!events && !ndma && !nwmb && !memcmp(before,ram,sizeof(ram)));
        if(during<5){assert(waits==1 && ppe515.withdrawn>old);ack(ppe515.withdrawn,rc[during]);}
        else assert(!waits && ppe515.withdrawn==old);
    }
    setup(2);during=0;waits=0;u64 old=ppe515.serial;
    assert(!mtk_ppe_6rd_sample(engines,false) && engines[0].pair_candidate==1);
    assert(!waits && old==ppe515.serial && !ct.ct_general);rtnl=1;
    puts("PASS actual sampler + pthread TC replace/destroy, stop, signal, reset ABA, timeout, passive control");
}
static void negative(void)
{
    setup(2);keys(0);memcpy(before,ram,sizeof(ram));
    u64 t=reserve();assert(t && !reserve());
    assert(ppe515_finish(&(struct mtk_eth){},t,0)==-ESTALE && ppe515.live==t);
    ppe515_reset(&(struct mtk_eth){});assert(ppe515.live==t);
    ppe515_reset(&eth);ack(t,-ESHUTDOWN);
    u64 next=reserve();assert(next>t);
    assert(ppe515_finish(&eth,t,0)==-ESHUTDOWN && ppe515.live==next);
    end(next);assert(ppe515_finish(&eth,t,0)==-ESTALE);
    assert(!pthread_mutex_lock(&mtk_flow_offload_mutex));assert(!reserve());
    assert(!pthread_mutex_unlock(&mtk_flow_offload_mutex));
    eth.state=1;assert(!reserve());eth.state=0;
    ppe53_quarantine=1;assert(!reserve());ppe53_quarantine=0;
    ct.status|=IPS_OFFLOAD;assert(!reserve());ct.status&=~IPS_OFFLOAD;
    for(int i=0;i<2;i++){
        engines[i].l2_flows.nelems=1;assert(!reserve());engines[i].l2_flows.nelems=0;
        t=reserve();assert(t);arm_tc(t,true);
        cls.rule.ports.dst=htons(ports[0][alias_slot(i)/4]);fail_insert=1;
        assert(command(FLOW_CLS_REPLACE,i)==-ENOMEM);fail_insert=0;
        assert(!active && !owners[i][alias_slot(i)/4]);ack(t,-EADDRINUSE);
        // Defensive destroy-only path: emulate a stale external cookie not
        // reflected in the bucket lists. Never fabricate a hardware binding.
        t=reserve();assert(t);arm_tc(t,true);
        active=calloc(1,sizeof(*active));assert(active);eth.flow_table.nelems=1;
        active->cookie=cls.cookie;active->ppe_index=i;active->wed_index=-1;active->hash=0xffff;
        active->data.ib1=FIELD_PREP(MTK_FOE_IB1_PACKET_TYPE_V2,MTK_PPE_PKT_TYPE_IPV4_HNAPT);
        assert(!mtk_foe_entry_set_ipv4_tuple(&eth,&active->data,false,cls.rule.ipv4_addrs.src,
            cls.rule.ports.src,cls.rule.ipv4_addrs.dst,cls.rule.ports.dst));
        assert(!command(FLOW_CLS_DESTROY,!i));ack(t,-EADDRINUSE);
    }
    keys(1);t=reserve();assert(t);arm_tc(t,true);
    cls.rule.control.addr_type=0;cls.rule.action.a[0]=cls.rule.action.a[3];cls.rule.action.n=1;
    cls.rule.eth_addrs.src[0]=2;cls.rule.eth_addrs.dst[0]=4;
    assert(!command(FLOW_CLS_REPLACE,1));ack(t,-EADDRINUSE);assert(!reserve());
    assert(!command(FLOW_CLS_DESTROY,0));assert(!engines[1].l2_flows.nelems);
    setup(1);t=reserve();assert(t);ppe53_wed_down(&weddev);ack(t,-ESHUTDOWN);
    setup(2);assert(!memcmp(before,ram,sizeof(ram)) && !events && !ndma && !nwmb);
    ppe515.serial=~0ULL-1;t=reserve();assert(t==~0ULL);end(t);ppe515_reset(&eth);assert(!reserve());
    puts("PASS stale/foreign owner, contention, CT, quarantine, rollback, orphan destroy, L2, WED, serial saturation");
}
static void changed(void)
{
    const struct nf_hook_ops ops={.hooknum=NF_NETDEV_INGRESS,.pf=NFPROTO_NETDEV};
    assert(nf_lease_begin(&init_net,&ops,1));
    assert(!ppe515.live && !nf_ingress_diag_epoch());
    nf_lease_end();
}
int main(void)
{
    setup(2);
    assert(!reserve());
    assert(!ppe515_listen() && ppe515_listen()==-EBUSY);
    u64 old_epoch=nf_ingress_diag_epoch();
    u64 live_before=reserve();assert(live_before);
    changed();ack(live_before,-ESTALE);
    struct mtk_6rd_probe stale={.tx=true,.rx=true,.flow=in.flow,.ct=&ct,.local=route.local,.peer=route.peer};
    u64 serial=ppe515.serial;
    assert(ppe515_reserve(&eth,&stale,route.path,&serial,old_epoch)==-ESTALE);
    assert(!ppe515.live && !events && !ppe_lock && !nf_lease_lock);
    puts("PASS combined ingress writer revokes TC shadow and stale epoch denied");
    setup(2);
    assert(shadow());
    fprintf(stderr,"CONTROL PASS: two matching UNB rows, no other owner\n");
    owners[1][alias_slot(1)/4]=1;
    assert(!shadow() && "shadow must refuse reverse 3T TC owner on PPE1");
    sweep(false);sweep(true);lifecycle();negative();
    assert(!ppe56_lab_armed && ppe53_engine_interlock()==-EOPNOTSUPP);
    puts("PASS interlock=closed FOE-writes=0 hardware=NOT_TESTED");
    return 0;
}