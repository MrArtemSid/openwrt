// SPDX-License-Identifier: GPL-2.0-only
#include "fixture.inc"
#include "lan_tc_boundary.h"
#include "tc_sync.inc"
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
    for (int pe=0;pe<2;pe++) for(int leg=0;leg<2;leg++) {
        u32 *row=ram[pe][alias_slot(leg)];
        assert(!row[0]); row[0]=0x03d0417a;
        t=reserve();assert(t && "stable invalid alias on Wi-Fi shadow");
        assert(row[0]==0x03d0417a);end(t);
        owners[pe][alias_slot(leg)/4]=1;assert(!reserve());
        owners[pe][alias_slot(leg)/4]=0;row[0]=0;
    }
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
    if(during==7) ppe53_engine_revoke(NULL,-ESTALE);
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
    else if(during==8) {ppe53_engine_revoke(&eth,-ESHUTDOWN);ack(t,-ESHUTDOWN);}
    else if(during==9) {ppe53_engine_revoke(NULL,0);ack(t,-ECANCELED);}
    else if(during==10) {struct mtk_eth other={};ppe53_engine_revoke(&other,-ESTALE);assert(ppe515.live==t);}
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
    int rc[]={0,-EADDRINUSE,0,-ESHUTDOWN,-EINTR,-ESTALE,-ENODATA,-ESTALE,-ESHUTDOWN,-ECANCELED,0};
    for(during=0;during<11;during++){
        setup(2);keys(1);rtnl=0;waits=0;
        u64 old=ppe515.withdrawn,seq=ppe515.attempt;
        ppe515.detail="stale_previous";ppe515.retired=9;ppe515.primary_retired=7;
        memcpy(before,ram,sizeof(ram));
        assert(mtk_ppe_6rd_sample(&engines[0],true)==rc[during]);
        assert(!rtnl && !tc && !locked && !tap.probe && !ct.ct_general && !ppe515.live);
        assert(!ppe515.retired && !ppe515.primary_retired && strcmp(ppe515.detail,"stale_previous"));
        assert(!ppe515.sampling && ppe515.result==rc[during] && ppe515.attempt==seq+1);
        assert(!strcmp(ppe515.outcome,!rc[during]?"completed":during==6?"observation":(during==5||during==7)?"reservation":"withdrawal"));
        assert(!events && !ndma && !nwmb && !memcmp(before,ram,sizeof(ram)));
        if(during<5||during>7){assert(waits==1 && ppe515.withdrawn>old);ack(ppe515.withdrawn,rc[during]);}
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

static u64 insert_owner(int v6, int engine, int bucket, u64 cookie)
{
    struct mtk_flow_entry *e;
    keys(v6);
    cls.cookie=cookie;
    cls.rule.ports.dst=htons(ports[v6][bucket]);
    assert(!command(FLOW_CLS_REPLACE,engine));
    e=by_cookie(cookie);
    assert(e && e->cookie==cookie && e->ppe_index==engine && e->hash==0xffff);
    assert(mtk_ppe_hash_entry(&eth,&e->data)==4*bucket);
    assert(owners[engine][bucket]);
    if(v6)
        assert(mtk_get_ib1_pkt_type(&eth,e->data.ib1)==MTK_PPE_PKT_TYPE_IPV6_ROUTE_5T);
    else
        assert(mtk_get_ib1_pkt_type(&eth,e->data.ib1)==MTK_PPE_PKT_TYPE_IPV4_HNAPT);
    return cookie;
}
static void destroy_owner(u64 cookie)
{
    cls.cookie=cookie;
    assert(!command(FLOW_CLS_DESTROY,0));
    assert(!by_cookie(cookie));
}
static int free_bucket(const struct ppe515_domain *d, int avoid)
{
    int i;
    for(i=0;i<4096;i++)
        if(i!=avoid && !ppe515_contains(d,4*i))
            return i;
    abort();
}
static void lan_shadow_owners(void)
{
    struct ppe515_domain d;
    u64 t;
    int b4,b6,bconf;
    struct mtk_flow_entry *e4,*e6;

    /* Simultaneous disjoint IPv4 SNAT (PPE1) and native IPv6 (PPE0) owners,
     * both present while the wired lan2 DSA shadow reservation is live.
     */
    setup(2); keys(0); keys(1);
    memcpy(before,ram,sizeof(ram));
    t=reserve(); assert(t && ppe515.live==t);
    d=ppe515.domain;
    assert(d.count==3);
    b4=free_bucket(&d,-1); b6=free_bucket(&d,b4);
    assert(b4!=b6 && !ppe515_contains(&d,4*b4) && !ppe515_contains(&d,4*b6));
    arm_tc(t,false);
    insert_owner(0,1,b4,421);
    e4=by_cookie(421);
    insert_owner(1,0,b6,422);
    e6=by_cookie(422);
    assert(nactives==2 && ppe515.live==t && ppe515.eth==&eth);
    assert(e4 && e6 && e4->ppe_index==1 && e6->ppe_index==0);
    assert(owners[1][b4] && owners[0][b6]);
    assert(!memcmp(before,ram,sizeof(ram)));
    destroy_owner(421);
    assert(ppe515.live==t && nactives==1 && !owners[1][b4]);
    destroy_owner(422);
    assert(ppe515.live==t && !nactives && !owners[0][b6]);
    end(t);
    assert(!memcmp(before,ram,sizeof(ram)));

    /* Two disjoint pre-existing BND rows (IPv4 SNAT and native IPv6) present
     * in the same run are also left byte-for-byte untouched by the shadow.
     */
    setup(2); keys(0); keys(1);
    t=reserve(); assert(t); d=ppe515.domain; end(t);
    b4=free_bucket(&d,-1); b6=free_bucket(&d,b4);
    expect_live=0; expect_ack=ppe515.withdrawn;
    insert_owner(0,1,b4,425);
    insert_owner(1,0,b6,426);
    e4=by_cookie(425); e6=by_cookie(426);
    assert(e4 && e6);
    memcpy(ram[1][4*b4+1],&e4->data,96);
    memcpy(ram[0][4*b6+2],&e6->data,96);
    destroy_owner(425);
    destroy_owner(426);
    assert(!owners[1][b4] && !owners[0][b6]);
    memcpy(before,ram,sizeof(ram));
    t=reserve(); assert(t);
    assert(!ppe515_contains(&ppe515.domain,4*b4));
    assert(!ppe515_contains(&ppe515.domain,4*b6));
    end(t);
    assert(!memcmp(before,ram,sizeof(ram)));

    /* A conflicting owner in the shadow domain withdraws only the shadow;
     * both earlier disjoint owners must survive byte-for-byte.
     */
    setup(2); keys(0); keys(1);
    memcpy(before,ram,sizeof(ram));
    t=reserve(); assert(t);
    d=ppe515.domain;
    b4=free_bucket(&d,-1); b6=free_bucket(&d,b4);
    bconf=(int)(d.base[0]/4);
    assert(bconf>=0 && bconf<4096 && ppe515_contains(&d,4*bconf));
    assert(bconf!=b4 && bconf!=b6);
    arm_tc(t,false);
    insert_owner(0,1,b4,431);
    insert_owner(1,0,b6,432);
    assert(nactives==2 && ppe515.live==t);
    arm_tc(t,true);
    insert_owner(0,1,bconf,433);
    assert(!ppe515.live && ppe515.withdrawn==t && ppe515.reason==-EADDRINUSE);
    assert(nactives==3 && by_cookie(431) && by_cookie(432) && by_cookie(433));
    assert(owners[1][b4] && owners[0][b6] && owners[1][bconf]);
    destroy_owner(431);
    destroy_owner(432);
    destroy_owner(433);
    assert(!nactives && !owners[1][b4] && !owners[0][b6] && !owners[1][bconf]);
    ack(t,-EADDRINUSE);
    assert(!memcmp(before,ram,sizeof(ram)));

    /* Explicit withdrawal while both disjoint owners stay in place. */
    setup(2); keys(0); keys(1);
    memcpy(before,ram,sizeof(ram));
    t=reserve(); assert(t);
    d=ppe515.domain;
    b4=free_bucket(&d,-1); b6=free_bucket(&d,b4);
    arm_tc(t,false);
    insert_owner(0,1,b4,441);
    insert_owner(1,0,b6,442);
    assert(!ppe515_finish(&eth,t,0));
    ack(t,0);
    assert(nactives==2 && owners[1][b4] && owners[0][b6]);
    arm_tc(t,true);
    destroy_owner(441);
    destroy_owner(442);
    assert(!nactives && !owners[1][b4] && !owners[0][b6]);
    assert(!memcmp(before,ram,sizeof(ram)));

    /* Reset while both disjoint owners stay in place. */
    setup(2); keys(0); keys(1);
    memcpy(before,ram,sizeof(ram));
    t=reserve(); assert(t);
    d=ppe515.domain;
    b4=free_bucket(&d,-1); b6=free_bucket(&d,b4);
    arm_tc(t,false);
    insert_owner(0,1,b4,451);
    insert_owner(1,0,b6,452);
    ppe515_reset(&eth);
    assert(!ppe515.live && ppe515.withdrawn==t && ppe515.reason==-ESHUTDOWN);
    assert(nactives==2 && owners[1][b4] && owners[0][b6]);
    arm_tc(t,true);
    destroy_owner(451);
    destroy_owner(452);
    assert(!nactives && !owners[1][b4] && !owners[0][b6]);
    assert(ppe515_finish(&eth,t,0)==-ESHUTDOWN);
    ack(t,-ESHUTDOWN);
    assert(!memcmp(before,ram,sizeof(ram)));

    puts("PASS wired lan2 DSA shadow: simultaneous disjoint IPv4-SNAT+IPv6 owners, conflict revoke, withdrawal/reset, full-RAM=unchanged");
}

int main(void)
{
    setup(2);
    assert(!reserve());
    assert(!ppe515_listen() && ppe515_listen()==-EBUSY);
    u64 old_epoch=nf_ingress_diag_epoch();
    u64 shadow_before=reserve();assert(shadow_before);
#ifdef PPE518_FENCE
    ppe518_transition(true, false);
#else
    ppe56_lab_armed=1;
#endif
    assert(!ppe515.live && "arm must first withdraw shadow");
#ifdef PPE518_FENCE
    ack(shadow_before,-ECANCELED);
    assert(ppe56_lab_armed && !ppe_lock);
    ppe518_transition(false,true);
    u64 pending_ticket=ppe515.serial;
    struct mtk_6rd_probe p={.tx=true,.rx=true,.flow=in.flow,.ct=&ct,.local=route.local,.peer=route.peer};
    ppe518_transition(true,false);ppe518_transition(false,true);
    assert(ppe515_reserve(&eth,&p,route.path,&pending_ticket,nf_ingress_diag_epoch())==-ESTALE);
    assert(!ppe515.live && !events && !ppe56_lab_armed);
    shadow_before=reserve();assert(shadow_before);
    ppe518_transition(false,true);ack(shadow_before,-ECANCELED);
    puts("PASS arm, disarm, stale serial after arm/off; no hardware writes");
#endif
    u64 live_before=reserve();assert(live_before);
    changed();ack(live_before,-ESTALE);
    u64 fence_ticket=reserve();assert(fence_ticket);
    u64 fence_epoch=nf_ingress_diag_epoch();assert(fence_epoch);
    assert(!nf_ingress_diag_fence_begin());
    ack(fence_ticket,-ESTALE);
    assert(!nf_ingress_diag_epoch());
    assert(ppe515_finish(&eth,fence_ticket,0)==-ESTALE);
    nf_ingress_diag_fence_end();
    assert(nf_ingress_diag_epoch()>fence_epoch);
    fence_ticket=reserve();assert(fence_ticket);end(fence_ticket);
    puts("PASS managed fence revokes real ppe515 diagnostic reservation; old receipt stale; no hardware writes");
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
    setup(2); ram[0][TX^1][0]=0x23d0417a;
    assert(!reserve());assert(!strcmp(ppe515.detail,"sibling_or_engine"));
    setup(2);ram[0][TX^1][0]=0x03d0417a;
    assert(!reserve() && ram[0][TX^1][0]==0x03d0417a);
    struct mtk_6rd_probe plain={.tx=true,.rx=true,.flow=in.flow,.ct=&ct,.local=route.local,.peer=route.peer};
    spin_lock_bh(&ppe_lock);assert(!mtk_6rd_pair(&eth,&plain,2,NULL));spin_unlock_bh(&ppe_lock);
    setup(2);rx[10]++;assert(!reserve());assert(!strcmp(ppe515.detail,"outer_tuple"));
    setup(2);owners[0][TX/4]=1;assert(!reserve());assert(!strcmp(ppe515.detail,"tc_owner"));
    sweep(false);sweep(true);lifecycle();lan_shadow_owners();negative();tc_sync_tests();
    assert(!ppe56_lab_armed && ppe53_engine_interlock()==-EOPNOTSUPP);
    puts("PASS interlock=closed FOE-writes=0 hardware=NOT_TESTED");
    return 0;
}