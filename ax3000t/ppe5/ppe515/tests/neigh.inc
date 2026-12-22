// SPDX-License-Identifier: GPL-2.0-only
static void neigh_setup(bool nd)
{
    setup(2);
    mode=36; null_event=false;
    netdev[0].net=&init_net; netdev[0].ifindex=route.wan;
    netdev[1].net=&init_net; netdev[1].ifindex=in.lan;
    update=(struct neighbour){.tbl=nd ? &nd_tbl : &arp_tbl,.dev=&netdev[nd]};
    if (nd) memcpy(update.primary_key,&in.flow.saddr,16);
    else memcpy(update.primary_key,&route.gateway,4);
}
static void neigh_cases(void)
{
    neigh_setup(false);
    check("ARP gateway",-EHOSTUNREACH,"TRrt");
    assert(event_seq==1 && jiffies==1001);
    neigh_setup(true);
    check("NDP client",-EHOSTUNREACH,"TRrt");
    assert(event_seq==1 && jiffies==1001);
    neigh_setup(false);
    update.primary_key[3]^=1;
    check("unrelated ARP",0,"TRrt");
    assert(!event_seq && jiffies==1010);
    neigh_setup(true); update.primary_key[15]^=1;
    check("unrelated NDP",0,"TRrt");
    assert(!event_seq && jiffies==1010);
    for (int nd=0;nd<2;nd++) {
        neigh_setup(nd); update.dev=&netdev[!nd];
        check("right key wrong device",0,"TRrt");
        assert(!event_seq && jiffies==1010);
    }
    neigh_setup(false); memcpy(update.primary_key,&route.peer,4);
    check("SIT peer is not ARP gateway",0,"TRrt");
    neigh_setup(true); memcpy(update.primary_key,&in.flow.daddr,16);
    check("server is not NDP client",0,"TRrt");
    neigh_setup(false); mode=37; update.primary_key[0]^=1;
    check("unknown scope before publish",-EHOSTUNREACH,"");
    assert(event_seq==1 && calls==2);
    neigh_setup(true); mode=38; update.primary_key[0]^=1;
    check("busy lock",-EHOSTUNREACH,"TRrt");
    struct neigh_table foreign=arp_tbl;
    struct net other={};
    for (int i=0;i<8;i++) {
        neigh_setup(i%2); mode=39;
        switch(i) {
        case 0: null_event=true; break;
        case 1: update.dev=NULL; break;
        case 2: update.tbl=NULL; break;
        case 3: update.tbl=&foreign; break;
        case 4: update.dev->ifindex=0; break;
        case 5: update.dev->net=&other; break;
        case 6: arp_tbl.family=AF_INET6; break;
        case 7: nd_tbl.key_len=4; break;
        }
        update.primary_key[0]^=1;
        check("ambiguous neighbour",-EHOSTUNREACH,"TRrt");
        assert(event_seq==1 && jiffies==1001);
        arp_tbl.family=AF_INET; nd_tbl.key_len=16;
    }
    // Fresh HE lease: do not inherit an older key, ifindex or diagnostic.
    he(); mode=41; in.lan=27;
    netdev[1].net=&init_net; netdev[1].ifindex=in.lan;
    update=(struct neighbour){.tbl=&nd_tbl,.dev=&netdev[1]};
    memcpy(update.primary_key,&in.flow.saddr,16); update.primary_key[15]^=1;
    check("HE NDP unrelated then client",-EHOSTUNREACH,"TRrt");
    neigh_setup(false); route.gateway=htonl(0xc00002bb); route.wan=21;
    netdev[0].ifindex=route.wan;
    memcpy(update.primary_key,&route.gateway,4);
    check("new WAN gateway",-EHOSTUNREACH,"TRrt");
    neigh_setup(false); mode=40;
    check("redirect remains global",-ENETUNREACH,"TRrt");
    assert(event_seq==1);
    neigh_setup(false); update.primary_key[3]^=1;
    assert(ppe53_netevent(NULL,NETEVENT_NEIGH_UPDATE,&update)==NOTIFY_DONE);
    assert(event_seq==1);
    check("pre-owner event blocks stale admission",-EBUSY,"");
}
