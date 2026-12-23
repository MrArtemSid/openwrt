#!/usr/bin/env python3
import os, sys, tempfile, subprocess, hashlib
from pathlib import Path
if not __debug__: raise SystemExit('assertions required')
here = Path(__file__).resolve().parent
ctl = here/'ctl'
k = (Path(sys.argv[1]) if len(sys.argv)>1 else here/'linux-6.12.112').resolve()
script = ctl/'test_engine.py'
assert hashlib.sha256(script.read_bytes()).hexdigest()=='e7497b8e32c2d196ae9b42e51d37c5c1cad109faffff8786168c56d4d778597a'
assert hashlib.sha256((ctl/'host.c').read_bytes()).hexdigest()=='e85f09fb542f672000ad7ad6447b78a4b4a8799840a4f551b5e65ada3dccbfad'
sys.argv=[str(script),str(k)]
ctx={'__file__':str(script)}
exec(compile(script.read_text().split('with tempfile.TemporaryDirectory(',1)[0],str(script),'exec'),ctx)
fn,c,off,src,parts=[ctx[n] for n in ('fn','c','off','src','parts')]
host=(ctl/'host.c').read_text().split('#include "../tests/neigh.inc"')[0]
parts.insert(0,'#define atomic64_read(p) (*(p))\n#define atomic64_dec(p) (--*(p))\n#define smp_mb() __sync_synchronize()\n#define EXPORT_SYMBOL_GPL(x)\n#define NF_FLOWTABLE_PROTECTED_MARK 0x36524435U\n#define NF_FLOWTABLE_PROTECTED_HE_MARK 0x36524436U\nstatic bool ppe524_flowtable_capable;\nstatic inline bool nf_flowtable_protected_mark(u32 mark) { return mark == NF_FLOWTABLE_PROTECTED_MARK || mark == NF_FLOWTABLE_PROTECTED_HE_MARK; }\nstatic inline bool nf_flowtable_protected_active(void) { return ppe524_flowtable_capable; }\nu64 nf_ingress_diag_epoch(void); struct mtk_eth; static void ppe519_notify_locked(struct mtk_eth *, int); void ppe515_reset(struct mtk_eth *);')
parts=[part.replace('#include "ppe515_shadow.inc"','') for part in parts]
nf=(k/'net/netfilter/nf_ingress_lease.inc').read_text().split('DEFINE_FREE(')[0]
core=(k/'net/netfilter/core.c').read_text()
parts.insert(-1,(here/'nfshim.h').read_text() + fn(core,'nf_ingress_hook') + nf + '\n#include "spin.inc"')
parts.insert(-1,(src/'ppe515_shadow.inc').read_text().split('void ppe515_status(')[0])
parts.append(fn(c,'mtk_6rd_pair'))
# Execute the actual TC dispatch, classifier parser and owner insertion/removal.
# External tables, route devices, skb and kernel locks are host boundaries.
chunk=ctx['chunk']
host=host.replace('bool ppe53_tc_trylock(void) {return !busy && ++tc==1;}','').replace('void ppe53_tc_unlock(void) {assert(!hw_lock && --tc==0);}','')
host=host.replace('#define rhashtable_remove_fast(...) abort()', '#define rhashtable_remove_fast(t,...) do {assert(ppe_lock && !(--(t)->nelems));}while(0)')
tc=[chunk(c,'static int\nmtk_flow_entry_match_len','static void\n__mtk_foe_entry_clear'),
    fn(c,'mtk_foe_entry_set_ipv4_tuple'),chunk(off,'struct mtk_flow_data {','static const struct rhashtable_params'),
    chunk(off,'static int\nmtk_flow_set_ipv4_addr','static int\nmtk_flow_get_wdma_info'),
    chunk(off,'static int\nmtk_flow_mangle_ports','static int\nmtk_flow_get_dsa_port'),
    fn(c,'mtk_foe_entry_commit'),fn(c,'mtk_foe_entry_clear'),
    chunk(off,'static int\nmtk_flow_offload_replace','static DEFINE_MUTEX(mtk_flow_offload_mutex);'),
    fn(off,'ppe53_tc_trylock'),fn(off,'ppe53_tc_unlock'),fn(off,'mtk_flow_offload_cmd')]
host=host.replace('static bool ppe53_live(u64 epoch, u64 seq);', 'static void (*ppe518_resolve_hook)(void);\nstatic void (*ppe518_sched_hook)(void);\nstatic bool ppe53_live(u64 epoch, u64 seq);')
host=host.replace('in=(struct ppe53_input){.flow=', 'in=(struct ppe53_input){.policy_epoch=nf_ingress_diag_epoch(),.flow=')
host=host.replace('calls++; *r=route;', 'calls++; *r=route; if (ppe518_resolve_hook) ppe518_resolve_hook();')
host=host.replace('    jiffies++;\n', '    jiffies++;\n    if (ppe518_sched_hook) ppe518_sched_hook();\n')
host=host.replace('rximage[20]=0x5f050000;', 'rximage[20]=0xffc50000;')
host=host.replace('&& (rx[0]>>28)==1', '&& ((rx[0]>>28)==1 || !(rx[0]>>28))')
host=host.replace('#ifndef HOST_FAULTS\n    assert(!en && !ext && !events);', '#if !defined(HOST_FAULTS) && !defined(PPE525_ALLOC)\n    assert(!en && !ext && !events);')
host=host.replace('static int ppe_lock;', 'static _Thread_local int ppe_lock;')
host=host.replace('#include "driver.inc"', r'''#include <pthread.h>
static pthread_mutex_t host_spin=PTHREAD_MUTEX_INITIALIZER;
#undef spin_lock_bh
#undef spin_unlock_bh
#undef spin_trylock_bh
#define spin_lock_bh(p) do {assert(!*(p) && !pthread_mutex_lock(&host_spin)); ++*(p);}while(0)
#define spin_trylock_bh(p) (!pthread_mutex_trylock(&host_spin) && ++*(p)==1)
#define spin_unlock_bh(p) do {assert(--*(p)==0 && !pthread_mutex_unlock(&host_spin));}while(0)
#include "driver.inc"''')
with tempfile.TemporaryDirectory(dir=here) as t:
    w=Path(t)
    (w/'spin.inc').write_text('#pragma pop_macro("spin_unlock_bh")\n#pragma pop_macro("spin_lock_bh")\n')
    (w/'layout.inc').write_text(ctx['layout'])
    (w/'tc.inc').write_text('\n'.join(tc))
    (w/'sample.inc').write_text(fn(c,'mtk_ppe_6rd_sample'))
    (w/'driver.inc').write_text('\n'.join(parts))
    (w/'fixture.inc').write_text(host)
    env=dict(os.environ,TMPDIR=t,LC_ALL='C',UBSAN_OPTIONS='halt_on_error=1',ASAN_OPTIONS='halt_on_error=1:detect_leaks=1')
    reports=[]
    for cc in ['gcc','clang']:
        exe=w/cc
        flags=[cc,'-std=gnu11','-O2','-Wall','-Wextra','-Werror','-Wno-sign-compare','-Wno-unused-parameter','-Wno-unused-function','-fno-strict-aliasing','-fno-omit-frame-pointer','-no-pie','-fsanitize=address,undefined','-fno-sanitize-recover=all','-pthread','-DPPE53_DRAIN_MS=20','-I',w]
        base_host=(ctl/'host.c').read_text().replace('in=(struct ppe53_input){.flow=', 'in=(struct ppe53_input){.policy_epoch=nf_ingress_diag_epoch(),.flow=').replace('int main(void)\n{','int main(void)\n{\n    assert(!ppe515_listen());').replace('rximage[20]=0x5f050000;', 'rximage[20]=0xffc50000;')
        (w/'base.c').write_text(base_host)
        subprocess.run([*flags,'-I',ctl,w/'base.c','-o',exe],cwd=w,env=env,check=True)
        reg=subprocess.run([exe],cwd=w,env=env,stdout=subprocess.PIPE,text=True,check=True).stdout
        assert reg.splitlines()[-1]==f"TOTAL {reg.count('PASS ')-1} PASS real interlock, no writes"
        print(cc,reg.splitlines()[-1],flush=True)
        subprocess.run([*flags,'-DPPE525_ALLOC',here/'test.c','-o',exe],cwd=w,env=env,check=True)
        out=subprocess.run([exe],cwd=w,env=env,stdout=subprocess.PIPE,text=True,check=True).stdout
        assert out.endswith('PASS interlock=closed FOE-writes=0 hardware=NOT_TESTED\n')
        print(cc,out,flush=True)
        reports.append(out)
    assert reports[0]==reports[1]