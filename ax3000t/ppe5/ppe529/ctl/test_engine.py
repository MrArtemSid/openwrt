#!/usr/bin/env python3
"""Host execution of the driver's C, not a second implementation of pairing."""
import os, pathlib, re, subprocess, sys, tempfile

here = pathlib.Path(__file__).resolve().parent
src = pathlib.Path(sys.argv[1]).resolve() / 'drivers/net/ethernet/mediatek'
c, h, soc, dbg = [(src / f).read_text() for f in
                  ('mtk_ppe.c', 'mtk_ppe.h', 'mtk_eth_soc.h', 'mtk_ppe_debugfs.c')]

def chunk(text, first, last):
    start = text.index(first)
    return text[start:text.index(last, start)]

def fn(text, name):
    result = re.search(r'^([^\n;{}]*\b' + name + r'\([^;{}]*\)\n\{.*?^\})', text, re.M | re.S)
    assert result, name
    return result[1] + '\n'

off=(src/'mtk_ppe_offload.c').read_text()
wed=(src/'mtk_wed.c').read_text()
engine=(src/'ppe53_engine.inc').read_text()
events=(src/'ppe53_events.c').read_text()
netevent=(src.parents[3]/'include/net/netevent.h').read_text()
assert 'neigh_filtered %u' in fn((src/'glue.inc').read_text(),'ppe53_status')
header=(src/'ppe53_engine.h').read_text()
assert 'ppe53_engine_run' not in fn(c,'mtk_ppe_6rd_sample')
for name in ('mtk_ppe_start','mtk_ppe_stop','mtk_ppe_prepare_reset','mtk_ppe_deinit'):
    assert 'mtk_6rd_disable(' in fn(c,name)
for name in ('mtk_wed_stop','mtk_wed_reset_dma','mtk_wed_fe_reset','mtk_wed_start'):
    assert 'ppe53_wed_down(' in fn(wed,name)
assert 'mtk_wed_deinit(dev)' in fn(wed,'__mtk_wed_detach') and 'mtk_wed_stop(dev)' in fn(wed,'mtk_wed_deinit')
assert 'ppe54_reserved(ppe, hash)' in fn(c,'__mtk_ppe_check_skb')
assert 'ppe53_engine_revoke(' in fn(c,'mtk_ppe_update_mtu')
assert 'HOST_FAULTS' not in c+off+wed+engine+header
assert 'READ_ONCE(ppe56_lab_armed) ? 0 : -EOPNOTSUPP' in fn(off,'ppe53_engine_interlock')
print('PASS: passive sampler, independent gate, PPE/WED teardown wiring', flush=True)
layout=chunk(h,'#define MTK_PPE_ENTRIES_SHIFT','struct mtk_ppe {')
parts=[chunk(soc,'enum mtk_pse_port {','/* GMAC Identifier'),
       chunk(soc,'static inline struct mtk_foe_entry *\nmtk_foe_get_entry','static inline bool mtk_interface_mode_is_xgmii'),
       fn(c,'mtk_eth_timestamp'),fn(c,'mtk_ppe_hash_entry'),
       'static inline struct mtk_foe_mac_info *\n'+fn(c,'mtk_foe_entry_l2'),
       'static inline u32 *\n'+fn(c,'mtk_foe_entry_ib2'),
       fn(c,'mtk_foe_entry_prepare'),fn(c,'mtk_foe_entry_set_ipv6_tuple'),fn(c,'mtk_foe_entry_set_dsa'),fn(c,'mtk_foe_entry_set_queue'),
       fn(c,'__mtk_foe_entry_idle_time'), 'static void\n'+fn(c,'__mtk_foe_entry_commit'),
       'static void\n'+fn(c,'__mtk_foe_entry_clear'),
       fn(c,'mtk_foe_entry_set_wdma'),
       chunk(c,'#define MTK_6RD_SP_V2','/* The hook never authorizes'),
       chunk(c,'struct mtk_6rd_hit {','static bool mtk_6rd_pair'),
       chunk(header,'struct mtk_eth;', '#endif'),
       fn(wed,'ppe53_wed_down'), fn(wed,'ppe53_wed_get'),fn(wed,'ppe53_wed_put'),
       'int ppe56_lab_armed;', fn(off,'ppe53_engine_interlock'),
       chunk(netevent,'enum netevent_notif_type {','int register_netevent_notifier'),
       chunk(events, 'static bool events_registered', 'static int ppe53_netdev'),
       engine,fn(events,'ppe53_netevent'),fn(c,'mtk_6rd_disable')]
with tempfile.TemporaryDirectory(dir=os.environ['TMPDIR']) as tmp:
    tmp = pathlib.Path(tmp)
    (tmp / 'driver.inc').write_text('\n'.join(parts))
    (tmp / 'layout.inc').write_text(layout)
    exe = tmp / 'test'
    for mode in ([], ['-DHOST_FAULTS']):
        subprocess.run([os.environ.get('CC', 'cc'), *mode, '-std=gnu11', '-O2', '-g',
                        '-Wall', '-Wextra', '-Werror', '-Wno-sign-compare',
                        '-no-pie', '-Wno-unused-parameter', '-Wno-unused-function', '-fno-strict-aliasing',
                        '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                        '-fno-omit-frame-pointer', '-I', str(tmp), str(here / 'host.c'),
                        '-o', str(exe)], check=True)
        subprocess.run([str(exe)], check=True)
