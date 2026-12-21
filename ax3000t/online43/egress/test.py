#!/usr/bin/env python3
"""Проверка из чистой базы; --red проверяет саму базу без патча."""
from pathlib import Path
import argparse
import os
import shutil
import subprocess as sp
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parents[1] / 'online42/linux-6.12.112'
DRV = Path('drivers/net/ethernet/mediatek')
HOOK = '\tif (unlikely(READ_ONCE(eth->online43.until)))\n\t\tmtk_online43_tx(eth, dev, skb);\n\n'


def check(tree, red):
    out = tree / DRV
    out.mkdir(parents=True)
    for name in ['mtk_eth_soc.c', 'mtk_eth_soc.h', 'mtk_ppe_debugfs.c']:
        shutil.copyfile(BASE / DRV / name, out / name)
    if not red:
        delta = (HERE / 'online43.patch').read_text().splitlines()
        targets = {str(DRV / name) for name in ('mtk_eth_soc.c', 'mtk_eth_soc.h', 'mtk_ppe_debugfs.c')}
        for prefix in ('--- a/', '+++ b/'):
            assert sorted(line[len(prefix):] for line in delta if line.startswith(prefix)) == sorted(targets)
        sp.run(['patch', '--batch', '--fuzz=0', '-p1', '-i', HERE / 'online43.patch'],
               cwd=tree, check=True)
    tx = (out / 'mtk_eth_soc.c').read_text()
    dbg = (out / 'mtk_ppe_debugfs.c').read_text()
    start = tx.index('static netdev_tx_t mtk_start_xmit(')
    end = tx.index('\n}', start)
    assert 'debugfs_create_file("online42", 0400' in dbg and '"6rd_trial"' not in dbg
    assert 'mtk_tx_map(' in tx[start:end] and 'skb_vlan_tag_present(skb)' in tx[start:end]
    print('CONTROL: Online42, no trial registration, mtk_start_xmit -> mtk_tx_map', flush=True)
    assert HOOK in tx[start:tx.index('if (skb_vlan_tag_present(skb)', start)], \
        'no passive observer at mtk_start_xmit entry before VLAN/GSO handling'
    assert tx.count(HOOK) == 1 and tx.replace(HOOK, '') == (BASE / DRV / 'mtk_eth_soc.c').read_text()
    assert 'debugfs_create_file("online43_tx", 0600' in dbg
    assert dbg.count('"online43_tx"') == 1
    for action in ['open', 'read', 'write']:
        assert f'.{action} = online43_{action},' in dbg
    assert '.release = single_release,' in dbg and 'spin_lock_init(&ppe->eth->online43.lock);' in dbg
    guard = dbg[dbg.index('if (index == 1'):dbg.index('debugfs_create_file("entries"')]
    for key in ('soc->version == 2', 'soc->ppe_num == 2', 'soc->hash_offset == 4',
                'mediatek,mt7981-eth', 'MTK_FOE_ENTRY_V2_SIZE',
                'xiaomi,mi-router-ax3000t-ubootmod', '"online43_tx"'):
        assert key in guard, key
    hdr = (out / 'mtk_eth_soc.h').read_text()
    code = hdr[hdr.index('enum online43_result {'):hdr.index('struct mtk_eth {')]
    body = dbg[dbg.index('struct online43_sample {'):dbg.index('static const struct file_operations online43_fops')]
    for forbidden in ('skb_push(', 'skb_pull(', 'skb_store_', 'skb_linearize', 'skb_cow',
                      'skb_put(', 'dev_queue_xmit', 'mtk_w32', 'mtk_r32', 'mtk_foe',
                      'mtk_ppe', 'netdev_tx_t', 'pr_info', 'printk', 'seq_write', '%p'):
        assert forbidden not in body, forbidden
    # Host UAPI may expose AE where 6.12 uses a four-bit reserved field.
    (tree / 'linux').mkdir()
    shutil.copyfile(BASE / 'include/uapi/linux/tcp.h', tree / 'linux/tcp.h')
    (tree / 'state.h').write_text(code)
    (tree / 'observer.h').write_text(body + '\nstatic void entry(struct mtk_eth *eth, '
        'struct net_device *dev, struct sk_buff *skb)\n{\n' + HOOK + '}\n')
    if args.syntax:
        syntax(out)
    exe = tree / 'regression'
    flags = ['-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter',
             '-Wno-sign-compare', '-I', tree]
    if args.sanitize:
        flags += ['-fsanitize=address,undefined', '-fno-sanitize-recover=all', '-fno-pie', '-no-pie']
    sp.run([os.environ.get('CC', 'cc'), *flags, HERE / 'host.c', '-o', exe], check=True)
    sp.run([exe], check=True)


def syntax(out):
    # Only use flags from the matching local kernel. No make, .o or .d writes.
    import shlex
    sdk = HERE.parents[1] / 'sdk/staging_dir'
    cc = sdk / 'toolchain-aarch64_cortex-a53_gcc-14.3.0_musl/bin/aarch64-openwrt-linux-musl-gcc'
    env = dict(os.environ, STAGING_DIR=str(sdk / 'target-aarch64_cortex-a53_musl'))
    for name in ['mtk_eth_soc', 'mtk_ppe_debugfs']:
        line = (BASE / DRV / f'.{name}.o.cmd').read_text().splitlines()[0]
        argv = shlex.split(line.split(':=', 1)[1])
        flags = [a for a in argv[1:argv.index('-c')] if not a.startswith('-Wp,-M')]
        sp.run([cc, *flags, '-I', BASE / DRV, '-fsyntax-only', out / f'{name}.c'],
               cwd=BASE, env=env, check=True)
        print('PASS ARM64 -fsyntax-only:', name, flush=True)


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Запускать без -O / PYTHONOPTIMIZE')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--red', action='store_true')
    parser.add_argument('--syntax', action='store_true')
    parser.add_argument('--sanitize', action='store_true')
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir=HERE) as tmp:
        check(Path(tmp), args.red)
