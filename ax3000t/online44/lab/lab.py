"""PPE4.4: three isolated guests per arm. Serial input only advances barriers."""
import ipaddress
import os
import pathlib
import re
import select
import socket
import subprocess as sp
import sys
import time

KERNEL = pathlib.Path(sys.argv[1])
CASES = {
    'baseline': (2, 2, 41044, 8080, 0x10000),
    'direct': (2, 2, 41044, 8080, 0x10000),
    'packet-protected': (2, 2, 41044, 8080, 0x10000),
    'packet-unknown': (2, 2, 41044, 8080, 0x10000),
    'ct-protected': (2, 2, 41044, 8080, 0x80),
    'ct-unknown': (2, 2, 41044, 8080, 0),
    'unknown': (2, 2, 41044, 8080, 0),
    'protected': (2, 2, 41044, 8080, 0x80),
    'mixed': (2, 2, 41044, 8080, 0x10080),
    'other-client': (3, 2, 41044, 8080, 0x10000),
    'other-server': (2, 3, 41044, 8080, 0x10000),
    'other-sport': (2, 2, 41045, 8080, 0x10000),
    'other-dport': (2, 2, 41044, 8081, 0x10000),
}


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(mode):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    c, d = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    jobs, logs = {}, {}
    deadline = time.monotonic() + 35

    def until(role, token):
        proc = jobs[role]
        while token not in logs[role]:
            left = deadline - time.monotonic()
            require(left > 0 and select.select([proc.stdout], [], [], left)[0],
                    f'{role} timeout waiting for {token}')
            data = os.read(proc.stdout.fileno(), 16384)
            require(data, f'{role} exited before {token}')
            logs[role] += data.decode(errors='replace').replace('\r', '')

    def advance(role):
        jobs[role].stdin.write(b'\n')
        jobs[role].stdin.flush()

    try:
        for role, socks in [('router', [a, c]), ('server', [d]), ('client', [b])]:
            args = ['qemu-system-x86_64', '-accel', 'kvm', '-cpu', 'host',
                    '-smp', '1', '-m', '256', '-nodefaults', '-nographic',
                    '-serial', 'stdio', '-monitor', 'none', '-no-reboot',
                    '-kernel', KERNEL, '-initrd', 'initrd', '-append',
                    f'console=ttyS0,115200 rdinit=/init panic=1 quiet role={role} mode={mode}']
            for i, sock in enumerate(socks):
                mac = {'router': 10, 'client': 20, 'server': 30}[role] + i
                args += ['-netdev', f'socket,id=n{i},fd={sock.fileno()}',
                         '-device', f'e1000,netdev=n{i},mac=52:54:00:00:00:{mac}']
            logs[role] = ''
            jobs[role] = sp.Popen(args, stdin=sp.PIPE, stdout=sp.PIPE, stderr=sp.STDOUT,
                                  pass_fds=[s.fileno() for s in socks])
        for sock in (a, b, c, d):
            sock.close()
        until('router', 'ROUTER-READY\n')
        until('server', 'LISTENING\n')
        until('client', 'CLIENT-READY\n')
        advance('client')
        for n, offset in enumerate((64, 464), 1):
            until('client', f'PAUSE-{offset}\n')
            advance('router')
            until('router', f'SAMPLED-{n}\n')
            advance('client')
        for role in ('client', 'server'):
            until(role, 'DATA-OK 2048000 bytes per direction\n')
        advance('router')
        for role, proc in jobs.items():
            until(role, f'END-{role}-0\n')
            require(proc.wait(timeout=max(0.1, deadline - time.monotonic())) == 0, role)
            logs[role] += proc.stdout.read().decode(errors='replace')
            require(f'START-{role}-{mode}-6.12.112\n' in logs[role], role)
    finally:
        for role, proc in jobs.items():
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            logs[role] += proc.stdout.read().decode(errors='replace')
            pathlib.Path(f'{mode}-{role}.log').write_text(logs[role])
    return logs['router']


def sample(mode, text):
    client, server, sport, dport, mark = CASES[mode]
    src, dst = f'2001:db8:1::{client}', f'2001:db8:2::{server}'
    ct, table = text.strip().split('\n', 1)
    # Offloaded TCP omits the state name in /proc/net/nf_conntrack.
    require(re.search(r'^ipv6\s+10\s+tcp\s+6\s', ct), ct)
    require('[OFFLOAD]' in ct or ('ESTABLISHED' in ct and '[ASSURED]' in ct), ct)
    require(re.search(rf'\bmark={mark}\b', ct), ct)
    require([str(ipaddress.ip_address(a)) for a in re.findall(r'(?:src|dst)=(\S+)', ct)]
            == [src, dst, dst, src], ct)
    require([int(p) for p in re.findall(r'[sd]port=(\d+)', ct)]
            == [sport, dport, dport, sport], ct)
    require(table.lstrip().startswith('table inet lab {'), 'unexpected CT count')
    require('flags offload' not in table and 'HW_OFFLOAD' not in text, 'HW flag')
    flow = re.findall(r'flow (?:add|offload) @ft', table)
    require(len(flow) == int(mode != 'baseline'), 'unexpected flow action count')

    def counters(name, count):
        chain = table.split('chain ' + name + ' {', 1)[1].split('\n\t}', 1)[0]
        if name in ('encap_out', 'encap_post'):
            hook = 'output' if name == 'encap_out' else 'postrouting'
            require(f'hook {hook} ' in chain and re.search(
                r'oifname "eth1" ip saddr 192\.0\.2\.1 ip daddr 192\.0\.2\.2 ip protocol (?:41|ipv6) counter', chain), chain)
        if name == 'transit':
            require('policy drop;' in chain and chain.count('jump admission') == 2, chain)
            require(re.findall(r'ct direction (\w+) [^\n]*counter packets', chain)
                    == ['original', 'reply'], chain)
        hits = list(map(int, re.findall(r'counter packets (\d+)', chain)))
        require(len(hits) == count, chain)
        return hits

    values = counters('transit', 2) + counters('encap_out', 1) + counters('encap_post', 1)
    packet = {'packet-protected': 0x80, 'packet-unknown': 0,
              'ct-protected': 0x10000, 'ct-unknown': 0x10000}.get(mode, mark)
    require([int(v, 0) for v in re.findall(r'meta mark set (\w+)', table)] == [packet, packet],
            'wrong packet mark')
    require(min(counters('fixture', 2)) > 0, 'missing packet marks')
    attempts = counters('admission', len(flow)) if flow else [0]
    return values, attempts[0], '[OFFLOAD]' in ct


def verify(mode, router):
    snapshots = re.findall(r'SAMPLE-([12])\n(.*?)SAMPLED-\1\n', router, re.S)
    require([idx for idx, _ in snapshots] == ['1', '2'], 'missing samples')
    (a, tries1, sw1), (b, tries2, sw2) = [sample(mode, text) for _, text in snapshots]
    delta = [y - x for x, y in zip(a, b)]
    print(mode, 'FWD-out/in,OUT41,POST41', a, '->', b, 'delta', delta,
          'pre-flow', (tries1, tries2), 'SW', (sw1, sw2), 'HW no', flush=True)
    fast = mode == 'direct'
    require(min(a) > 0 and min(delta[2:]) >= 400, 'no outer 41 progress')
    require(sw1 == sw2 == fast, 'incorrect software admission')
    require(0 < tries1 == tries2 if fast else tries1 == tries2 == 0, 'pre-flow guard')
    require(all((0 <= n <= 5 if fast else n > 50) for n in delta[:2]), 'forward deltas')
    print(mode, '2048000 bytes/dir + EOF PASS', flush=True)


for name in CASES:
    verify(name, run(name))
print(f'PPE4.4 PASS {len(CASES)}/{len(CASES)}')
