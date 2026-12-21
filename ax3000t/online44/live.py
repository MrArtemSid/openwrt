import ipaddress
import json
import os
import re
import secrets
import shlex
import subprocess as sp
import sys
import time

if not __debug__ or os.getenv("PPE44_LAB") != "authorized":
    raise SystemExit(
        "Read PPE4.md and set PPE44_LAB=authorized on a dedicated test network"
    )
router = str(ipaddress.IPv4Address(os.environ["PPE44_ROUTER"]))
ssh = [
    "ssh",
    "-oBatchMode=yes",
    "-oStrictHostKeyChecking=yes",
    "-oConnectTimeout=5",
    "root@" + router,
]


def r(cmd, data=None):
    p = sp.run(
        ssh + [cmd], check=False, input=data, text=True, capture_output=True, timeout=12
    )
    if p.returncode:
        raise RuntimeError(f"remote operation failed: {p.returncode}")
    return p.stdout.strip()


if len(sys.argv) < 3 or set(sys.argv[3:]) - {"cap", "check"}:
    raise SystemExit("live.py proxy|slow|sw 6..30 [cap] [check]")
mode = sys.argv[1]
assert mode in ("proxy", "slow", "sw")
dur = int(sys.argv[2])
assert 6 <= dur <= 30
host = "speedtest.selectel.ru"
dst = "2a00:ab00:600:1::5"
assert (
    dst
    in sp.check_output(["dig", "@" + router, "+short", host, "AAAA"], text=True).split()
)
for x in json.loads(
    sp.check_output(["ip", "-6", "-j", "addr", "show", "dev", "wlan0"])
)[0]["addr_info"]:
    src = str(ipaddress.IPv6Address(x["local"]))
    if (
        ipaddress.ip_address(src) in ipaddress.ip_network("2001:470::/32")
        and x["preferred_life_time"] > 180
        and "dev 6in4-henet " in r(f"ip -6 route get {dst} from {src} iif br-lan")
    ):
        break
else:
    raise SystemExit("HE unavailable")
pid = r("/usr/libexec/ax3ctl-net ready")
assert (
    pid.isascii()
    and pid.isdigit()
    and r("cat /sys/module/mt7915e/parameters/wed_enable") == "Y"
)
assert "0x00010000" in r(
    "nft list chain inet ax3ctl mangle_prerouting_lan"
) and "flow add @ft" in r("nft list chain inet fw4 forward")
tag = "a44_" + secrets.token_hex(4)
for _ in range(12):
    port = 41000 + secrets.randbelow(7000)
    if not r(f'grep "sport={port} " /proc/net/nf_conntrack || :'):
        break
else:
    raise SystemExit("ports busy")
a = f'iifname "br-lan" oifname "6in4-henet" ip6 saddr {src} ip6 daddr {dst} tcp sport {port} tcp dport 443 ct direction original'
b = f'iifname "6in4-henet" oifname "br-lan" ip6 saddr {dst} ip6 daddr {src} tcp sport 443 tcp dport {port} ct direction reply'
orig = f"ct original ip6 saddr {src} ct original ip6 daddr {dst} ct original protocol tcp ct original proto-src {port} ct original proto-dst 443"
m = "ct mark 0x10000 meta mark 0x10000"
rules = f"""add table inet {tag}
add set inet {tag} client {{ type ipv6_addr; flags timeout; timeout 65s; }}
add element inet {tag} client {{ {src} }}
add chain inet {tag} pre {{ type filter hook prerouting priority -153; policy accept; }}
"""
if mode != "proxy":
    rules += f"""add rule inet {tag} pre iifname "br-lan" ip6 saddr @client ip6 daddr {dst} tcp sport {port} tcp dport 443 ct direction original ct state new ct status != confirmed tcp flags & (syn | ack | rst | fin) == syn ct mark 0 meta mark 0 counter ct mark set 0x10000
add chain inet {tag} guard {{ type filter hook forward priority -10; policy accept; }}
add rule inet {tag} guard {orig} ct direction original oifname != "6in4-henet" counter drop
add rule inet {tag} guard {orig} ct direction reply iifname != "6in4-henet" counter drop
"""
    for i, d in enumerate((a, b)):
        pre = (
            re.sub('oifname "[^"]+" ', "", d)
            .replace("ip6 saddr " + src, "ip6 saddr @client")
            .replace("ip6 daddr " + src, "ip6 daddr @client")
        )
        rules += f"add rule inet {tag} pre {pre} ct mark 0x10000 meta mark 0 counter meta mark set 0x10000\n"
        state = "established" if i else "{ new, established }"
        rules += f'insert rule inet fw4 forward {d} {orig} ct state {state} {m} counter accept comment "{tag}"\n'
    if mode == "sw":
        rules += f"""add flowtable inet {tag} ft {{ hook ingress priority -5; devices = {{ "br-lan", "phy0-ap0", "phy1-ap0", "6in4-henet" }}; counter; }}
add chain inet {tag} admit {{ type filter hook forward priority 1; policy accept; }}
"""
        for d in (a, b):
            rules += f"add rule inet {tag} admit {d} {orig} ct state established {m} counter flow add @ft\n"
else:
    rules += f'add rule inet {tag} pre iifname "br-lan" ip6 saddr @client ip6 daddr {dst} tcp sport {port} tcp dport 443 counter\n'
cleanup = f'''set -e
for id in $(nft -a list chain inet fw4 forward | awk '/comment "{tag}" # handle [0-9]+$/ {{print $NF}}');do
 nft -a list chain inet fw4 forward | grep -q 'comment "{tag}" # handle '"$id"'$' && nft delete rule inet fw4 forward handle "$id"
done
if nft list table inet {tag} >/dev/null 2>&1;then nft delete table inet {tag};fi'''
r("nft -c -f -", rules)
print(mode, tag, "preflight OK", flush=True)
if "check" in sys.argv:
    sys.exit()
g = r(
    "setsid sh -c "
    + shlex.quote("sleep 70; " + cleanup)
    + " </dev/null >/dev/null 2>&1 & echo $!"
)
assert g.isascii() and g.isdigit() and int(g) > 1
r("kill -0 " + g)


def sample():
    s = r(
        f"""nft list chain inet fw4 forward |grep {tag} || :; nft list table inet {tag}; grep 'sport={port} ' /proc/net/nf_conntrack || :; grep '^cpu ' /proc/stat; grep -E 'MemAvailable' /proc/meminfo; awk '{{print "ticks",$14+$15}}' /proc/{pid}/stat; netstat -ntp |grep ':{port} ' |grep sing-box || :"""
    )
    ct = []
    for line in s.splitlines():
        match = re.search(r"src=(\S+) dst=(\S+) sport=(\d+) dport=443\s", line)
        if (
            match
            and match[3] == str(port)
            and ipaddress.ip_address(match[1]) == ipaddress.ip_address(src)
            and ipaddress.ip_address(match[2]) == ipaddress.ip_address(dst)
        ):
            ct.append(line)
    assert len(ct) == 1
    flags = [
        "HW_OFFLOAD" in ct[0],
        "[OFFLOAD]" in ct[0],
        "mark=65536" in ct[0].split(),
        any(
            f"{pid}/sing-box" in line and f":{port} " in line and "ESTABLISHED" in line
            for line in s.splitlines()
        ),
    ]
    cnt = list(map(int, re.findall(r"counter packets (\d+)", s)))
    cpu = list(map(int, re.search("cpu +(.*)", s)[1].split()))[:8]
    mem = int(re.search(r"MemAvailable: +(\d+)", s)[1])
    ticks = int(re.search(r"ticks (\d+)", s)[1])
    print(flags, cnt, mem, flush=True)
    return flags, cnt, cpu, mem, ticks


p = None
try:
    r("nft -f -", rules)
    if mode != "proxy":
        assert r("nft list chain inet fw4 forward").split("flow add")[0].count(tag) == 2
    start = time.monotonic()
    p = sp.Popen(
        [
            "curl",
            "-q",
            *(["--limit-rate", "2500000"] if "cap" in sys.argv else []),
            "--noproxy",
            "*",
            "--interface",
            src,
            "-6",
            "--http1.1",
            "--local-port",
            str(port),
            "--resolve",
            f"{host}:443:[{dst}]",
            "--max-time",
            str(dur + 5),
            "-s",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code} %{size_download}",
            f"https://{host}/1GB",
        ],
        stdout=sp.PIPE,
        text=True,
    )
    time.sleep(3)
    first = sample()
    time.sleep(dur)
    last = sample()
    out = p.communicate(timeout=6)[0]
    elapsed = time.monotonic() - start
    print("curl", p.returncode, out)
    assert (
        p.returncode in (28, 0)
        and out.startswith("200 ")
        and int(out.split()[1]) > 1000000
    )
    delta = [y - x for x, y in zip(first[2], last[2])]
    total = sum(delta)
    print(
        "Mbps CPU softirq core_share minMemMiB",
        *[
            round(x, 2)
            for x in (
                int(out.split()[1]) * 8 / elapsed / 1e6,
                100 * (total - delta[3] - delta[4]) / total,
                100 * delta[6] / total,
                100 * (last[4] - first[4]) / total,
                min(first[3], last[3]) / 1024,
            )
        ],
    )
    assert (
        first[0] == last[0] == [False, mode == "sw", mode != "proxy", mode == "proxy"]
    )
    assert mode == "proxy" or (
        len(first[1]) >= 7 and len(first[1]) == len(last[1]) and last[1][5:7] == [0, 0]
    )
    if mode != "proxy":
        assert all(
            (0 <= y - x < 6 if mode == "sw" else y - x > 30)
            for x, y in zip(first[1][:2], last[1][:2])
        )
    print("PASS")
finally:
    if p and p.poll() is None:
        p.terminate()
        p.wait()
    r("sh -s", cleanup)
    assert tag not in r("nft list ruleset")
    assert pid == r("/usr/libexec/ax3ctl-net ready")
    print("cleanup OK")
