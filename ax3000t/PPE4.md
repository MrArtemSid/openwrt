# AX3000T: passive diagnostics and selective SIT forwarding

These are optional experiments, not part of the default OpenWrt build.
No firmware, personal profiles, router logs or subscriptions are included.
PPE4.4 is a userspace experiment on PPE4.3, not another kernel image.

## Kernel source sequence

From this directory, point `K` at a disposable **PPE3** Linux 6.12.112
source tree (including patches 993 through 995, see [PPE3](PPE3.md)).
Do not boot intermediate trees: PPE3 exposes a transmit trial.

```sh
set -eu
: "${K:?set K to the absolute PPE3 kernel tree path}"
patch --batch --fuzz=0 -p1 -d "$K" < ppe4/revoke.patch
cp ppe4/flow/ppe4_shadow.h "$K/net/netfilter/"
patch --batch --fuzz=0 -p1 -d "$K" < ppe4/flow/builtin.patch
patch --batch --fuzz=0 -p1 -d "$K" < online42/online.patch
ln -s "$K" online42/linux-6.12.112
python3 online42/test.py
python3 online43/egress/test.py --sanitize
patch --batch --fuzz=0 -p1 -d "$K" < online43/egress/online43.patch
unlink online42/linux-6.12.112
```

The shadow hook counts candidates without altering the verdict. Online42
removes the trial registration and samples PPE1 IB1 words, not traffic
counters. See [egress](online43/egress/README.md) for the passive TX hook.
The optional `online43-wed` init script and `ppe42-sample` helper are not
automatically installed. The WED guard is for a single boot. Never unload
the radio over Wi-Fi. [Performance tools](online43/perf/README.md) measure
CPU and memory; software WAN counters can miss hardware-forwarded traffic.

## PPE4.4

Run the [offline QEMU regression](online44/lab/README.md) first. Its image
directory needs the named kernel and rootfs plus local `base/` and `pkgs/`
APK repositories with signed indexes and dependency closure for kmod-sit
and ip-full. No router or production policy is needed for this test.

`online44/live.py` is a site-specific reproducer for a dedicated lab, not
an installer. It assumes wlan0, OpenWrt fw4, AX3CTL, a routed HE source,
WED, the interface names in the script and key-based root SSH with a pinned
host key. Only use it with permission to make a transient direct exception
for one HTTPS connection to the pinned public Selectel speed test server.
Reserve mark 0x10000 for direct traffic. Do not run during policy changes,
firewall reloads or with concurrent operators. Use an independent management
path. Never run with Python assertions disabled.

```sh
export PPE44_ROUTER=192.0.2.1  # replace with the lab gateway
export PPE44_LAB=authorized
python3 online44/live.py sw 10 cap check
```

`check` only validates the generated rules. Omitting it starts a bounded
download. Modes: `proxy` observes the existing transparent socket, `slow`
allows the exact SIT tuple before the generic fw4 flow action, `sw` adds
a software flowtable for the same policy. `cap` limits curl to 2.5 MB/s.
A separate 70-second cleanup complements normal teardown. Verify the printed
random tag is absent from nftables afterwards. Expiring a set alone does
not revoke an established flow. Do not publish raw debug output.

On MT7981, using only the 5 GHz AP and SIT as ingress devices left one
FORWARD direction active despite [OFFLOAD]. Including br-lan, both APs and
SIT produced flat counters in both directions (1 and 2 packets), without
[HW_OFFLOAD]. This is not hardware encapsulation. A pair of short runs at
17.02 and 17.23 Mbit/s measured 7.74% CPU without and 8.66% with software
offload. No clear CPU saving was demonstrated. A separate 86.02 Mbit/s
TPROXY-to-direct run measured 69.29% CPU; it is not rate-matched or a
measurement of encrypted proxy throughput. No permanent SIT bypass follows
from these results.
