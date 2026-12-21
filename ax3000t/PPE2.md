# PPE2: isolated wired MT7981 experiment

Two separate FITs: `initramfs-recovery.itb` is RAM-only. The `squashfs-sysupgrade.itb` variant is persistent and uses the sysupgrade config with RD_XZ disabled. For the latter use the README ImageBuilder recipe with the patched sysupgrade kernel `Image.ppe2` and `ppe2-sysupgrade-marker` as `overlay/etc/ax3000t-build`. Check board, backup and recovery access first; run `sysupgrade -T` without force. Neither variant automatically binds home HE flows.

Base: ax3000t-25.12.6-ppe1. Apply 993 then 994 after 991/992. Use the README recovery kernel configuration (RD_XZ=y), copy its Image to Image.ppe2-recovery, then run `bash openwrt/ax3000t/recovery.sh ppe2` from the workspace. Do not mix the lab kernel with a PPE1 sysupgrade. Run `python3 openwrt/ax3000t/test-ppe2.py linux-6.12.112` for host checks (mock bucket, no hardware).

Use the trial only on a disconnected AX3000T U-Boot mod, preferably booted in RAM. The trial writes hardware forwarding entries directly, outside netfilter authorization and conntrack lifetime. Do not attach the ISP or home LAN. It does not configure the network, resolve neighbors or follow route changes. No real HE endpoints, no Wi-Fi, no automatic binding. `ppe0` only. The five-second sleep is not a hardware watchdog. Reboot the isolated lab if teardown fails.

## Fixed fixture

Use standalone ports, no bridge, VLAN, NAT, other offload or competing traffic. Set these temporary lab addresses and routes on isolated equipment only:

| Node | MAC | Addresses |
|---|---|---|
| Client on lan2 (DSA 1) | 02:00:00:00:01:02 | 2001:db8:1::2/64 via 2001:db8:1::1 |
| Router lan2 | 02:00:00:00:01:01 | 2001:db8:1::1/64 |
| Router wan (DSA 0) | 02:00:00:00:02:01 | 192.0.2.1/24 |
| SIT peer on wan | 02:00:00:00:02:02 | 192.0.2.2/24, 2001:db8:2::2/64 on SIT |

Use point-to-point SIT endpoints 192.0.2.1 and 192.0.2.2, TTL 64, DF, TOS zero, MTU 1480. Route 2001:db8:2::/64 through SIT on router, 2001:db8:1::/64 through SIT on peer. Allow IPv4 protocol 41 only between peers and established replies to the exact forwarded TCP test. No other forwarding. Use a sustained bidirectional TCP stream 2001:db8:1::2 port 48080 to 2001:db8:2::2 port 8080, payload chunks <=1200, no ECN. Verify software traffic and both UNB entries before trying hardware. Keep endpoint captures running.

From a second console observe `/sys/kernel/debug/ppe0/bind` and `entries` before, during and after a privileged `printf 'lab-only-5s\n' > /sys/kernel/debug/ppe0/6rd_trial`. The write blocks; a missing, busy or ambiguous candidate must fail. Check the two type-7 BND records, increasing per-direction packets/bytes, external IPv4 checksum, TTL and endpoints, inner hop limit, intact data, then disappearance of both bindings. A BND alone is not success. No [HW_OFFLOAD] is expected for this direct experiment. Check foreign outer sources, fragmentation, PMTU, collisions and policy revocation separately before considering a production implementation. Do not generalize a passing fixture to public HE traffic.
