#!/bin/sh
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mknod /dev/null c 1 3 || :
exec </dev/console >/dev/console 2>&1
set -eu
trap 'echo END-$role-$?; poweroff -f' EXIT
for arg in $(cat /proc/cmdline); do
 case $arg in role=*) role=${arg#role=};; mode=*) mode=${arg#mode=};; esac
done
echo START-$role-$mode-$(uname -r)
client=2001:db8:1::2
server=2001:db8:2::2
sport=41044
dport=8080
mark=0x10000
case $mode in
 baseline|direct) ;;
 packet-protected) packet=0x80 ;;
 packet-unknown) packet=0 ;;
 ct-protected) mark=0x80; packet=0x10000 ;;
 ct-unknown) mark=0; packet=0x10000 ;;
 unknown) mark=0 ;;
 protected) mark=0x80 ;;
 mixed) mark=0x10080 ;;
 other-client) client=2001:db8:1::3 ;;
 other-server) server=2001:db8:2::3 ;;
 other-sport) sport=41045 ;;
 other-dport) dport=8081 ;;
 *) exit 2 ;;
esac
packet=${packet:-$mark}
for i in e1000 ip_tunnel tunnel4 sit; do insmod /lib/modules/*/$i.ko; done
ip link set lo up
# e1000 can report admin UP before carrier. Avoid racing boot-time ND/ARP.
up() {
 ip link set "$1" up
 until [ "$(cat /sys/class/net/"$1"/carrier)" = 1 ]; do sleep 1; done
}
up eth0
if [ "$role" = router ]; then
 up eth1
 echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
 ip -6 addr add 2001:db8:1::1/64 dev eth0 nodad
 ip addr add 192.0.2.1/24 dev eth1
 ip -6 neigh replace "$client" lladdr 52:54:00:00:00:20 nud permanent dev eth0
 ip neigh replace 192.0.2.2 lladdr 52:54:00:00:00:30 nud permanent dev eth1
 ip link add sitlab type sit remote 192.0.2.2 local 192.0.2.1 ttl 64
 ip link set sitlab up
 ip -6 route add 2001:db8:2::/64 dev sitlab
 for i in libcrc32c nfnetlink nf_defrag_ipv4 nf_defrag_ipv6 nf_conntrack nf_tables nft_ct nf_nat nf_flow_table nf_flow_table_inet nft_flow_offload; do insmod /lib/modules/*/$i.ko; done
 # The slow-path firewall allows only this fixture. It is not the offload policy.
 out="iifname eth0 oifname sitlab ip6 saddr $client ip6 daddr $server tcp sport $sport tcp dport $dport ct direction original"
 back="iifname sitlab oifname eth0 ip6 saddr $server ip6 daddr $client tcp sport $dport tcp dport $sport ct direction reply"
 outer='oifname eth1 ip saddr 192.0.2.1 ip daddr 192.0.2.2 ip protocol 41 counter'
 nft -f - <<EOF
table inet lab {
 flowtable ft { hook ingress priority 0; devices = { eth0, eth1, sitlab }; counter; }
 chain admission { }
 chain fixture {
  type filter hook forward priority -1; policy accept;
  $out ct state new ct mark 0 ct mark set $mark
  $out meta mark 0 meta mark set $packet counter
  $back meta mark 0 meta mark set $packet counter
 }
 chain transit {
  type filter hook forward priority 0; policy drop;
  $out ct state { new, established } counter jump admission
  $back ct state established counter jump admission
  $out ct state { new, established } accept
  $back ct state established accept
 }
 chain encap_out { type filter hook output priority 0; policy accept; $outer; }
 chain encap_post { type filter hook postrouting priority 0; policy accept; $outer; }
}
EOF
 if [ "$mode" != baseline ]; then
  # The same immutable original tuple must match even when a reply arrives first.
  nft 'add rule inet lab admission meta l4proto tcp ct state established ct mark 0x10000 meta mark 0x10000 ct original ip6 saddr 2001:db8:1::2 ct original ip6 daddr 2001:db8:2::2 ct original proto-src 41044 ct original proto-dst 8080 counter flow add @ft'
 fi
 echo ROUTER-READY
 for n in 1 2; do
  read -r go
  echo SAMPLE-$n
  grep -F "dport=$dport " /proc/net/nf_conntrack
  nft list table inet lab
  echo SAMPLED-$n
 done
 read -r go
elif [ "$role" = server ]; then
 ip addr add 192.0.2.2/24 dev eth0
 ip neigh replace 192.0.2.1 lladdr 52:54:00:00:00:11 nud permanent dev eth0
 ip link add sitlab type sit remote 192.0.2.1 local 192.0.2.2 ttl 64
 ip link set sitlab up
 ip -6 addr add "$server/64" dev sitlab nodad
 ip -6 route add 2001:db8:1::/64 dev sitlab
 /tcp server "$client" "$server" "$sport" "$dport"
else
 ip -6 addr add "$client/64" dev eth0 nodad
 ip -6 neigh replace 2001:db8:1::1 lladdr 52:54:00:00:00:10 nud permanent dev eth0
 ip -6 route add default via 2001:db8:1::1 dev eth0
 echo CLIENT-READY
 read -r go
 /tcp client "$client" "$server" "$sport" "$dport"
fi
