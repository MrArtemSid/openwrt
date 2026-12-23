#!/usr/bin/env bash
# Local syntax/static and mock integration tests for the ppe6rd controller.
set -u

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/.." && pwd)
FILES="$ROOT/files"
CTRL="$FILES/usr/sbin/ppe6rd-controller"
LIB="$FILES/usr/lib/ppe6rd"
HOLDER="$LIB/lease-holder"
MOCK="$HERE/mock"

PASS=0
FAIL=0
TMPROOT=${TMPDIR:-/tmp}
SB=

ok() { PASS=$((PASS + 1)); printf 'PASS %s\n' "$1"; }
bad() { FAIL=$((FAIL + 1)); printf 'FAIL %s%s\n' "$1" "${2:+: $2}"; }
die() { printf 'FATAL: %s\n' "$*" >&2; exit 1; }

cleanup_sb() {
	if [ -n "${DPID:-}" ] && kill -0 "$DPID" 2>/dev/null; then
		kill -TERM "$DPID" 2>/dev/null || :
		for _ in $(seq 1 20); do
			kill -0 "$DPID" 2>/dev/null || break
			sleep 0.1
		done
		kill -KILL "$DPID" 2>/dev/null || :
	fi
	if [ -n "${EPID:-}" ] && kill -0 "$EPID" 2>/dev/null; then
		kill -TERM "$EPID" 2>/dev/null || :
		wait "$EPID" 2>/dev/null || :
	fi
	DPID=
	EPID=
	if [ -n "${SB:-}" ] && [ -d "$SB" ]; then
		rm -rf "$SB"
	fi
	SB=
}
trap 'cleanup_sb' EXIT

make_cfg() { # path enabled lease
	cat > "$1" <<EOF
config ppe6rd 'main'
	option enabled '$2'
	option lan_iface 'br-lan'
	option sit_iface '6in4-henet'
	option source_ipv6 '2001:470:1f00:1::2'
	option dest_ipv6 '2001:db8::443'
	option client_mac '02:00:00:00:00:01'
	option source_port '49061'
	option dest_port '443'
	option lease_seconds '${3:-5}'
	option poll_interval '1'
	option retry_interval '1'
EOF
}

setup_sb() { # enabled lease
	cleanup_sb
	SB=$(mktemp -d "$TMPROOT/ppe6rd-test.XXXXXX") || die "mktemp failed"
	mkdir -p "$SB/mockstate" "$SB/sysfs" "$SB/debugfs" "$SB/run" "$SB/lock" \
		"$SB/sys_module/nft_flow_offload" "$SB/sysctl" \
		"$SB/class_net/br-lan" "$SB/class_net/6in4-henet"
	: > "$SB/debugfs/ppe53"
	printf 'blocked\n' > "$SB/sysfs/status"
	printf '0\n' > "$SB/sysfs/enable"
	printf '0\n' > "$SB/sysfs/active_flows"
	printf '0\n' > "$SB/sysfs/last_error"
	printf 'id=0 errno=0 reason=idle detail=none\n' > "$SB/sysfs/last_probe"
	printf 'blocked=1 devices=4 slots=4 flow4=1 flow6=0 nft_chain=0 unknown=0 inet_module=0 dummy=0\n' > "$SB/sysfs/ingress"
	printf '1\n' > "$SB/sysctl/nf_conntrack_checksum"
	printf '0\n' > "$SB/sysctl/nf_conntrack_tcp_loose"
	printf '0\n' > "$SB/sysctl/nf_conntrack_tcp_be_liberal"
	printf '0\n' > "$SB/sysctl/nf_conntrack_tcp_ignore_invalid_rst"
	printf '776\n' > "$SB/class_net/6in4-henet/type"
	printf '1\n' > "$SB/class_net/br-lan/type"
	printf '1\n' > "$SB/fw4.state"
	printf '0000000000000000 T nf_flowtable_protected_active\n' > "$SB/kallsyms"
	printf 'symbol protected_mark stub\n' > "$SB/nft_flow_offload.ko"
	printf 'ipv6     10 tcp      6 431999 ESTABLISHED src=2001:470:1f00:1::2 dst=2001:db8::443 sport=49061 dport=443 packets=10 bytes=1000 src=2001:db8::443 dst=2001:470:1f00:1::2 sport=443 dport=49061 packets=8 bytes=900 [ASSURED] mark=911361078 zone=0 use=2\n' > "$SB/nf_conntrack"
	make_cfg "$SB/config" "${1:-1}" "${2:-5}"
	export MOCK_STATE="$SB/mockstate"
	export MOCK_SYSFS="$SB/sysfs"
	export MOCK_LOG="$SB/logger.log"
	export PPE6RD_CONFIG="$SB/config"
	export PPE6RD_LIB_DIR="$LIB"
	export PPE6RD_HOLDER="$HOLDER"
	export PPE6RD_SYSFS_DIR="$SB/sysfs"
	export PPE6RD_DEBUGFS_NODE="$SB/debugfs/ppe53"
	export PPE6RD_CONNTRACK="$SB/nf_conntrack"
	export PPE6RD_RUN_DIR="$SB/run"
	export PPE6RD_LOCK_DIR="$SB/lock"
	export PPE6RD_FW4_LOCK="$SB/fw4.lock"
	export PPE6RD_FW4_STATE="$SB/fw4.state"
	export PPE6RD_SYS_MODULE_DIR="$SB/sys_module"
	export PPE6RD_KALLSYMS="$SB/kallsyms"
	export PPE6RD_MODULE_FILE="$SB/nft_flow_offload.ko"
	export PPE6RD_SYSCTL_DIR="$SB/sysctl"
	export PPE6RD_SYS_CLASS_NET="$SB/class_net"
	export PPE6RD_PATH="$MOCK:/usr/sbin:/usr/bin:/sbin:/bin"
	: > "$MOCK_LOG"
	EPID=
	( exec python3 "$MOCK/engine_watch.py" ) &
	EPID=$!
}

state_field() {
	[ -r "$SB/run/status" ] || return 0
	awk -v k="$1" 'index($0, k "=") == 1 { print substr($0, length(k) + 2); exit }' "$SB/run/status"
}

wait_state() { # expected timeout_ticks
	local want=$1 n=${2:-100} i=0
	while [ "$i" -lt "$n" ]; do
		[ "$(state_field state)" = "$want" ] && return 0
		sleep 0.1
		i=$((i + 1))
	done
	return 1
}

wait_until() { # shell condition string timeout ticks
	local cond=$1 n=${2:-100} i=0
	while [ "$i" -lt "$n" ]; do
		eval "$cond" && return 0
		sleep 0.1
		i=$((i + 1))
	done
	return 1
}

start_daemon() {
	"$CTRL" run >"$SB/daemon.out" 2>"$SB/daemon.err" &
	DPID=$!
	wait_until '[ -s "$SB/run/daemon.pid" ] && [ "$(cat "$SB/run/daemon.pid")" = "$DPID" ]' 50 || true
}

stop_daemon() {
	if [ -n "${DPID:-}" ] && kill -0 "$DPID" 2>/dev/null; then
		kill -TERM "$DPID" 2>/dev/null || :
		for _ in $(seq 1 60); do
			kill -0 "$DPID" 2>/dev/null || break
			sleep 0.1
		done
		kill -KILL "$DPID" 2>/dev/null || :
		wait "$DPID" 2>/dev/null || :
	fi
	DPID=
}

# ---------------------------------------------------------------- static
printf '== static ==\n'
for f in "$CTRL" "$HOLDER" "$FILES/etc/init.d/ppe6rd" "$ROOT/install.sh"; do
	if sh -n "$f"; then ok "sh -n $(basename "$f")"; else bad "sh -n $(basename "$f")"; fi
done
if bash -n "$CTRL" && bash -n "$HOLDER"; then ok "bash -n scripts"; else bad "bash -n scripts"; fi
for a in "$LIB/parse-config.awk" "$LIB/ct-strict.awk"; do
	if awk -f "$a" /dev/null >/dev/null 2>&1 || [ $? -eq 1 ]; then
		ok "awk parse $(basename "$a")"
	else
		bad "awk parse $(basename "$a")"
	fi
done

# Default config is valid and disabled.
T=$(mktemp -d "$TMPROOT/ppe6rd-cfg.XXXXXX")
cp "$FILES/etc/config/ppe6rd" "$T/default"
PPE6RD_CONFIG="$T/default" PPE6RD_LIB_DIR="$LIB" sh "$CTRL" check-config && ok "default config valid" || bad "default config valid"
grep -q "option enabled '0'" "$FILES/etc/config/ppe6rd" && ok "default enabled=0" || bad "default enabled=0"

# Validation rejects unsafe/bad values.
make_cfg "$T/good" 1 5
PPE6RD_CONFIG="$T/good" PPE6RD_LIB_DIR="$LIB" sh "$CTRL" check-config && ok "enabled config valid" || bad "enabled config valid"
sed 's/49061/49062/' "$T/good" > "$T/badport"
if PPE6RD_CONFIG="$T/badport" PPE6RD_LIB_DIR="$LIB" sh "$CTRL" check-config >/dev/null 2>&1; then bad "reject fixed source port"; else ok "reject fixed source port"; fi
sed 's/2001:470:1f00:1::2/2001:db8::1/' "$T/good" > "$T/badsrc"
if PPE6RD_CONFIG="$T/badsrc" PPE6RD_LIB_DIR="$LIB" sh "$CTRL" check-config >/dev/null 2>&1; then bad "reject non-HE source"; else ok "reject non-HE source"; fi
sed 's/2001:db8::443/fe80::1/' "$T/good" > "$T/baddst"
if PPE6RD_CONFIG="$T/baddst" PPE6RD_LIB_DIR="$LIB" sh "$CTRL" check-config >/dev/null 2>&1; then bad "reject link-local dest"; else ok "reject link-local dest"; fi
sed "s/option enabled '1'/option enabled '1'\n\toption bogus 'x'/" "$T/good" > "$T/badopt"
if PPE6RD_CONFIG="$T/badopt" PPE6RD_LIB_DIR="$LIB" sh "$CTRL" check-config >/dev/null 2>&1; then bad "reject unknown option"; else ok "reject unknown option"; fi
sed "s/02:00:00:00:00:01/01:00:5e:00:00:01/" "$T/good" > "$T/badmac"
if PPE6RD_CONFIG="$T/badmac" PPE6RD_LIB_DIR="$LIB" sh "$CTRL" check-config >/dev/null 2>&1; then bad "reject multicast MAC"; else ok "reject multicast MAC"; fi
sed "s/2001:db8::443/2001:db8::443'; rm -f x; echo '/" "$T/good" > "$T/inject"
if PPE6RD_CONFIG="$T/inject" PPE6RD_LIB_DIR="$LIB" sh "$CTRL" check-config >/dev/null 2>&1; then bad "reject injection"; else ok "reject injection"; fi

# Render placeholders and real nft parse/apply/cleanup in a user+net namespace.
PPE6RD_CONFIG="$T/good" PPE6RD_LIB_DIR="$LIB" sh "$CTRL" render > "$T/rules.nft" || bad "render"
if grep -q '@[A-Z_]*@' "$T/rules.nft"; then bad "no unresolved placeholders"; else ok "no unresolved placeholders"; fi
if grep -q 'ct mark set 0x36524436' "$T/rules.nft" && grep -q 'comment "ppe6rd:mark-syn"' "$T/rules.nft"; then ok "render marker rules"; else bad "render marker rules"; fi
if command -v unshare >/dev/null 2>&1 && unshare -Urn true 2>/dev/null; then
	cat > "$T/base.nft" <<'EOF'
table inet fw4 {
  chain forward {
    type filter hook forward priority filter; policy drop;
    meta l4proto { tcp, udp } flow add @ft
    ct state vmap { established : accept, related : accept } comment "!fw4: Handle forwarded flows"
  }
  flowtable ft {
    hook ingress priority filter
    devices = { "6in4-henet", "lan2", "wan" }
    flags offload
    counter
  }
}
EOF
	if unshare -Urn sh -c '
		set -e
		nft -f '"$T"'/base.nft
		nft -c -f '"$T"'/rules.nft
		nft -f '"$T"'/rules.nft
		nft -a list chain inet fw4 forward > '"$T"'/chain.out
		nft -a list table inet ppe6rd > '"$T"'/table.out
		nft list flowtable inet fw4 ft > '"$T"'/ft.out
		nft list ruleset > '"$T"'/ruleset.out
	' >/dev/null 2>&1; then
		ok "nft real parse/apply"
	else
		bad "nft real parse/apply"
	fi
	if grep -q 'comment "ppe6rd" # handle ' "$T/chain.out" 2>/dev/null && [ "$(grep -c 'comment "ppe6rd" # handle ' "$T/chain.out")" = 3 ]; then
		ok "nft real 3 tagged forward rules"
	else
		bad "nft real 3 tagged forward rules"
	fi
	if grep -q 'flag.*offload\|flags offload' "$T/ft.out" 2>/dev/null; then ok "nft real flowtable"; else bad "nft real flowtable"; fi
	if grep -q 'comment "ppe6rd:' "$T/table.out" 2>/dev/null; then ok "nft real table comments"; else bad "nft real table comments"; fi
	# Cleanup by handle using the same awk expression as the controller.
	if unshare -Urn sh -c '
		set -e
		nft -f '"$T"'/base.nft
		nft -f '"$T"'/rules.nft
		for h in $(nft -a list chain inet fw4 forward | awk -v tag=ppe6rd '\''index($0, "comment \"" tag "\" # handle ") > 0 { print $NF }'\''); do
			nft delete rule inet fw4 forward handle "$h"
		done
		nft delete table inet ppe6rd
		nft -a list chain inet fw4 forward | grep -q "comment \"ppe6rd\" # handle " && exit 1
		nft list table inet ppe6rd >/dev/null 2>&1 && exit 1
		exit 0
	' >/dev/null 2>&1; then
		ok "nft real handle cleanup"
	else
		bad "nft real handle cleanup"
	fi
else
	ok "nft real test skipped (no unshare -Urn)"
fi
rm -rf "$T"

# ct-strict awk parser direct tests.
CT="$T.c"; mkdir -p "$CT"
LINE='ipv6 10 tcp 6 431999 ESTABLISHED src=2001:470:1f00:1::2 dst=2001:db8::443 sport=49061 dport=443 packets=10 bytes=1000 src=2001:db8::443 dst=2001:470:1f00:1::2 sport=443 dport=49061 packets=8 bytes=900 [ASSURED] mark=911361078 zone=0 use=2'
printf '%s\n' "$LINE" > "$CT/ok"
awk -f "$LIB/ct-strict.awk" -v want_src=2001:470:1f00:1::2 -v want_dst=2001:db8::443 -v want_sport=49061 -v want_dport=443 -v want_mark=911361078 "$CT/ok" && ok "ct-strict exact tuple" || bad "ct-strict exact tuple"
sed 's/mark=911361078/mark=0/' "$CT/ok" > "$CT/badmark"
if awk -f "$LIB/ct-strict.awk" -v want_src=2001:470:1f00:1::2 -v want_dst=2001:0430:0443 -v want_sport=49061 -v want_dport=443 -v want_mark=911361078 "$CT/badmark"; then bad "ct-strict requires mark"; else ok "ct-strict requires mark"; fi
sed 's/\[ASSURED\]//' "$CT/ok" > "$CT/noassured"
if awk -f "$LIB/ct-strict.awk" -v want_src=2001:470:1f00:1::2 -v want_dst=2001:db8::443 -v want_sport=49061 -v want_dport=443 -v want_mark=911361078 "$CT/noassured"; then bad "ct-strict requires assured"; else ok "ct-strict requires assured"; fi
sed 's/ESTABLISHED/TIME_WAIT/' "$CT/ok" > "$CT/tw"
if awk -f "$LIB/ct-strict.awk" -v want_src=2001:470:1f00:1::2 -v want_dst=2001:db8::443 -v want_sport=49061 -v want_dport=443 -v want_mark=911361078 "$CT/tw"; then bad "ct-strict requires established"; else ok "ct-strict requires established"; fi
sed 's/\[ASSURED\]/[ONLY]/' "$CT/ok" > "$CT/off"
sed -i 's/\[ONLY\]/[ASSURED] [OFFLOAD]/' "$CT/off"
if awk -f "$LIB/ct-strict.awk" -v want_src=2001:470:1f00:1::2 -v want_dst=2001:db8::443 -v want_sport=49061 -v want_dport=443 -v want_mark=911361078 "$CT/off"; then bad "ct-strict rejects offload"; else ok "ct-strict rejects offload"; fi
rm -rf "$CT"

# ---------------------------------------------------------------- install overlay
printf '== install ==\n'
IROOT=$(mktemp -d "$TMPROOT/ppe6rd-inst.XXXXXX")
"$ROOT/install.sh" --root "$IROOT" >/dev/null && ok "install overlay" || bad "install overlay"
for p in /usr/sbin/ppe6rd-controller /usr/lib/ppe6rd/lease-holder /usr/lib/ppe6rd/parse-config.awk /usr/lib/ppe6rd/ct-strict.awk /usr/lib/ppe6rd/nft.ruleset.template /etc/init.d/ppe6rd /etc/config/ppe6rd /etc/rc.d/S97ppe6rd /etc/rc.d/K10ppe6rd; do
	[ -e "$IROOT$p" ] || bad "installed $p"
done
[ -x "$IROOT/usr/sbin/ppe6rd-controller" ] && [ -x "$IROOT/usr/lib/ppe6rd/lease-holder" ] && ok "install modes" || bad "install modes"
[ "$(stat -c %a "$IROOT/etc/config/ppe6rd")" = 600 ] && ok "config mode 600" || bad "config mode 600"
grep -q "option enabled '0'" "$IROOT/etc/config/ppe6rd" && ok "installed default disabled" || bad "installed default disabled"
printf 'keep\n' > "$IROOT/etc/config/ppe6rd"
"$ROOT/install.sh" --root "$IROOT" >/dev/null 2>&1
grep -qx 'keep' "$IROOT/etc/config/ppe6rd" && ok "install preserves config" || bad "install preserves config"
rm -rf "$IROOT"

# ---------------------------------------------------------------- mock: disabled
printf '== mock integration ==\n'
setup_sb 0 5
grep -q "option enabled '0'" "$SB/config" || bad "disabled config"
start_daemon
wait_until '[ "$(state_field state)" = "disabled" ]' 50 || true
if [ "$(state_field state)" = disabled ] && [ "$(cat "$SB/sysfs/enable")" = 0 ] && [ ! -e "$SB/mockstate/table_present" ]; then
	ok "disabled daemon stays closed"
else
	bad "disabled daemon stays closed" "state=$(state_field state) gate=$(cat "$SB/sysfs/enable")"
fi
stop_daemon
[ "$(cat "$SB/sysfs/enable")" = 0 ] && ok "disabled stop cleanup" || bad "disabled stop cleanup"

# ---------------------------------------------------------------- mock: fail preflight
setup_sb 1 5
rm -f "$SB/sys_module/nft_flow_offload/.keep" 2>/dev/null || true
rmdir "$SB/sys_module/nft_flow_offload"
start_daemon
wait_until '[ "$(state_field state)" = "failed" ]' 50 || true
if [ "$(state_field state)" = failed ] && printf '%s' "$(state_field error)" | grep -q 'preflight_module_not_loaded'; then
	ok "missing flowtable protection fails closed"
else
	bad "missing flowtable protection fails closed" "state=$(state_field state) err=$(state_field error)"
fi
[ "$(cat "$SB/sysfs/enable")" = 0 ] && [ ! -e "$SB/mockstate/table_present" ] && ok "preflight failure leaves gate/rules clean" || bad "preflight failure leaves gate/rules clean"
stop_daemon

# ---------------------------------------------------------------- mock: happy lease + firewall reload
setup_sb 1 5
start_daemon
wait_until '[ "$(state_field state)" = "active" ]' 80 || true
if [ "$(state_field state)" = active ] && [ "$(cat "$SB/sysfs/enable")" = 1 ] && [ -e "$SB/mockstate/table_present" ] && [ "$(grep -c 'comment "ppe6rd"' "$SB/mockstate/fw4_rules")" = 3 ]; then
	ok "lease active with 3 scoped rules"
else
	bad "lease active with 3 scoped rules" "state=$(state_field state) gate=$(cat "$SB/sysfs/enable") rules=$(cat "$SB/mockstate/fw4_rules" 2>/dev/null | wc -l)"
fi
# Simulate fw4 reload dropping the inserted rules.
: > "$SB/mockstate/fw4_rules"
wait_until '[ "$(state_field state)" = "failed" ] && [ ! -e "$SB/mockstate/table_present" ] && [ "$(cat "$SB/sysfs/enable")" = 0 ]' 80 || true
if [ "$(state_field state)" = failed ] && printf '%s' "$(state_field error)" | grep -q 'firewall_fw4_rules_wrong'; then
	ok "fw4 reload detected fail closed"
else
	bad "fw4 reload detected fail closed" "state=$(state_field state) err=$(state_field error)"
fi
if [ ! -e "$SB/mockstate/table_present" ] && [ "$(cat "$SB/sysfs/enable")" = 0 ]; then
	ok "fw4 reload cleanup removes table/gate"
else
	bad "fw4 reload cleanup removes table/gate"
fi
stop_daemon
if [ ! -e "$SB/mockstate/table_present" ] && [ "$(cat "$SB/sysfs/enable")" = 0 ]; then
	ok "stop cleanup after failure"
else
	bad "stop cleanup after failure"
fi

# ---------------------------------------------------------------- mock: lease refresh
setup_sb 1 5
start_daemon
wait_until '[ "$(state_field state)" = "active" ]' 80 || true
# Wait for one full configured lease (5s) to close and re-arm.
wait_until '[ "$(awk "/state=active lease=1/ {n++} END {print n+0}" "$MOCK_LOG" 2>/dev/null)" -ge 2 ]' 160 || true
if [ "$(awk '/state=active lease=1/ {n++} END {print n+0}' "$MOCK_LOG" 2>/dev/null)" -ge 2 ] && grep -q 'state=waiting' "$MOCK_LOG"; then
	ok "lease refresh closes gate and re-arms"
else
	bad "lease refresh closes gate and re-arms" "$(tail -5 "$MOCK_LOG" 2>/dev/null)"
fi
if grep -q '2001:470\|2001:db8\|02:00:00' "$MOCK_LOG"; then
	bad "logs hide configured addresses"
else
	ok "logs hide configured addresses"
fi
stop_daemon
[ "$(cat "$SB/sysfs/enable")" = 0 ] && [ ! -e "$SB/mockstate/table_present" ] && ok "signal stop cleanup" || bad "signal stop cleanup"

# ---------------------------------------------------------------- mock: SIGKILL crash cleanup
setup_sb 1 5
start_daemon
wait_until '[ "$(state_field state)" = "active" ]' 80 || true
if [ "$(state_field state)" = active ]; then
	kill -KILL "$DPID" 2>/dev/null || :
	wait "$DPID" 2>/dev/null || :
	DPID=
	wait_until '[ ! -e "$SB/mockstate/table_present" ] && [ "$(cat "$SB/sysfs/enable")" = 0 ]' 120 || true
	if [ ! -e "$SB/mockstate/table_present" ] && [ "$(cat "$SB/sysfs/enable")" = 0 ]; then
		ok "SIGKILL holder watchdog cleans resources"
	else
		bad "SIGKILL holder watchdog cleans resources" "gate=$(cat "$SB/sysfs/enable") table=$([ -e "$SB/mockstate/table_present" ] && echo present)"
	fi
else
	bad "SIGKILL setup active" "state=$(state_field state)"
fi
stop_daemon

# ---------------------------------------------------------------- status command
setup_sb 0 5
PPE6RD_CONFIG="$SB/config" PPE6RD_LIB_DIR="$LIB" sh "$CTRL" status > "$SB/status.out" 2>&1 || true
if grep -q '^service=stopped$' "$SB/status.out" && grep -q '^config_enabled=0$' "$SB/status.out" && grep -q '^nft_table=absent$' "$SB/status.out"; then
	ok "status command"
else
	bad "status command" "$(cat "$SB/status.out")"
fi

cleanup_sb
printf '== summary: PASS=%d FAIL=%d ==\n' "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ]
