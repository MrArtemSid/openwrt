# AX3000T managed hardware 6in4 controller (`ppe6rd`)

Production-safe OpenWrt controller for the MT7981 PPE hardware 6in4 engine on
the AX3000T product image. It is **default-disabled** and **fail-closed**: no
nft rules, no gate open and no lease unless the operator sets UCI
`ppe6rd.main.enabled='1'`, configuration validates, preflight passes and a
strict marked flow exists.

All files live under `product/agents/controller/`:

```
files/etc/config/ppe6rd                  # UCI config, enabled='0' default
files/etc/init.d/ppe6rd                  # procd service (START=97, STOP=10)
files/usr/sbin/ppe6rd-controller         # control plane/daemon, shell
files/usr/lib/ppe6rd/lease-holder        # blocking hold-lease writer+watchdog
files/usr/lib/ppe6rd/parse-config.awk    # strict UCI parser/validator helper
files/usr/lib/ppe6rd/ct-strict.awk       # strict conntrack entry matcher
files/usr/lib/ppe6rd/nft.ruleset.template# scoped nft table + fw4 inserts
install.sh                               # overlay/root installer
tests/run-tests.sh                       # static + mock integration tests
tests/mock/*                             # test-only mocks (nft/ip/dd/logger)
```

## Honest policy: one owner, one configured flow

The hardware engine admits **only one active owner pair at a time**
(`ppe53_owner`, two legs TX/RX). This controller therefore manages **exactly
one explicitly configured flow**:

* `source_ipv6`: must be in `2001:470::/32` (the engine's HE prefix check).
* `dest_ipv6`: global unicast (`2000::/3`).
* `client_mac`: optional unicast MAC on `lan_iface`; empty omits the L2 match.
* ports are fixed by `ppe53_strict()` at `49061 -> 443`; changing them is a
  configuration error.
* TCP only, strict conntrack only: confirmed/assured/established, mark
  `0x36524436`, no helper, no zone, no offload, no INVALID/UNREPLIED, no
  `tcp_loose`/`be_liberal`/`ignore_invalid_rst`.

There is **no multi-flow queue or rotation**. If more than one flow must be
offloaded, this controller does not claim to support it; run only one
configured flow per instance. Changing the configured flow requires a service
reload/reconfiguration (cleanup then re-arm).

## Gate and lease lifecycle

* Boot/default: sysfs gate is `enable=0`, engine `status=blocked`; no rules.
* Config `enabled=1` starts a procd daemon. It validates config, preflights,
  installs the scoped rules, and waits (gate closed, no lease) for the strict
  marked established conntrack entry.
* When the flow exists, the controller opens `enable=1` only immediately before
  writing `hold\n` to `/sys/kernel/debug/ppe0/ppe53`, verifies
  `status=armed`, spawns the holder, and waits for `status=active` and
  `active_flows=1`.
* The kernel hold lease is bounded to 60s (`lease_ms=60000`) and its write
  blocks. `lease_seconds` (5..60) is the controller's own bound: at expiry it
  closes `enable=0` (which cancels the owner), reaps the holder, verifies the
  flow/firewall again, and re-arms a fresh lease. There is no seamless renewal:
  the gate is closed between leases while normal software forwarding covers the
  scoped flow.
* Any lease loss, holder failure, route/neighbour/flow loss, firewall change,
  config change/error, missing protection, signal or stop immediately closes
  the gate, stops the holder and removes the table/tagged rules.

## Fail-closed preconditions

The daemon refuses to install rules or arm the gate unless all of these hold:

1. Config parses strictly (only one `config ppe6rd 'main'`, whitelisted options,
   safe values, fixed ports, HE source prefix, global unicast destination).
2. `/sys/devices/platform/soc/15100000.ethernet/ppe6rd/{status,enable,
   active_flows,last_error,last_probe,ingress}` and debugfs `ppe0/ppe53` exist;
   `enable` is writable; `/proc/net/nf_conntrack` is readable.
3. Conntrack sysctls are already strict and are **never modified**:
   `nf_conntrack_checksum=1`, `nf_conntrack_tcp_loose=0`,
   `nf_conntrack_tcp_be_liberal=0`, `nf_conntrack_tcp_ignore_invalid_rst=0`.
4. `lan_iface` and `sit_iface` exist; `sit_iface` has ARPHRD_SIT type 776;
   `ip -6 route get DEST from SRC iif LAN mark 0x10000` resolves via
   `dev sit_iface`.
5. fw4 is loaded (`/var/run/fw4.state`), `table inet fw4` and flowtable `ft`
   exist with `flags offload` and `sit_iface` in its devices, `nf_flow_offload`
   is loaded, its module file has the `protected_mark` marker, the kernel
   exports `nf_flowtable_protected_active`, and sysfs `ingress` reports
   `blocked=1`.
6. Gate is closed (`enable=0`, status `blocked` or `off`), no stale `ppe6rd`
   table/tagged rules exist, and `nft -c` accepts the rendered ruleset.

The kernel remains the final authority: `ppe53_no_ingress()` refuses the
engine unless the patched `nft_flow_offload` claim is active and the strict CT
carries the protected mark. Userspace markers/symbol checks are defence in
depth, not a replacement.

## nft isolation

The controller never edits `/etc/config/firewall`, flowtables or fw4 zones and
never changes conntrack sysctls. It owns only:

* Table `inet ppe6rd` (atomic `destroy` + recreate in one transaction):
  * `prerouting` priority `-153`: marks only the exact configured tuple.
    SYN marks CT `0x36524436`; new/established marked packets set meta mark
    `0x10000` (the engine's route/probe requirement and AX3CTL's bypass bit).
  * `observe` priority `-10`: two counters for visibility only.
* Three accept rules inserted at the top of `inet fw4 forward` with
  `comment "ppe6rd"`:
  * original new, original established, reply established for the exact
    configured tuple and marks.
  * Never a blanket accept; no change to fw4 policy or existing rules.

Cleanup deletes those rules by handle found via their unique comment and drops
`table inet ppe6rd`, so AX3CTL/sing-box/WARP/DNS rules are untouched.

### Concurrency with fw4 reloads

All reads/writes/deletes of the fw4 chain and flowtable are serialized with
fw4's own `/var/run/fw4.lock` (`flock -x -w 5`). Handles are never deleted
without that lock, preventing a reload from recycling a handle under us. The
daemon verifies `/var/run/fw4.state`, flowtable protection and the exact three
tagged rules before every lease and on every poll (1s default). An fw4 reload
drops the tagged rules; within one poll the controller detects the mismatch,
fails closed (closes gate, deletes the table, logs `firewall_...`), backs off,
then re-runs preflight and re-installs only if fw4 and protection are healthy.

## Crash/reboot cleanup

* `lease-holder` blocks in the kernel write and runs a watchdog. If the daemon
  dies (including `SIGKILL`), the watchdog terminates the writer and invokes
  `ppe6rd-controller cleanup-if-dead PID`; that helper takes the control lock
  and cleans only if no newer daemon has taken ownership.
* The daemon closes the gate and removes rules on `TERM/INT/QUIT`, reload
  errors, config errors, firewall changes and preflight failures.
* `service_stopped()` in the init script runs a final idempotent cleanup after
  procd stops the instance.
* On boot the kernel gate defaults blocked and nftables is empty; startup
  cleanup removes any stale table/rules before preflight. Reboot does not
  preserve nft rules or the lease.

## Install

Overlay/image root or live router:

```sh
./install.sh --root /                 # live root; preserves existing config
./install.sh --root /path/to/overlay  # offline overlay root
```

The installer installs files, creates rc.d links `S97ppe6rd`/`K10ppe6rd`
(procd starts the script but `start_service` is a no-op cleanup while UCI
`enabled=0`), and preserves an existing `/etc/config/ppe6rd` unless
`--force-config` is passed.

For the image builder, copy `files/*` into the `FILES` overlay root and create
the rc.d symlinks (or run `install.sh --root <overlay-root>`).

## Activate / deactivate / monitor

Activation (single flow, placeholders are RFC-style examples only):

```sh
cat > /etc/config/ppe6rd <<'EOF'
config ppe6rd 'main'
	option enabled '1'
	option lan_iface 'br-lan'
	option sit_iface '6in4-henet'
	option source_ipv6 '2001:470:1f00:1::2'
	option dest_ipv6 '2001:db8::443'
	option client_mac '02:00:00:00:00:01'
	option source_port '49061'
	option dest_port '443'
	option lease_seconds '60'
	option poll_interval '1'
	option retry_interval '2'
EOF
/etc/init.d/ppe6rd enable
/etc/init.d/ppe6rd restart
```

Then let the client initiate the configured HE TCP flow (`source:49061 ->
dest:443`). The controller marks it, waits for strict conntrack and arms the
lease. Check:

```sh
/usr/sbin/ppe6rd-controller status
logread -e ppe6rd
```

`status` is key=value: `service`, `pid`, `state`
(`disabled|waiting|active|failed|config_error|stopped`), `error`,
`config_enabled`, `gate_enable`, `engine_status`, `active_flows`,
`sysfs_last_error`, `sysfs_last_probe`, `state_last_probe`, `lease`,
`rules_state`, `nft_table`, `fw4_tagged_rules`.

Deactivation / fail-closed verification:

```sh
uci set ppe6rd.main.enabled='0'
uci commit ppe6rd
/etc/init.d/ppe6rd restart
# or: /etc/init.d/ppe6rd stop
/usr/sbin/ppe6rd-controller status
cat /sys/devices/platform/soc/15100000.ethernet/ppe6rd/{status,enable,active_flows}
nft list table inet ppe6rd 2>/dev/null || echo 'table absent'
nft -a list chain inet fw4 forward | grep 'comment "ppe6rd"' || echo 'rules absent'
```

Expected after stop/disable: `enable=0`, `status=blocked`, `active_flows=0`,
table absent, no `comment "ppe6rd"` rules, `state=disabled|stopped`.

## Rollback / uninstall

No persistent firewall or conntrack state exists after stop. To remove:

```sh
/etc/init.d/ppe6rd stop
/etc/init.d/ppe6rd disable
/usr/sbin/ppe6rd-controller cleanup
rm -f /etc/init.d/ppe6rd /etc/rc.d/S97ppe6rd /etc/rc.d/K10ppe6rd
rm -f /usr/sbin/ppe6rd-controller /usr/lib/ppe6rd/lease-holder
rm -f /usr/lib/ppe6rd/parse-config.awk /usr/lib/ppe6rd/ct-strict.awk
rm -f /usr/lib/ppe6rd/nft.ruleset.template
rm -f /etc/config/ppe6rd   # restore backup first if customized
```

## Tests

```sh
bash tests/run-tests.sh
```

Runs syntax checks (`sh -n`, `bash -n`, awk parse), strict config validation
cases, template placeholder/rule checks, real `nft -f` parse/apply/handle
cleanup in an unprivileged `unshare -Urn` namespace when available, overlay
install checks, and mock integration tests for: disabled default, missing
flowtable protection, active lease with three scoped rules, fw4-reload fail
closed, lease refresh close/re-arm, signal stop cleanup, SIGKILL holder
watchdog cleanup, log privacy and status output.

## Limitations / assumptions

* One owner/flow only, no queue/rotation; kernel compile-time ports 49061/443;
  HE source prefix `2001:470::/32`; destination global unicast.
* Requires debugfs mounted and the product kernel/patched `nft_flow_offload`
  module with `nf_flowtable_protected_active`; refuses otherwise.
* Requires an active fw4 flowtable containing `sit_iface`; no flowtable means
  fail closed, not fallback to unprotected offload.
* Lease max is 60s; refresh is close/re-arm with a small software-forwarding
  gap, not zero-gap handoff.
* Userspace detection of fw4 reloads is poll-based (default 1s) plus fw4-lock
  serialization; a reload within the poll window after gate open is closed on
  the next poll.
* Never writes conntrack sysctls or fw4 configuration; if the system is not
  already strict, it refuses to run.
* No private identifiers, credentials, keys or real addresses are included in
  this package.
