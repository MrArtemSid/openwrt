# AX3000T paired SIT experiments (MT7981, lab only)

[PPE5.15 TC shadow](ppe515/README.md) is an optional incremental patch on
PPE5.8. Run the tests below **before** applying the second patch.

## PPE5.8: paired SIT leases

**Not for production WAN.** This optional source snapshot is outside the
OpenWrt patch queue. It contains a real hardware writer. Use isolated hardware;
software admission does not prove that the PPE validates outer IPv4 endpoints
on subsequent packets. Neither a timer nor the volatile boot interlock is a
firewall. No live controller, client identifiers, profiles or firmware included.

Start with the exact OpenWrt 25.12.6 Linux 6.12.112 tree prepared through the
[Online 4.3 driver patch](../PPE4.md), not a vanilla kernel. Apply the single
cumulative patch to a fresh copy. From this directory:

```sh
set -eu
: "${K:?set K to the prepared kernel tree}"
patch --batch --fuzz=0 -p1 -d "$K" <0001-ppe58-lab.patch
for cc in gcc clang; do CC="$cc" python3 -B test_engine.py "$K"; done
```

The host harness extracts C from the named kernel. It exercises the closed
interlock and paired commit, revocation, conflict and quarantine scenarios in
private RAM with ASan/UBSan. It does not emulate DMA, firewall enforcement,
radio association or silicon. A kernel build must also retain the release
configuration, symbol exports and original modules. No automatic activation.

The read-only `ppe6rd/last_probe` on the Ethernet device retains the last
completed request across disarm. `ppe0/ppe53` in debugfs includes the first
failure and an alias-read count (not a count of distinct slots). A primary TC
conflict can return early with `detail=tc_owner` and `bucket=none`. Only TC
conflicts detected by `ppe53_exclusive()` report the bucket base in `slot`.
Neither TC path samples IB1.

## Observed limits

PPE5.7 rejected the pair as `bucket_conflict/alias_or_sibling`. Clearing a
FOE entry preserves non-state bits. PPE5.8 accepts only stable non-static
INVALID residue in an unowned alternative 3T bucket. Primary checks remain
strict. On a wired board the software FORWARD counters stayed flat across
four samples spanning about 64 ms while the two bound 6RD counters increased
by 36 RX and 4 TX packets. Both 2 MiB HTTPS ranges matched. The lease ended
with `-EHOSTUNREACH` and an event change, not a clean timeout. No independent
wire capture, sustained CPU result or Wi-Fi tunnel forwarding claim. An
unrelated neighbour update is a hypothesis, not a confirmed root cause.


## PPE5.16–5.29: Wi-Fi verified pair and coexistence fixes

`0003-ppe529-lab.patch` is an incremental kernel patch on top of PPE5.8 and
PPE5.15. It adds the MT7981 Wi-Fi station path check, free-way RX allocation,
WED reference coexistence, bounded hold leases, flowguard protected marks,
policy/TC revocation and the source changes for the verified lab image. The
package-side module patches are in [ppe529/modules](ppe529/modules/README.md)
and the kernel host-boundary rechecks in [ppe529](ppe529/README.md).

Two coexistence fixes are included:

* **Unrelated bucket occupants are allowed.** `mtk_6rd_lookup()` and
  `ppe53_exclusive()` no longer reject every live/static entry sharing the
  four-way hash bucket or its 3T alias bucket. They reject only a real inner
  3-tuple sibling (same inner addresses and packet type) or a matching inner
  5-tuple; unrelated learned/static rows stay untouched. Primary 5-tuple
  candidates still require strict SP/type/state/age/tuple checks.
* **Routine WED station records no longer revoke a lease.** Only BASIC
  connect/disconnect/security changes and malformed station records invalidate
  the pair. Routine non-basic BA/WTBL/KEY append records update the diagnostic
  counters but keep an active lease alive.

The MT7981 RX Wi-Fi entry stores the wildcard `0x3ff` in `winfo` as the stock
forwarded path does; the actual station index returned by the synchronous
station sample remains admission proof only. Hardware PPE5.28 testing on the
AX3000T over Wi-Fi transferred a 30 MiB TLS range under an active hold lease
with both 6RD entries in `BND` state; RX/TX PPE counters increased in both
directions and the entries were cleared when the connection closed. This is
still a lab-only writer, not a production WAN controller; no private network
identifiers, keys, profiles or firmware are included here.

Tests (after applying `0001`, `0002`, `0003` to the prepared kernel tree):

```sh
cd ax3000t/ppe5/ppe529
./run.sh /path/to/linux-6.12.112
```

## PPE5.30: product image, teardown drain and managed controller

`0004-ppe530-fin-close-drain.patch` is an incremental kernel patch on top of
PPE5.29. It adds a bounded 200 ms teardown drain for a closing TCP connection:
admission still requires an ESTABLISHED flow, but a server FIN/CLOSE no longer
clears the hardware entries before the final bytes drain. Non-teardown states,
route/mark changes, `BE_LIBERAL` and external revocations still abort
immediately. No exports or ABI changed; the host tests now cover the drain.

The production layer is under [controller](controller/README.md) and
[product-overlay](product-overlay/): a procd service (`/etc/init.d/ppe6rd`),
default-disabled UCI (`/etc/config/ppe6rd`), one-owner fail-closed daemon with
bounded `hold` lease, scoped nft rules in `fw4 forward`, and strict
conntrack sysctl (`/etc/sysctl.d/12-ppe6rd-conntrack.conf`). The controller is
enabled only by setting UCI `enabled='1'` with real HE source/destination
addresses; the compiled strict matcher still requires TCP 49061->443,
`2001:470::/32` source and protected mark `0x36524436`. It does not claim
multi-flow support.

The production sysupgrade image built on 2026-12-24 is
`ax3000t-ubootmod-25.12.6-ppe-6in4-product-squashfs-sysupgrade.itb`
(SHA-256 `580c84416902734ddb62c1348489492d005590094f0d9a3d8e58ff734980cd70`),
kernel Image SHA-256 `ffdd404a604e4aebef25b285b79a9b45b50358689c138ba6f028dfaeef867409`.
It passed FIT/rootfs checks, QEMU product smoke, independent QEMU QA and
`sysupgrade -T` on an AX3000T. Hardware acceptance after flashing (controller
lifecycle, FIN/CLOSE on MT7981, simultaneous Wi-Fi+LAN) remains pending; the
operations runbook is [docs/AX3000T-6in4-PRODUCT-RUNBOOK.md](docs/AX3000T-6in4-PRODUCT-RUNBOOK.md).

Apply order on the prepared kernel tree: `0001`, `0002`, `0003`, `0004`.
