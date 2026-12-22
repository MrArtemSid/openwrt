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
