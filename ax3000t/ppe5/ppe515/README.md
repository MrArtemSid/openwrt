# PPE5.15 LAB: TC and ingress shadow reservations

Optional source snapshot, not an OpenWrt default patch or a release image.
Start with the exact [PPE5.8](../README.md) Linux 6.12.112 tree after its
host checks. From this directory, with `K` pointing at that disposable tree:

```sh
set -eu
: "${K:?prepared PPE5.8 Linux tree required}"
patch --batch --fuzz=0 -p1 -d "$K" < ../0002-ppe515-lab.patch
python3 -B run.py "$K"
```

The second patch includes the intervening driver changes, not separate
firmware or fw4 variants. Do not apply it to a tree already carrying them.
Use trusted sources only: the tests extract C from the named tree and execute
it locally with GCC and Clang, pthreads, ASan and UBSan. No board required.

The optional `pair6rd` shadow sample reads the DMA-backed FOE tables but
does not write them. Its reservation exists only in RAM, not as a hardware
binding. The shadow checks for a closed hardware interlock only when publishing
the reservation. The controller can arm while the shadow is live, but the
shared parent-device lock excludes a concurrent hardware `once` sample.

The reservation covers primary and alternate buckets on both PPE engines.
Conflicting TC changes take precedence. An ingress writer revokes it before
changing hooks; a stale observation cannot publish a new reservation. The
`shadow_live`, `shadow_buckets_per_ppe`, `shadow_withdrawn` and
`shadow_last_reason` fields describe that diagnostic state only.

The snapshot also scopes neighbour notifications for the separate lab engine,
adds aggregate WED station-record diagnostics and classifies stock ingress
callbacks. Neither a callback nor a mark establishes policy or ownership.
Replacing nft rules without changing hooks does not necessarily invalidate
a snapshot. The shadow has no hardware drain guarantee and does not change
the existing refusal of concurrent hardware SIT with ingress flowtables.

The inherited experimental 6RD writer is **not for production WAN**.
The host tests use synthetic addresses and private memory. Each compiler runs
`ctl/host.c` twice: 43 cases with the interlock closed and 86 with
`-DHOST_FAULTS` (host only, writes to private RAM). The latter include 22
cases from `tests/neigh.inc` covering ARP and NDP filtering, revocation,
ambiguous events, redirects and stale admission. The separate `test.c` suite
checks TC replacement, destruction, reset, competing owners and stale epochs
with the interlock closed. These tests do not prove physical RX isolation,
DMA ordering, concurrent hardware forwarding or CPU savings. No site profiles,
live test scripts, personal addresses or firmware binaries are distributed here.
