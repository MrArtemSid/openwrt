# PPE5.29 host boundary tests

Apply `0001-ppe58-lab.patch`, `0002-ppe515-lab.patch` and then
`0003-ppe529-lab.patch` to the prepared OpenWrt 25.12.6 Linux 6.12.112 tree.
Run the extraction and compiled kernel-boundary tests with system GCC and
Clang (ASan/UBSan):

```sh
./run.sh /path/to/linux-6.12.112
```

`test.py` executes the actual extracted C for the paired SIB lease, the free-way
RX allocation, sibling-only hash-bucket exclusion (an unrelated live/static
neighbour in the same four-way bucket is allowed), ingress/TC fences, policy
revocation and host-boundary controls. `lan_test.py` covers the wired LAN2/DSA
path and `netlink_test.py` covers the nftables batch predicate. Host tests do
not emulate DMA, radio, WED hardware or firmware; physical verification is
documented in the parent README.
