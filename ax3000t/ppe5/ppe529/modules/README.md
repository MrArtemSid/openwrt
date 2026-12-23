# PPE5.29 Wi-Fi module patches

These patches are the package-side companions used to build the custom
`mac80211.ko`, `mt76.ko`, `mt76-connac-lib.ko` and `mt7915e.ko` modules for the
PPE5.28/5.29 lab image. They are separate from the kernel incremental patch
`0003-ppe529-lab.patch` because OpenWrt builds these modules from the backports
and mt76 package trees, not from `target/linux/mediatek`:

* `0001..0003` — optional withdraw listener/consumer and the OpenWrt mt76
  package option;
* `0004` — verified MT7981 station sample (`msta->wcid.idx`, BSS, queue, WDMA
  and event generation) used only as admission proof; the PPE entry still
  stores the MT7981 wildcard `0x3ff` in `winfo`;
* `0005..0006` — optional pre-clear authorization-loss withdrawal hook and
  OpenWrt mac80211 package option.

The lab image replaces only these five module files and keeps the stock kernel
ABI and the remaining official modules unchanged.
