# PPE3: experimental 6in4 transmit binding

Only for an isolated Xiaomi AX3000T with the OpenWrt U-Boot layout and
OpenWrt 25.12.6. This is a source snapshot, not a production offload path.
No automatic binding, no RX binding and no change to default WED policy.

## Build and host checks

Use the [PPE1 workspace](README.md). Immediately after the kernel patch
loop, before configuring the kernel, apply the optional series in order:

```bash
for p in openwrt/ax3000t/patches/99[345]-*.patch; do
    patch --batch --fuzz=0 -p1 -d "$k" < "$p" || exit 1
done
python3 openwrt/ax3000t/test-ppe3.py "$k" "$k"
```

995 replaces the fixed PPE2 trial. The two test arguments are the driver
source tree and the kernel tree containing `net/core/utils.c`. For PPE2
stop after 994 and use its own test. Host tests use simulated FOE slots.

Build only the sysupgrade kernel (`RD_XZ` disabled). Save the resulting
Image as `Image.ppe3` instead of `Image.ppe`. Check the SDK exports.
In a fresh ImageBuilder workspace use the README feed setup, then replace
the PPE1 marker and packaging steps with:

```bash
install -Dm644 openwrt/ax3000t/ppe3-sysupgrade-marker overlay/etc/ax3000t-build
install -Dm755 openwrt/ax3000t/ppe3-wed overlay/etc/init.d/ppe3-wed
profile=xiaomi_mi-router-ax3000t-ubootmod
gzip -9nc Image.ppe3 > "ib/build_dir/$b/$profile-kernel.bin"
make -C ib image PROFILE="$profile" PACKAGES="$(<openwrt/ax3000t/packages.list)" FILES="$PWD/overlay"
```

Check the FIT and rootfs as in the README, including the S09ppe3-wed link.
Do not use the PPE1 recovery packaging command. WED needs explicit arming
via the `/etc/.ppe3-wed-armed` directory before boot. The init script
records a persistent attempt before temporarily bind-mounting the module
options. Have wired recovery available. The next boot uses stock options.

## Limits

The privileged `ppe0/6rd_trial` debugfs writer targets one fixed TCP test
service over a static SIT tunnel. It requires a WED-learned unbound slot
and an established, assured connection outside the normal flowtable.
The TX lease is limited to three seconds and may end earlier. Do not run
on protected traffic: hardware hits bypass software packet inspection.
Keep firewall policy fixed and exclude both test directions from competing
offload. Do not relax conntrack checks to extend the lease.

Observed on MT7981: a Wi-Fi IPv6 5T slot switched to BND 6RD and its MIB
rose from 2 to 10 packets. The writer returned ESTALE after about 0.64 s;
conntrack CLOSE was observed near teardown. This does not establish the
cause, correct outer headers on the wire, or stable two-way forwarding.
