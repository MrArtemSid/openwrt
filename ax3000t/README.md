# AX3000T / OpenWrt 25.12.6 / PPE diagnostics

The release and rebuild instructions below describe **PPE1**. The optional
[experimental patches](patches/) are outside the default target patch stack.
Use 993–994 for the [isolated PPE2 fixture](PPE2.md), or 993–995 for the
[PPE3 TX experiment](PPE3.md). Do not combine their image markers.

See [PPE4 through PPE4.4](PPE4.md) for the optional passive observers,
WED measurements and selective software SIT forwarding tests.

## PPE1 release

**Only `xiaomi,mi-router-ax3000t-ubootmod` (OpenWrt U-Boot layout).** Not
for Xiaomi stock partitions. This is an unofficial diagnostic build based on
`v25.12.6`, release identity `r33311-981c978eff`, mediatek/filogic.

[Images, manifest and checksums](https://github.com/MrArtemSid/openwrt/releases/tag/ax3000t-25.12.6-ppe1)

* `initramfs-recovery.itb`: for an isolated RAM boot with a compatible
  bootloader. Not a sysupgrade file. Use a disconnected WAN and an isolated
  LAN; this image has default OpenWrt settings, not the live firewall.
* `squashfs-sysupgrade.itb`: persistent upgrade candidate. Check the board
  identity, backups, recovery path and `sysupgrade -T` on the device before
  considering installation. Never force a board mismatch. A config backup
  does **not** reinstall packages or custom service binaries.

The 991 patch shows inner ports and outer IPv4 endpoints in PPE debugfs.
The 992 patch handles type 7 in the IPv6 tuple hash. Neither binds a SIT
flow nor installs tunnel rewrite rules. Seeing an unbound entry or software
`[OFFLOAD]` is not proof of hardware forwarding. No changes to firewall,
routing or network defaults. Do not share raw flow dumps publicly.

## What the build preserves

The release SDK, kernel source, ImageBuilder and upstream binary package
feeds are used together. The kernel package dependency is
`6.12.112~f0a7348f9cb959e1bf4d0447669b031e-r1`. No vermagic file is
synthesized and APK signature or dependency checks are not relaxed. Only
built-in MediaTek code changes. The stock sysupgrade rebuild matched the
ImageBuilder Image except for two GNU build ID notes. The recovery kernel
uses the SDK config including XZ initrd support. All 9,140 vmlinux export
records matched the SDK in both builds. These checks do **not** extend to
arbitrary kernel patches or configuration changes.

The release includes 217 packages. All 123 module files matched the reference
router by SHA-256, including AmneziaWG. That package comes from the third-party
[2grey feed](https://github.com/2grey/awg-openwrt); its public key is trusted
by APK in these images. Some user-space revisions differ from older installs.
LuCI is provided via `luci-ssl`. No AX3CTL, sing-box-extended, Momo, private
profiles or credentials are bundled. Restore the required services **before**
connecting clients that rely on protected routes. An official attended
upgrade would replace this diagnostic kernel.

## Rebuild notes (Linux x86-64, Bash)

Use a new workspace without spaces with this branch checked out in `openwrt/`.
Commands below run from the workspace, not the source directory. Use normal
OpenWrt build prerequisites, Python 3, zstd, xz, gzip, curl and GNU coreutils.
Fetch and verify the two archives against the OpenWrt signed `sha256sums` for
[25.12.6 filogic](https://downloads.openwrt.org/releases/25.12.6/targets/mediatek/filogic/).
Place them and the [kernel tarball](https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.112.tar.xz)
in `downloads/`. User-space feeds are rolling within the release; compare
against the published manifest, not just the release string.

```bash
set -euo pipefail
export LC_ALL=C
(cd downloads && sha256sum -c ../openwrt/ax3000t/inputs.sha256)
tar -xf downloads/openwrt-sdk-*.tar.zst
tar -xf downloads/openwrt-imagebuilder-*.tar.zst
ln -s openwrt-sdk-*/ sdk
ln -s openwrt-imagebuilder-*/ ib
k=linux-6.12.112
tar -xf downloads/$k.tar.xz
t=openwrt/target/linux
cp -a "$t/generic/files/." "$t/mediatek/files/." "$t/mediatek/files-6.12/." "$k/"
for d in "$t"/generic/{backport,pending,hack}-6.12 "$t/mediatek/patches-6.12"; do
    openwrt/scripts/patch-kernel.sh "$k" "$d"
done
cp openwrt/ax3000t/kmake .
b=target-aarch64_cortex-a53_musl/linux-mediatek_filogic
ref=sdk/build_dir/$b/$k
cp "$ref/.config" "$k/.config"
"$k/scripts/config" --file "$k/.config" -d RD_XZ
./kmake RUSTC=false olddefconfig
printf '%s  %s\n' 20fc0db04b4384d91bd3f8a608d7d8842f267f07a46d6ed0f20d94759ecaec45 "$k/.config" | sha256sum -c -
./kmake RUSTC=false Image
cp "$k/arch/arm64/boot/Image" Image.ppe
awk -F '\t' '$3=="vmlinux"' "$ref/Module.symvers" | sort > sdk.exports
sort "$k/vmlinux.symvers" | cmp - sdk.exports
cp "$ref/.config" "$k/.config"
./kmake RUSTC=false olddefconfig
cmp "$ref/.config" "$k/.config"
./kmake RUSTC=false Image
sort "$k/vmlinux.symvers" | cmp - sdk.exports
cp "$k/arch/arm64/boot/Image" Image.ppe-recovery
```

Keep the original `ib/repositories` lines (including the release kmods
URL). Add the signed AmneziaWG index locally so the build and runtime feed
locations are separate. Check the public key before trusting it.

```bash
mkdir -p awg/apks overlay/etc/apk/{keys,repositories.d}
base=https://raw.githubusercontent.com/2grey/awg-openwrt/5f82fc1c17b986359f2cb81f2c8bd96002ded47f
key=awg-openwrt-feed.pem
curl -fsSL "$base/keys/$key" -o "awg/$key"
printf '%s  %s\n' a71810e45492ceee99df86a72e05c78400d04c3159cc6145a23824cd66e0a239 "awg/$key" | sha256sum -c -
cp "awg/$key" ib/keys/
cp "awg/$key" overlay/etc/apk/keys/
for file in packages.adb amneziawg-tools-3.1.20260812-r1.apk \
    kmod-amneziawg-6.12.112.3.1.20261113.02-r2.apk luci-proto-amneziawg-3.1.1-r2.apk; do
    curl -fsSL "$base/25.12.6/mediatek/filogic/$file" -o "awg/apks/$file"
done
printf '%s\n' "$PWD/awg/apks/packages.adb" >> ib/repositories
printf '%s\n' https://2grey.github.io/awg-openwrt/25.12.6/mediatek/filogic/packages.adb > overlay/etc/apk/repositories.d/awg.list
cp openwrt/ax3000t/ax3000t-build overlay/etc/
profile=xiaomi_mi-router-ax3000t-ubootmod
gzip -9nc Image.ppe > "ib/build_dir/$b/$profile-kernel.bin"
make -C ib image PROFILE="$profile" PACKAGES="$(<openwrt/ax3000t/packages.list)" FILES="$PWD/overlay"
bash openwrt/ax3000t/recovery.sh
out=ib/bin/targets/mediatek/filogic
cp "$out"/*sysupgrade.itb release/
cp "$out"/*.manifest release/
ib/staging_dir/host/bin/fwtool -i /dev/stdout release/*sysupgrade.itb
```

Check the FIT payloads before use: verify CRC32 and SHA-1 for each node,
decompress each kernel (gzip sysupgrade, LZMA recovery) and compare to the
respective `Image.ppe*`. Check the DTB compatible, metadata, kernel package
and `etc/apk/repositories.d/distfeeds.list` in SquashFS. Do not distribute
ImageBuilder signing keys or bootloader artifacts.

## Runtime check used for this release

On QEMU `virt` Cortex-A53, boot the extracted kernels with an isolated test
init, not the board DTB. For recovery use the FIT initrd with a test CPIO
appended; for sysupgrade repack the extracted SquashFS as uncompressed newc.
Provide the official `packages.adb` and `kmod-veth-6.12.112-r1.apk` from the
release kmods directory under `/kmod` in the guest. With proc and sysfs mounted:

```sh
set -e
test ! -e /lib/modules/6.12.112/veth.ko
apk --no-network --repositories-file /dev/null -X /kmod/packages.adb --no-cache add kmod-veth
for m in veth sit amneziawg nft_flow_offload; do
    modprobe "$m"
    test -d "/sys/module/$m"
done
ip link add probe0 type veth peer name probe1
ip tunnel add sitlab mode sit local 192.0.2.1 remote 192.0.2.2 ttl 64
```

Both payloads passed. This does not test the AX3000T bootloader, physical
Ethernet, radio, WED, PPE, or a persistent upgrade.
