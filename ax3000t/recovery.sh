#!/usr/bin/env bash
# Run from the build workspace after ImageBuilder and the RD_XZ kernel build.
set -euo pipefail
export SOURCE_DATE_EPOCH=1792273538 LC_ALL=C
case ${1:-ppe1} in
    ppe1) kernel=Image.ppe-recovery; dest=release; tag=ppe1 ;;
    ppe2) kernel=Image.ppe2-recovery; dest=ppe2; tag=ppe2-lab ;;
    *) exit 2 ;;
esac
host=$PWD/ib/staging_dir/host/bin
build=$PWD/ib/build_dir/target-aarch64_cortex-a53_musl
kdir=$build/linux-mediatek_filogic
profile=xiaomi_mi-router-ax3000t-ubootmod
export PATH="$kdir/linux-6.12.112/scripts/dtc:$host:$PATH"
work=$(mktemp -d "$PWD/ramfit.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
cp -a "$build/root-mediatek" "$work/root"
if [[ $tag == ppe2-lab ]]; then
    install -m644 openwrt/ax3000t/ppe2-marker "$work/root/etc/ax3000t-build"
    touch -d "@$SOURCE_DATE_EPOCH" "$work/root/etc/ax3000t-build" "$work/root/etc"
fi
cp -p openwrt/target/linux/generic/other-files/init "$work/root/init"
test -x "$work/root/init"
test -f "$work/root/lib/modules/6.12.112/sit.ko"
touch -h -d "@$SOURCE_DATE_EPOCH" "$work/root" "$work/root/init"
(cd "$work/root"; find . | sort | "$host/cpio" --reproducible -o -H newc -R 0:0) > "$work/initrd.cpio"
"$host/xz" -T2 -9 -z --check=crc32 "$work/initrd.cpio"
"$host/lzma" e "$kernel" -lc1 -lp2 -pb2 "$work/kernel.lzma"
ib/scripts/mkits.sh -D "$profile" -o "$work/ram.its" -k "$work/kernel.lzma" \
    -C lzma -d "$kdir/image-mt7981b-xiaomi-mi-router-ax3000t-ubootmod.dtb" \
    -i "$work/initrd.cpio.xz" -a 0x48000000 -e 0x48000000 -c config-1 -A arm64 -v 6.12.112
"$host/mkimage" -f "$work/ram.its" "$work/ram.itb"
truncate -s %65536 "$work/ram.itb"
mkdir -p "$dest"
mv "$work/ram.itb" "$dest/ax3000t-ubootmod-25.12.6-$tag-initramfs-recovery.itb"
