#!/bin/bash
# Offline QEMU exercise. No bridge, tap, host routes, or access to a router.
set -euo pipefail
src=$(cd "$(dirname "$0")" && pwd)
images=$(realpath "${1:?directory with kernel, rootfs, base/ and pkgs/}")
apk=$(realpath "${APK:-$(command -v apk)}")
work=$(mktemp -d "${TMPDIR:?}/ppe44-sit.XXXXXX")
echo "Lab logs: $work"
cd "$images"
kernel=openwrt-25.12.6-x86-64-generic-kernel.bin
rootfs=openwrt-25.12.6-x86-64-generic-targz-rootfs.tar.gz
printf '%s  %s\n' 8f70595f3a6eec3112e007450a1a600153904deffa52ab368712342583cb387c "$kernel" \
 d09cb68dd78a7f7b1c4ed788ad42162e07ec094b20f66b382cd4f91c9443970f "$rootfs" | sha256sum -c -
mkdir "$work/root"
tar -xzf "$rootfs" -C "$work/root"
"$apk" --no-network --keys-dir "$work/root/etc/apk/keys" verify base/packages.adb pkgs/packages.adb
unshare -Ur "$apk" --root "$work/root" --repositories-file /dev/null --no-network \
 --repository "$images/pkgs/packages.adb" --repository "$images/base/packages.adb" \
 add --no-scripts kmod-sit ip-full
cd "$work/root"
ln -sfn ../usr/libexec/ip-full sbin/ip
install -m755 "$src/init.sh" init
gcc -Wall -Werror -O2 -static "$src/tcp.c" -o tcp
python3 -c 'import pathlib,sys;sys.stdout.buffer.write(b"\0".join(bytes(p) for p in pathlib.Path(".").rglob("*"))+b"\0")' | cpio --null -o -H newc --owner 0:0 > ../initrd
cd ..
python3 "$src/lab.py" "$images/$kernel"