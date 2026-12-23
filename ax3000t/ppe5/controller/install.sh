#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
# Install/overlay the managed 6in4 controller into a target root or image root.
# Usage: install.sh [--root DIR] [--force-config]
set -eu

SRC=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT=/
FORCE_CONFIG=0

usage() {
	cat >&2 <<'EOF'
usage: install.sh [--root DIR] [--force-config]
  --root DIR       target root (/ for live router, or staging/overlay root)
  --force-config   overwrite existing /etc/config/ppe6rd (default: preserve)
EOF
}

while [ "$#" -gt 0 ]; do
	case "$1" in
		--root)
			[ "$#" -ge 2 ] || { usage; exit 2; }
			ROOT=$2
			shift 2
			;;
		--force-config)
			FORCE_CONFIG=1
			shift
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			usage
			exit 2
			;;
	esac
done

case "$ROOT" in
	/)
		;;
	*)
		ROOT=${ROOT%/}
		if [ -z "$ROOT" ]; then
			usage
			exit 2
		fi
		;;
esac

dest() {
	printf '%s%s' "$ROOT" "$1"
}

install_one() { # mode relative-path
	mode=$1
	rel=$2
	src="$SRC/files/$rel"
	dst=$(dest "$rel")
	if [ ! -f "$src" ]; then
		echo "install.sh: missing $src" >&2
		exit 1
	fi
	mkdir -p "$(dirname "$dst")"
	cp -f "$src" "$dst"
	chmod "$mode" "$dst"
}

install_one 755 /usr/sbin/ppe6rd-controller
install_one 755 /usr/lib/ppe6rd/lease-holder
install_one 644 /usr/lib/ppe6rd/parse-config.awk
install_one 644 /usr/lib/ppe6rd/ct-strict.awk
install_one 644 /usr/lib/ppe6rd/nft.ruleset.template
install_one 755 /etc/init.d/ppe6rd

cfg_dst=$(dest /etc/config/ppe6rd)
if [ -e "$cfg_dst" ] && [ "$FORCE_CONFIG" != 1 ]; then
	echo "install.sh: preserving existing $cfg_dst (use --force-config to replace)" >&2
else
	install_one 600 /etc/config/ppe6rd
fi

# Install in rc.d even though UCI enabled defaults to 0: start_service is a
# no-op cleanup when disabled, and a UCI enabled=1 transition starts it.
if [ "$ROOT" = / ]; then
	/etc/init.d/ppe6rd enable >/dev/null 2>&1 || :
else
	mkdir -p "$ROOT/etc/rc.d"
	ln -sf ../init.d/ppe6rd "$ROOT/etc/rc.d/S97ppe6rd"
	ln -sf ../init.d/ppe6rd "$ROOT/etc/rc.d/K10ppe6rd"
fi

echo "installed ppe6rd controller (default config enabled=0)"
