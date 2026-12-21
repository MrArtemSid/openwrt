#!/bin/sh
# BusyBox ash: stdout only. Keep counters as strings (also on 32-bit hosts).
set -eu
export LC_ALL=C
fail() { printf '%s\n' "$1" >&2; exit 1; }
[ "$#" -ge 1 ] && [ "$#" -le 3 ] || fail 'collect.sh IFACE [SECONDS [WINDOWS]]'
iface=$1
step=${2:-10}
windows=${3:-6}
case "$iface" in ''|*[!a-zA-Z0-9._-]*) fail 'invalid interface';; esac
[ "${#iface}" -le 15 ] || fail 'interface too long'
for n in "$step" "$windows"; do
    case "$n" in ''|0*|*[!0-9]*) fail 'expected a positive integer';; esac
    [ "${#n}" -le 4 ] && [ "$n" -le 3600 ] || fail 'limit: 3600'
done

printf 'PERF1 %s %s %s\n' "$iface" "$step" "$windows"
i=0
while :; do
    awk -v dev="$iface" -v i="$i" '
        FILENAME == "/proc/sys/kernel/random/boot_id" { boot=$1 }
        FILENAME == "/proc/uptime" { uptime=$1 }
        $1 == "cpu" && NF == 11 { cpu=$0 }
        $1 == "MemTotal:" && $3 == "kB" { total=$2 }
        $1 == "MemAvailable:" && $3 == "kB" { avail=$2 }
        $1 == "MemFree:" && $3 == "kB" { free_kb=$2 }
        FILENAME == "/proc/net/dev" {
            sub(/^[ \t]+/, "")
            if (index($0, dev ":") == 1) {
                net=substr($0, length(dev)+2)
                found++
            }
        }
        END {
            if (!length(boot) || !length(uptime) || !length(cpu) || !length(total) ||
                !length(avail) || !length(free_kb) || found != 1) exit 1
            print i, boot, uptime, cpu, total, avail, free_kb, net
        }
    ' /proc/sys/kernel/random/boot_id /proc/uptime /proc/stat /proc/meminfo /proc/net/dev ||
        fail 'incomplete /proc snapshot or interface not found'
    [ "$i" -lt "$windows" ] || break
    sleep "$step"
    i=$((i + 1))
done
printf 'END\n'
