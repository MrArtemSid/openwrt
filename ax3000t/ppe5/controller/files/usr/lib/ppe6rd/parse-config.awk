# SPDX-License-Identifier: GPL-2.0-only
# Strict, fail-closed UCI parser for /etc/config/ppe6rd.
# Emits cfg_<key>='<value>' lines. Only the single ppe6rd 'main' section and
# the documented option whitelist are accepted. Values are restricted to a
# conservative character set so the caller may eval the output safely.
BEGIN {
	split("enabled lan_iface sit_iface source_ipv6 dest_ipv6 client_mac source_port dest_port lease_seconds poll_interval retry_interval", keys, " ")
	for (i in keys)
		allowed[keys[i]] = 1
	inmain = 0
	main_count = 0
}
{
	line = $0
	sub(/\r$/, "", line)
	gsub(/^[ \t]+|[ \t]+$/, "", line)
	if (line == "" || substr(line, 1, 1) == "#")
		next
	if (line ~ /^config([ \t]|$)/) {
		n = split(line, p, /[ \t]+/)
		if (n < 2 || n > 3 || p[1] != "config" || p[2] != "ppe6rd")
			exit 1
		sec = (n == 3) ? p[3] : ""
		c = substr(sec, 1, 1)
		if (length(sec) >= 2 && (c == "\047" || c == "\"")) {
			if (substr(sec, length(sec), 1) != c)
				exit 1
			sec = substr(sec, 2, length(sec) - 2)
		}
		if (sec != "main")
			exit 1
		main_count++
		if (main_count != 1)
			exit 1
		inmain = 1
		next
	}
	if (!inmain)
		exit 1
	if (line ~ /^option([ \t]|$)/) {
		rest = line
		sub(/^option[ \t]+/, "", rest)
		key = rest
		sub(/[ \t].*$/, "", key)
		if (!(key in allowed) || (key in seen))
			exit 1
		rest = rest
		sub(/^[^ \t]+[ \t]*/, "", rest)
		val = ""
		if (rest != "") {
			c = substr(rest, 1, 1)
			if (c == "\047" || c == "\"") {
				if (length(rest) < 2 || substr(rest, length(rest), 1) != c)
					exit 1
				val = substr(rest, 2, length(rest) - 2)
				if (index(val, "\047") || index(val, "\""))
					exit 1
			} else {
				if (rest ~ /[\047" \t]/)
					exit 1
				val = rest
			}
		}
		if (val !~ /^[A-Za-z0-9_.:-]*$/)
			exit 1
		seen[key] = 1
		printf "cfg_%s=\047%s\047\n", key, val
		next
	}
	exit 1
}
END {
	if (!inmain || main_count != 1)
		exit 1
}
