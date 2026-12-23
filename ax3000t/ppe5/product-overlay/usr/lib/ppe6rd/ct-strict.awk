# SPDX-License-Identifier: GPL-2.0-only
# Exit 0 only when a conntrack entry matches the exact configured HE TCP flow,
# carries the protected HE mark, is ESTABLISHED/ASSURED, is not offloaded or
# invalid, and has a non-trivial remaining lifetime. Used only to decide when
# to ask the kernel engine for a bounded lease; the kernel revalidates too.
function norm(a,    d, pre, post, np, nq, n, i, out, need, p, q) {
	a = tolower(a)
	if (index(a, "::")) {
		d = index(a, "::")
		pre = substr(a, 1, d - 1)
		post = substr(a, d + 2)
		np = (pre == "") ? 0 : split(pre, p, ":")
		nq = (post == "") ? 0 : split(post, q, ":")
		need = 8 - np - nq
		if (need < 1)
			return ""
		out = ""
		for (i = 1; i <= np; i++) {
			gsub(/^0+/, "", p[i])
			if (p[i] == "") p[i] = "0"
			out = out (out == "" ? "" : ":") p[i]
		}
		for (i = 1; i <= need; i++)
			out = out (out == "" ? "" : ":") "0"
		for (i = 1; i <= nq; i++) {
			gsub(/^0+/, "", q[i])
			if (q[i] == "") q[i] = "0"
			out = out (out == "" ? "" : ":") q[i]
		}
		return out
	}
	n = split(a, p, ":")
	if (n != 8)
		return ""
	out = ""
	for (i = 1; i <= n; i++) {
		gsub(/^0+/, "", p[i])
		if (p[i] == "") p[i] = "0"
		out = out (out == "" ? "" : ":") p[i]
	}
	return out
}
BEGIN {
	nsrc = norm(want_src)
	ndst = norm(want_dst)
	found = 0
}
{
	line = $0
	if (line !~ /^ipv6[ \t]/)
		next
	if (line ~ /\[OFFLOAD\]|\[HW_OFFLOAD\]|\[INVALID\]|\[UNREPLIED\]|helper=/)
		next
	if (index(line, "[ASSURED]") == 0)
		next
	n = split(line, f, /[ \t]+/)
	stateok = 0
	timeout = 0
	markval = ""
	zoneok = 1
	ns = 0; nd = 0; nsp = 0; ndp = 0
	o_src = ""; o_dst = ""; o_sp = ""; o_dp = ""
	r_src = ""; r_dst = ""; r_sp = ""; r_dp = ""
	for (i = 1; i <= n; i++) {
		t = f[i]
		if (t == "tcp" && i + 3 <= n && f[i + 1] == "6" && f[i + 3] == "ESTABLISHED") {
			timeout = f[i + 2] + 0
			stateok = 1
		} else if (t ~ /^src=/) {
			ns++
			if (ns == 1) o_src = substr(t, 5)
			else if (ns == 2) r_src = substr(t, 5)
		} else if (t ~ /^dst=/) {
			nd++
			if (nd == 1) o_dst = substr(t, 5)
			else if (nd == 2) r_dst = substr(t, 5)
		} else if (t ~ /^sport=/) {
			nsp++
			if (nsp == 1) o_sp = substr(t, 7)
			else if (nsp == 2) r_sp = substr(t, 7)
		} else if (t ~ /^dport=/) {
			ndp++
			if (ndp == 1) o_dp = substr(t, 7)
			else if (ndp == 2) r_dp = substr(t, 7)
		} else if (t ~ /^mark=/) {
			markval = substr(t, 6)
		} else if (t ~ /^zone=/) {
			if (substr(t, 6) != "0")
				zoneok = 0
		}
	}
	if (!stateok || timeout < 10 || !zoneok)
		next
	if (markval != want_mark)
		next
	if (ns != 2 || nd != 2 || nsp != 2 || ndp != 2)
		next
	if (norm(o_src) != nsrc || norm(o_dst) != ndst ||
	    o_sp != want_sport || o_dp != want_dport)
		next
	if (norm(r_src) != ndst || norm(r_dst) != nsrc ||
	    r_sp != want_dport || r_dp != want_sport)
		next
	found = 1
	exit 0
}
END {
	exit found ? 0 : 1
}
