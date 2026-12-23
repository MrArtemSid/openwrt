#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Compile the exact extracted af_netlink nftables batch predicate with GCC
and Clang (ASan+UBSan) and audit the hook call site for token use/order.
"""
from pathlib import Path
import os
import re
import subprocess as sp
import sys

if not __debug__:
    raise SystemExit("assertions required")

here = Path(__file__).resolve().parent
k = (Path(sys.argv[1]) if len(sys.argv) > 1 else here / "linux-6.12.112").resolve()
src = (k / "net/netlink/af_netlink.c").read_text()
m = re.search(r"^static bool nf_netlink_nft_batch_begin\(.*?^}", src, re.M | re.S)
assert m, "nftables batch predicate missing"
pred = m[0] + "\n"
assert "skb_header_pointer" in pred and "nlmsg_len" in pred
assert "skb_headlen" not in pred
assert "nlmsg_len > skb->len" in pred
assert "nlmsg_len < NLMSG_HDRLEN + sizeof(struct nfgenmsg)" in pred
assert "NFNL_SUBSYS_NFTABLES" in pred

hook = src[src.index("static int netlink_unicast_kernel("):]
hook = hook[:hook.index("\n}\n") + 3]
assert "nf_netlink_nft_batch_begin(skb)" in hook
assert "skb_headlen(skb)" not in hook
assert "(token = nf_ingress_diag_batch_begin()) != 0" in hook
assert "nf_ingress_diag_batch_end(token);" in hook
assert hook.index("nf_netlink_nft_batch_begin(skb)") < hook.index("nf_ingress_diag_batch_begin()")
assert hook.index("nf_ingress_diag_batch_begin()") < hook.index("nlk->netlink_rcv(skb)")
assert hook.index("nlk->netlink_rcv(skb)") < hook.index("nf_ingress_diag_batch_end(token)")

os.environ.setdefault("TMPDIR", str(here / "tmp"))
(here / "tmp").mkdir(exist_ok=True)
with __import__("tempfile").TemporaryDirectory(dir=os.environ["TMPDIR"]) as d:
    w = Path(d)
    (w / "pred.inc").write_text(pred)
    for cc in ("gcc", "clang"):
        exe = w / cc
        sp.run([cc, "-std=gnu11", "-O2", "-g", "-Wall", "-Wextra", "-Werror",
                "-Wno-unused-parameter", "-fno-omit-frame-pointer", "-no-pie",
                "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                "-I", str(w), str(here / "netlink_test.c"), "-o", str(exe)],
               check=True)
        env = dict(os.environ, LC_ALL="C",
                   ASAN_OPTIONS="halt_on_error=1:detect_leaks=1",
                   UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1")
        out = sp.run([str(exe)], cwd=w, env=env, stdout=sp.PIPE,
                     stderr=sp.STDOUT, text=True, check=True).stdout.strip()
        print(f"{cc}: {out}")
print("PASS af_netlink hook restricted to validated nftables batch begin with token")
