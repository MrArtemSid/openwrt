#!/usr/bin/env bash
set -euo pipefail
k=${1:?usage: run.sh /path/to/linux-6.12.112}
cd "$(dirname "$0")"
export LC_ALL=C
python3 -B test.py "$k"
python3 -B lan_test.py "$k"
python3 -B netlink_test.py "$k"
