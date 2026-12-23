#!/usr/bin/env python3
# Test-only sysfs transition simulator: enable 1 arms, enable 0 blocks.
import os, sys, time
from pathlib import Path

sysfs = Path(os.environ["MOCK_SYSFS"])
status = sysfs / "status"
enable = sysfs / "enable"
active = sysfs / "active_flows"

def read(p, d=""):
    try:
        return p.read_text().strip()
    except OSError:
        return d

def write(p, v):
    try:
        p.write_text(v + "\n")
    except OSError:
        pass

while True:
    en = read(enable, "0")
    st = read(status, "blocked")
    if en == "1" and st in ("blocked", "off", ""):
        write(status, "armed")
        write(active, "0")
    elif en == "0" and st in ("armed", "active", "preparing"):
        write(status, "blocked")
        write(active, "0")
    time.sleep(0.01)
