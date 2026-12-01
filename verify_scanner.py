#!/usr/bin/env python3
"""Live matrix verification of the Network Auditor (project A)."""
import os
import sys
from will.core.config import get_config
from will.scanner.engine import ScanEngine
from will.scanner.discovery import HostDiscovery
from will.reporters import ensure_output_dir, JsonReporter, HtmlReporter, SarifReporter

ok = True


def check(name, cond):
    global ok
    print(f"[{'PASS' if cond else 'FAIL'}] {name}")
    ok = ok and cond


cfg = get_config()
eng = ScanEngine(cfg)
d = HostDiscovery(cfg)
net = d.get_local_network()
gw = net.replace(".0/24", ".1")

r1 = eng.scan(target="127.0.0.1/32", grab_banners=False, check_vulns=False)
check("localhost single-target scan", len(r1.hosts) == 1)

r2 = eng.scan(target=gw, scan_type="default")
check(f"gateway scan {gw}", len(r2.hosts) == 1)

r3 = eng.scan(target=gw, scan_type="default", scan_udp=True)
check("gateway scan + UDP", len(r3.hosts) == 1)

out = ensure_output_dir(cfg)
base = os.path.join(out, f"verify_{r3.scan_id}")
JsonReporter().export(r3, base + ".json")
HtmlReporter().export(r3, base + ".html")
SarifReporter().export(r3, base + ".sarif")
check("reports written", all(os.path.exists(base + e) for e in (".json", ".html", ".sarif")))

print("\nИТОГ:", "ВСЁ ЗЕЛЁНОЕ" if ok else "ЕСТЬ ПАДЕНИЯ")
sys.exit(0 if ok else 1)
