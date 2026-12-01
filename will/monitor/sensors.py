"""Optional phone sensors via termux-api (hide when unavailable)"""

import json
import subprocess
from typing import Optional, Dict, Any


def _cmd(args, timeout=3.0) -> Optional[str]:
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.stdout if r.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def light_level() -> Optional[float]:
    out = _cmd(["termux-sensor", "-s", "LIGHT", "-n", "1"])
    if not out:
        return None
    try:
        d = json.loads(out)
        vals = list(d.values())[0]["values"]
        return float(vals[0])
    except (json.JSONDecodeError, IndexError, KeyError, TypeError, ValueError):
        return None


def gps() -> Optional[Dict[str, float]]:
    out = _cmd(["termux-location", "-p", "network", "-r", "last"], timeout=5)
    if not out:
        return None
    try:
        d = json.loads(out)
        return {"lat": d["latitude"], "lon": d["longitude"]}
    except (json.JSONDecodeError, KeyError, TypeError):
        return None


def battery_health() -> Optional[str]:
    out = _cmd(["termux-battery-status"], timeout=5)
    if not out:
        return None
    try:
        return json.loads(out).get("health")
    except json.JSONDecodeError:
        return None


def vpn_active() -> bool:
    try:
        with open("/proc/net/dev") as f:
            for ln in f.read().splitlines()[2:]:
                iface = ln.partition(":")[0].strip()
                if iface.startswith(("tun", "ppp", "tap", "wg")):
                    return True
    except OSError:
        pass
    return False
