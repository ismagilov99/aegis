"""On-demand network tools: multi-mirror speedtest, HTTPS geo, traceroute, port check"""

import re
import socket
import subprocess
import time
import urllib.request
import json
from typing import Optional, Dict, Any, List, Tuple

_UA = {"User-Agent": "AEGIS-Auditor/2.0"}


def _get(url: str, timeout: float = 20.0) -> Optional[bytes]:
    try:
        req = urllib.request.Request(url, headers=_UA)
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.read()
    except Exception:
        return None


def speedtest(nbytes: int = 5_000_000) -> Optional[Dict[str, Any]]:
    sources = [
        (f"https://speed.cloudflare.com/__down?bytes={nbytes}", "cloudflare"),
        ("https://speed.hetzner.de/1MB.bin", "hetzner"),
        ("https://cachefly.cachefly.net/10mb.test", "cachefly"),
        ("http://speedtest.tele2.net/1MB.zip", "tele2"),
    ]
    for url, name in sources:
        t0 = time.time()
        data = _get(url)
        dt = time.time() - t0
        if data and dt > 0:
            return {"mbps": round(len(data) * 8 / 1e6 / dt, 2), "bytes": len(data),
                    "seconds": round(dt, 2), "source": name}
    return None


def geo(ip: str) -> Optional[Dict[str, Any]]:
    d = _get(f"https://ipwho.is/{ip}", timeout=6)
    if d:
        try:
            j = json.loads(d)
            if j.get("success"):
                return {"query": j.get("ip"), "country": j.get("country"), "city": j.get("city"),
                        "isp": (j.get("connection") or {}).get("isp"),
                        "lat": j.get("latitude"), "lon": j.get("longitude")}
        except json.JSONDecodeError:
            pass
    d = _get(f"https://ipapi.co/{ip}/json/", timeout=6)
    if d:
        try:
            j = json.loads(d)
            if not j.get("error"):
                return {"query": j.get("ip"), "country": j.get("country_name"), "city": j.get("city"),
                        "isp": j.get("org"), "lat": j.get("latitude"), "lon": j.get("longitude")}
        except json.JSONDecodeError:
            pass
    d = _get(f"http://ip-api.com/json/{ip}?fields=status,country,city,isp,lat,lon,query", timeout=6)
    if d:
        try:
            j = json.loads(d)
            if j.get("status") == "success":
                return j
        except json.JSONDecodeError:
            pass
    return None


def port_check(host: str, port: int, timeout: float = 2.0) -> bool:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        rc = s.connect_ex((host, port))
        s.close()
        return rc == 0
    except OSError:
        return False


def trace(host: str, max_hops: int = 15) -> List[Tuple[int, Optional[str], Optional[float]]]:
    try:
        target = socket.gethostbyname(host)
    except OSError:
        return []
    hops: List[Tuple[int, Optional[str], Optional[float]]] = []
    for ttl in range(1, max_hops + 1):
        try:
            r = subprocess.run(["ping", "-c", "1", "-W", "1", "-t", str(ttl), host],
                               capture_output=True, text=True, timeout=3)
            out = r.stdout
        except (OSError, subprocess.SubprocessError):
            out = ""
        m = re.search(r"from\s+([\d.]+)", out)
        ip = m.group(1) if m else None
        mt = re.search(r"time=([\d.]+)", out)
        ms = float(mt.group(1)) if mt else None
        hops.append((ttl, ip, ms))
        if ip == target:
            break
    return hops
