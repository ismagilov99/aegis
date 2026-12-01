"""System metrics - полный набор, no root, с кэшем сетевых вызовов"""

import glob
import json
import os
import platform
import re
import socket
import subprocess
import time
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Optional, Tuple, List

_CACHE = {}


def _cached(key: str, fn, ttl: float = 60.0):
    now = time.time()
    if key in _CACHE and now - _CACHE[key][0] < ttl:
        return _CACHE[key][1]
    val = fn()
    _CACHE[key] = (now, val)
    return val


@dataclass
class SystemSnapshot:
    time_str: str = ""
    weather: str = "---"
    midnight: str = "N/A"
    hostname: str = "N/A"
    model: str = "N/A"
    android: str = "N/A"
    kernel: str = "N/A"
    uptime_s: float = 0.0
    cpu_percent: Optional[float] = None
    cpu_note: str = "system"
    app_cpu: Optional[float] = None
    load1: float = 0.0
    load5: float = 0.0
    load15: float = 0.0
    load_ok: bool = False
    cores: int = 0
    cpu_mhz: Optional[int] = None
    thermal_c: Optional[float] = None
    mem_total_mb: int = 0
    mem_used_mb: int = 0
    mem_percent: Optional[float] = None
    swap_total_mb: int = 0
    swap_used_mb: int = 0
    swap_percent: Optional[float] = None
    disk_percent: Optional[float] = None
    battery_percent: Optional[int] = None
    battery_status: str = "N/A"
    battery_temp: Optional[float] = None
    local_ip: str = "N/A"
    ext_ip: str = "N/A"
    ssid: str = "N/A"
    wifi_signal: str = "N/A"
    carrier: str = "N/A"
    ping_ms: Optional[float] = None
    network_summary: str = "нет данных"


def _read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def _cmd(args, timeout=2.0):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.stdout if r.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def _http(url, timeout=3.0):
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.read().decode().strip()
    except Exception:
        return None


def _cpu_times():
    txt = _read("/proc/stat")
    if not txt:
        return None
    try:
        v = [int(x) for x in txt.splitlines()[0].split()[1:]]
        return sum(v), v[3] + (v[4] if len(v) > 4 else 0)
    except (ValueError, IndexError):
        return None


def _cpu(interval=0.3) -> Tuple[Optional[float], str]:
    a = _cpu_times()
    if not a:
        return None, "restricted"
    time.sleep(interval)
    b = _cpu_times()
    if not b:
        return None, "restricted"
    dt, di = b[0] - a[0], b[1] - a[1]
    return (round((1 - di / dt) * 100, 1) if dt > 0 else None), "system"


def _app_cpu(interval=0.3):
    def t():
        txt = _read("/proc/self/stat")
        if not txt:
            return None
        p = txt.split()
        try:
            return int(p[13]) + int(p[14])
        except (IndexError, ValueError):
            return None
    a = t()
    if a is None:
        return None
    time.sleep(interval)
    b = t()
    if b is None:
        return None
    return round((b - a) / os.sysconf("SC_CLK_TCK") / interval * 100, 1)


def _thermal():
    temps = []
    for p in glob.glob("/sys/class/thermal/thermal_zone*/temp"):
        t = _read(p)
        if t:
            try:
                v = int(t.strip()) / 1000
                if 0 < v < 150:
                    temps.append(v)
            except ValueError:
                pass
    return round(max(temps), 1) if temps else None


def _uptime():
    up = _read("/proc/uptime")
    if up:
        try:
            return float(up.split()[0])
        except (ValueError, IndexError):
            pass
    try:
        return float(time.clock_gettime(time.CLOCK_BOOTTIME))
    except (AttributeError, OSError):
        return 0.0


def _meminfo():
    txt = _read("/proc/meminfo")
    info = {}
    if txt:
        for line in txt.splitlines():
            k, _, v = line.partition(":")
            try:
                info[k] = int(v.split()[0])
            except (ValueError, IndexError):
                pass
    return info


def _disk():
    path = os.path.expanduser("~/storage/shared")
    if not os.path.exists(path):
        path = os.path.expanduser("~")
    try:
        s = os.statvfs(path)
        total = s.f_frsize * s.f_blocks
        free = s.f_frsize * s.f_bavail
        return round((total - free) / total * 100, 1) if total else None
    except OSError:
        return None


def _battery():
    out = _cmd(["termux-battery-status"], timeout=5)
    if not out:
        return None, "N/A", None
    try:
        d = json.loads(out)
        return d.get("percentage"), d.get("status", "N/A"), d.get("temperature")
    except json.JSONDecodeError:
        return None, "N/A", None


def _local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except OSError:
        return "N/A"


def _wifi():
    out = _cmd(["termux-wifi-connectioninfo"], timeout=4)
    ssid, sig = "N/A (perm)", "N/A"
    if out:
        try:
            d = json.loads(out)
            raw = d.get("ssid", "") or ""
            ssid = raw if raw and raw != "<unknown ssid>" else "N/A (perm)"
            s = d.get("signal_strength", d.get("rssi"))
            if s is not None:
                sig = f"{s} dBm"
        except json.JSONDecodeError:
            pass
    if sig == "N/A":
        w = _read("/proc/net/wireless")
        if w:
            for line in w.splitlines()[2:]:
                p = line.split()
                if len(p) > 3:
                    sig = f"{p[3].rstrip('.')} dBm"
                    break
    return ssid, sig


def _ping():
    gw = "8.8.8.8"
    route = _cmd(["ip", "route", "show", "default"], timeout=1)
    if route:
        p = route.split()
        if "via" in p:
            gw = p[p.index("via") + 1]
    out = _cmd(["ping", "-c", "1", "-W", "1", gw], timeout=2)
    if out and "time=" in out:
        try:
            return float(out.split("time=")[1].split()[0])
        except (IndexError, ValueError):
            pass
    return None


def _network_summary(dirs):
    for d in dirs:
        if not os.path.isdir(d):
            continue
        files = [f for f in os.listdir(d) if f.startswith("audit_") and f.endswith(".json")]
        if not files:
            continue
        latest = max(files, key=lambda f: os.path.getmtime(os.path.join(d, f)))
        try:
            with open(os.path.join(d, latest)) as f:
                data = json.load(f)
            hosts = data.get("hosts", [])
            scores = [h.get("risk_score", 0) for h in hosts]
            avg = sum(scores) // len(scores) if scores else 0
            return f"устройств {len(hosts)} | ср.балл {avg}/100"
        except (OSError, json.JSONDecodeError):
            continue
    return "нет данных"


def collect(sample_cpu=True, reports_dirs=None) -> SystemSnapshot:
    s = SystemSnapshot()
    now = datetime.now()
    s.time_str = now.strftime("%d.%m.%Y %H:%M:%S")
    tomorrow = datetime(now.year, now.month, now.day) + timedelta(days=1)
    d = tomorrow - now
    s.midnight = f"{d.seconds // 3600}ч {(d.seconds % 3600) // 60}м"
    s.weather = _cached("weather", lambda: _http("https://wttr.in/?format=%c+%t") or "---", ttl=300)
    s.hostname = socket.gethostname()
    s.kernel = platform.release()
    s.model = (_cmd(["getprop", "ro.product.model"], timeout=2) or "N/A").strip()
    s.android = (_cmd(["getprop", "ro.build.version.release"], timeout=2) or "N/A").strip()
    s.carrier = (_cmd(["getprop", "gsm.operator.alpha"], timeout=2) or "N/A").strip() or "N/A"
    s.uptime_s = _uptime()
    if sample_cpu:
        s.cpu_percent, s.cpu_note = _cpu()
        s.app_cpu = _app_cpu()
    la = _read("/proc/loadavg")
    if la:
        try:
            p = la.split()
            s.load1, s.load5, s.load15 = float(p[0]), float(p[1]), float(p[2])
            s.load_ok = True
        except (ValueError, IndexError):
            pass
    s.cores = os.cpu_count() or 0
    freq = _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq")
    if freq:
        try:
            s.cpu_mhz = int(freq) // 1000
        except ValueError:
            pass
    s.thermal_c = _thermal()
    mi = _meminfo()
    mt = mi.get("MemTotal", 0)
    ma = mi.get("MemAvailable", mi.get("MemFree", 0))
    s.mem_total_mb, s.mem_used_mb = mt // 1024, (mt - ma) // 1024
    s.mem_percent = round((mt - ma) / mt * 100, 1) if mt else None
    st = mi.get("SwapTotal", 0)
    sf = mi.get("SwapFree", 0)
    s.swap_total_mb, s.swap_used_mb = st // 1024, (st - sf) // 1024
    s.swap_percent = round((st - sf) / st * 100, 1) if st else None
    s.disk_percent = _disk()
    s.battery_percent, s.battery_status, s.battery_temp = _cached("batt", _battery, ttl=10)
    s.local_ip = _local_ip()
    s.ext_ip = _cached("ext_ip", lambda: _http("https://ifconfig.me/ip") or "N/A", ttl=120)
    s.ssid, s.wifi_signal = _cached("wifi", _wifi, ttl=30)
    s.ping_ms = _ping()
    dirs = reports_dirs or [os.path.expanduser("~/storage/shared/AEGIS_Reports"), os.path.expanduser("~/aegis_reports")]
    s.network_summary = _network_summary(dirs)
    return s
