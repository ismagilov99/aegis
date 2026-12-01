"""Живой монитор SWILL: единая тема НЕОН, без клавиш, стабильный rich-рендер"""

import json
import os
import time
from collections import deque

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.text import Text
from rich import box

from will.core.config import Config
from will.monitor.system import collect
from will.monitor.processes import list_processes
from will.monitor.netio import NetIO, human
from will.monitor.history import History
from will.monitor.alerts import AlertEngine
from will.monitor import sensors
from will.ui.graphs import big_graph
from will.reporters import ensure_output_dir

console = Console()

T = {"a": "bright_green", "g": "green", "w": "yellow", "b": "red", "name": "НЕОН"}
BATT_RU = {"discharging": "разряд", "charging": "заряд", "full": "полн", "not charging": "не зар"}
VIEWS = ["main", "graphs", "sensors"]

LIVE_HTML = """<!DOCTYPE html><html><head><meta charset="utf-8">
<meta http-equiv="refresh" content="2"><title>SWILL Live</title>
<style>body{background:#0a0e14;color:#3f6;font-family:monospace;padding:16px}
pre{font-size:14px;white-space:pre-wrap}</style></head>
<body><h1>⚡ SWILL Live Monitor</h1><pre id="out">loading…</pre>
<script>fetch('snapshot.json').then(r=>r.json()).then(d=>{
document.getElementById('out').textContent=JSON.stringify(d,null,2);});</script>
</body></html>"""


def _bar(pct, w, invert=False):
    if pct is None:
        return Text("░" * w, style="dim")
    n = int(round(min(100, pct) / 100 * w))
    if invert:
        c = T["b"] if pct < 20 else T["w"] if pct < 50 else T["g"]
    else:
        c = T["b"] if pct >= 90 else T["w"] if pct >= 75 else T["g"]
    return Text("█" * n, style=c) + Text("░" * (w - n), style="dim")


def _spark(h):
    return Text("".join("▁▂▃▄▅▆▇█"[min(7, int(v / 100 * 7))] for v in h), style=T["a"]) if h else Text("")


def _up(s):
    dd, r = int(s // 86400), s % 86400
    return (f"{dd}д " if dd else "") + f"{int(r // 3600)}ч {int((r % 3600) // 60)}м"


def _gb(mb):
    return f"{mb / 1024:.1f}"


def _clip(txt, w):
    return txt if len(txt) <= w else txt[: w - 1] + "…"


def _pname(name):
    return name.rsplit("/", 1)[-1] if name.startswith("/") else name


def render(s, procs, cpu_h, mem_h, rx_h, tx_h, top, flash, eco, view, extra, interval, rotate):
    W = console.width
    bw = max(8, min(14, W - 44))
    trend = W >= 84
    vw = 16

    def rline(icon, label, value, pct, hist=None, invert=False):
        seg = Text()
        seg.append(f"{icon} ")
        seg.append(f"{label:<9}", style=f"bold {T['g']}")
        seg.append(f"{value:>{vw}} ", style=T["a"])
        seg.append(_bar(pct, bw, invert))
        if trend and hist is not None:
            seg.append(" ")
            seg.append(_spark(hist))
        return seg

    head = Text()
    head.append("⚡ SWILL · МОНИТОР ", style=f"bold {T['a']}")
    head.append(f"[{T['name']}] ", style=T["g"])
    head.append("🌱ECO" if eco else "⚡NORM", style="yellow" if eco else T["g"])
    head.append(f"\n🕒 {s.time_str.split()[1]}  ⏱{_up(s.uptime_s)}  🌙{s.midnight}", style="dim")
    if s.weather and s.weather != "---":
        head.append(f"   🌦 {s.weather}", style="dim")
    header = Panel(head, border_style=T["a"], box=box.DOUBLE)

    if view == "graphs":
        net = Panel(Text.assemble(
            ((f"вх:{human(extra.get('rx'))}  исх:{human(extra.get('tx'))}\n"
              if (extra.get('rx') is not None or extra.get('tx') is not None)
              else "сеть: недоступно без root\n"), T["a"]),
            (f"всего вх {_gb(extra.get('rx_total', 0) / 1048576)}G  исх {_gb(extra.get('tx_total', 0) / 1048576)}G   ", "dim"),
            (f"VPN: {'да' if extra.get('vpn') else 'нет'}", "dim"),
        ), title="🌐 СЕТЬ", border_style=T["a"], box=box.ROUNDED)
        gl = [Text("CPU %", style="dim")]
        gl += big_graph(list(cpu_h), width=min(40, W - 6), style=T["g"])
        gl.append(Text("ОЗУ %", style="dim"))
        gl += big_graph(list(mem_h), width=min(40, W - 6), style=T["a"])
        gl.append(Text("СЕТЬ вх (отн.)", style="dim"))
        rxmax = max(list(rx_h) or [1]) or 1
        gl += big_graph(list(rx_h), width=min(40, W - 6), style=T["w"], maxval=rxmax)
        graphs = Panel(Group(*gl), title="📉 ГРАФИКИ", border_style=T["a"], box=box.ROUNDED)
        foot = Panel(Text(_clip(f"авто-смена видов · обновление {interval}s · Ctrl+C выход", W - 4), style="dim"), border_style=T["a"])
        return Group(header, net, graphs, foot)

    if view == "sensors":
        sl = [
            Text(_clip(f"🔆 освещённость: {extra.get('light') if extra.get('light') is not None else 'нет датчика/perm'}", W - 4)),
            Text(_clip(f"📍 GPS: {extra.get('gps') or 'нет perm'}", W - 4)),
            Text(_clip(f"🔋 здоровье батареи: {extra.get('health') or 'N/A'}", W - 4)),
            Text(_clip(f"🔒 VPN: {'активен' if extra.get('vpn') else 'нет'}", W - 4)),
        ]
        sensp = Panel(Group(*sl), title="📱 ДАТЧИКИ", border_style=T["a"], box=box.ROUNDED)
        al = extra.get("alerts") or []
        al_lines = [Text(_clip(a, W - 4), style=T["b"]) for a in al] or [Text("алертов нет", style="dim")]
        alertp = Panel(Group(*al_lines), title="🚨 АЛЕРТЫ", border_style=T["a"], box=box.ROUNDED)
        foot = Panel(Text(_clip(f"авто-смена видов · обновление {interval}s · Ctrl+C выход", W - 4), style="dim"), border_style=T["a"])
        return Group(header, sensp, alertp, foot)

    wifi = s.ssid if not s.ssid.startswith("N/A") else "Wi-Fi"
    sig = f" {s.wifi_signal}" if s.wifi_signal != "N/A" else ""
    syslines = [
        Text(_clip(f"💻 {s.model} · Android {s.android}", W - 4)),
        Text(_clip(f"🧬 ядро Linux: {s.kernel}", W - 4), style="dim"),
        Text(_clip(f"🏠 {s.hostname} · 🌐 {s.local_ip}", W - 4)),
        Text(_clip(f"🌍 {s.ext_ip} · 📶 {wifi}{sig}", W - 4)),
        Text(_clip(f"📡 оператор: {s.carrier}", W - 4), style="dim"),
    ]
    sysp = Panel(Group(*syslines), title="🖥 СИСТЕМА", border_style=T["a"], box=box.ROUNDED)

    rl = [Text(f"  {'МЕТРИКА':<9}{'ЗНАЧЕНИЕ':>{vw}} ШКАЛА", style="dim")]
    if s.mem_percent is not None:
        rl.append(rline("🧮", "ОЗУ", f"{s.mem_percent}% {_gb(s.mem_used_mb)}/{_gb(s.mem_total_mb)}G", s.mem_percent, mem_h))
    if s.disk_percent is not None:
        rl.append(rline("💾", "ДИСК", f"{s.disk_percent}%", s.disk_percent))
    if s.swap_percent is not None:
        rl.append(rline("🔁", "SWAP", f"{s.swap_percent}% {_gb(s.swap_used_mb)}/{_gb(s.swap_total_mb)}G", s.swap_percent))
    if s.cpu_percent is not None:
        rl.append(rline("⚙", "CPU", f"{s.cpu_percent}%", s.cpu_percent, cpu_h))
    if s.app_cpu is not None:
        rl.append(rline("🐍", "CPU прил", f"{s.app_cpu}%", min(100, s.app_cpu)))
    if s.battery_percent is not None:
        rl.append(rline("🔋", "БАТАРЕЯ", f"{s.battery_percent}% {BATT_RU.get(s.battery_status.lower(), '')}", s.battery_percent, invert=True))
    if extra.get("rx") is not None or extra.get("tx") is not None:
        rl.append(Text(_clip(f"🌐 вх:{human(extra.get('rx'))} исх:{human(extra.get('tx'))}", W - 4), style=T["g"]))
    info = f"{s.cores} ядер {s.cpu_mhz or '?'}MHz"
    if s.thermal_c is not None:
        info += f"  🌡{s.thermal_c}°"
    if s.battery_temp is not None:
        info += f"  🔋{s.battery_temp}°"
    if s.ping_ms is not None:
        info += f"  📡{s.ping_ms}ms"
    rl.append(Text(_clip("📊 " + info, W - 4), style="dim"))
    resp = Panel(Group(*rl), title="📈 РЕСУРСЫ", border_style=T["a"], box=box.ROUNDED)

    audit = Panel(Text(_clip(f"🔍 посл. скан: {s.network_summary}", W - 4), style=T["g"]),
                  title="🛡 АУДИТ СЕТИ", border_style=T["a"], box=box.ROUNDED)

    pl = [Text(f"{'PID':>6} {'Имя':<24} {'CPU%':>6}", style=f"bold {T['a']}")]
    for p in procs[:top]:
        c = T["b"] if p.cpu > 50 else T["w"] if p.cpu > 20 else T["g"]
        ln = Text()
        ln.append(f"{p.pid:>6} ")
        ln.append(f"{(_pname(p.name) or f'pid{p.pid}')[:24]:<24} ")
        ln.append(f"{p.cpu:>6}", style=c)
        pl.append(ln)
    procp = Panel(Group(*pl), title=f"⚙ ТОП {top} ПРОЦЕССОВ", border_style=T["a"], box=box.ROUNDED)

    hint = f"{flash}  " if flash else ""
    hint += f"⏱ {interval:g}с · Ctrl+C — выход"
    if W >= 70:
        hint += " · will web — браузер"
    foot = Panel(Text(_clip(hint, W - 4), style="dim"), border_style=T["a"])
    return Group(header, sysp, resp, audit, procp, foot)


def run_monitor(config: Config, interval: float = 2.0, top: int = 10,
                rotate: bool = False, rotate_interval: float = 12.0):
    cpu_h, mem_h = deque(maxlen=120), deque(maxlen=120)
    rx_h, tx_h = deque(maxlen=120), deque(maxlen=120)
    flash = ""
    view_idx = 0
    last_rotate = time.time()
    netio = NetIO()
    hist = History()
    alerts = AlertEngine()
    alert_log = deque(maxlen=8)
    out_dir = ensure_output_dir(config)
    try:
        with open(os.path.join(out_dir, "live.html"), "w") as f:
            f.write(LIVE_HTML)
    except OSError:
        pass
    console.print(f"[bold {T['a']}]Монитор запущен (тема НЕОН). Ctrl+C — выход.[/]")
    console.print(f"[dim]Live-веб: python -m will web → http://127.0.0.1:8080/live.html[/]")
    try:
        with Live(console=console, refresh_per_second=4, screen=True) as live:
            while True:
                s = collect()
                ns = netio.sample()
                if s.cpu_percent is not None:
                    cpu_h.append(s.cpu_percent)
                if s.mem_percent is not None:
                    mem_h.append(s.mem_percent)
                if ns.rx_bps is not None:
                    rx_h.append(ns.rx_bps)
                if ns.tx_bps is not None:
                    tx_h.append(ns.tx_bps)
                hist.add(cpu=s.cpu_percent, mem=s.mem_percent, disk=s.disk_percent,
                         batt=s.battery_percent, rx=ns.rx_bps, tx=ns.tx_bps, temp=s.thermal_c)
                for a in alerts.check(cpu=s.cpu_percent, mem=s.mem_percent, disk=s.disk_percent,
                                      batt=s.battery_percent, temp=s.thermal_c):
                    alert_log.appendleft(a.message)
                    flash = a.message
                extra = {"rx": ns.rx_bps, "tx": ns.tx_bps, "rx_total": ns.rx_total,
                         "tx_total": ns.tx_total, "vpn": sensors.vpn_active(),
                         "alerts": list(alert_log)}
                view = VIEWS[view_idx] if rotate else "main"
                if view == "sensors":
                    extra["light"] = sensors.light_level()
                    extra["gps"] = sensors.gps()
                    extra["health"] = sensors.battery_health()
                eco = s.battery_percent is not None and s.battery_percent < config.monitor_eco_threshold
                sleep = config.monitor_eco_interval if eco else interval
                live.update(render(s, list_processes(top), cpu_h, mem_h, rx_h, tx_h, top,
                                   flash, eco, view, extra, interval, rotate))
                flash = ""
                try:
                    snap = {"time": s.time_str, "cpu": s.cpu_percent, "app_cpu": s.app_cpu,
                            "mem": s.mem_percent, "disk": s.disk_percent, "swap": s.swap_percent,
                            "battery": s.battery_percent, "temp": s.thermal_c,
                            "rx_bps": ns.rx_bps, "tx_bps": ns.tx_bps, "vpn": extra["vpn"],
                            "alerts": list(alert_log)}
                    tmp = os.path.join(out_dir, "snapshot.json.tmp")
                    with open(tmp, "w") as f:
                        json.dump(snap, f)
                    os.replace(tmp, os.path.join(out_dir, "snapshot.json"))
                except OSError:
                    pass
                if rotate and time.time() - last_rotate >= rotate_interval:
                    view_idx = (view_idx + 1) % len(VIEWS)
                    last_rotate = time.time()
                time.sleep(max(0.5, sleep))
    except KeyboardInterrupt:
        hist.prune()
        hist.close()
        console.print(f"\n[bold {T['a']}]Монитор остановлен. До новых встреч![/]")
