"""Живой монитор: страницы 1/2/3, сеть, графики, алерты, датчики, live-веб, фикс-строки"""

import json
import os
import select
import sys
import time
from collections import deque

from rich.console import Console, Group
from rich.live import Live
from rich.panel import Panel
from rich.text import Text
from rich import box

from will.core.config import Config
from will.monitor.system import collect
from will.monitor.processes import list_processes, kill_process
from will.monitor.netio import NetIO, human
from will.monitor.history import History
from will.monitor.alerts import AlertEngine
from will.monitor import sensors
from will.ui.graphs import big_graph
from will.reporters import ensure_output_dir

console = Console()

THEMES = {
    "pro":    {"a": "cyan",  "g": "green",        "w": "yellow", "b": "red",        "name": "ПРОФ"},
    "hacker": {"a": "green", "g": "bright_green", "w": "yellow", "b": "red",        "name": "ХАКЕР"},
    "kill":   {"a": "red",   "g": "green",        "w": "yellow", "b": "bright_red", "name": "KILL"},
}
ORDER = ["pro", "hacker", "kill"]
BATT_RU = {"discharging": "разряд", "charging": "заряд", "full": "полн", "not charging": "не зар"}

LIVE_HTML = """<!DOCTYPE html><html><head><meta charset="utf-8">
<meta http-equiv="refresh" content="2"><title>SWILL Live</title>
<style>body{background:#0a0e14;color:#0f0;font-family:monospace;padding:16px}
pre{font-size:14px;white-space:pre-wrap}</style></head>
<body><h1>⚡ SWILL Live Monitor</h1><pre id="out">loading…</pre>
<script>fetch('snapshot.json').then(r=>r.json()).then(d=>{
document.getElementById('out').textContent=JSON.stringify(d,null,2);});</script>
</body></html>"""


def _bar(pct, t, w, invert=False):
    if pct is None:
        return Text("░" * w, style="dim")
    n = int(round(min(100, pct) / 100 * w))
    if invert:
        c = t["b"] if pct < 20 else t["w"] if pct < 50 else t["g"]
    else:
        c = t["b"] if pct >= 90 else t["w"] if pct >= 75 else t["g"]
    return Text("█" * n, style=c) + Text("░" * (w - n), style="dim")


def _spark(h, t):
    return Text("".join("▁▂▃▄▅▆▇█"[min(7, int(v / 100 * 7))] for v in h), style=t["a"]) if h else Text("")


def _up(s):
    dd, r = int(s // 86400), s % 86400
    return (f"{dd}д " if dd else "") + f"{int(r // 3600)}ч {int((r % 3600) // 60)}м"


def _gb(mb):
    return f"{mb / 1024:.1f}"


def _clip(txt, w):
    return txt if len(txt) <= w else txt[: w - 1] + "…"


def _pname(name):
    return name.rsplit("/", 1)[-1] if name.startswith("/") else name


def render(s, procs, cpu_h, mem_h, rx_h, tx_h, theme, top, proc_mode, flash, eco, page, extra):
    t = THEMES[theme]
    W = console.width
    bw = max(8, min(14, W - 42))
    trend = W >= 84
    vw = 16

    def rline(icon, label, value, pct, hist=None, invert=False):
        seg = Text()
        seg.append(f"{icon} ")
        seg.append(f"{label:<9}", style="bold")
        seg.append(f"{value:>{vw}} ", style=t["g"])
        seg.append(_bar(pct, t, bw, invert))
        if trend and hist is not None:
            seg.append(" ")
            seg.append(_spark(hist, t))
        return seg

    head = Text()
    head.append("⚡ SWILL МОНИТОР v3 ", style=f"bold {t['a']}")
    head.append(f"[{t['name']}] ", style=t["a"])
    head.append("🌱ECO " if eco else "⚡NORM ", style="yellow" if eco else "green")
    head.append(f" стр.{page}", style="dim")
    head.append(f"\n🕒 {s.time_str}  ⏱{_up(s.uptime_s)}  🌙{s.midnight}", style="dim")
    header = Panel(head, border_style=t["a"], box=box.DOUBLE)

    if proc_mode:
        lines = [Text(f"{'PID':>6} {'Имя процесса':<24} {'CPU%':>6}", style=f"bold {t['a']}")]
        for p in procs[:top]:
            c = t["b"] if p.cpu > 50 else t["w"] if p.cpu > 20 else t["g"]
            ln = Text()
            ln.append(f"{p.pid:>6} ")
            ln.append(f"{_pname(p.name)[:24]:<24} ")
            ln.append(f"{p.cpu:>6}", style=c)
            lines.append(ln)
        foot = Panel(Text(_clip(f"{flash}  Q назад · K PID kill · Ctrl+C выход", W - 4), style="dim"), border_style=t["a"])
        return Group(header, Panel(Group(*lines), title="⚙ ДИСПЕТЧЕР (свои, no root)", border_style=t["a"], box=box.ROUNDED), foot)

    if page == 2:
        net = Panel(Text.assemble(
            ((f"вх:{human(extra.get('rx'))} исх:{human(extra.get('tx'))}\n" if (extra.get('rx') is not None or extra.get('tx') is not None) else "сеть: недоступно без root\n"), t["g"]),
            (f"всего вх: {_gb(extra.get('rx_total', 0) / 1048576)}G исх: {_gb(extra.get('tx_total', 0) / 1048576)}G  ", "dim"),
            (f"VPN: {'да' if extra.get('vpn') else 'нет'}", "dim"),
        ), title="🌐 СЕТЬ", border_style=t["a"], box=box.ROUNDED)
        gl = []
        gl.append(Text("CPU %", style="dim"))
        gl += big_graph(list(cpu_h), width=min(40, W - 6), style=t["g"])
        gl.append(Text("ОЗУ %", style="dim"))
        gl += big_graph(list(mem_h), width=min(40, W - 6), style=t["a"])
        gl.append(Text("СЕТЬ вх: (отн.)", style="dim"))
        rxmax = max(list(rx_h) or [1]) or 1
        gl += big_graph(list(rx_h), width=min(40, W - 6), style=t["w"], maxval=rxmax)
        graphs = Panel(Group(*gl), title="📉 ГРАФИКИ (история)", border_style=t["a"], box=box.ROUNDED)
        foot = Panel(Text(_clip("1 главная · 3 датчики · T тема · Ctrl+C выход", W - 4), style="dim"), border_style=t["a"])
        return Group(header, net, graphs, foot)

    if page == 3:
        sl = [
            Text(_clip(f"🔆 освещённость: {extra.get('light') if extra.get('light') is not None else 'нет датчика/perm'}", W - 4)),
            Text(_clip(f"📍 GPS: {extra.get('gps') or 'нет perm'}", W - 4)),
            Text(_clip(f"🔋 здоровье батареи: {extra.get('health') or 'N/A'}", W - 4)),
            Text(_clip(f"🔒 VPN: {'активен' if extra.get('vpn') else 'нет'}", W - 4)),
        ]
        sensp = Panel(Group(*sl), title="📱 ДАТЧИКИ", border_style=t["a"], box=box.ROUNDED)
        al = extra.get("alerts") or []
        al_lines = [Text(_clip(a, W - 4), style=t["b"]) for a in al] or [Text("алертов нет", style="dim")]
        alertp = Panel(Group(*al_lines), title="🚨 АЛЕРТЫ", border_style=t["a"], box=box.ROUNDED)
        foot = Panel(Text(_clip("1 главная · 2 сеть/графики · T тема · Ctrl+C выход", W - 4), style="dim"), border_style=t["a"])
        return Group(header, sensp, alertp, foot)

    wifi = s.ssid if not s.ssid.startswith("N/A") else "Wi-Fi"
    sig = f" {s.wifi_signal}" if s.wifi_signal != "N/A" else ""
    syslines = [
        Text(_clip(f"💻 {s.model} · Android {s.android}", W - 4)),
        Text(_clip(f"🧬 ядро Linux: {s.kernel}", W - 4)),
        Text(_clip(f"🏠 {s.hostname} · 🌐 {s.local_ip}", W - 4)),
        Text(_clip(f"🌍 {s.ext_ip} · 📶 {wifi}{sig}", W - 4)),
        Text(_clip(f"📡 оператор: {s.carrier}", W - 4)),
    ]
    sysp = Panel(Group(*syslines), title="🖥 СИСТЕМА", border_style=t["a"], box=box.ROUNDED)

    rl = []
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
        rl.append(Text(_clip(f"🌐 вх:{human(extra.get('rx'))} исх:{human(extra.get('tx'))}", W - 4), style=t["g"]))
    info = f"{s.cores} ядер {s.cpu_mhz or '?'}MHz"
    if s.thermal_c is not None:
        info += f" 🌡{s.thermal_c}°"
    if s.battery_temp is not None:
        info += f" 🔋{s.battery_temp}°"
    if s.ping_ms is not None:
        info += f" 📡{s.ping_ms}ms"
    rl.append(Text(_clip("📊 " + info, W - 4), style="dim"))
    resp = Panel(Group(*rl), title="📈 РЕСУРСЫ", border_style=t["a"], box=box.ROUNDED)

    audit = Panel(Text(_clip(f"🔍 посл. скан: {s.network_summary}", W - 4), style=t["g"]),
                  title="🛡 АУДИТ СЕТИ", border_style=t["a"], box=box.ROUNDED)

    pl = [Text(f"{'PID':>6} {'Имя':<24} {'CPU%':>6}", style=f"bold {t['a']}")]
    for p in procs[:top]:
        c = t["b"] if p.cpu > 50 else t["w"] if p.cpu > 20 else t["g"]
        ln = Text()
        ln.append(f"{p.pid:>6} ")
        ln.append(f"{_pname(p.name)[:24]:<24} ")
        ln.append(f"{p.cpu:>6}", style=c)
        pl.append(ln)
    procp = Panel(Group(*pl), title=f"⚙ ТОП {top} (свои, no root)", border_style=t["a"], box=box.ROUNDED)

    foot = Panel(Text(_clip(f"{flash}  1/2/3 стр · T тема · P дисп · K PID kill · Ctrl+C выход", W - 4), style="dim"), border_style=t["a"])
    return Group(header, sysp, resp, audit, procp, foot)


def run_monitor(config: Config, interval: float = 2.0, top: int = 10):
    theme = config.theme if config.theme in THEMES else "pro"
    cpu_h, mem_h = deque(maxlen=120), deque(maxlen=120)
    rx_h, tx_h = deque(maxlen=120), deque(maxlen=120)
    proc_mode, flash, page = False, "", 1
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
    console.print(f"[bold]Монитор запущен (тема={theme}). Страницы 1/2/3. Ctrl+C — выход.[/]")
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
                new = alerts.check(cpu=s.cpu_percent, mem=s.mem_percent, disk=s.disk_percent,
                                   batt=s.battery_percent, temp=s.thermal_c)
                for a in new:
                    alert_log.appendleft(a.message)
                    flash = a.message
                extra = {"rx": ns.rx_bps, "tx": ns.tx_bps, "rx_total": ns.rx_total,
                         "tx_total": ns.tx_total, "vpn": sensors.vpn_active(),
                         "alerts": list(alert_log)}
                if page == 3:
                    extra["light"] = sensors.light_level()
                    extra["gps"] = sensors.gps()
                    extra["health"] = sensors.battery_health()
                eco = s.battery_percent is not None and s.battery_percent < config.monitor_eco_threshold
                sleep = config.monitor_eco_interval if eco else interval
                n = 20 if proc_mode else top
                live.update(render(s, list_processes(n), cpu_h, mem_h, rx_h, tx_h, theme, n,
                                   proc_mode, flash, eco, page, extra))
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
                flash = ""
                r, _, _ = select.select([sys.stdin], [], [], 0.05)
                if r:
                    cmd = sys.stdin.readline().strip().lower()
                    if cmd in ("1", "2", "3"):
                        page = int(cmd)
                    elif cmd == "t" and not proc_mode:
                        theme = ORDER[(ORDER.index(theme) + 1) % len(ORDER)]
                    elif cmd == "p":
                        proc_mode = not proc_mode
                    elif cmd == "q" and proc_mode:
                        proc_mode = False
                    elif cmd.startswith("k "):
                        p = cmd.split()
                        if len(p) == 2 and p[1].isdigit():
                            flash = kill_process(int(p[1]))
                time.sleep(max(0.5, sleep))
    except KeyboardInterrupt:
        hist.prune()
        hist.close()
        console.print("\n[bold green]Монитор остановлен. До новых встреч![/]")
