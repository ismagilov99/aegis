"""SWILL command-line interface"""

import os
import click

from will import __version__
from will.core import setup_logging
from will.core.config import Mode, get_config, DEFAULT_CONFIG_PATH, save_default_config
from will.core.interactive import select_mode, is_interactive
from will.scanner.engine import ScanEngine
from will.reporters import JsonReporter, HtmlReporter, SarifReporter, ensure_output_dir
from will.ui import tui


@click.group(invoke_without_command=True)
@click.version_option(__version__, prog_name="SWILL")
@click.pass_context
def main(ctx):
    """SWILL - Network Security Auditor & System Monitor"""
    if ctx.invoked_subcommand is None:
        if not is_interactive():
            click.echo(ctx.get_help())
            return
        mode = select_mode()
        target = click.prompt("Target CIDR/IP (Enter = auto-detect)", default="", show_default=False)
        udp = click.confirm("Include UDP scan?", default=False)
        ctx.invoke(scan, target=target or None, mode=mode, scan_type="default",
                   timeout=None, workers=None, no_banners=False, no_vulns=False,
                   no_html=False, no_json=False, sarif=False, udp=udp,
                   min_severity="Info", only_findings=False, verbose=False, config=None)


@main.command()
def modes():
    """Show available operating modes and features"""
    from rich.table import Table
    from rich import box
    table = Table(title="Operating Modes", box=box.ROUNDED, header_style="bold cyan")
    table.add_column("Mode", style="bold")
    table.add_column("Description")
    table.add_column("Features", justify="right")
    for m in Mode:
        table.add_row(m.display_name, m.description, str(len(m.available_features)))
    tui.console.print(table)


@main.command()
@click.option("--target", "-t", default=None)
@click.option("--mode", "-m", type=click.Choice(["core", "tactical", "strategic"]), default=None)
@click.option("--scan-type", "-s", type=click.Choice(["default", "deep", "full"]), default="default")
@click.option("--timeout", type=float, default=None)
@click.option("--workers", type=int, default=None)
@click.option("--no-banners", is_flag=True)
@click.option("--no-vulns", is_flag=True)
@click.option("--no-html", is_flag=True)
@click.option("--no-json", is_flag=True)
@click.option("--sarif", is_flag=True)
@click.option("--udp", is_flag=True)
@click.option("--min-severity", type=click.Choice(["Info", "Low", "Medium", "High", "Critical"]), default="Info")
@click.option("--only-findings", is_flag=True)
@click.option("--verbose", "-v", is_flag=True)
@click.option("--config", "config_file", default=None)
def scan(target, mode, scan_type, timeout, workers, no_banners, no_vulns, no_html,
         no_json, sarif, udp, min_severity, only_findings, verbose, config_file):
    """Run a network security scan"""
    config = get_config(mode=mode, config_file=config_file)
    if timeout is not None:
        config.scanner_timeout = timeout
    if workers is not None:
        config.scanner_workers = workers
    setup_logging(verbose=verbose)
    tui.print_banner(config)
    engine = ScanEngine(config)
    result = tui.run_scan_with_progress(engine, target, scan_type, not no_banners, not no_vulns, scan_udp=udp)
    tui.print_results(result, only_findings=only_findings)
    tui.print_findings(result, min_severity=min_severity)
    tui.print_summary(result)
    if result.hosts and not (no_html and no_json and not sarif):
        out_dir = ensure_output_dir(config)
        base = os.path.join(out_dir, f"audit_{result.scan_id}")
        if not no_json:
            JsonReporter().export(result, base + ".json")
        if not no_html:
            HtmlReporter().export(result, base + ".html")
        if sarif:
            SarifReporter().export(result, base + ".sarif")
        tui.console.print(f"[dim]Reports saved to: {out_dir}[/]")


@main.command()
@click.option("--interval", default=2.0, type=float)
@click.option("--top", default=10, type=int)
@click.option("--rotate", is_flag=True, help="Авто-смена видов: главная/графики/датчики")
@click.option("--rotate-interval", default=12.0, type=float)
def monitor(interval, top, rotate, rotate_interval):
    """Live system monitor dashboard (тема НЕОН)"""
    from will.ui.monitor_tui import run_monitor
    run_monitor(get_config(), interval=interval, top=top, rotate=rotate, rotate_interval=rotate_interval)


@main.command()
@click.option("--top", default=15, type=int)
def processes(top):
    """List top processes"""
    from rich.table import Table
    from rich import box
    from will.monitor.processes import list_processes
    procs = list_processes(top)
    table = Table(title=f"Top {top} Processes", box=box.ROUNDED, header_style="bold cyan")
    table.add_column("PID", justify="right", style="bold")
    table.add_column("Name")
    table.add_column("CPU%", justify="right")
    table.add_column("MEM%", justify="right")
    for p in procs:
        table.add_row(str(p.pid), p.name, str(p.cpu), str(p.mem))
    tui.console.print(table)


@main.command()
@click.argument("pid", type=int)
@click.option("--force", is_flag=True, help="SIGKILL instead of SIGTERM")
def kill(pid, force):
    """Terminate a process by PID"""
    from will.monitor.processes import kill_process
    tui.console.print(kill_process(pid, force=force))


@main.command()
@click.option("--port", default=8080, type=int)
@click.option("--host", default="127.0.0.1")
def web(port, host):
    """Serve reports in browser (local only by default)"""
    import functools
    import http.server
    import socketserver
    out_dir = ensure_output_dir(get_config())
    handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=out_dir)
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer((host, port), handler) as httpd:
        tui.console.print(f"[bold green]Reports server:[/] http://{host}:{port}")
        tui.console.print(f"[dim]Serving {out_dir} — open this URL in your phone browser. Ctrl+C to stop.[/]")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            tui.console.print("\n[yellow]Server stopped.[/]")


@main.command()
def reports():
    """List saved reports"""
    from rich.table import Table
    from rich import box
    from datetime import datetime
    out_dir = ensure_output_dir(get_config())
    files = sorted(
        (f for f in os.listdir(out_dir) if f.startswith("audit_")),
        key=lambda f: os.path.getmtime(os.path.join(out_dir, f)), reverse=True,
    )
    table = Table(title="Saved Reports", box=box.ROUNDED, header_style="bold cyan")
    table.add_column("File")
    table.add_column("Size", justify="right")
    table.add_column("Modified")
    for f in files[:20]:
        p = os.path.join(out_dir, f)
        st = os.stat(p)
        table.add_row(f, f"{st.st_size // 1024}KB", datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M"))
    tui.console.print(table)
    tui.console.print(f"[dim]Run 'python -m will web' to browse them at http://127.0.0.1:8080[/]")


@main.group()
def config():
    """Manage configuration file"""


@config.command("init")
def config_init():
    path = save_default_config()
    tui.console.print(f"[green]Config created:[/] {path}")


@config.command("show")
def config_show():
    cfg = get_config()
    tui.console.print(f"[bold]Config path:[/] {DEFAULT_CONFIG_PATH} (exists: {os.path.exists(DEFAULT_CONFIG_PATH)})")
    tui.console.print(f"mode={cfg.mode.value} theme={cfg.theme} timeout={cfg.scanner_timeout} "
                      f"workers={cfg.scanner_workers} report_dir={cfg.report_output_dir}")


if __name__ == "__main__":
    main()


@main.command()
@click.option("--bytes", "nbytes", default=5_000_000, type=int)
def speedtest(nbytes):
    """Замер скорости интернета (Cloudflare, без ключа)"""
    from will.monitor.nettools import speedtest as st
    tui.console.print("[dim]Замер…[/]")
    r = st(nbytes)
    if r:
        tui.console.print(f"[bold green]↓ {r['mbps']} Мбит/с[/] ({r['bytes']} байт за {r['seconds']}с)")
    else:
        tui.console.print("[red]Не удалось замерить скорость[/]")


@main.command()
@click.argument("ip")
def geo(ip):
    """Геолокация IP (ip-api, без ключа)"""
    from will.monitor.nettools import geo as g
    d = g(ip)
    if d:
        tui.console.print(f"[bold]{d.get('query')}[/] {d.get('country')}, {d.get('city')} | {d.get('isp')} | {d.get('lat')},{d.get('lon')}")
    else:
        tui.console.print("[red]Нет данных[/]")


@main.command()
@click.argument("host")
@click.option("--max-hops", default=15, type=int)
def trace(host, max_hops):
    """Traceroute через ping TTL (без root)"""
    from will.monitor.nettools import trace as tr
    for ttl, ip, ms in tr(host, max_hops):
        tui.console.print(f"{ttl:>2}  {ip or '*':<16} {ms if ms is not None else '*'} ms")


@main.command()
@click.argument("host")
@click.argument("ports")
def ports(host, ports):
    """Проверка портов HOST PORTS (через запятую)"""
    from will.monitor.nettools import port_check
    for p in ports.split(","):
        p = p.strip()
        if p.isdigit():
            ok = port_check(host, int(p))
            tui.console.print(f"{host}:{p} [{'green' if ok else 'red'}]{'открыт' if ok else 'закрыт'}[/]")


@main.group()
def history():
    """История метрик (SQLite)"""


@history.command("export")
@click.option("--format", "fmt", type=click.Choice(["csv", "json"]), default="csv")
@click.option("--minutes", default=60, type=float)
def history_export(fmt, minutes):
    from will.monitor.history import History
    from will.reporters import ensure_output_dir
    h = History()
    out = os.path.join(ensure_output_dir(get_config()), f"history_{int(minutes)}m.{fmt}")
    path = h.export_csv(out, minutes) if fmt == "csv" else h.export_json(out, minutes)
    h.close()
    tui.console.print(f"[green]Экспортировано:[/] {path}")


@history.command("show")
@click.option("--minutes", default=60, type=float)
def history_show(minutes):
    from will.monitor.history import History
    h = History()
    rows = h.since(minutes)
    h.close()
    if not rows:
        tui.console.print("[dim]История пуста (запустите monitor)[/]")
        return
    def avg(k):
        v = [r[k] for r in rows if r[k] is not None]
        return round(sum(v) / len(v), 1) if v else None
    tui.console.print(f"записей {len(rows)} | CPU ср {avg('cpu')}% | ОЗУ ср {avg('mem')}% | темп ср {avg('temp')}°")


@main.command()
def sensors():
    """Датчики телефона / GPS / здоровье батареи / VPN"""
    from will.monitor import sensors as sn
    tui.console.print(f"🔆 освещённость: {sn.light_level()}")
    tui.console.print(f"📍 GPS: {sn.gps()}")
    tui.console.print(f"🔋 здоровье: {sn.battery_health()}")
    tui.console.print(f"🔒 VPN: {'активен' if sn.vpn_active() else 'нет'}")


@main.command()
@click.option("--minutes", default=5.0, type=float)
def graphs(minutes):
    """Графики метрик из истории (SQLite)"""
    from rich.panel import Panel
    from rich.console import Group
    from will.monitor.history import History
    from will.ui.graphs import big_graph
    h = History()
    rows = h.since(minutes)
    h.close()
    if not rows:
        tui.console.print("[dim]История пуста (запустите monitor)[/]")
        return
    cpu = [r["cpu"] or 0 for r in rows]
    mem = [r["mem"] or 0 for r in rows]
    rx = [r["rx"] or 0 for r in rows]
    w = min(48, tui.console.width - 6)
    g = [tui.console.render_str("[dim]CPU %[/]")]
    g += big_graph(cpu, width=w, style="green")
    g.append(tui.console.render_str("[dim]ОЗУ %[/]"))
    g += big_graph(mem, width=w, style="bright_green")
    g.append(tui.console.render_str("[dim]СЕТЬ вх (отн.)[/]"))
    g += big_graph(rx, width=w, style="yellow", maxval=max(rx) or 1)
    tui.console.print(Panel(Group(*g), title=f"📉 ГРАФИКИ за {minutes:g} мин", border_style="bright_green"))


@main.command()
def net():
    """Текущая сетевая активность (RX/TX) и VPN"""
    import time as _t
    from will.monitor.netio import NetIO, human
    from will.monitor import sensors
    n = NetIO()
    n.sample()
    _t.sleep(1.0)
    s = n.sample()
    tui.console.print(f"вх: {human(s.rx_bps)}   исх: {human(s.tx_bps)}")
    tui.console.print(f"всего вх: {s.rx_total / 1048576:.1f}G   исх: {s.tx_total / 1048576:.1f}G")
    tui.console.print(f"VPN: {'активен' if sensors.vpn_active() else 'нет'}")
