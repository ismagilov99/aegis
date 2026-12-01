"""Rich-based terminal UI for AEGIS"""

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, BarColumn, TextColumn, TimeElapsedColumn
from rich import box

from will.core.config import Config
from will.models.scan_result import ScanResult

console = Console()

RISK_COLORS = {"Critical": "bright_red", "High": "red", "Medium": "yellow", "Low": "green"}
SEV_COLORS = {"Critical": "bright_red", "High": "red", "Medium": "yellow", "Low": "green", "Info": "blue"}
SEV_ORDER = {"Info": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def print_banner(config: Config) -> None:
    text = (
        f"[bold cyan]⚡ AEGIS[/] [dim]v2.0[/]  Network Security Auditor\n"
        f"[green]Mode:[/] [bold]{config.mode.display_name}[/]  [dim]{config.mode.description}[/]\n"
        f"[dim]Features available: {len(config.get_features())}[/]"
    )
    console.print(Panel(text, border_style="cyan", box=box.DOUBLE))


def run_scan_with_progress(engine, target, scan_type, grab_banners, check_vulns, scan_udp=False) -> ScanResult:
    with Progress(
        SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
        BarColumn(), TextColumn("{task.completed}/{task.total}"), TimeElapsedColumn(),
        console=console,
    ) as progress:
        task = progress.add_task("Discovering hosts...", total=None)

        def cb(idx, total, ip):
            progress.update(task, completed=idx, total=total, description=f"Scanning {ip}")

        result = engine.scan(target=target, scan_type=scan_type, grab_banners=grab_banners,
                             check_vulns=check_vulns, scan_udp=scan_udp, progress_callback=cb)
        progress.update(task, description="[green]Scan complete", completed=len(result.hosts), total=len(result.hosts))
    return result


def print_results(result: ScanResult, only_findings: bool = False) -> None:
    table = Table(title="Scan Results", box=box.ROUNDED, header_style="bold cyan", expand=True)
    for col, kw in [("IP", {"style": "bold"}), ("Hostname", {"style": "dim"}), ("OS", {}),
                    ("Ports", {"style": "blue"}), ("Findings", {"justify": "right"}),
                    ("Risk", {"justify": "center"}), ("Score", {"justify": "right"})]:
        table.add_column(col, **kw)
    for h in result.hosts:
        if only_findings and not h.vulnerabilities:
            continue
        ports = ", ".join(f"{p.number}/{p.protocol.value}" for p in h.open_ports) or "—"
        if len(ports) > 30:
            ports = ports[:27] + "..."
        color = RISK_COLORS.get(h.risk_level, "white")
        table.add_row(h.ip, h.hostname or "—", h.os_guess or "Unknown", ports,
                      str(len(h.vulnerabilities)), f"[{color}]{h.risk_level}[/]", str(h.risk_score))
    console.print(table)


def print_findings(result: ScanResult, min_severity: str = "Info") -> None:
    threshold = SEV_ORDER.get(min_severity, 0)
    rows = [(h.ip, v) for h in result.hosts for v in h.vulnerabilities
            if SEV_ORDER.get(v.severity, 0) >= threshold]
    if not rows:
        console.print("[green]No findings at this severity level.[/]")
        return
    table = Table(title="Findings", box=box.ROUNDED, header_style="bold cyan", expand=True)
    table.add_column("Host", style="bold")
    table.add_column("Severity", justify="center")
    table.add_column("Title")
    table.add_column("CVE", style="magenta")
    for ip, v in rows:
        color = SEV_COLORS.get(v.severity, "white")
        table.add_row(ip, f"[{color}]{v.severity}[/]", v.title, v.cve_id or "—")
    console.print(table)


def print_summary(result: ScanResult) -> None:
    s = result.to_dict()["statistics"]
    text = (
        f"[bold]Hosts:[/] {s['total_hosts_scanned']}   [bold]Open ports:[/] {s['total_open_ports']}   "
        f"[bold]Findings:[/] {s['total_vulnerabilities']}   [bold red]High risk:[/] {s['high_risk_hosts']}\n"
        f"[bold]Avg score:[/] {s['avg_risk_score']}/100   [bold]Duration:[/] {result.duration_seconds:.1f}s"
    )
    console.print(Panel(text, title="Summary", border_style="green", box=box.ROUNDED))
