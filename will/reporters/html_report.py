"""HTML report exporter - self-contained dark theme"""

import html
import os
from collections import Counter
from will.core.logging import get_logger
from will.models.scan_result import ScanResult

logger = get_logger(__name__)

CSS = """
* { box-sizing: border-box; }
body { font-family: 'Courier New', monospace; background: #0a0e14; color: #c5d1de; margin: 0; padding: 24px; }
h1 { color: #00ffcc; text-shadow: 0 0 12px rgba(0,255,204,.5); font-size: 22px; }
.meta { color: #6b7d8f; font-size: 13px; margin-bottom: 20px; }
.cards { display: flex; flex-wrap: wrap; gap: 12px; margin-bottom: 24px; }
.card { background: #111823; border: 1px solid #1f2d3d; border-radius: 8px; padding: 14px 18px; min-width: 130px; }
.card .num { font-size: 26px; font-weight: bold; color: #00ffcc; }
.card .lbl { font-size: 11px; color: #6b7d8f; text-transform: uppercase; letter-spacing: 1px; }
.card.danger .num { color: #ff4d6d; }
.card.warn .num { color: #ffcc00; }
table { width: 100%; border-collapse: collapse; background: #111823; border-radius: 8px; overflow: hidden; }
th, td { padding: 10px 12px; text-align: left; border-bottom: 1px solid #1f2d3d; font-size: 13px; vertical-align: top; }
th { background: #16202e; color: #00ffcc; text-transform: uppercase; font-size: 11px; letter-spacing: 1px; }
tr:hover td { background: #16202e; }
.badge { padding: 2px 8px; border-radius: 4px; font-size: 11px; font-weight: bold; }
.risk-Critical { background: #ff4d6d; color: #0a0e14; }
.risk-High { background: #ff8c42; color: #0a0e14; }
.risk-Medium { background: #ffcc00; color: #0a0e14; }
.risk-Low { background: #2ecc71; color: #0a0e14; }
.sev-Critical { color: #ff4d6d; } .sev-High { color: #ff8c42; }
.sev-Medium { color: #ffcc00; } .sev-Low { color: #2ecc71; } .sev-Info { color: #4da6ff; }
.bar { background: #1f2d3d; height: 8px; border-radius: 4px; width: 90px; overflow: hidden; }
.bar > div { height: 100%; background: #00ffcc; }
details { margin-top: 6px; }
summary { cursor: pointer; color: #00ffcc; font-size: 12px; }
.banner { color: #8fa3b8; font-size: 12px; word-break: break-all; }
.vuln { font-size: 12px; margin: 3px 0; }
.ports { color: #4da6ff; }
footer { margin-top: 24px; color: #3d4f63; font-size: 11px; }
"""


class HtmlReporter:
    """Exports ScanResult to a styled HTML file"""

    def export(self, result: ScanResult, path: str) -> str:
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(self._render(result))
        logger.info(f"[+] HTML report saved: {path}")
        return path

    def _render(self, result: ScanResult) -> str:
        stats = result.to_dict()["statistics"]
        all_ports = [p.number for h in result.hosts for p in h.open_ports]
        top_ports = Counter(all_ports).most_common(5)
        top_html = ", ".join(f"{p} ({c})" for p, c in top_ports) or "none"
        e = html.escape
        rows = []
        for h in result.hosts:
            ports = ", ".join(str(p.number) for p in h.open_ports) or "—"
            banners = "".join(
                f'<div class="banner">:{b.port} {e(b.raw)}</div>' for b in h.banners
            ) or '<div class="banner">no banners</div>'
            vulns = "".join(
                f'<div class="vuln sev-{e(v.severity)}">[{e(v.severity)}] {e(v.title)}'
                + (f' <b>{e(v.cve_id)}</b>' if v.cve_id else "")
                + "</div>"
                for v in h.vulnerabilities
            ) or '<div class="vuln sev-Low">no findings</div>'
            rows.append(
                f"<tr><td>{e(h.ip)}</td><td>{e(h.hostname or '—')}</td>"
                f"<td>{e(h.os_guess or 'Unknown')}</td>"
                f'<td class="ports">{e(ports)}</td>'
                f"<td>{len(h.vulnerabilities)}</td>"
                f'<td><span class="badge risk-{e(h.risk_level)}">{e(h.risk_level)}</span></td>'
                f'<td><div class="bar"><div style="width:{h.risk_score}%"></div></div> {h.risk_score}</td>'
                f"<td><details><summary>details</summary>{banners}{vulns}</details></td></tr>"
            )
        cards = (
            f'<div class="card"><div class="num">{stats["total_hosts_scanned"]}</div><div class="lbl">Hosts</div></div>'
            f'<div class="card"><div class="num">{stats["total_open_ports"]}</div><div class="lbl">Open Ports</div></div>'
            f'<div class="card warn"><div class="num">{stats["total_vulnerabilities"]}</div><div class="lbl">Findings</div></div>'
            f'<div class="card danger"><div class="num">{stats["high_risk_hosts"]}</div><div class="lbl">High Risk</div></div>'
            f'<div class="card"><div class="num">{stats["avg_risk_score"]}</div><div class="lbl">Avg Score</div></div>'
        )
        return (
            "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
            "<meta name='viewport' content='width=device-width, initial-scale=1'>"
            f"<title>SWILL Audit {e(result.scan_id or '')}</title><style>{CSS}</style></head><body>"
            "<h1>⚡ SWILL Network Security Audit</h1>"
            f'<div class="meta">Target: {e(result.target)} &nbsp;|&nbsp; Mode: {e(result.mode)} '
            f'&nbsp;|&nbsp; Scan: {e(result.scan_id or "")} &nbsp;|&nbsp; Duration: {result.duration_seconds:.1f}s '
            f'&nbsp;|&nbsp; Top ports: {e(top_html)}</div>'
            f'<div class="cards">{cards}</div>'
            "<table><thead><tr><th>IP</th><th>Hostname</th><th>OS</th><th>Ports</th>"
            "<th>Findings</th><th>Risk</th><th>Score</th><th></th></tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>"
            "<footer>Generated by SWILL v2.0 — authorized security auditing only.</footer>"
            "</body></html>"
        )
