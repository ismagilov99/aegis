"""Aggregated web dashboard: one page with full detail (no directory listing)"""

import html
import json
import os
import functools
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

SEV = {"Critical": "#ff4d6d", "High": "#ff8c42", "Medium": "#ffcc00", "Low": "#2ecc71", "Info": "#4da6ff"}
RISK = {"Critical": "#ff4d6d", "High": "#ff8c42", "Medium": "#ffcc00", "Low": "#2ecc71"}

CSS = """
:root{--bg:#0b0f14;--panel:#111823;--line:#1f2d3d;--tx:#c5d1de;--dim:#6b7d8f;--acc:#00e5a0;--cy:#22d3ee}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);
font:14px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
.mono{font-family:ui-monospace,Menlo,Consolas,monospace}
.top{position:sticky;top:0;z-index:5;background:rgba(11,15,20,.9);backdrop-filter:blur(8px);
border-bottom:1px solid var(--line);padding:12px 16px;display:flex;gap:12px;align-items:center;flex-wrap:wrap}
.top h1{font-size:17px;margin:0;color:var(--acc)}
.top a{color:var(--dim);text-decoration:none;font-size:12px;border:1px solid var(--line);
padding:3px 8px;border-radius:6px}
.top a:hover{color:var(--acc);border-color:var(--acc)}
.wrap{padding:16px;max-width:1100px;margin:0 auto}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:14px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px}
.card .n{font-size:26px;font-weight:700;color:var(--acc)}
.card .l{font-size:11px;color:var(--dim);text-transform:uppercase;letter-spacing:1px}
.card.warn .n{color:#ffcc00}.card.bad .n{color:#ff4d6d}
h2{font-size:14px;color:var(--cy);text-transform:uppercase;letter-spacing:1px;margin:22px 0 8px}
.tbl{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);
border-radius:10px;overflow:hidden}
.tbl th,.tbl td{padding:9px 10px;border-bottom:1px solid var(--line);text-align:left;font-size:13px;vertical-align:top}
.tbl th{background:#16202e;color:var(--cy);font-size:11px;text-transform:uppercase;letter-spacing:1px}
.scroll{overflow-x:auto;border-radius:10px}
.chip{display:inline-block;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:700;color:#0b0f14}
.bar{background:var(--line);height:8px;border-radius:4px;width:90px;overflow:hidden;display:inline-block;vertical-align:middle}
.bar>i{display:block;height:100%;background:var(--acc)}
details{margin:4px 0}summary{cursor:pointer;color:var(--cy);font-size:12px}
.det{background:#0e141d;border:1px solid var(--line);border-radius:8px;padding:10px;margin-top:6px}
.bn{color:var(--dim);font-size:12px;word-break:break-all}
.fn{font-size:12px;margin:3px 0}
a.scan{color:var(--cy);text-decoration:none}
.live{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px}
.live .card .n{font-size:18px}
footer{color:var(--dim);font-size:11px;padding:20px 16px}
"""


def _load_scans(directory):
    out = []
    try:
        names = os.listdir(directory)
    except OSError:
        return out
    for f in names:
        if f.endswith(".json") and (f.startswith("audit_") or f.startswith("verify_")):
            p = os.path.join(directory, f)
            try:
                with open(p, encoding="utf-8") as fh:
                    d = json.load(fh)
            except (OSError, json.JSONDecodeError):
                continue
            d["_file"] = f
            d["_mtime"] = os.path.getmtime(p)
            out.append(d)
    out.sort(key=lambda d: d["_mtime"], reverse=True)
    return out


def build_manifest(directory):
    return [{
        "id": d.get("scan_id"), "file": d["_file"], "mtime": d["_mtime"],
        "target": d.get("target"),
        "hosts": d.get("statistics", {}).get("total_hosts_scanned", 0),
        "ports": d.get("statistics", {}).get("total_open_ports", 0),
        "findings": d.get("statistics", {}).get("total_vulnerabilities", 0),
        "avg": d.get("statistics", {}).get("avg_risk_score", 0),
    } for d in _load_scans(directory)]


def _chip(text, color):
    return f'<span class="chip" style="background:{color}">{html.escape(str(text))}</span>'


def build_index(directory, scan_id=None):
    scans = _load_scans(directory)
    e = html.escape
    cur = None
    if scan_id:
        cur = next((d for d in scans if d.get("scan_id") == scan_id), None)
    if cur is None and scans:
        cur = scans[0]
    parts = ["<!DOCTYPE html><html lang='ru'><head><meta charset='utf-8'>",
             "<meta name='viewport' content='width=device-width,initial-scale=1'>",
             f"<title>AEGIS Dashboard</title><style>{CSS}</style></head><body>"]
    parts.append("<div class='top'><h1>⚡ AEGIS Dashboard</h1>")
    if cur:
        parts.append(f"<span class='mono' style='color:var(--dim)'>{e(cur.get('target',''))}</span>")
        parts.append(f"<a href='/{e(cur['_file'])}'>JSON</a>")
        sar = cur["_file"].replace(".json", ".sarif")
        if os.path.exists(os.path.join(directory, sar)):
            parts.append(f"<a href='/{e(sar)}'>SARIF</a>")
    parts.append("<a href='/live.html'>Live</a><a href='/'>Последний</a></div><div class='wrap'>")
    if not cur:
        parts.append("<p>Отчётов пока нет. Запустите <span class='mono'>python -m will scan</span>.</p>")
        parts.append("</div></body></html>")
        return "".join(parts)
    st = cur.get("statistics", {})
    parts.append("<div class='cards'>")
    for n, l, cls in [(st.get("total_hosts_scanned", 0), "хосты", ""),
                      (st.get("total_open_ports", 0), "открытые порты", ""),
                      (st.get("total_vulnerabilities", 0), "находки", "warn"),
                      (st.get("high_risk_hosts", 0), "высокий риск", "bad"),
                      (st.get("avg_risk_score", 0), "средний балл", "")]:
        parts.append(f"<div class='card {cls}'><div class='n'>{n}</div><div class='l'>{l}</div></div>")
    parts.append("</div>")
    parts.append("<h2>Хосты</h2><div class='scroll'><table class='tbl'><tr>"
                 "<th>IP</th><th>Имя</th><th>ОС</th><th>Порты</th><th>Находки</th><th>Риск</th><th>Балл</th></tr>")
    for h in cur.get("hosts", []):
        ports = ", ".join(f"{p.get('number')}/{p.get('protocol','tcp')}" for p in h.get("open_ports", [])) or "—"
        risk = h.get("risk_level", "Low")
        score = h.get("risk_score", 100)
        parts.append(f"<tr><td class='mono'>{e(h.get('ip',''))}</td><td>{e(h.get('hostname') or '—')}</td>"
                     f"<td>{e(h.get('os_guess') or '—')}</td><td class='mono'>{e(ports)}</td>"
                     f"<td>{len(h.get('vulnerabilities', []))}</td>"
                     f"<td>{_chip(risk, RISK.get(risk,'#2ecc71'))}</td>"
                     f"<td><span class='bar'><i style='width:{score}%'></i></span> {score}</td></tr>")
        det = []
        for p in h.get("open_ports", []):
            det.append(f"<div class='fn mono'>:{p.get('number')} {e(p.get('service_name') or '')} {e(p.get('service_version') or '')}</div>")
        for b in h.get("banners", []):
            det.append(f"<div class='bn'>:{b.get('port')} {e(b.get('raw',''))}</div>")
        for v in h.get("vulnerabilities", []):
            sev = v.get("severity", "Low")
            det.append(f"<div class='fn'>{_chip(sev, SEV.get(sev,'#2ecc71'))} {e(v.get('title',''))}"
                       + (f" <b class='mono'>{e(v.get('cve_id'))}</b>" if v.get("cve_id") else "") + "</div>")
        if det:
            parts.append(f"<tr><td colspan='7'><details><summary>подробности</summary>"
                         f"<div class='det'>{''.join(det)}</div></details></td></tr>")
    parts.append("</table></div>")
    parts.append("<h2>Находки</h2><div class='scroll'><table class='tbl'><tr>"
                 "<th>Хост</th><th>Критичность</th><th>Описание</th><th>CVE</th></tr>")
    any_f = False
    for h in cur.get("hosts", []):
        for v in h.get("vulnerabilities", []):
            any_f = True
            sev = v.get("severity", "Low")
            parts.append(f"<tr><td class='mono'>{e(h.get('ip',''))}</td>"
                         f"<td>{_chip(sev, SEV.get(sev,'#2ecc71'))}</td>"
                         f"<td>{e(v.get('title',''))}</td><td class='mono'>{e(v.get('cve_id') or '—')}</td></tr>")
    if not any_f:
        parts.append("<tr><td colspan='4' style='color:var(--dim)'>находок нет</td></tr>")
    parts.append("</table></div>")
    parts.append("<h2>Live монитор</h2><div class='live' id='live'>"
                 "<div class='card'><div class='n' id='lv-cpu'>—</div><div class='l'>CPU прил %</div></div>"
                 "<div class='card'><div class='n' id='lv-mem'>—</div><div class='l'>ОЗУ %</div></div>"
                 "<div class='card'><div class='n' id='lv-batt'>—</div><div class='l'>батарея %</div></div>"
                 "<div class='card'><div class='n' id='lv-temp'>—</div><div class='l'>темп °</div></div>"
                 "</div>")
    parts.append("<h2>История сканов</h2><div class='scroll'><table class='tbl'><tr>"
                 "<th>Время</th><th>Цель</th><th>Хосты</th><th>Порты</th><th>Находки</th><th>Балл</th><th></th></tr>")
    import datetime
    for d in scans:
        s = d.get("statistics", {})
        ts = datetime.datetime.fromtimestamp(d["_mtime"]).strftime("%d.%m %H:%M")
        sid = d.get("scan_id", "")
        parts.append(f"<tr><td class='mono'>{ts}</td><td class='mono'>{e(d.get('target',''))}</td>"
                     f"<td>{s.get('total_hosts_scanned',0)}</td><td>{s.get('total_open_ports',0)}</td>"
                     f"<td>{s.get('total_vulnerabilities',0)}</td><td>{s.get('avg_risk_score',0)}</td>"
                     f"<td><a class='scan' href='/?scan={e(sid)}'>открыть</a></td></tr>")
    parts.append("</table></div></div>")
    parts.append("<footer>AEGIS v2.0 — только для авторизованного аудита. JSON/SARIF — машинные экспорты.</footer>")
    parts.append("<script>setInterval(()=>{fetch('snapshot.json').then(r=>r.json()).then(d=>{"
                 "const m={'lv-cpu':d.app_cpu,'lv-mem':d.mem,'lv-batt':d.battery,'lv-temp':d.temp};"
                 "for(const k in m){const el=document.getElementById(k);if(el&&m[k]!=null)el.textContent=m[k];}"
                 "}).catch(()=>{});},2000);</script>")
    parts.append("</body></html>")
    return "".join(parts)


class DashboardHandler(SimpleHTTPRequestHandler):
    def do_GET(self):
        u = urlparse(self.path)
        if u.path in ("/", "/index.html"):
            scan = parse_qs(u.query).get("scan", [None])[0]
            body = build_index(self.directory, scan).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if u.path == "/manifest.json":
            body = json.dumps(build_manifest(self.directory)).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if u.path == "/favicon.ico":
            self.send_response(204)
            self.end_headers()
            return
        return super().do_GET()

    def log_message(self, fmt, *args):
        pass


def serve_web(directory, host="127.0.0.1", port=8080):
    handler = functools.partial(DashboardHandler, directory=directory)
    ThreadingHTTPServer.allow_reuse_address = True
    with ThreadingHTTPServer((host, port), handler) as httpd:
        print(f"AEGIS Dashboard: http://{host}:{port}")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\nServer stopped.")
