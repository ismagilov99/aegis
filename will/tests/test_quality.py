"""Quality gates: report escaping, config validation, models, alerts, netio, CLI errors"""

import pytest
from click.testing import CliRunner

from will.core.config import Config, get_config, save_default_config
from will.models.host import Host
from will.models.vulnerability import Vulnerability
from will.models.scan_result import ScanResult
from will.reporters import HtmlReporter, SarifReporter
from will.monitor.history import History
from will.monitor.alerts import AlertEngine
from will.monitor import netio as netio_mod
from will.monitor.netio import NetIO
from will.ui.graphs import big_graph
from will.cli import main as cli_main


def test_html_escapes_xss(tmp_path):
    res = ScanResult(target="x", mode="core")
    h = Host(ip="<img src=x onerror=alert(1)>")
    h.add_vulnerability(Vulnerability(title="<script>alert(1)</script>", severity="High"))
    res.add_host(h)
    res.finish()
    path = str(tmp_path / "x.html")
    HtmlReporter().export(res, path)
    text = open(path).read()
    assert "<img src=x" not in text and "<script>alert" not in text
    assert "&lt;" in text


def test_sarif_schema(tmp_path):
    import json
    res = ScanResult(target="x", mode="core")
    h = Host(ip="10.0.0.1")
    h.add_vulnerability(Vulnerability(title="t", severity="Critical", cve_id="CVE-1"))
    res.add_host(h)
    res.finish()
    path = str(tmp_path / "x.sarif")
    SarifReporter().export(res, path)
    d = json.load(open(path))
    assert d["version"] == "2.1.0" and "$schema" in d
    run = d["runs"][0]
    assert run["tool"]["driver"]["name"] == "AEGIS"
    assert run["results"][0]["level"] == "error"
    assert run["tool"]["driver"]["rules"]


def test_config_invalid_mode_raises():
    with pytest.raises(ValueError):
        get_config(mode="bogus")


def test_config_toml_roundtrip(tmp_path):
    p = str(tmp_path / "c.toml")
    save_default_config(p)
    cfg = get_config(config_file=p)
    assert cfg.scanner_workers == 20


def test_risk_severity_ordering():
    a = Host(ip="1.1.1.1")
    a.add_vulnerability(Vulnerability(title="c", severity="Critical"))
    b = Host(ip="2.2.2.2")
    b.add_vulnerability(Vulnerability(title="l", severity="Low"))
    assert a.risk_score < b.risk_score


def test_history_bulk_and_prune(tmp_path):
    h = History(str(tmp_path / "h.db"))
    for i in range(500):
        h.add(cpu=float(i % 100), mem=50.0)
    assert len(h.since(1)) == 500
    assert h.prune(days=0) == 500
    h.close()


def test_alerts_no_network_when_disabled():
    e = AlertEngine(cooldown=0, notify=False, telegram_token=None, telegram_chat=None)
    out = e.check(cpu=99, mem=99, disk=99, batt=1, temp=60)
    assert len(out) == 5


def test_netio_counter_wrap_clamped(monkeypatch):
    seq = iter([(1000, 1000), (500, 500)])
    monkeypatch.setattr(netio_mod, "_totals", lambda: next(seq))
    n = NetIO()
    n.sample()
    s = n.sample()
    assert s.rx_bps == 0.0 and s.tx_bps == 0.0


def test_graphs_empty():
    assert big_graph([])[0].plain == "нет данных"


def test_cli_invalid_mode_exit_nonzero():
    r = CliRunner().invoke(cli_main, ["scan", "-m", "bogus"])
    assert r.exit_code != 0


def test_cli_invalid_target_graceful():
    r = CliRunner().invoke(cli_main, ["scan", "-t", "zzz", "--no-html", "--no-json"])
    assert r.exit_code == 0
