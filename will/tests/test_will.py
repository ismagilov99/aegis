"""Unit tests for AEGIS core, scanner, reporters"""

import json
import os
import pytest

from will.core.config import Config, Mode, get_config, save_default_config
from will.core import config as config_mod
from will.data.loader import load_cve_db
from will.models.host import Host
from will.models.port import Port, Protocol, PortState
from will.models.banner import Banner
from will.models.vulnerability import Vulnerability
from will.models.scan_result import ScanResult
from will.scanner.engine import ScanEngine
from will.scanner.vulns import VulnerabilityChecker
from will.reporters.sarif import SarifReporter


def test_mode_features():
    assert "tcp_scan" in Mode.CORE.available_features
    assert "udp_scan" not in Mode.CORE.available_features
    assert "udp_scan" in Mode.STRATEGIC.available_features
    assert "sarif_report" in Mode.STRATEGIC.available_features


def test_android_downgrade(monkeypatch):
    monkeypatch.setattr(config_mod, "is_android", lambda: True)
    c = Config(mode=Mode.STRATEGIC)
    assert c.mode == Mode.CORE


def test_guess_os():
    assert ScanEngine.guess_os(64)[0] == "Linux/Unix"
    assert ScanEngine.guess_os(128)[0] == "Windows"
    assert ScanEngine.guess_os(255)[0] == "Network device"
    assert ScanEngine.guess_os(None)[0] == "Unknown"


def test_cve_db_loaded():
    db = load_cve_db()
    assert len(db["signatures"]) > 0
    assert "6379" in db["port_hints"]


def test_signature_match():
    cfg = Config()
    checker = VulnerabilityChecker(cfg)
    host = Host(ip="10.0.0.1")
    host.banners = [Banner(port=22, raw="SSH-2.0-OpenSSH_8.2p1 Ubuntu")]
    vulns = checker.check_host(host)
    assert any(v.cve_id == "CVE-2021-41617" for v in vulns)


def test_port_hint():
    cfg = Config()
    checker = VulnerabilityChecker(cfg)
    host = Host(ip="10.0.0.2")
    host.open_ports = [Port(number=6379, protocol=Protocol.TCP, state=PortState.OPEN)]
    vulns = checker.check_host(host)
    assert any("Redis" in v.title for v in vulns)


def test_risk_decreases():
    host = Host(ip="10.0.0.3")
    assert host.risk_score == 100
    host.add_vulnerability(Vulnerability(title="test", severity="Critical"))
    assert host.risk_score < 100


def test_toml_config(tmp_path):
    path = str(tmp_path / "config.toml")
    save_default_config(path)
    cfg = get_config(config_file=path)
    assert cfg.mode == Mode.CORE
    assert cfg.scanner_workers == 20


def test_sarif_export(tmp_path):
    result = ScanResult(target="10.0.0.0/24", mode="core")
    host = Host(ip="10.0.0.1")
    host.add_vulnerability(Vulnerability(title="Redis no auth", severity="Critical", cve_id="CVE-TEST"))
    result.add_host(host)
    result.finish()
    path = str(tmp_path / "out.sarif")
    SarifReporter().export(result, path)
    with open(path) as f:
        data = json.load(f)
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["name"] == "AEGIS"
    assert len(data["runs"][0]["results"]) == 1
    assert data["runs"][0]["results"][0]["level"] == "error"
