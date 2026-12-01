"""Big scanner test pack: real local sockets, banners, vulns, engine, reporters, CLI"""

import re
import socket
import threading

import pytest
from click.testing import CliRunner

from will.core.config import Config
from will.models.banner import Banner
from will.models.host import Host
from will.models.vulnerability import Vulnerability
from will.scanner.banners import BannerGrabber
from will.scanner.discovery import HostDiscovery
from will.scanner.engine import ScanEngine
from will.scanner.ports import PortScanner, TCP_SERVICES, UDP_SERVICES
from will.scanner.vulns import VulnerabilityChecker
from will.reporters import JsonReporter, HtmlReporter
from will.cli import main as cli_main


class _Server:
    def __init__(self, payload: bytes):
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(5)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._loop, args=(payload,), daemon=True).start()

    def _loop(self, payload):
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            try:
                c.settimeout(1)
                c.recv(2048)
                c.sendall(payload)
            except OSError:
                pass
            finally:
                try:
                    c.close()
                except OSError:
                    pass

    def close(self):
        self.srv.close()


def test_tcp_open_port_detected():
    srv = _Server(b"")
    try:
        host = Host(ip="127.0.0.1")
        ports = PortScanner(Config(), timeout=1, workers=4).scan_host(host, ports=[srv.port])
        assert srv.port in [p.number for p in ports]
    finally:
        srv.close()


def test_tcp_closed_port_not_detected():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    host = Host(ip="127.0.0.1")
    ports = PortScanner(Config(), timeout=0.5, workers=4).scan_host(host, ports=[port])
    assert port not in [p.number for p in ports]


def test_banner_ssh_real_socket():
    srv = _Server(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu\r\n")
    try:
        b = BannerGrabber(Config(), timeout=2).grab_banner("127.0.0.1", srv.port)
        assert b is not None and b.service == "ssh"
        assert "OpenSSH_8.2p1" in (b.version or "")
    finally:
        srv.close()


def test_banner_http_real_socket():
    srv = _Server(b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n")
    try:
        b = BannerGrabber(Config(), timeout=2).grab_banner("127.0.0.1", srv.port)
        assert b is not None and b.service == "http"
        assert "nginx/1.18.0" in (b.version or "")
    finally:
        srv.close()


def test_vuln_cve_from_live_banner():
    srv = _Server(b"HTTP/1.1 200 OK\r\nServer: nginx/1.18.0\r\n\r\n")
    try:
        host = Host(ip="127.0.0.1")
        b = BannerGrabber(Config(), timeout=2).grab_banner("127.0.0.1", srv.port)
        host.banners = [b]
        vulns = VulnerabilityChecker(Config()).check_host(host)
        assert any(v.cve_id == "CVE-2021-23017" for v in vulns)
    finally:
        srv.close()


@pytest.mark.parametrize("port,raw,service", [
    (22, "SSH-2.0-OpenSSH_7.9p1", "ssh"),
    (6379, "Redis 6.0.14", "redis"),
    (3306, "MySQL 5.7.33", "mysql"),
    (21, "220 (vsFTPd 3.0.3)", "ftp"),
])
def test_banner_parse(port, raw, service):
    b = Banner(port=port, raw=raw)
    BannerGrabber(Config())._parse(b)
    assert b.service == service


def test_dedupe_findings(monkeypatch):
    checker = VulnerabilityChecker(Config())
    monkeypatch.setattr(checker, "_active_checks",
                        lambda host: [Vulnerability(title="Same", severity="Low"),
                                      Vulnerability(title="Same", severity="Low")])
    out = checker.check_host(Host(ip="10.0.0.9"))
    assert sum(1 for v in out if v.title == "Same") == 1


def test_vendor_oui():
    d = HostDiscovery(Config())
    assert d._vendor("a0:f3:c1:11:22:33") == "TP-Link"
    assert d._vendor("ff:ff:ff:ff:ff:ff") == "Unknown"
    assert d._vendor(None) == "Unknown"


def test_engine_single_target():
    res = ScanEngine(Config()).scan(target="127.0.0.1/32", grab_banners=False, check_vulns=False)
    assert len(res.hosts) == 1 and res.hosts[0].ip == "127.0.0.1"


def test_engine_invalid_target():
    assert ScanEngine(Config()).scan(target="not-a-cidr").hosts == []


def test_engine_progress_callback():
    calls = []
    ScanEngine(Config()).scan(target="127.0.0.1/32", grab_banners=False, check_vulns=False,
                              progress_callback=lambda i, t, ip: calls.append(ip))
    assert calls == ["127.0.0.1"]


def test_service_maps():
    assert TCP_SERVICES[22] == "ssh"
    assert UDP_SERVICES[53] == "dns"


def test_udp_probe_dns():
    assert PortScanner(Config())._udp_probe(53).startswith(b"\x12\x34")


def test_local_network_format():
    assert re.match(r"^\d+\.\d+\.\d+\.0/24$", HostDiscovery(Config()).get_local_network())


def test_json_report_content(tmp_path):
    from will.models.scan_result import ScanResult
    import json
    res = ScanResult(target="10.0.0.0/24", mode="core")
    h = Host(ip="10.0.0.1")
    h.add_vulnerability(Vulnerability(title="t", severity="High"))
    res.add_host(h)
    res.finish()
    path = str(tmp_path / "r.json")
    JsonReporter().export(res, path)
    data = json.load(open(path))
    assert data["hosts"][0]["ip"] == "10.0.0.1" and "statistics" in data


def test_html_report_content(tmp_path):
    from will.models.scan_result import ScanResult
    res = ScanResult(target="10.0.0.0/24", mode="core")
    res.add_host(Host(ip="10.0.0.2"))
    res.finish()
    path = str(tmp_path / "r.html")
    HtmlReporter().export(res, path)
    text = open(path).read()
    assert "<table" in text and "10.0.0.2" in text and "AEGIS" in text


def test_cli_modes():
    r = CliRunner().invoke(cli_main, ["modes"])
    assert r.exit_code == 0 and "Strategic" in r.output


def test_cli_scan_localhost_no_reports():
    r = CliRunner().invoke(cli_main, ["scan", "-t", "127.0.0.1/32",
                                      "--no-html", "--no-json", "--no-banners", "--no-vulns"])
    assert r.exit_code == 0
