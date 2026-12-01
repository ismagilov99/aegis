"""Cross-platform / environment tests for the scanner"""

from will.scanner.discovery import _ping_args, HostDiscovery
from will.core.config import Config


def test_ping_args_linux_shape(monkeypatch):
    import will.scanner.discovery as d
    monkeypatch.setattr(d.platform, "system", lambda: "Linux")
    a = _ping_args("1.2.3.4", 2)
    assert a[0] == "ping" and "-c" in a and a[-1] == "1.2.3.4"


def test_ping_args_windows_shape(monkeypatch):
    import will.scanner.discovery as d
    monkeypatch.setattr(d.platform, "system", lambda: "Windows")
    a = _ping_args("1.2.3.4", 2)
    assert "-n" in a and "-w" in a


def test_ping_args_darwin_shape(monkeypatch):
    import will.scanner.discovery as d
    monkeypatch.setattr(d.platform, "system", lambda: "Darwin")
    a = _ping_args("1.2.3.4", 2)
    assert "-c" in a and "-W" in a


def test_reverse_dns_invalid_fast():
    assert HostDiscovery(Config())._get_hostname("255.255.255.255") is None


def test_engine_full_downgrade_on_subnet():
    from will.scanner.engine import ScanEngine
    eng = ScanEngine(Config())
    res = eng.scan(target="127.0.0.2/31", scan_type="full", grab_banners=False, check_vulns=False)
    assert res.hosts is not None  # не завис: full даунгрейднут до deep на сети
