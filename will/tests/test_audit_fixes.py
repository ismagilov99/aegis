"""Regression tests for the final deep-audit fixes"""

import will.cli as cli
from will.scanner.ports import DEFAULT_TCP_PORTS
from will.scanner.vulns import VulnerabilityChecker
from will.core.config import Config
from will.monitor import system as sysmod


def test_default_ports_include_dbs():
    for p in (1433, 5432, 6379, 27017):
        assert p in DEFAULT_TCP_PORTS


def test_interactive_path_no_kwarg_crash(monkeypatch):
    from click.testing import CliRunner
    monkeypatch.setattr(cli, "is_interactive", lambda: True)
    r = CliRunner().invoke(cli.main, [], input="1\n127.0.0.1/32\nn\n")
    assert r.exit_code == 0, r.output


def test_tls_check_closed_port_none():
    assert VulnerabilityChecker(Config())._tls_check("127.0.0.1", 1) is None


def test_battery_cached(monkeypatch):
    calls = []
    def fake_cmd(args, timeout=2.0):
        calls.append(args[0])
        return None
    monkeypatch.setattr(sysmod, "_cmd", fake_cmd)
    sysmod._CACHE.clear()
    sysmod.collect(sample_cpu=False)
    sysmod.collect(sample_cpu=False)
    assert calls.count("termux-battery-status") == 1


def test_pyproject_python_floor():
    assert '>=3.11' in open("pyproject.toml", encoding="utf-8").read()
