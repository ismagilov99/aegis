"""Soak / stability: repeated scans, bulk history, large graphs"""

from will.core.config import Config
from will.scanner.engine import ScanEngine
from will.monitor.history import History
from will.ui.graphs import big_graph


def test_repeated_scans_stable():
    eng = ScanEngine(Config())
    for _ in range(5):
        res = eng.scan(target="127.0.0.1/32", grab_banners=False, check_vulns=False)
        assert len(res.hosts) == 1
        assert res.duration_seconds >= 0


def test_history_bulk_thousand(tmp_path):
    h = History(str(tmp_path / "h.db"))
    for i in range(1000):
        h.add(cpu=float(i % 100), mem=float(i % 100), rx=float(i), tx=float(i))
    rows = h.since(1)
    assert len(rows) == 1000
    h.close()


def test_large_graph_render():
    vals = [float(i % 100) for i in range(1000)]
    lines = big_graph(vals, width=40, height=4)
    assert len(lines) == 4
