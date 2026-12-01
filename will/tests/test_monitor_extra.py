"""Tests for monitor extras: netio, history, alerts, graphs, nettools"""

import json
import os
import time

from will.monitor.netio import NetIO, human, _totals
from will.monitor.history import History
from will.monitor.alerts import AlertEngine
from will.monitor.nettools import port_check
from will.ui.graphs import big_graph


def test_human():
    assert human(None) == "N/A"
    assert human(512).endswith("B/s")
    assert human(2048).endswith("KB/s")


def test_netio_sample():
    n = NetIO()
    a = n.sample()
    b = n.sample()
    assert b.rx_total >= 0 and b.tx_total >= 0


def test_history_roundtrip(tmp_path):
    h = History(str(tmp_path / "h.db"))
    h.add(cpu=10.0, mem=20.0, disk=30.0, batt=40, rx=1.0, tx=2.0, temp=35.0)
    rows = h.since(1)
    assert len(rows) == 1
    assert rows[0]["cpu"] == 10.0
    p = str(tmp_path / "out.csv")
    h.export_csv(p, 1)
    assert os.path.exists(p)
    pj = str(tmp_path / "out.json")
    h.export_json(pj, 1)
    with open(pj) as f:
        assert len(json.load(f)) == 1
    h.close()


def test_history_prune(tmp_path):
    h = History(str(tmp_path / "h.db"))
    h.conn.execute("INSERT INTO samples VALUES(?,?,?,?,?,?,?,?)",
                   (time.time() - 10 * 86400, 1, 1, 1, 1, 1, 1, 1))
    h.conn.commit()
    assert h.prune(days=7) == 1
    h.close()


def test_alerts_threshold_and_cooldown():
    e = AlertEngine(cooldown=300, notify=False)
    a = e.check(cpu=95, mem=10, disk=10, batt=50, temp=30)
    assert len(a) == 1 and a[0].rule == "cpu"
    b = e.check(cpu=95, mem=10, disk=10, batt=50, temp=30)
    assert len(b) == 0  # cooldown


def test_alerts_battery_low():
    e = AlertEngine(cooldown=0, notify=False)
    a = e.check(cpu=1, mem=1, disk=1, batt=10, temp=30)
    assert any(x.rule == "batt" for x in a)


def test_big_graph():
    lines = big_graph([0, 50, 100], width=10, height=4)
    assert len(lines) == 4
    assert big_graph([]) [0].plain == "нет данных"


def test_port_check_closed():
    assert port_check("127.0.0.1", 1, timeout=0.3) is False
