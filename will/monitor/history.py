"""Metric history in SQLite with CSV/JSON export and pruning"""

import csv
import json
import os
import sqlite3
import time
from typing import List, Dict, Any, Optional

DB_PATH = os.path.expanduser("~/.will/history.db")
FIELDS = ("ts", "cpu", "mem", "disk", "batt", "rx", "tx", "temp")


class History:
    def __init__(self, path: str = DB_PATH):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.execute(
            "CREATE TABLE IF NOT EXISTS samples("
            "ts REAL, cpu REAL, mem REAL, disk REAL, batt REAL, rx REAL, tx REAL, temp REAL)"
        )
        self.conn.commit()

    def add(self, cpu=None, mem=None, disk=None, batt=None, rx=None, tx=None, temp=None) -> None:
        self.conn.execute(
            "INSERT INTO samples VALUES(?,?,?,?,?,?,?,?)",
            (time.time(), cpu, mem, disk, batt, rx, tx, temp),
        )
        self.conn.commit()

    def since(self, minutes: float = 60.0) -> List[Dict[str, Any]]:
        cur = self.conn.execute(
            "SELECT ts,cpu,mem,disk,batt,rx,tx,temp FROM samples WHERE ts>=? ORDER BY ts",
            (time.time() - minutes * 60,),
        )
        return [dict(zip(FIELDS, row)) for row in cur.fetchall()]

    def prune(self, days: float = 7.0) -> int:
        cur = self.conn.execute("DELETE FROM samples WHERE ts<?", (time.time() - days * 86400,))
        self.conn.commit()
        return cur.rowcount

    def export_csv(self, path: str, minutes: float = 60.0) -> str:
        rows = self.since(minutes)
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=FIELDS)
            w.writeheader()
            w.writerows(rows)
        return path

    def export_json(self, path: str, minutes: float = 60.0) -> str:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.since(minutes), f, ensure_ascii=False, indent=2)
        return path

    def close(self) -> None:
        self.conn.close()
