"""Threshold alert engine with cooldown, termux-notification, optional Telegram"""

import subprocess
import time
import urllib.request
import json
from dataclasses import dataclass, field
from typing import List, Optional, Dict


@dataclass
class Alert:
    rule: str
    message: str
    ts: float = field(default_factory=time.time)


class AlertEngine:
    def __init__(self, cooldown: float = 300.0, notify: bool = True,
                 telegram_token: Optional[str] = None, telegram_chat: Optional[str] = None):
        self.cooldown = cooldown
        self.notify = notify
        self.telegram_token = telegram_token
        self.telegram_chat = telegram_chat
        self._last: Dict[str, float] = {}

    def check(self, cpu=None, mem=None, disk=None, batt=None, temp=None) -> List[Alert]:
        rules = [
            ("cpu", cpu, lambda v: v >= 90, "CPU >= 90%"),
            ("mem", mem, lambda v: v >= 90, "ОЗУ >= 90%"),
            ("disk", disk, lambda v: v >= 90, "Диск >= 90%"),
            ("batt", batt, lambda v: v <= 15, "Батарея <= 15%"),
            ("temp", temp, lambda v: v >= 45, "Перегрев >= 45C"),
        ]
        out: List[Alert] = []
        now = time.time()
        for name, val, cond, text in rules:
            if val is None or not cond(val):
                continue
            if now - self._last.get(name, 0) < self.cooldown:
                continue
            self._last[name] = now
            a = Alert(rule=name, message=f"{text} (сейчас {val})")
            self._send(a.message)
            out.append(a)
        return out

    def _send(self, msg: str) -> None:
        if self.notify:
            try:
                subprocess.run(["termux-notification", "--title", "AEGIS", "--content", msg],
                               capture_output=True, timeout=3)
            except (OSError, subprocess.SubprocessError):
                pass
        if self.telegram_token and self.telegram_chat:
            try:
                url = f"https://api.telegram.org/bot{self.telegram_token}/sendMessage"
                data = json.dumps({"chat_id": self.telegram_chat, "text": f"AEGIS: {msg}"}).encode()
                req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=5)
            except Exception:
                pass
