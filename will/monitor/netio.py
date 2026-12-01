"""Network RX/TX rates from /proc/net/dev (no root)"""

import time
from dataclasses import dataclass
from typing import Optional, Tuple


def _totals() -> Optional[Tuple[int, int]]:
    try:
        with open("/proc/net/dev") as f:
            lines = f.read().splitlines()[2:]
    except OSError:
        return None
    rx = tx = 0
    for ln in lines:
        iface, _, data = ln.partition(":")
        iface = iface.strip()
        if iface == "lo" or not data:
            continue
        p = data.split()
        if len(p) >= 9:
            try:
                rx += int(p[0])
                tx += int(p[8])
            except ValueError:
                continue
    return rx, tx


def human(bps: Optional[float]) -> str:
    if bps is None:
        return "N/A"
    v = float(bps)
    for unit in ("B/s", "KB/s", "MB/s", "GB/s"):
        if v < 1024:
            return f"{v:.1f}{unit}"
        v /= 1024
    return f"{v:.1f}TB/s"


@dataclass
class NetSample:
    rx_bps: Optional[float] = None
    tx_bps: Optional[float] = None
    rx_total: int = 0
    tx_total: int = 0


class NetIO:
    """Delta sampler for network throughput"""

    def __init__(self):
        self._prev: Optional[Tuple[int, int]] = None
        self._t: Optional[float] = None

    def sample(self) -> NetSample:
        t = _totals()
        now = time.time()
        if t is None:
            return NetSample()
        s = NetSample(rx_total=t[0], tx_total=t[1])
        if self._prev is not None and self._t is not None:
            dt = now - self._t
            if dt > 0:
                s.rx_bps = max(0.0, (t[0] - self._prev[0]) / dt)
                s.tx_bps = max(0.0, (t[1] - self._prev[1]) / dt)
        self._prev = t
        self._t = now
        return s
