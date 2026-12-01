"""Multi-row block graphs for history visualization"""

from typing import List, Sequence
from rich.text import Text


def big_graph(vals: Sequence[float], width: int = 40, height: int = 4,
              style: str = "green", maxval: float = 100.0) -> List[Text]:
    if not vals:
        return [Text("нет данных", style="dim")]
    n = len(vals)
    cols = [vals[min(n - 1, int(i * n / width))] for i in range(width)]
    lines: List[Text] = []
    step = maxval / height
    for r in range(height, 0, -1):
        thr = r * step
        line = "".join("█" if v >= thr else ("▄" if v >= thr - step / 2 else " ") for v in cols)
        lines.append(Text(line, style=style))
    return lines
