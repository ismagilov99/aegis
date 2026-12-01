"""Interactive mode selection"""

import sys
from rich.console import Console
from rich.table import Table
from rich import box
from will.core.config import Mode

console = Console()


def is_interactive() -> bool:
    return sys.stdin.isatty()


def select_mode() -> str:
    table = Table(title="Select Operating Mode", box=box.ROUNDED, header_style="bold cyan")
    table.add_column("#", style="bold")
    table.add_column("Mode")
    table.add_column("Description")
    for i, m in enumerate(Mode, 1):
        table.add_row(str(i), m.display_name, m.description)
    console.print(table)
    choice = console.input("[bold]Mode [1-3] (default 1): [/]").strip()
    return {"1": "core", "2": "tactical", "3": "strategic", "": "core"}.get(choice, "core")
