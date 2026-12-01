"""System monitor & task manager (non-root)"""

from .system import SystemSnapshot, collect
from .processes import ProcessInfo, list_processes, kill_process

__all__ = ["SystemSnapshot", "collect", "ProcessInfo", "list_processes", "kill_process"]
