"""Process listing and management (task manager)"""

import os
import signal
import subprocess
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class ProcessInfo:
    pid: int
    name: str
    cpu: float
    mem: float


def _run(args, timeout: float = 3.0) -> Optional[str]:
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.stdout if r.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def list_processes(top: int = 15) -> List[ProcessInfo]:
    out = _run(["ps", "-eo", "pid,pcpu,pmem,comm", "--sort=-pcpu"])
    procs: List[ProcessInfo] = []
    if out:
        for line in out.splitlines()[1:]:
            parts = line.split(None, 3)
            if len(parts) == 4:
                try:
                    procs.append(ProcessInfo(int(parts[0]), parts[3][:32], float(parts[1]), float(parts[2])))
                except ValueError:
                    continue
    if not procs:
        out = _run(["ps", "aux"])
        if out:
            for line in out.splitlines()[1:]:
                parts = line.split(None, 10)
                if len(parts) >= 11:
                    try:
                        procs.append(ProcessInfo(int(parts[1]), parts[10][:32], float(parts[2]), float(parts[3])))
                    except ValueError:
                        continue
            procs.sort(key=lambda p: p.cpu, reverse=True)
    procs = [p for p in procs if p.name.strip() != "ps"]
    return procs[:top]


def kill_process(pid: int, force: bool = False) -> str:
    if pid <= 0:
        return "Invalid PID"
    if pid == os.getpid():
        return "Refusing to kill self"
    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        os.kill(pid, sig)
        return f"Sent {'SIGKILL' if force else 'SIGTERM'} to {pid}"
    except ProcessLookupError:
        return f"No such process {pid}"
    except PermissionError:
        return f"Permission denied for {pid} (no root)"
    except OSError as e:
        return f"Error: {e}"
