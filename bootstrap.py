#!/usr/bin/env python3
"""One-file setup: deps + config + verify. Usage: python bootstrap.py"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))


def run(cmd):
    print("+", " ".join(cmd))
    return subprocess.run(cmd, cwd=ROOT).returncode


def main():
    if sys.version_info < (3, 10):
        print("Python >= 3.10 required")
        return 1
    run([sys.executable, "-m", "pip", "install", "-r", "requirements.txt"])
    run([sys.executable, "-m", "will", "config", "init"])
    rc = run([sys.executable, "-m", "compileall", "-q", "will"])
    if rc != 0:
        return rc
    print("\nAEGIS ready. Try:")
    print("  python -m will scan -t 192.168.1.0/24")
    print("  python -m will monitor")
    print("  python -m will web")
    return 0


if __name__ == "__main__":
    sys.exit(main())
