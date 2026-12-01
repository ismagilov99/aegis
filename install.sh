#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
if command -v pkg >/dev/null 2>&1; then
  pkg update -y
  pkg install python git -y
fi
PY=$(command -v python3 || command -v python)
"$PY" -m pip install -r requirements.txt
"$PY" -m will config init || true
echo ""
echo "SWILL installed. Try:"
echo "  python -m will scan -t 192.168.1.0/24"
echo "  python -m will monitor"
echo "  python -m will web"
