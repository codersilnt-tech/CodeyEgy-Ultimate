#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ -z "${DISPLAY:-}" ]]; then
  echo "[!] DISPLAY is not set. Start Termux:X11, then run: export DISPLAY=:1"
  exit 2
fi
PYTHON_BIN="${PYTHON_BIN:-}"
if [[ -z "$PYTHON_BIN" ]]; then
  if command -v python3 >/dev/null 2>&1; then
    PYTHON_BIN=python3
  elif command -v python >/dev/null 2>&1; then
    PYTHON_BIN=python
  else
    echo "[!] Python is missing. Install python3 in the active environment."
    exit 2
  fi
fi
if ! "$PYTHON_BIN" -c 'import kivy' >/dev/null 2>&1; then
  echo "[!] Kivy is unavailable in $PYTHON_BIN. Termux:X11 is only the display server."
  echo "    Use Debian proot with python3-kivy; see docs/TERMUX_GUI.md."
  exit 3
fi
exec "$PYTHON_BIN" "$ROOT/main.py" "$@"
