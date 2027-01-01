#!/data/data/com.termux/files/usr/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
if [[ -z "${DISPLAY:-}" ]]; then
  echo "[!] DISPLAY is not set. Start Termux:X11, then run: export DISPLAY=:1"
  exit 2
fi
if ! command -v python >/dev/null 2>&1; then
  echo "[!] Python is missing. Install it with: pkg install python"
  exit 2
fi
if ! python -c 'import kivy' >/dev/null 2>&1; then
  echo "[!] Kivy is unavailable. Termux:X11 is only the display server."
  echo "    Use Debian proot with python3-kivy; see docs/TERMUX_GUI.md."
  exit 3
fi
exec python "$ROOT/main.py" "$@"
