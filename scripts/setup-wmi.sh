#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="$ROOT/.sightline/impacket-venv"
PYTHON="${PYTHON:-python3}"

if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "Error: $PYTHON was not found. Install Python 3 and try again." >&2
  exit 1
fi

if [ ! -x "$VENV_DIR/bin/python" ]; then
  echo "Creating an isolated Python environment in .sightline/impacket-venv ..."
  if ! "$PYTHON" -m venv "$VENV_DIR"; then
    echo "Error: could not create the Python virtual environment." >&2
    echo "On Debian or Ubuntu, install the python3-venv package and try again." >&2
    exit 1
  fi
fi

echo "Installing Impacket into .sightline/impacket-venv ..."
"$VENV_DIR/bin/python" -m pip install --disable-pip-version-check impacket

if [ ! -x "$VENV_DIR/bin/impacket-wmiexec" ] && [ ! -x "$VENV_DIR/bin/impacket-wmiexec.py" ] && [ ! -x "$VENV_DIR/bin/wmiexec.py" ]; then
  echo "Error: Impacket was installed, but no wmiexec command was found in $VENV_DIR/bin." >&2
  exit 1
fi

echo
echo "Impacket is ready. Sightline detects it automatically."
echo "Reload the Integrations page to see the WMI transport status."
