#!/usr/bin/env bash
# =============================================================================
# THEORY - set up everything, from a fresh clone or an existing one
#
#   ./setup.sh           install the exact packages, then check the rest and
#                        offer to download or configure what is missing
#   ./setup.sh --check   only report; change nothing
#
# Safe to run again at any time. Everything goes into this folder (.venv and
# .cache) and API keys go into the system keychain. On Windows, follow the
# install steps in README.md, then run: theory setup
# =============================================================================
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

fail() { printf '\n[setup] %s\n\n' "$1" >&2; exit 1; }
recent_enough() { "$1" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; }

check_only=no
case "${1:-}" in
  "") ;;
  --check) check_only=yes ;;
  -h|--help) sed -n '3,12p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
  *) fail "Unknown option: $1. Use ./setup.sh or ./setup.sh --check" ;;
esac

venv=.venv
[ ! -d .venv ] && [ -d venv ] && venv=venv

if [ ! -d "$venv" ]; then
  [ "$check_only" = no ] || fail "THEORY is not installed in this folder yet. Run: ./setup.sh"
  python=
  for candidate in python3 python3.14 python3.13 python3.12 python3.11; do
    if command -v "$candidate" >/dev/null && recent_enough "$candidate"; then python=$candidate; break; fi
  done
  [ -n "$python" ] || fail "THEORY needs Python 3.11 or newer. Get it from https://www.python.org/downloads/"
  echo "Creating a virtual environment in $venv"
  "$python" -m venv "$venv"
fi

recent_enough "$venv/bin/python" ||
  fail "The virtual environment in $venv is broken or older than Python 3.11. Move or delete $venv, then run ./setup.sh again."

if [ "$check_only" = yes ]; then
  [ -x "$venv/bin/theory" ] || fail "THEORY is not installed in $venv yet. Run: ./setup.sh"
  exec "$venv/bin/theory" setup --check
fi

echo "Installing the exact package versions THEORY was tested with. The first time takes a minute or two."
pip=("$venv/bin/python" -m pip --disable-pip-version-check -qq install)
"${pip[@]}" --require-hashes -r requirements/app.lock
"${pip[@]}" --no-build-isolation --no-deps -e .
exec "$venv/bin/theory" setup
