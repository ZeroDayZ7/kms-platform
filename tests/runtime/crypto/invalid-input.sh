#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
if command -v python3 >/dev/null 2>&1 && python3 -c 'import sys; raise SystemExit(0 if sys.version_info.major == 3 else 1)' >/dev/null 2>&1; then
  exec python3 "$SCRIPT_DIR/runtime_tests.py" invalid-input "$@"
elif command -v python >/dev/null 2>&1 && python -c 'import sys; raise SystemExit(0 if sys.version_info.major == 3 else 1)' >/dev/null 2>&1; then
  exec python "$SCRIPT_DIR/runtime_tests.py" invalid-input "$@"
elif command -v py >/dev/null 2>&1; then
  exec py -3 "$SCRIPT_DIR/runtime_tests.py" invalid-input "$@"
fi
printf '%s\n' 'Python 3 is required (looked for python3, Python 3 `python`, and `py -3`).' >&2
exit 2
