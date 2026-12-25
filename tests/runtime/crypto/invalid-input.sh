#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
if command -v python3 >/dev/null 2>&1; then
  exec python3 "$SCRIPT_DIR/runtime_tests.py" invalid-input "$@"
fi
printf '%s\n' 'Python 3 is required for the shared runtime test implementation.' >&2
exit 2
