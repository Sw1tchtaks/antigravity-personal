#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
exec './Antigravity Personal.app/Contents/MacOS/ag_unlocker' --tui "$@"
