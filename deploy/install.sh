#!/usr/bin/env bash
# Use exactly the same inventory, unit checks and recovery as an upgrade.
set -euo pipefail
exec "$(dirname -- "$0")/upgrade.sh" --install "$@"
