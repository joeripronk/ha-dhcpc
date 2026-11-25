#!/usr/bin/env bash
# Local Skylos scan (no cloud upload, no SCA network lookups, no LLM).
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

skylos="${SKYLOS:-}"
if [[ -z "$skylos" && -x "$HOME/.local/opt/skylos-venv/bin/skylos" ]]; then
  skylos="$HOME/.local/opt/skylos-venv/bin/skylos"
fi
if [[ -z "$skylos" ]] && command -v skylos >/dev/null 2>&1; then
  skylos="$(command -v skylos)"
fi
if [[ -z "$skylos" ]]; then
  echo "error: skylos not found; install it or set SKYLOS to its path" >&2
  exit 1
fi

reports="$root/sonar/reports"
mkdir -p "$reports"

"$skylos" . --secrets --danger --quality --ai-defects \
  --sarif "$reports/skylos.sarif" \
  --format json-ci -o "$reports/skylos.json" \
  --no-clipboard --no-provenance "$@"

echo "reports: $reports/skylos.json, $reports/skylos.sarif"
