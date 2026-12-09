#!/usr/bin/env bash
# Refresh upstream template sources, advisory data and reports, then validate.
#
# Usage:
#   ./scripts/update.sh                 # fetch + report only
#   ./scripts/update.sh --apply         # import new non-ignored templates
#   ./scripts/update.sh --apply --update-existing
set -euo pipefail

cd "$(dirname "$0")/.."

PYTHON="${PYTHON:-python3}"
if [[ -x ".venv/bin/python" ]]; then
  PYTHON=".venv/bin/python"
fi

echo "== upstream sources =="
"$PYTHON" scripts/sync_upstreams.py "$@"

echo "== advisory data =="
"$PYTHON" scripts/update_advisories.py

echo "== duplicate and policy check =="
"$PYTHON" scripts/dedupe.py

echo "== template manifest =="
"$PYTHON" scripts/build_manifest.py

if command -v nuclei >/dev/null 2>&1; then
  echo "== nuclei validation =="
  nuclei -validate -t templates
else
  echo "nuclei not found; validation skipped" >&2
fi

echo
echo "Done. Review:"
echo "  reports/upstream-diff.md"
echo "  docs/coverage.md"
echo "  reports/duplicates.md"
echo "  git diff"
