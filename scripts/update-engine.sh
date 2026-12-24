#!/usr/bin/env bash
# Replace engine/ with net-inspector at a given tag or commit (default: HEAD of that checkout).
#   ./scripts/update-engine.sh /path/to/net-inspector [tag-or-commit]
set -euo pipefail
NI="${1:?path to a net-inspector checkout}"; REF="${2:-HEAD}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER=$(git -C "$NI" show "$REF:netaudit.py" | sed -n 's/^__version__ = "\(.*\)"/\1/p')
SHA=$(git -C "$NI" rev-parse --short "$REF")
rm -rf "$ROOT/engine.new"; mkdir "$ROOT/engine.new"
git -C "$NI" archive "$REF" -- '*.py' web tools LICENSE | tar -x -C "$ROOT/engine.new"
rm -rf "$ROOT/engine.new/tests" "$ROOT/engine.new/collectors"
rm -rf "$ROOT/engine.new/otdiscovery"     # the add-on keeps its own copy at the top level (otdiscovery/)
printf "net-inspector %s (commit %s), copied %s\n" "$VER" "$SHA" "$(date -u +%Y-%m-%d)" > "$ROOT/engine.new/ENGINE_VERSION"
rm -rf "$ROOT/engine"; mv "$ROOT/engine.new" "$ROOT/engine"
echo "engine/ is now net-inspector $VER ($SHA). Run the tests: python3 -m unittest discover -s tests"
