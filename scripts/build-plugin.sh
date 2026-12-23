#!/usr/bin/env bash
# Build the plugin zip for one OpenSearch Dashboards version (Wazuh 5.0.0 = 3.6.0).
#   ./scripts/build-plugin.sh [osd-version] [work-dir]
# Find a dashboard's version with: grep '"version"' /usr/share/wazuh-dashboard/package.json
set -euo pipefail
OSD="${1:-3.6.0}"; WORK="${2:-$HOME/osd-$OSD}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [ ! -d "$WORK" ]; then
  git clone --depth 1 --branch "$OSD" https://github.com/opensearch-project/OpenSearch-Dashboards.git "$WORK"
  ( cd "$WORK" && CHROMEDRIVER_SKIP_DOWNLOAD=true GECKODRIVER_SKIP_DOWNLOAD=true CYPRESS_INSTALL_BINARY=0 yarn osd bootstrap )
fi
rm -rf "$WORK/plugins/netauditDashboards"; cp -r "$ROOT/plugin" "$WORK/plugins/netauditDashboards"
cd "$WORK/plugins/netauditDashboards"
node -e '
const fs = require("fs"), v = process.argv[1];
const m = JSON.parse(fs.readFileSync("opensearch_dashboards.json")); m.opensearchDashboardsVersion = v;
fs.writeFileSync("opensearch_dashboards.json", JSON.stringify(m, null, 2) + "\n");
const p = JSON.parse(fs.readFileSync("package.json")); p.opensearchDashboards.version = v;
fs.writeFileSync("package.json", JSON.stringify(p, null, 2) + "\n");' "$OSD"
node ../../scripts/plugin_helpers build --opensearch-dashboards-version "$OSD" $( [ "$(id -u)" -eq 0 ] && echo --allow-root )
mkdir -p "$ROOT/dist"; cp build/*.zip "$ROOT/dist/"
echo "built: $(ls "$ROOT"/dist/*.zip)"
