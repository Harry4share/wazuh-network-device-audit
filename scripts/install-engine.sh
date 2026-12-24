#!/usr/bin/env bash
# Install the bundled netaudit engine as a localhost service for the Network device audit plugin.
# Run as root on the Wazuh dashboard host, from a copy of this repository:
#   sudo ./scripts/install-engine.sh
set -euo pipefail

SRC="$(cd "$(dirname "$0")/.." && pwd)"
APP=/opt/netaudit-engine              # engine code (copy of engine/, otdiscovery/ + engine_api.py)
DATA=/var/lib/netaudit-engine         # settings, accepted risks, feed cache, API token, OT analyses (ot/)
PORT="${NETAUDIT_PORT:-9100}"
DASH_TOKEN=/etc/wazuh-dashboard/netaudit.token

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)"; exit 1; }
for c in python3 openssl curl; do command -v "$c" >/dev/null || { echo "$c is required"; exit 1; }; done
id wazuh-dashboard >/dev/null 2>&1 || { echo "wazuh-dashboard user not found: run this on the Wazuh dashboard host"; exit 1; }

id netaudit >/dev/null 2>&1 || useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin netaudit
rm -rf "$APP"
install -d -o root -g root -m 755 "$APP"
cp -r "$SRC/engine" "$SRC/otdiscovery" "$SRC/engine_api.py" "$APP"/
find "$APP" -name __pycache__ -prune -exec rm -rf {} +
chown -R root:root "$APP"; chmod -R go-w "$APP"
install -d -o netaudit -g netaudit -m 750 "$DATA" "$DATA/feeds"

# one shared secret: the engine reads its copy, the dashboard plugin reads its own
if [ ! -s "$DATA/api.token" ]; then
  ( umask 077; openssl rand -hex 32 > "$DATA/api.token" )
fi
chown netaudit:netaudit "$DATA/api.token"; chmod 600 "$DATA/api.token"
install -o root -g wazuh-dashboard -m 640 "$DATA/api.token" "$DASH_TOKEN"

cat > /etc/systemd/system/netaudit-engine.service <<UNIT
[Unit]
Description=netaudit engine for the Wazuh Network device audit plugin (localhost API)
After=network-online.target

[Service]
User=netaudit
Group=netaudit
WorkingDirectory=$DATA
ExecStart=/usr/bin/python3 $APP/engine_api.py --api-token-file $DATA/api.token --config $DATA/netaudit.json \\
  --port $PORT --feed-cache $DATA/feeds
Restart=on-failure
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$DATA
PrivateTmp=true
# capture analysis is CPU-bound: keep the dashboard responsive while it runs
Nice=10
IOSchedulingClass=idle
MemoryHigh=2G

[Install]
WantedBy=multi-user.target
UNIT

systemctl daemon-reload
systemctl enable netaudit-engine >/dev/null 2>&1
systemctl restart netaudit-engine
for i in 1 2 3 4 5 6 7 8 9 10; do
  if curl -fsS -H "Authorization: Bearer $(cat "$DATA/api.token")" "http://127.0.0.1:$PORT/api/status" >/dev/null 2>&1; then
    echo "[+] netaudit engine $(cat "$APP/engine/ENGINE_VERSION" | cut -d' ' -f2) running on 127.0.0.1:$PORT"
    echo "[+] OT asset discovery $(python3 -c "import sys; sys.path.insert(0, '$APP'); import otdiscovery; print(otdiscovery.__version__)") enabled (/api/ot/)"
    echo "[+] token for the dashboard plugin: $DASH_TOKEN"
    [ "$PORT" = "9100" ] || echo "    add 'netaudit.engineUrl: \"http://127.0.0.1:$PORT\"' to /etc/wazuh-dashboard/opensearch_dashboards.yml"
    exit 0
  fi
  sleep 1
done
echo "[!] the engine did not answer; see: journalctl -u netaudit-engine -n 50"
exit 1
