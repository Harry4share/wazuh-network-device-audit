# Installing Network device audit on Wazuh

The add-on puts **Network device audit** in the Wazuh menu, under **Endpoint security** next to
Configuration assessment. You can:

- upload firewall, switch, router and access point configurations
- review findings, firmware CVEs, compliance mapping and coverage
- accept risks
- compare two exports of a device
- download PDF, HTML and Excel reports

Every audit is saved to the Wazuh indexer, so Discover, dashboards, alerting and scheduled reports
work on network device findings too.

| Part | Runs | Does |
|---|---|---|
| `netauditDashboards` plugin | inside `wazuh-dashboard` | The app's screens. Its server routes call the engine and write results to the indexer as the signed-in user. |
| `netaudit-engine` service | on the same host, `127.0.0.1:9100` only | The bundled netaudit engine (`engine/`), started by `engine_api.py`. It answers only requests that carry the shared API token. |
| `netaudit-audits`, `netaudit-findings` indices | Wazuh indexer | One document per audit, and one per finding or CVE. Index patterns of the same names are created for Discover. |

Built and tested for **Wazuh 5.0.0 (OpenSearch Dashboards 3.6.0)**. A dashboard plugin only loads
on the exact dashboard version it was built for. After a Wazuh upgrade, install the matching build of
the plugin.

## 1. Install the engine (once)

On the Wazuh dashboard host, from a copy of this repository:

```bash
sudo ./scripts/install-engine.sh
```

The script:

- creates a `netaudit` system user
- copies the engine to `/opt/netaudit-engine`, with its data in `/var/lib/netaudit-engine`
- generates a random API token: the engine's copy is `/var/lib/netaudit-engine/api.token`, and the
  dashboard's copy is `/etc/wazuh-dashboard/netaudit.token` (group `wazuh-dashboard`, mode 640)
- starts the `netaudit-engine` systemd service on `127.0.0.1:9100`

To check it:

```bash
systemctl status netaudit-engine
curl -s -H "Authorization: Bearer $(sudo cat /var/lib/netaudit-engine/api.token)" http://127.0.0.1:9100/api/status | head -c 200
```

The engine downloads NVD, CISA KEV and EPSS data to `/var/lib/netaudit-engine/feeds`. For a server without
internet access, copy a feed cache there and add `--offline` to `ExecStart` in
`/etc/systemd/system/netaudit-engine.service`.

The engine reaches `services.nvd.nist.gov`, `www.cisa.gov`, `api.first.org` and, for Instant On switches,
`cveawg.mitre.org` (HPE's CVE records for CVEs NVD hasn't analysed). An administrator can add a vendor bulletin
before an engine update ships it: put a `vendor_advisories.json` in the feed folder (format in the
net-inspector README, "How the vulnerability match works").

## 2. Install the plugin

```bash
sudo /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin install \
  file:///tmp/netauditDashboards-3.6.0.zip --allow-root
sudo chown -R wazuh-dashboard:wazuh-dashboard /usr/share/wazuh-dashboard/plugins/netauditDashboards
sudo systemctl restart wazuh-dashboard
```

The dashboard takes a minute or two to start after a plugin install. Then open the Wazuh menu:
**Endpoint security > Network device audit**.

Optional settings go in `/etc/wazuh-dashboard/opensearch_dashboards.yml`. These are the defaults:

```yaml
netaudit.engineUrl: "http://127.0.0.1:9100"
netaudit.engineTokenFile: "/etc/wazuh-dashboard/netaudit.token"
netaudit.indexPrefix: "netaudit"
netaudit.storeResults: true
netaudit.maxUploadMb: 50
```

## OT asset discovery

The engine installed in step 1 also runs OT asset discovery; the plugin adds the app
**Endpoint security > OT asset discovery**. Optional settings in `opensearch_dashboards.yml`:

```yaml
netaudit.ot.adminRoles: ["all_access", "netaudit_admin"]   # roles that get the Administration tab
netaudit.ot.maxPcapMb: 2048                                 # largest capture the dashboard accepts
```

Captures are stored briefly under `/var/lib/netaudit-engine/ot`: keep free disk space of at least
1.2 times the largest capture. See [OT-DISCOVERY.md](OT-DISCOVERY.md).

## 3. Permissions

The plugin writes and reads the indices as the user who is signed in to the dashboard. The `admin`
user can do this already. For other users, give their role these index permissions on
`netaudit-*`:

- `crud` and `create_index` to run audits
- `read` for History and Discover

In the dashboard this is under **Indexer management > Security > Roles**.

Accepted risks are stored by the engine in `/var/lib/netaudit-engine/netaudit-accepted.json`. Each one
records the dashboard user who accepted it.

## 4. Upgrading

- **Engine:** update this repository and rerun `scripts/install-engine.sh`. It keeps the token, the
  settings and the accepted risks.
- **Plugin:** remove the old build, install the new one, then restart the dashboard:

  ```bash
  sudo /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin remove netauditDashboards --allow-root
  sudo /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin install file:///path/to/new.zip --allow-root
  sudo chown -R wazuh-dashboard:wazuh-dashboard /usr/share/wazuh-dashboard/plugins/netauditDashboards
  sudo systemctl restart wazuh-dashboard
  ```

## 5. Removing

```bash
sudo /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin remove netauditDashboards --allow-root
sudo systemctl restart wazuh-dashboard
sudo systemctl disable --now netaudit-engine
sudo rm -f /etc/systemd/system/netaudit-engine.service /etc/wazuh-dashboard/netaudit.token
```

The `netaudit-*` indices stay until you delete them in **Index management**.

## Building the plugin

`scripts/build-plugin.sh [osd-version]` does the whole build. It clones OpenSearch Dashboards at that
version, bootstraps it (once), builds the plugin and copies the zip to `dist/`. The default is
3.6.0, which is Wazuh 5.0.0.

For another Wazuh release, first read the dashboard's version on that release:

```bash
grep '"version"' /usr/share/wazuh-dashboard/package.json
```

Then build for that version:

```bash
./scripts/build-plugin.sh <that version>
```

The bootstrap needs Node.js 22, Yarn 1.22, about 8 GB of RAM and 5 GB of disk.
