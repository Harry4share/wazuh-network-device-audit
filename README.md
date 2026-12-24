# Network device audit for Wazuh

A Wazuh dashboard add-on that audits network device configurations. It covers firewalls, switches,
routers and access points from 25 platforms. Results include:

- misconfigurations, each with evidence and a suggested fix
- firmware CVEs, from NVD, CISA KEV and FIRST EPSS, plus vendor advisories for CVEs NVD hasn't analysed
  yet (HPE Instant On switches: matched per model from the config's SKU line, and against HPE bulletins
  and HPE's CVE records for the switch series). Each CVE says where it was matched from, and a release older
  than anything the vendor assessed is shown as *not assessed* instead of being dropped
- the NIST SP 800-53, PCI DSS, ISO 27001 and CIS controls each finding affects
- what could and couldn't be assessed for each device
- accepted risks, before/after comparison of two exports, and PDF, HTML and Excel reports

It appears in the Wazuh menu under **Endpoint security > Network device audit**. It uses the
dashboard's own sign-in, and saves every audit to the Wazuh indexer (`netaudit-audits`,
`netaudit-findings`). Discover, dashboards, alerting and scheduled reports then work on network
device findings too.

A second app, **Endpoint security > OT asset discovery**, analyses packet captures passively: it
builds an inventory of industrial devices (vendor, model, firmware, serial, role, zone and Purdue
level), maps their communications, reports OT security findings mapped to MITRE ATT&CK for ICS and
matches firmware against NVD, CISA KEV and EPSS. Administrators manage zones, authorized masters,
the baseline and checks in its Administration tab. See [docs/OT-DISCOVERY.md](docs/OT-DISCOVERY.md).

Built for **Wazuh 5.0.0** (OpenSearch Dashboards 3.6.0).

## How it is put together

| Folder | What it is |
|---|---|
| `plugin/` | The Wazuh dashboard plugin (OpenSearch Dashboards plugin `netauditDashboards`): the app's screens, plus server routes that call the engine and write results to the indexer as the signed-in user. |
| `engine/` | A copy of the [net-inspector](https://github.com/Harry4share/net-inspector) engine, unmodified. `engine/ENGINE_VERSION` says which version. |
| `engine_api.py` | Runs that engine as a localhost API for the plugin: every request needs the shared token, and the engine's own web UI is never served. Also serves OT discovery under `/api/ot/`. |
| `otdiscovery/` | OT asset discovery: capture reader, protocol dissectors, inventory, findings, firmware matching, reports, analysis jobs and administrator settings. Standard library only. |
| `tools/build_ot_refdata.py` | Regenerates `otdiscovery/data/` (IEEE OUI, ODVA CIP and ASHRAE BACnet vendor IDs, ATT&CK for ICS). |
| `scripts/` | `install-engine.sh` (service on the Wazuh host), `build-plugin.sh` (plugin zip for a dashboard version), `update-engine.sh` (copy in a newer net-inspector). |

net-inspector remains a separate, standalone product. This add-on carries its own copy of the
engine, so the two are released and versioned independently.

## Install

See [docs/INSTALL.md](docs/INSTALL.md). In short:

1. Copy this repository to the Wazuh dashboard host and run `sudo ./scripts/install-engine.sh`.
2. Install the plugin:
   ```bash
   sudo /usr/share/wazuh-dashboard/bin/opensearch-dashboards-plugin install file:///tmp/netauditDashboards-3.6.0.zip --allow-root
   sudo chown -R wazuh-dashboard:wazuh-dashboard /usr/share/wazuh-dashboard/plugins/netauditDashboards
   ```
   Then restart `wazuh-dashboard`.

## Updating the engine

```bash
./scripts/update-engine.sh /path/to/net-inspector v0.8.0   # a tag or commit of net-inspector
python3 -m unittest discover -s tests
```

## License

MIT. See [LICENSE](LICENSE).
