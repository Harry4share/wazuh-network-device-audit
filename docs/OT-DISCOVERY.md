# OT asset discovery

A second app of the add-on, **Endpoint security > OT asset discovery**. It builds an inventory of
industrial devices and how they communicate from packet captures, and reports OT security findings
and firmware vulnerabilities. It is passive: it only reads uploaded captures and never sends traffic
to any device.

## What you get

| Output | Contents |
|---|---|
| Asset inventory | Every device seen: IP and MAC addresses, VLANs, vendor, model or order number, firmware, serial number, station or host name, operating system, role, zone and Purdue level, the protocols it serves and uses. Each attribute names the protocol it came from and a confidence from 1 (guess) to 5 (the device said so). |
| Communication map | A Purdue-level drawing of who talks to whom, plus every industrial conversation with packet counts and zones. |
| Findings | OT security findings with evidence, what to do, and their MITRE ATT&CK for ICS techniques (see the list below). |
| Firmware vulnerabilities | Firmware matched against NIST NVD, CISA KEV, FIRST EPSS, with CISA ICS advisory links. |
| Activity | Every change made to devices during the capture: program downloads, mode changes, firmware updates, restarts, configuration and clock changes, writes. |
| Reports | PDF, Excel and HTML. |
| Indexer | `netaudit-ot-assets`, `netaudit-ot-inventory` (one document per device, kept up to date), `netaudit-ot-findings` and `netaudit-ot-flows`, with index patterns for Discover and dashboards. |

## Protocols

**Identity is read from:** S7comm system status lists (order number, firmware, serial, station
name), EtherNet/IP ListIdentity and the CIP Identity object, Modbus Read Device Identification and
Report Server ID, Schneider UMAS, BACnet I-Am and ReadProperty(Multiple), PROFINET DCP and I&M0, IEC
61850 MMS Identify and GOOSE control blocks, DNP3 device attributes, Omron FINS controller data,
MELSEC CPU model, Beckhoff ADS and TwinCAT discovery, Niagara Fox hello, C37.118 configuration
frames, OPC UA server descriptions, LLDP, CDP, SNMP system group, DHCP, NetBIOS, mDNS, NTLMSSP, SSH,
HTTP, FTP and Telnet banners, and the MAC address maker (IEEE registry).

**Operations are decoded for:** Modbus/TCP (and UMAS), S7comm (and S7comm-plus sessions), EtherNet/IP
and CIP (including Logix and PCCC), DNP3 (TCP and UDP), IEC 60870-5-104, IEC 61850 MMS and GOOSE,
BACnet/IP, OPC UA, PROFINET DCP, RT and IO-CM, Omron FINS, MELSEC MC, Beckhoff ADS, C37.118 and MQTT.
About 20 more industrial and remote-access protocols are recognised by port (CODESYS, GE SRTP,
PCWorx, ProConOS, HART-IP, KNXnet/IP, TeamViewer, AnyDesk and others).

Captures can be pcap or pcapng, optionally gzip-compressed, from Ethernet, Linux cooked or raw IP
links, with VLAN tags. Protocols on non-standard ports are configured in Administration.

## Findings

| Check | What it reports | ATT&CK for ICS |
|---|---|---|
| OT-MODE-001 | Controller operating mode changed (stop is critical) | T0858 |
| OT-PROG-001/002/003 | Program downloaded, uploaded, deleted or modified | T0843, T0845, T0889 |
| OT-FW-001/002 | Firmware update or firmware file transfer; firmware changed during the capture | T1693, T0800 |
| OT-RST-001 | Device restarted or reset remotely | T0816 |
| OT-DOS-001 | Device told to stop communicating (Modbus listen-only, BACnet DCC disable...) | T0814, T1695 |
| OT-BLK-001 | Event reporting disabled or error log cleared | T1691.002, T0872 |
| OT-FORCE-001 | I/O forced | T0835 |
| OT-CFG-001, OT-TIME-001, OT-SEC-001 | Configuration, clock, protection or lock changed | T0836, T0892 |
| OT-FILE-001/002 | File written to, deleted from or formatted on a device | T1693, T0809 |
| OT-CMD-001 | Control commands from a host that is not an authorized master | T1692.001 |
| OT-CMD-002 | Hosts writing to OT devices (observation, while no masters are defined) | T0836 |
| OT-MASTER-001 | More than one host commands the same device | T0848 |
| OT-DISC-001/002, OT-SCAN-001/002/003 | Discovery, port scans, ping and ARP sweeps | T0846, T0888, T0861 |
| OT-ARP-001/002 | An IP address claimed by several MACs, one MAC answering for many IPs | T0830 |
| OT-AUTH-001/002 | Credentials in clear text (FTP, Telnet, HTTP Basic, SNMPv1/2c, MQTT, OPC UA, ADS routes, S7 and MELSEC passwords); services with no password (VNC) | T1694, T1694.001 |
| OT-REMOTE-001/002 | Remote access into the control network; cloud remote-access tools | T0886, T0822 |
| OT-NET-001...005 | OT devices talking to the internet, public addresses, internet DNS lookups, traffic skipping Purdue levels, IT services on level 0-1 devices | T0883, T0822 |
| OT-SVC-001...007 | SMBv1, outdated TLS, RDP without NLA, OPC UA without security or with anonymous sessions, Telnet/FTP on OT devices, DNP3 controls without Secure Authentication | T0866, T1694, T0859 |
| OT-OS-001 | End-of-life Windows | T0866 |
| OT-NEW-001...005 | New device, new OT path, or changed firmware, model, serial or MAC since the baseline | T0864, T0848, T1693, T0849 |
| OT-ERR-001, OT-GOOSE-001 | Many protocol errors (scanning, fuzzing); GOOSE with the simulation flag | T0888, T1692.002 |

Technique names come from the current MITRE ATT&CK for ICS release; several former IDs were
renumbered (for example Unauthorized Command Message is now T1692.001 Command Message).

## Administration

Users whose Wazuh security roles include one of `netaudit.ot.adminRoles` (default `all_access` and
`netaudit_admin`) see an **Administration** tab. The plugin checks the role on every administrator
request; the engine refuses administrator requests that the plugin has not marked.

- **Zones and Purdue levels.** Networks and VLANs per zone, with level (0-5, 3.5 for the DMZ),
  site and criticality. Devices outside every zone get a level estimated from their role.
- **Internal address ranges.** Public-looking ranges used inside the plant.
- **Authorized masters and engineering workstations,** with the actions each may perform (write,
  program, mode, firmware, restart, configuration, discovery). Changes by them are still listed,
  as authorized.
- **Baseline.** Approve an analysis (or add one to the baseline); later analyses report new
  devices, new OT paths and identity changes.
- **Checks.** Turn checks off, change their severity, set the scan and discovery thresholds.
- **Protocols on non-standard ports.**
- **Analysis and storage.** Firmware vulnerability checks, largest capture, how long results are
  kept, whether captures are kept after analysis (off by default), analyses run at the same time.
- **Device overrides** (in a device's details): name, role, owner, and the NVD vendor:product to use
  for its firmware check.
- **Change log** of every administrator change, with who and when.

## Security

- Uploads stream from the browser through the dashboard to the engine without being held in memory.
  Captures are written with mode 600 under `/var/lib/netaudit-engine/ot` and deleted when the
  analysis ends, unless an administrator chose to keep them.
- Credentials found in captures are reported by protocol and user name only. Passwords, keys and
  SNMP communities are never stored or shown (well-known defaults such as `public` are named).
- The engine runs as the unprivileged `netaudit` user, at lower CPU and I/O priority than the
  dashboard, with a memory ceiling (`MemoryHigh=2G`).
- Results are written to the indexer as the signed-in user; the role needs `crud` and
  `create_index` on `netaudit-*`.

## Sizing

On one CPU core the analysis reads about 100,000-200,000 packets a second (a 1 GB capture takes
about a minute) and uses tens of megabytes of memory. Limits on devices, conversations and
operations protect the dashboard host on very large captures; the report says when one was reached.

## Limitations

- Encrypted traffic (TLS, S7comm-plus integrity-protected sessions, OPC UA with security) yields
  presence, not content.
- Rockwell Logix program changes are recognised from CIP object classes (heuristic).
- Firmware vulnerability matching needs a vendor, a model and a version; NVD names industrial
  products differently from how they name themselves, so matches are marked "exact version" or
  "possible", and an administrator can pin the NVD product per device.
- A single capture shows only what crossed that capture point during that time. Capture at each
  zone boundary, for 24 hours or more.
