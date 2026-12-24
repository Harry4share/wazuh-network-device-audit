"""
rules.py - OT security findings from the inventory, communication map and activity log.

Each finding names the hosts involved, what was observed (with counts and times), why it matters,
what to do, and the MITRE ATT&CK for ICS techniques it corresponds to. Activity by hosts the
administrator lists as authorized for that kind of action is still reported (change records), as
"authorized" with severity info.
"""
import hashlib
import ipaddress
from collections import defaultdict
from typing import Dict, List, Optional

from . import model as M
from .inventory import is_public

SEV = ["critical", "high", "medium", "low", "info"]
ACTION = {"write": "write", "command": "write", "force_io": "write", "program_download": "program",
          "program_upload": "program", "program_modify": "program", "file_write": "program",
          "file_delete": "program", "file_read": "program", "mode_change": "mode", "firmware": "firmware",
          "restart": "restart", "dos": "restart", "config": "config", "time": "config", "security": "config",
          "block_reporting": "config", "discovery": "discovery", "identify": "discovery"}
VIRTUAL_ROUTER_MACS = ("00:00:5e:00:01:", "00:00:5e:00:02:", "00:00:0c:07:ac:", "00:00:0c:9f:f", "00:05:73:a0:0")
CONTROL_PROTOCOLS = {"Modbus", "Modbus UMAS", "S7comm", "S7comm-plus", "CIP", "DNP3", "IEC 104", "BACnet", "MMS",
                     "FINS", "MELSEC", "ADS", "OPC UA", "PROFINET DCP", "PROFINET IO-CM", "C37.118"}
IT_NOISE = {"SMB", "NetBIOS", "SSDP", "LLMNR", "mDNS", "WS-Discovery", "udp/137", "udp/138", "udp/5355",
            "udp/1900", "udp/3702", "udp/5353"}


class Authz:
    def __init__(self, entries: List[dict]):
        self.rules = []
        for e in entries or []:
            try:
                net = ipaddress.ip_network(e.get("cidr", ""), strict=False)
            except ValueError:
                continue
            self.rules.append((net, set(e.get("actions") or []), e.get("label", "")))
        self.configured = bool(self.rules)

    def check(self, host: str, action: str) -> Optional[str]:
        a = M._net(host) if host and not host.startswith("mac:") else None
        if a is None:
            return None
        for net, acts, label in self.rules:
            if a.version == net.version and a in net and (action in acts or "all" in acts):
                return label or str(net)
        return None


def _fid(check: str, *parts) -> str:
    return hashlib.sha1("|".join([check, *map(str, parts)]).encode()).hexdigest()[:16]


class Findings:
    def __init__(self, inv: dict, an: "M.Analyzer", settings: dict, baseline: Optional[dict]):
        self.inv, self.an, self.s = inv, an, settings or {}
        self.baseline = baseline or {}
        self.assets = {a["key"]: a for a in inv["assets"]}
        self.authz = Authz(self.s.get("authorized"))
        self.disabled = set(self.s.get("disabled_checks") or [])
        self.overrides = self.s.get("severity_overrides") or {}
        th = {"scan_hosts": 20, "scan_ports": 25, "discovery_targets": 3, "modbus_exceptions": 20}
        th.update(self.s.get("thresholds") or {})
        self.th = th
        self.out: List[dict] = []
        self.tech = M.ref_tables().get("attack_ics", {})

    # ---- helpers -------------------------------------------------------- #
    def label(self, key: str) -> str:
        a = self.assets.get(key)
        if not a:
            return key
        name = a.get("name") or a.get("hostname")
        return f"{a.get('ip') or a['mac'] or key}{' (' + name + ')' if name else ''}"

    def add(self, check: str, severity: str, title: str, assets: List[str], why: str, todo: str,
            evidence: List[str], techniques: List[str] = (), first=None, last=None, count=1, authorized="",
            protocol="", extra: Optional[dict] = None):
        if check in self.disabled:
            return
        severity = self.overrides.get(check, severity) if not authorized else "info"
        techs = [{"id": t, "name": self.tech.get(t, {}).get("name", ""), "url": self.tech.get(t, {}).get("url", "")}
                 for t in techniques]
        f = {"id": _fid(check, *assets, title), "check_id": check, "severity": severity, "title": title,
             "assets": [a for a in assets if a], "why": why, "recommendation": todo, "evidence": evidence[:20],
             "techniques": techs, "first": first, "last": last, "count": count, "authorized": authorized,
             "protocol": protocol}
        if extra:
            f.update(extra)
        self.out.append(f)

    def ot_target(self, key: str) -> bool:
        a = self.assets.get(key)
        return bool(a and a["kind"] == "ot")

    @staticmethod
    def details(act, n=6) -> List[str]:
        return [f"{d['detail']} x{d['count']}" for d in act["details"][:n]]

    # ---- checks --------------------------------------------------------- #
    def run(self) -> List[dict]:
        self.activities()
        self.writers()
        self.discovery()
        self.scans()
        self.arp()
        self.creds()
        self.remote_access()
        self.internet()
        self.purdue()
        self.it_in_control()
        self.weak_services()
        self.baseline_diff()
        self.misc()
        self.out.sort(key=lambda f: (SEV.index(f["severity"]), f["check_id"], -f["count"]))
        return self.out

    def activities(self):
        spec = {
            "mode_change": ("OT-MODE-001", "high", "Controller operating mode changed", ["T0858"],
                            "Changing a controller's mode (stop, run, program) halts or alters the physical process. "
                            "Attackers stop controllers to cause loss of control, or put them in program mode to change logic.",
                            "Confirm the change against a work order. Put controllers' key switches in RUN and restrict "
                            "which hosts can reach the controller's engineering services."),
            "program_download": ("OT-PROG-001", "high", "Program or logic downloaded to a controller", ["T0843"],
                                 "A logic download changes what the controller does. Unplanned downloads are how "
                                 "attacks like Stuxnet and TRITON altered processes.",
                                 "Match the download to an approved change, compare the logic with the known-good "
                                 "version, and keep engineering access limited to named workstations."),
            "program_upload": ("OT-PROG-002", "medium", "Program uploaded (read) from a controller", ["T0845"],
                               "Reading the logic reveals how the process works and is a common step before an attack.",
                               "Confirm who needed the project. Limit upload rights and engineering access."),
            "program_modify": ("OT-PROG-003", "high", "Controller program blocks deleted or modified", ["T0889"],
                               "Deleting or replacing program blocks changes the process logic.",
                               "Verify against an approved change and compare with the backed-up project."),
            "firmware": ("OT-FW-001", "high", "Firmware update or firmware file transfer to a device", ["T1693", "T0800"],
                         "Firmware changes can implant persistent malicious code below the logic layer.",
                         "Verify the image against the vendor's signed release and an approved change; enable "
                         "firmware signature checks where the device supports them."),
            "restart": ("OT-RST-001", "high", "Device restarted or reset remotely", ["T0816"],
                        "Remote restarts interrupt control and can clear diagnostic evidence.",
                        "Confirm the restart was planned; restrict restart services to engineering hosts."),
            "dos": ("OT-DOS-001", "high", "Device told to stop communicating", ["T0814", "T1695"],
                    "Commands such as Modbus force-listen-only, BACnet DeviceCommunicationControl disable or C37.118 "
                    "turn-off-transmission silence a device, causing loss of view or control.",
                    "Find out who sent it and why; block these functions at an OT firewall or IPS."),
            "block_reporting": ("OT-BLK-001", "medium", "Event reporting disabled or cleared", ["T1691.002", "T0872"],
                                "Disabling unsolicited reporting or clearing error logs hides events from operators.",
                                "Confirm the change; re-enable reporting and review the device's event log."),
            "force_io": ("OT-FORCE-001", "critical", "I/O forced on a controller", ["T0835"],
                         "Forcing I/O overrides what the logic and the field say - the process does what is forced.",
                         "Check forced values on the controller now and remove unapproved forces."),
            "config": ("OT-CFG-001", "medium", "Device configuration changed over the network", ["T0836"],
                       "Changing network settings, parameters or set points alters device behaviour and can break "
                       "communication or safety margins.",
                       "Confirm the change; restrict configuration services to engineering hosts."),
            "time": ("OT-TIME-001", "low", "Device clock set remotely", ["T0836"],
                     "Wrong controller time corrupts event sequencing and can break time-based logic.",
                     "Use one authorized time source (NTP/PTP) and restrict clock-setting commands."),
            "security": ("OT-SEC-001", "medium", "Controller protection or lock changed", ["T0892"],
                         "Changing protection levels, passwords or locks alters who can program the controller.",
                         "Confirm the change and that protection is enabled afterwards."),
            "file_write": ("OT-FILE-001", "medium", "File written to a device", ["T1693"],
                           "Files written to controllers or field devices can be projects, configurations or firmware.",
                           "Confirm what was transferred and that the transfer was planned."),
            "file_delete": ("OT-FILE-002", "medium", "File deleted or storage formatted on a device", ["T0809"],
                            "Deleting files or formatting memory cards destroys projects, recipes or logs.",
                            "Confirm the change; restore from backup if unplanned."),
        }
        groups: Dict[tuple, list] = defaultdict(list)
        for act in self.inv["activities"]:
            k = act["kind"]
            if k not in spec or act["quiet"]:
                continue
            check, sev, title, techs, why, todo = spec[k]
            if k == "mode_change" and any(w in d["detail"].lower() for d in act["details"] for w in ("stop", "pause")):
                sev = "critical"
            if k == "restart" and any("factory" in d["detail"].lower() for d in act["details"]):
                sev = "critical"
            if k in ("file_write", "file_delete", "config", "time") and not self.ot_target(act["server"]):
                sev = "low" if k != "config" else "medium"
            auth = self.authz.check(act["client"], ACTION.get(k, k)) or ""
            groups[(k, act["client"], sev, auth)].append(act)
        for (k, client, sev, auth), acts in groups.items():
            check, _s, title, techs, why, todo = spec[k]
            servers = sorted({a["server"] for a in acts})
            if len(servers) > 1:
                title = f"{title} ({len(servers)} devices)"
            ev = []
            for a in acts[:15]:
                ev.append(f"{self.label(client)} -> {self.label(a['server'])} over {a['protocol']}: "
                          + "; ".join(self.details(a, 4)))
            self.add(check, sev, title, [client] + servers, why, todo, ev, techs,
                     min(a["first"] for a in acts), max(a["last"] for a in acts), sum(a["count"] for a in acts),
                     auth, ", ".join(sorted({a["protocol"] for a in acts})))

    def writers(self):
        by_writer: Dict[str, list] = defaultdict(list)
        by_target: Dict[str, dict] = defaultdict(dict)
        for act in self.inv["activities"]:
            if act["kind"] in ("write", "command") and act["protocol"] in CONTROL_PROTOCOLS and \
                    act["server"] not in ("broadcast", "multicast"):
                by_target[act["server"]][act["client"]] = act
        for target, writers in by_target.items():
            unauth = {c: a for c, a in writers.items() if not self.authz.check(c, "write")}
            if self.authz.configured:
                for c, a in unauth.items():
                    self.add("OT-CMD-001", "high", "Control commands from a host that is not an authorized master",
                             [c, target],
                             "Only the hosts listed as authorized masters should write to or command this device. "
                             "Commands from anywhere else can change the process (unauthorized command messages).",
                             "Identify the host. If it is legitimate, add it to the authorized masters in the admin "
                             "tab; if not, isolate it and check the device's values.",
                             [f"{self.label(c)} -> {self.label(target)} over {a['protocol']}"] + self.details(a),
                             ["T1692.001", "T0836"], a["first"], a["last"], a["count"], protocol=a["protocol"])
            else:
                for c, a in writers.items():
                    by_writer[c].append((target, a))
            if len(writers) > 1:
                self.add("OT-MASTER-001", "medium", "More than one host sends control commands to the same device",
                         list(writers) + [target],
                         "Devices normally have one master. A second writer can be a rogue master or a misconfigured "
                         "HMI, and the two can fight over set points.",
                         "Confirm every writer is expected; remove or block the others.",
                         [f"{self.label(c)} over {a['protocol']} x{a['count']}" for c, a in writers.items()],
                         ["T0848"], count=sum(a["count"] for a in writers.values()))
        for c, items in by_writer.items():
            protos = sorted({a["protocol"] for _, a in items})
            self.add("OT-CMD-002", "info", f"{self.label(c)} writes to or commands {len(items)} OT device(s)",
                     [c] + [t for t, _ in items],
                     "Record of which hosts change OT devices' values. Define authorized masters in the admin tab "
                     "to have writes from any other host reported as a finding.",
                     "Review the writer and, if legitimate, add it to the authorized masters.",
                     [f"-> {self.label(t)} over {a['protocol']}: " + "; ".join(self.details(a, 2)) for t, a in items],
                     ["T0836"], min(a["first"] for _, a in items), max(a["last"] for _, a in items),
                     sum(a["count"] for _, a in items), protocol=", ".join(protos))

    def discovery(self):
        by_src: Dict[str, list] = defaultdict(list)
        for act in self.inv["activities"]:
            if act["kind"] in ("discovery", "identify") and not act["quiet"]:
                by_src[act["client"]].append(act)
        dcp_only = []
        for src, acts in list(by_src.items()):
            if all(a["protocol"] == "PROFINET DCP" for a in acts) and sum(a["count"] for a in acts) <= 3:
                dcp_only.append((src, acts))
                del by_src[src]
        if dcp_only:
            self.add("OT-DISC-002", "low", f"PROFINET DCP Identify requests from {len(dcp_only)} device(s)",
                     [s for s, _ in dcp_only],
                     "PROFINET controllers and HMIs send a few DCP Identify requests at start-up to find their "
                     "devices by name. Expected for PROFINET; repeated requests from other hosts are discovery.",
                     "No action if the senders are PROFINET controllers or HMIs.",
                     [f"{self.label(s)}: {sum(a['count'] for a in acts)} request(s)" for s, acts in dcp_only],
                     ["T0846.003"], count=sum(sum(a["count"] for a in acts) for _, acts in dcp_only))
        for src, acts in by_src.items():
            targets = {a["server"] for a in acts}
            bcast = any(a["server"] in ("broadcast", "multicast") for a in acts)
            if len(targets) < self.th["discovery_targets"] and not bcast:
                continue
            techs = ["T0846.002" if bcast else "T0846"]
            if any(a["kind"] == "identify" for a in acts):
                techs.append("T0888")
            if any(any(w in d["detail"] for d in a["details"] for w in ("Browse", "getNameList", "List/inspect",
                                                                       "getVariableAccessAttributes")) for a in acts):
                techs.append("T0861")
            role = self.assets.get(src, {}).get("role", "")
            auth = self.authz.check(src, "discovery")
            sev = "low" if role in ("Engineering workstation", "HMI / SCADA") else "medium"
            ev = [f"{a['protocol']}: {'; '.join(self.details(a, 3))} -> "
                  f"{'broadcast' if a['server'] in ('broadcast', 'multicast') else self.label(a['server'])}"
                  for a in acts[:12]]
            self.add("OT-DISC-001", sev, f"OT device discovery from {self.label(src)}", [src],
                     "Discovery and identification requests map the control network. Engineering tools do this; "
                     "so does an attacker preparing an attack.",
                     "Confirm the host is an engineering or asset-management tool; otherwise investigate it.",
                     ev, techs, min(a["first"] for a in acts), max(a["last"] for a in acts),
                     sum(a["count"] for a in acts), auth or "", acts[0]["protocol"],
                     {"target_count": len(targets)})

    def scans(self):
        open_ports = self.an.synacks
        for src, syns in self.an.syns.items():
            by_port, by_host = defaultdict(set), defaultdict(set)
            for dst, port in syns:
                by_port[port].add(dst)
                by_host[dst].add(port)
            horiz = {p: d for p, d in by_port.items() if len(d) >= self.th["scan_hosts"]}
            vert = {h: p for h, p in by_host.items() if len(p) >= self.th["scan_ports"]}
            if not horiz and not vert:
                continue
            answered = sum(1 for dst, port in syns if (src, dst, port) in open_ports)
            ev = [f"port {p}: {len(d)} hosts" for p, d in sorted(horiz.items(), key=lambda x: -len(x[1]))[:8]]
            ev += [f"{self.label(h)}: {len(p)} ports" for h, p in sorted(vert.items(), key=lambda x: -len(x[1]))[:8]]
            ev.append(f"{len(syns)} connection attempts, {answered} answered")
            auth = self.authz.check(src, "discovery")
            self.add("OT-SCAN-001", "high", f"Port or host scan from {self.label(src)}", [src],
                     "Scanning finds devices and open services. Active scans can also crash fragile OT devices.",
                     "Identify the scanner. If it is an approved tool, schedule it and add it as authorized for "
                     "discovery; otherwise isolate the host.", ev, ["T0846.001"], count=len(syns),
                     authorized=auth or "")
        for src, dsts in self.an.echo.items():
            if len(dsts) >= self.th["scan_hosts"]:
                self.add("OT-SCAN-002", "medium", f"Ping sweep from {self.label(src)}", [src],
                         "Echo requests to many addresses map which hosts are alive.",
                         "Confirm the host is a monitoring tool.", [f"{len(dsts)} addresses pinged"], ["T0846"],
                         count=len(dsts), authorized=self.authz.check(src, "discovery") or "")
        for src, targets in self.an.arp_requests.items():
            if len(targets) >= self.th["scan_hosts"] * 3:
                self.add("OT-SCAN-003", "low", f"ARP sweep from {self.label(src)}", [src],
                         "Asking for the MAC address of many addresses in a row is how layer-2 scanners map a subnet.",
                         "Confirm the host is a known tool or a router.", [f"{len(targets)} addresses requested"],
                         ["T0846"], count=len(targets), authorized=self.authz.check(src, "discovery") or "")

    def arp(self):
        for ip, macs in self.an.arp_claims.items():
            real = {m: v for m, v in macs.items() if not m.startswith(VIRTUAL_ROUTER_MACS)}
            if len(real) > 1:
                ev = [f"{m} ({M.oui_table().get(m.replace(':', '')[:6].upper(), 'unknown maker')}) "
                      f"claimed it {v[2]} times" for m, v in real.items()]
                self.add("OT-ARP-001", "high", f"IP address {ip} claimed by more than one MAC address", [ip],
                         "Two interfaces answering for one address is either an address conflict or ARP spoofing - "
                         "the usual way to put an attacker in the middle of HMI-to-controller traffic.",
                         "Find both interfaces on the switch (MAC address table). Remove the duplicate; enable "
                         "dynamic ARP inspection or port security.", ev, ["T0830"],
                         min(v[0] for v in real.values()), max(v[1] for v in real.values()),
                         sum(v[2] for v in real.values()))
        mac_claims = defaultdict(set)
        for ip, macs in self.an.arp_claims.items():
            for m in macs:
                mac_claims[m].add(ip)
        for m, ips in mac_claims.items():
            if len(ips) >= 3 and not m.startswith(VIRTUAL_ROUTER_MACS):
                self.add("OT-ARP-002", "medium", f"One MAC address answers ARP for {len(ips)} IP addresses",
                         ["mac:" + m],
                         "A single interface claiming several addresses is proxy ARP, a multi-homed host - or a "
                         "spoofing tool impersonating several devices.",
                         "Confirm what the interface is.", [f"{m}: {', '.join(sorted(ips)[:10])}"], ["T0830"],
                         count=len(ips))

    def creds(self):
        groups: Dict[tuple, list] = defaultdict(list)
        for c in self.an.creds.values():
            groups[(c["client"], c["protocol"], c["how"], bool(c.get("default")), bool(c.get("no_auth")))].append(c)
        for (client, proto, how, default, no_auth), cs in groups.items():
            users = sorted({u for c in cs for u in c["users"]})
            servers = sorted({c["server"] for c in cs})
            sev = "critical" if default or no_auth else "high"
            techs = ["T1694.001"] if default else ["T1694"]
            title = ("Device accepts connections without a password" if no_auth else
                     f"Credentials sent in clear text ({proto})")
            if len(servers) > 1:
                title += f" to {len(servers)} devices"
            self.add("OT-AUTH-002" if no_auth else "OT-AUTH-001", sev, title, [client] + servers,
                     "Anyone who can see this traffic can reuse the credentials (or needs none at all).",
                     "Switch to an encrypted protocol (SSH, HTTPS, SNMPv3, OPC UA with security, MQTT over TLS) or "
                     "tunnel it; change the exposed credentials. Values are not stored by this add-on.",
                     [f"{self.label(client)} -> {self.label(c['server'])}: {how}" for c in cs[:12]]
                     + ([f"user name(s): {', '.join(users)}"] if users else []), techs,
                     min(c["first"] for c in cs), max(c["last"] for c in cs), sum(c["count"] for c in cs),
                     protocol=proto)

    def remote_access(self):
        seen = set()
        for e in self.inv["edges"]:
            proto = e["protocol"]
            if proto not in M.REMOTE_ACCESS:
                continue
            dst = self.assets.get(e["dst"])
            src = self.assets.get(e["src"])
            if not dst:
                continue
            dst_level, src_level = _lvl(dst.get("level")), _lvl(src.get("level") if src else "")
            into_ot = dst["kind"] == "ot" or (dst_level is not None and dst_level <= 2)
            from_outside = (src is not None and src.get("public")) or is_public(e["src"]) or \
                (src_level is not None and src_level >= 4)
            if not into_ot:
                continue
            key = (e["src"], e["dst"], proto)
            if key in seen:
                continue
            seen.add(key)
            techs = ["T0886"] + (["T0822"] if from_outside else [])
            self.add("OT-REMOTE-001", "high" if from_outside else "medium",
                     f"Remote access into the control network ({proto})", [e["src"], e["dst"]],
                     "Interactive remote access to OT hosts is a main entry route for attackers; from IT or the "
                     "internet it should only arrive through a jump host in the DMZ with MFA.",
                     "Route remote access through a monitored jump host; disable direct remote access to OT hosts.",
                     [f"{self.label(e['src'])} -> {self.label(e['dst'])} {e['transport']}/{e['port']}: "
                      f"{e['packets']} packets"], techs, e["first"], e["last"], e["packets"], protocol=proto)
        for r in self.an.remote.values():
            self.add("OT-REMOTE-002", "high", f"Remote-access tool reaching out from {self.label(r['client'])}",
                     [r["client"]],
                     "Cloud remote-access tools (TeamViewer, AnyDesk and similar) bypass the site's firewall and "
                     "remote-access controls.",
                     "Remove the tool or bring it under the site's remote-access policy.",
                     [f"TLS connections to {r['name']} x{r['count']}"], ["T0822"], r["first"], r["last"], r["count"])

    def internet(self):
        by_asset: Dict[str, list] = defaultdict(list)
        for e in self.inv["edges"]:
            for here, there in ((e["src"], e["dst"]), (e["dst"], e["src"])):
                a = self.assets.get(here)
                if a and a["kind"] == "ot" and not a.get("public") and there not in ("broadcast", "multicast") \
                        and is_public(there):
                    by_asset[here].append((there, e))
        for key, peers in by_asset.items():
            ot_proto = any(e["ot"] for _, e in peers)
            inbound = any(e["dst"] == key for _, e in peers)
            names = {p: sorted(self.an.dns_names.get(p, set()) | self.an.sni_names.get(p, set()))[:2] for p, _ in peers}
            ev = [f"{'from' if e['dst'] == key else 'to'} {p}{' (' + ', '.join(names[p]) + ')' if names[p] else ''} "
                  f"{e['protocol']} {e['packets']} packets" for p, e in peers[:15]]
            self.add("OT-NET-001", "critical" if ot_proto or inbound else "high",
                     f"OT device communicates with the internet: {self.label(key)}", [key],
                     "Control devices should not talk to the internet directly. Industrial protocols reaching "
                     "public addresses mean the device is exposed or is being controlled from outside.",
                     "Block the traffic at the OT perimeter; route needed connections through the DMZ.",
                     ev, ["T0883"] if inbound or ot_proto else ["T0822"],
                     min(e["first"] for _, e in peers), max(e["last"] for _, e in peers), len(peers))
        pub = [a for a in self.inv["assets"] if a["kind"] == "ot" and a.get("public")]
        if pub:
            self.add("OT-NET-002", "medium", f"{len(pub)} OT device(s) use public IP addresses", [a["key"] for a in pub],
                     "Public addresses on control devices are easy to route to from the internet by mistake.",
                     "If the range is internal by design, add it to a zone or to the internal ranges in the admin "
                     "tab; otherwise re-address the devices.", [self.label(a["key"]) for a in pub], ["T0883"],
                     count=len(pub))
        for a in self.inv["assets"]:
            q = [n for n in a.get("dns_queries", []) if "." in n and not n.endswith((".local", ".arpa", ".lan"))]
            if a["kind"] == "ot" and len(q) >= 1 and a["role"] not in ("HMI / SCADA", "Engineering workstation",
                                                                      "Historian / data server"):
                self.add("OT-NET-003", "low", f"Field device looks up internet names: {self.label(a['key'])}",
                         [a["key"]], "Controllers and field devices rarely need DNS; lookups of internet names "
                                     "can indicate cloud features left on or malware.",
                         "Check which feature makes the lookups and disable it if not needed.", q[:10], ["T0869.001"])

    def purdue(self):
        groups: Dict[tuple, list] = defaultdict(list)
        for e in self.inv["edges"]:
            s, d = self.assets.get(e["src"]), self.assets.get(e["dst"])
            if not s or not d:
                continue
            ls, ld = _lvl(s.get("level")), _lvl(d.get("level"))
            if ls is None or ld is None or s["kind"] == "network" or d["kind"] == "network" or \
                    e["transport"].startswith("icmp"):
                continue
            if abs(ls - ld) < 2 or min(ls, ld) > 2:
                continue
            groups[(e["src"], ls, ld)].append(e)
        for (src, ls, ld), edges in groups.items():
            s = self.assets[src]
            estimated = s.get("level_source") == "estimated" or any(
                self.assets[e["dst"]].get("level_source") == "estimated" for e in edges)
            ot = any(e["ot"] for e in edges)
            sev = "high" if ot or min(ls, ld) <= 1 else "medium"
            if estimated:
                sev = {"high": "medium", "medium": "low"}[sev]
            protos = sorted({e["protocol"] for e in edges})
            self.add("OT-NET-004", sev, f"{self.label(src)} (level {_fmt(ls)}) talks directly to "
                     f"{len({e['dst'] for e in edges})} level {_fmt(ld)} device(s)", [src] + [e["dst"] for e in edges],
                     "Traffic between non-adjacent levels (for example business network to controllers) bypasses "
                     "the DMZ and supervisory layers that are meant to broker it.",
                     "Route the flows through the DMZ or the supervisory level, or block them." +
                     (" Levels were estimated from device roles: define zones in the admin tab for exact results."
                      if estimated else ""),
                     [f"-> {self.label(e['dst'])}{' (' + self.assets[e['dst']]['zone'] + ')' if self.assets[e['dst']].get('zone') else ''}"
                      f" over {e['protocol']}, {e['packets']} packets" for e in edges], [],
                     min(e["first"] for e in edges), max(e["last"] for e in edges), sum(e["packets"] for e in edges),
                     protocol=", ".join(protos))

    def it_in_control(self):
        for a in self.inv["assets"]:
            lvl = _lvl(a.get("level"))
            if lvl is None or lvl > 1:
                continue
            noisy = {s["protocol"] for s in a["serves"]} & {"SMB", "HTTP", "SSDP", "Telnet", "FTP", "VNC", "RDP"}
            if noisy:
                self.add("OT-NET-005", "low", f"IT services on a level {_fmt(lvl)} device: {self.label(a['key'])}",
                         [a["key"]], "General-purpose services on controllers and field devices widen the attack "
                                     "surface and are rarely needed in operation.",
                         "Disable services that operation does not need.", sorted(noisy), ["T0886"])

    def weak_services(self):
        for a in self.inv["assets"]:
            idn = a["identity"]
            if idn.get("smb_dialect", {}).get("value") == "SMBv1":
                self.add("OT-SVC-001", "high", f"SMBv1 enabled: {self.label(a['key'])}", [a["key"]],
                         "SMBv1 is the protocol abused by WannaCry and NotPetya, which shut down plants worldwide.",
                         "Disable SMBv1 (and apply MS17-010 if the host is unpatched).", ["server negotiated SMBv1"],
                         ["T0866"])
            tv = idn.get("tls_version", {}).get("value", "")
            if tv in ("SSL 3.0", "TLS 1.0", "TLS 1.1"):
                self.add("OT-SVC-002", "medium", f"Outdated TLS version ({tv}): {self.label(a['key'])}", [a["key"]],
                         "SSL 3.0, TLS 1.0 and 1.1 have known weaknesses and are deprecated.",
                         "Enable TLS 1.2 or later on the service.", [f"server negotiated {tv}"])
            rs = idn.get("rdp_security", {}).get("value", "")
            if rs.startswith("standard"):
                self.add("OT-SVC-003", "medium", f"RDP without TLS or NLA: {self.label(a['key'])}", [a["key"]],
                         "Standard RDP security is open to interception and allows pre-authentication attacks.",
                         "Require Network Level Authentication.", [rs], ["T0886"])
            pol = idn.get("opcua_security_policy", {}).get("value")
            if pol == "None":
                self.add("OT-SVC-004", "medium", f"OPC UA without security: {self.label(a['key'])}", [a["key"]],
                         "SecurityPolicy None means no signing or encryption: data and commands can be read or altered.",
                         "Configure Basic256Sha256 or newer with Sign&Encrypt, and disable the None endpoint.",
                         ["channel opened with SecurityPolicy#None"], ["T1694"])
            tok = idn.get("opcua_user_token", {}).get("value")
            if tok == "anonymous":
                self.add("OT-SVC-005", "medium", f"Anonymous OPC UA session: {self.label(a['key'])}", [a["key"]],
                         "Anonymous sessions let any client read (and often write) process data.",
                         "Disable the anonymous user token policy.", ["anonymous identity token used"], ["T0859"])
            os_name = a.get("os", "")
            if os_name.startswith("Windows") and "NT " in os_name:
                ver = os_name.split("NT ", 1)[1].split(" ")[0]
                try:
                    major = float(ver)
                except ValueError:
                    major = 99
                if major < 10:
                    self.add("OT-OS-001", "high", f"End-of-life Windows: {self.label(a['key'])}", [a["key"]],
                             f"{os_name.split(' (')[0]} no longer receives security updates.",
                             "Plan the upgrade; meanwhile isolate the host and allow only the flows it needs.",
                             [os_name], ["T0866"])
            if a["kind"] == "ot" and {"Telnet", "FTP"} & {s["protocol"] for s in a["serves"]}:
                svc = sorted({"Telnet", "FTP"} & {s["protocol"] for s in a["serves"]})
                self.add("OT-SVC-006", "medium", f"Clear-text management service on an OT device: {self.label(a['key'])}",
                         [a["key"]], "Telnet and FTP send passwords and data in clear text.",
                         "Disable them or replace with SSH/SFTP.", svc, ["T1694"])
            if idn.get("dnp3_address") and not idn.get("dnp3_secure_auth") and \
                    any(x["kind"] == "command" and x["server"] == a["key"] and x["protocol"] == "DNP3"
                        for x in self.inv["activities"]):
                self.add("OT-SVC-007", "low", f"DNP3 controls without Secure Authentication: {self.label(a['key'])}",
                         [a["key"]], "Without DNP3-SA any host that reaches the outstation can operate its points.",
                         "Enable DNP3 Secure Authentication v5/v6 or protect the link.", ["DNP3 operate commands seen"],
                         ["T1692.001"])

    def baseline_diff(self):
        b = self.baseline
        if not b.get("assets"):
            return
        known = b["assets"]
        for a in self.inv["assets"]:
            if a["kind"] == "external" or a["key"].startswith("mac:") and not a.get("identity"):
                continue
            old = known.get(a["key"])
            if old is None:
                self.add("OT-NEW-001", "medium", f"New device not in the baseline: {self.label(a['key'])}", [a["key"]],
                         "Unknown devices in a control network can be rogue hosts, unapproved laptops or new "
                         "equipment that was never assessed.",
                         "Identify the device. If it belongs, approve it into the baseline in the admin tab.",
                         [f"role {a['role']}", f"vendor {a.get('vendor', 'unknown')}"], ["T0864"],
                         a.get("first_seen"), a.get("last_seen"))
                continue
            for fld, check, sev, techs in (("firmware", "OT-NEW-003", "high", ["T1693"]),
                                           ("model", "OT-NEW-004", "medium", ["T0849"]),
                                           ("serial", "OT-NEW-004", "medium", ["T0849"]),
                                           ("mac", "OT-NEW-005", "medium", ["T0849"])):
                if old.get(fld) and a.get(fld) and old[fld] != a[fld]:
                    self.add(check, sev, f"{fld.capitalize()} changed since the baseline: {self.label(a['key'])}",
                             [a["key"]], "A changed firmware, model, serial or MAC address means the device was "
                                         "updated, replaced - or is being impersonated.",
                             "Confirm the change against a work order, then update the baseline.",
                             [f"{fld}: {old[fld]} -> {a[fld]}"], techs)
        paths = set(b.get("paths") or [])
        if paths:
            for act in self.inv["activities"]:
                if act["protocol"] not in CONTROL_PROTOCOLS or act["server"] in ("broadcast", "multicast") or \
                        act["quiet"] or act["kind"] in ("error",):
                    continue
                p = f"{act['client']}|{act['server']}|{act['protocol']}"
                if p not in paths:
                    paths.add(p)
                    self.add("OT-NEW-002", "medium", f"New OT communication path: {self.label(act['client'])} -> "
                             f"{self.label(act['server'])} ({act['protocol']})", [act["client"], act["server"]],
                             "A host talking an industrial protocol to a device it did not talk to before can be a "
                             "new master, an attacker or an unrecorded change.",
                             "Confirm the path is expected, then update the baseline.", self.details(act), ["T0848"],
                             act["first"], act["last"], act["count"], protocol=act["protocol"])

    def misc(self):
        for a in self.inv["assets"]:
            fw = a.get("firmware_changes")
            if fw and a["kind"] in ("ot", "network"):
                self.add("OT-FW-002", "high", f"Firmware version changed during the capture: {self.label(a['key'])}",
                         [a["key"]], "The device reported different firmware versions within this capture: it was "
                                     "updated (or replaced) while traffic was being recorded.",
                         "Confirm the update was planned and that the new image is the vendor's genuine release.",
                         [f"firmware versions reported: {', '.join(fw)}"], ["T1693"],
                         a.get("first_seen"), a.get("last_seen"))
        exc = defaultdict(int)
        for act in self.inv["activities"]:
            if act["protocol"] in ("Modbus", "CIP", "S7comm") and act["kind"] == "error":
                exc[(act["client"], act["protocol"])] += act["count"]
        for (c, proto), n in exc.items():
            if n >= self.th["modbus_exceptions"]:
                self.add("OT-ERR-001", "medium", f"Many {proto} errors caused by {self.label(c)}", [c],
                         "Large numbers of protocol errors come from scanning, fuzzing or a misconfigured master.",
                         "Check the host's configuration; investigate if it is not a known master.",
                         [f"{n} error responses"], ["T0888"], count=n)
        for act in self.inv["activities"]:
            if act["protocol"] == "GOOSE" and any("simulation" in d["detail"] for d in act["details"]):
                self.add("OT-GOOSE-001", "medium", f"GOOSE messages with the simulation flag: {self.label(act['client'])}",
                         [act["client"]], "Simulation-flagged GOOSE in a live substation is either test equipment "
                                          "or spoofing.", "Confirm test activity; IEDs should not be in test mode.",
                         self.details(act), ["T1692.002"], act["first"], act["last"], act["count"])


def _lvl(v) -> Optional[float]:
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def _fmt(x: float) -> str:
    return str(int(x)) if x == int(x) else str(x)


def evaluate(inv: dict, an, settings: dict, baseline: Optional[dict]) -> List[dict]:
    return Findings(inv, an, settings, baseline).run()
