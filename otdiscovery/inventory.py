"""
inventory.py - turn what the analyzer saw into the asset inventory and communication map:
resolve MAC addresses (routers hide the MACs of remote hosts), merge layer-2-only devices into their
IP assets, name vendors from MAC prefixes, infer roles, place assets in zones and Purdue levels.
"""
import ipaddress
from collections import Counter, defaultdict
from typing import Dict, List, Optional

from . import model as M

ROUTER_MIN_IPS = 4
OT_CONTROL_SERVED = {"Modbus/TCP", "S7comm", "S7comm-plus", "EtherNet/IP", "DNP3", "IEC 60870-5-104", "Omron FINS",
                     "MELSEC MC protocol", "Beckhoff ADS/AMS", "CODESYS", "CODESYS V2", "CODESYS V3", "GE SRTP",
                     "PCWorx", "ProConOS", "MELSOFT (GX Works engineering)", "Modbus UMAS (Schneider Electric)"}
OS_ROLES = {"Windows host", "Linux/Unix host"}       # describe the platform; a functional role wins
WINDOWS_SERVED = {"RDP", "SMB", "WinRM", "WinRM (TLS)", "MS-RPC / DCOM (OPC Classic)"}


def zone_matcher(zones: List[dict]):
    nets = []
    for z in zones or []:
        for c in z.get("cidrs") or []:
            try:
                nets.append((ipaddress.ip_network(c, strict=False), z))
            except ValueError:
                continue
    nets.sort(key=lambda nz: nz[0].prefixlen, reverse=True)
    vlans = {int(v): z for z in zones or [] for v in (z.get("vlans") or []) if str(v).isdigit()}

    def match(ips, asset_vlans) -> Optional[dict]:
        for ip in ips:
            addr = M._net(ip)
            if addr is None:
                continue
            for n, z in nets:
                if addr.version == n.version and addr in n:
                    return z
        for v in asset_vlans:
            if v in vlans:
                return vlans[v]
        return None
    return match


_INTERNAL: list = []


def is_public(ip: str) -> bool:
    a = M._net(ip)
    return bool(a and a.is_global and not a.is_multicast and not any(a in n for n in _INTERNAL if a.version == n.version))


def internal(ip: str) -> bool:
    a = M._net(ip)
    return bool(a and any(a.version == n.version and a in n for n in _INTERNAL))


def build(an: "M.Analyzer") -> dict:
    settings = an.settings or {}
    oui = M.oui_table()

    # 1. which MACs forward traffic for many addresses (routers / firewalls)
    router_macs = {m for m, ips in an.mac_ips.items() if len(ips) >= ROUTER_MIN_IPS}
    ip_mac: Dict[str, str] = {}
    for ip, a in list(an.assets.items()):
        if ip.startswith("mac:"):
            continue
        bound = an.bindings.get(ip)
        if bound:
            ip_mac[ip] = sorted(bound, key=lambda m: -an.ip_macs[ip].get(m, 0))[0]
            continue
        cands = [m for m in an.ip_macs.get(ip, {}) if m not in router_macs]
        if len(cands) == 1:
            ip_mac[ip] = cands[0]
    # 2. merge layer-2-only devices into their IP asset
    mac_owner: Dict[str, str] = {}
    for ip, m in sorted(ip_mac.items(), key=lambda kv: -(an.assets[kv[0]].tx_pkts if kv[0] in an.assets else 0)):
        mac_owner.setdefault(m, ip)
    for ip, binds in an.bindings.items():
        if ip not in an.assets:
            for m in binds:
                if ("mac:" + m) in an.assets and m not in mac_owner:
                    an.asset(ip)
                    ip_mac[ip] = m
                    mac_owner[m] = ip
    alias: Dict[str, str] = {}
    for key in [k for k in an.assets if k.startswith("mac:")]:
        m = key[4:]
        owner = mac_owner.get(m)
        if owner and owner in an.assets:
            an.assets[owner].merge(an.assets.pop(key))
            alias[key] = owner
    for ip, m in ip_mac.items():
        if ip in an.assets:
            an.assets[ip].macs = {m}
    for m in router_macs:
        owner = mac_owner.get(m)
        if owner:
            an.role(owner, "Router / gateway", f"forwards traffic for {len(an.mac_ips[m])} addresses", 4)

    _INTERNAL[:] = []
    for z in settings.get("zones") or []:
        for c in z.get("cidrs") or []:
            try:
                _INTERNAL.append(ipaddress.ip_network(c, strict=False))
            except ValueError:
                pass
    for c in settings.get("internal_ranges") or []:
        try:
            _INTERNAL.append(ipaddress.ip_network(c, strict=False))
        except ValueError:
            pass
    match_zone = zone_matcher(settings.get("zones"))
    overrides = settings.get("asset_overrides") or {}
    assets: List[dict] = []
    proto_index: Dict[str, Dict[str, str]] = defaultdict(dict)
    for key, a in an.assets.items():
        ip = key if not key.startswith("mac:") else (sorted(a.ips)[0] if a.ips else "")
        mac = sorted(a.macs)[0] if a.macs else ""
        out: dict = {"key": key, "ip": ip, "ips": sorted(a.ips), "mac": mac, "macs": sorted(a.macs),
                     "vlans": sorted(a.vlans), "first_seen": a.first, "last_seen": a.last,
                     "packets_sent": a.tx_pkts, "packets_received": a.rx_pkts,
                     "bytes_sent": a.tx_bytes, "bytes_received": a.rx_bytes}
        # MAC vendor
        if mac:
            prefix = mac.replace(":", "")[:6].upper()
            out["mac_vendor"] = oui.get(prefix, "")
            first = int(prefix[:2], 16)
            if prefix in M.VIRTUAL_OUI:
                out["virtual"] = M.VIRTUAL_OUI[prefix]
                an.note(key, "virtualisation", M.VIRTUAL_OUI[prefix])
            elif first & 0x02:
                out["mac_vendor"] = "locally administered (random or virtual MAC)"
        # identity
        ident = {}
        for fld in M.IDENTITY_FIELDS + ("dnp3_address", "iec104_common_address", "bacnet_device_instance",
                                         "profinet_role", "opcua_security_policy", "opcua_endpoint", "domain",
                                         "smb_dialect", "tls_version", "rdp_security", "vnc_version", "ssh_banner",
                                         "web_server", "ftp_banner", "telnet_banner", "upnp_server",
                                         "dnp3_secure_auth", "ams_netid", "cip_vendor_id", "os_version",
                                         "opcua_user_token", "goose_control_block", "fqdn", "user_id", "location",
                                         "plant_id", "pmu_idcode", "snmp_object_id", "memory_card_serial"):
            v, c, src = a.best(fld)
            if v is not None:
                ident[fld] = {"value": v, "confidence": c, "sources": src}
        if "vendor" not in ident and out.get("mac_vendor") and not out["mac_vendor"].startswith("locally"):
            ident["vendor"] = {"value": out["mac_vendor"], "confidence": 2,
                               "sources": ["MAC address prefix (network interface maker)"]}
        if "hostname" not in ident and ip in an.dns_names:
            ident["hostname"] = {"value": sorted(an.dns_names[ip])[0], "confidence": 2, "sources": ["DNS answer"]}
        if "hostname" not in ident and ip in an.sni_names:
            ident["hostname"] = {"value": sorted(an.sni_names[ip])[0], "confidence": 1, "sources": ["TLS server name"]}
        out["identity"] = ident
        for fld in ("vendor", "model", "firmware", "serial", "name", "hostname", "os", "order_number", "device_type"):
            if fld in ident:
                out[fld] = ident[fld]["value"]
        by_src: Dict[str, set] = defaultdict(set)
        for v, (c, _n, src) in a.ident.get("firmware", {}).items():
            if c >= 5:
                for x in src:
                    by_src[x].add(v)
        changed = sorted({v for vals in by_src.values() if len(vals) > 1 for v in vals})
        if changed:
            out["firmware_changes"] = changed
        out["observed_values"] = {fld: sorted(vals) for fld, vals in a.ident.items() if len(vals) > 1
                                  and fld in ("firmware", "model", "vendor", "serial", "os")}
        # protocols
        out["serves"] = [{"protocol": p, "ports": sorted(ports)} for p, ports in sorted(a.served.items())]
        out["uses"] = sorted(a.used)
        for p, ports in a.served.items():
            for port in ports:
                proto_index[key][port] = p
        # roles
        _heuristic_roles(an, key, a, out, ip, ip in ip_mac)
        scored = sorted(a.roles.items(), key=lambda kv: (kv[0] in OS_ROLES, -kv[1][0]))
        out["roles"] = [{"role": r, "score": s, "reasons": why} for r, (s, why) in scored]
        role = scored[0][0] if scored else ("OT device (unclassified)" if (set(a.served) | a.used) & M.OT_PROTOCOLS
                                            else "Unknown")
        out["role"] = role
        out["public"] = bool(ip and is_public(ip))
        out["kind"] = "external" if role == "Internet host" else M.ROLE_KIND.get(role, "ot" if role.startswith("OT") else "unknown")
        ov = overrides.get(key) or (overrides.get(ip) if ip else None) or {}
        for k in ("name", "role", "criticality", "owner", "notes", "cpe"):
            if ov.get(k):
                out["role" if k == "role" else k] = ov[k]
                if k == "role":
                    out["kind"] = M.ROLE_KIND.get(ov[k], out["kind"])
        z = match_zone(a.ips, a.vlans)
        if z:
            out["zone"], out["site"], out["level"], out["level_source"] = z.get("name"), z.get("site", ""), \
                str(z.get("level", "")), "zone"
            if z.get("criticality") and not out.get("criticality"):
                out["criticality"] = z["criticality"]
        else:
            out["zone"], out["site"] = "", ""
            out["level"] = M.ROLE_LEVEL.get(out["role"], "")
            out["level_source"] = "estimated" if out["level"] else ""
        out["notes"] = {k: sorted(v) for k, v in a.notes.items() if v}
        if a.modbus_units:
            out["modbus_units"] = sorted(a.modbus_units)
        if ip in an.queries:
            out["dns_queries"] = sorted(an.queries[ip])[:50]
        out["peer_count"] = len(a.peers)
        assets.append(out)

    by_key = {x["key"]: x for x in assets}
    edges = _edges(an, by_key, proto_index, alias)
    activities = _activities(an, by_key, alias)
    for x in assets:
        x["activity"] = dict(Counter(act["kind"] for act in activities if act["client"] == x["key"]))
    return {"assets": sorted(assets, key=_asset_sort), "edges": edges, "activities": activities,
            "l2": [{"protocol": p, "mac": m, "packets": n} for (p, m), n in sorted(an.l2.items())]}


def _asset_sort(x):
    order = ["PLC / controller", "RTU / outstation", "IED / protection relay", "Engineering workstation", "HMI / SCADA",
             "Historian / data server", "Building automation controller", "I/O module / field device", "Drive", "PMU",
             "Protocol gateway", "Phasor data concentrator", "OT device (unclassified)"]
    r = order.index(x["role"]) if x["role"] in order else len(order) + (1 if x["kind"] == "external" else 0)
    ip = M._net(x["ip"]) if x.get("ip") else None
    return (r, 0 if ip is None else ip.version, int(ip) if ip else 0, x["key"])


def _heuristic_roles(an, key, a, out, ip, local_mac):
    served = set(a.served)
    ot_served = served & OT_CONTROL_SERVED
    if ot_served and not any(r in a.roles for r in ("RTU / outstation", "IED / protection relay", "Drive",
                                                     "I/O module / field device", "Building automation controller")):
        an.role(key, "PLC / controller", f"serves {', '.join(sorted(ot_served))}", 2)
    ot_peers = {s for (c, s, _p, _k) in an.ops if c == key and _p in ("Modbus", "S7comm", "CIP", "DNP3", "IEC 104",
                                                                         "FINS", "MELSEC", "ADS", "MMS", "BACnet", "OPC UA")
                and s not in ("broadcast", "multicast")}
    if len(ot_peers) >= 3:
        an.role(key, "HMI / SCADA", f"polls {len(ot_peers)} OT devices", 2)
    elif ot_peers and not a.served:
        an.role(key, "HMI / SCADA", f"polls {len(ot_peers)} OT device(s)", 1)
    if served & WINDOWS_SERVED:
        an.role(key, "Windows host", f"serves {', '.join(sorted(served & WINDOWS_SERVED))}", 2)
    os_name = (a.best("os")[0] or "")
    if os_name.startswith("Windows") and "Windows host" not in a.roles:
        an.role(key, "Windows host", f"operating system {os_name}", 1)
    elif os_name.startswith("Linux") and not a.roles:
        an.role(key, "Linux/Unix host", f"operating system {os_name}", 1)
    if len(a.modbus_units) > 1:
        units = sorted(a.modbus_units)
        an.role(key, "Protocol gateway", f"answers for Modbus units {', '.join(map(str, units[:8]))}"
                f"{'...' if len(units) > 8 else ''} (likely a serial gateway)", 2)
    if "OPC UA" in served and not ot_served:
        an.role(key, "Historian / data server", "OPC UA server", 1)
    if ip and is_public(ip) and not a.roles and not internal(ip) and not local_mac:
        an.role(key, "Internet host", "public IP address reached through a router", 1)


def _edges(an, by_key, proto_index, alias) -> List[dict]:
    out = []
    for (client, server, proto, port), (pk, by, t0, t1, apps) in an.flows.items():
        client, server = alias.get(client, client), alias.get(server, server)
        transport = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmpv6"}.get(proto, f"ip/{proto}")
        name = proto_index.get(server, {}).get(f"{transport}/{port}") if port else None
        if not name:
            name = f"{transport}/{port}" if port else transport
        out.append({"src": client, "dst": server, "protocol": name, "transport": transport, "port": port,
                    "packets": pk, "bytes": by, "first": t0, "last": t1, "ot": name in M.OT_PROTOCOLS,
                    "src_zone": by_key.get(client, {}).get("zone", ""), "dst_zone": by_key.get(server, {}).get("zone", ""),
                    "src_level": by_key.get(client, {}).get("level", ""), "dst_level": by_key.get(server, {}).get("level", "")})
    out.sort(key=lambda e: -e["bytes"])
    return out


def _activities(an, by_key, alias) -> List[dict]:
    merged: Dict[tuple, dict] = {}
    for (client, server, proto, kind), o in an.ops.items():
        k = (alias.get(client, client), alias.get(server, server), proto, kind)
        if k in merged:
            m = merged[k]
            m["count"] += o["count"]
            m["first"], m["last"] = min(m["first"], o["first"]), max(m["last"], o["last"])
            m["details"] = m["details"] + o["details"]
        else:
            merged[k] = dict(o, details=Counter(o["details"]))
    out = []
    for (client, server, proto, kind), o in merged.items():
        out.append({"client": client, "server": server, "protocol": proto, "kind": kind, "count": o["count"],
                    "first": o["first"], "last": o["last"], "quiet": o["quiet"],
                    "details": [{"detail": d, "count": n} for d, n in o["details"].most_common(25)]})
    out.sort(key=lambda x: (x["quiet"], x["kind"] in ("read", "session", "identify"), -x["count"]))
    return out
