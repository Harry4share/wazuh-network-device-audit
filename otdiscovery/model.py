"""
model.py - the passive analyzer: reads captures, runs the dissectors and builds the asset inventory,
communication map and activity log that the findings and reports are built from.
"""
import gzip
import ipaddress
import json
import os
import time
from collections import Counter, defaultdict
from typing import Dict, List, Optional

from . import it_protocols as it
from . import net
from . import ot_protocols as ot
from . import pcap

DATA = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")

# --------------------------------------------------------------------------- #
# reference data (loaded once)
# --------------------------------------------------------------------------- #
_REF: Optional[dict] = None
_OUI: Optional[Dict[str, str]] = None


def ref_tables() -> dict:
    global _REF
    if _REF is None:
        with open(os.path.join(DATA, "tables.json"), encoding="utf-8") as fh:
            _REF = json.load(fh)
    return _REF


def oui_table() -> Dict[str, str]:
    global _OUI
    if _OUI is None:
        _OUI = {}
        with gzip.open(os.path.join(DATA, "oui.tsv.gz"), "rt", encoding="utf-8") as fh:
            for line in fh:
                k, _, v = line.rstrip("\n").partition("\t")
                _OUI[k] = v
    return _OUI


VIRTUAL_OUI = {"000C29": "VMware", "005056": "VMware", "000569": "VMware", "001C14": "VMware",
               "00155D": "Microsoft Hyper-V", "080027": "VirtualBox", "525400": "QEMU/KVM", "0003FF": "Microsoft Virtual PC"}

# --------------------------------------------------------------------------- #
# dispatch tables: server port -> (protocol, dissector)
# --------------------------------------------------------------------------- #
P = ot.presence
TCP = {
    502: ot.modbus_tcp, 102: ot.iso_tsap, 44818: ot.enip_tcp, 20000: ot.dnp3_tcp, 2404: ot.iec104, 4840: ot.opcua,
    9600: ot.fins_tcp, 48898: ot.ads_tcp, 1911: ot.fox, 4712: ot.c37118_tcp, 5007: ot.melsec_mc,
    5562: P("MELSOFT (GX Works engineering)", "PLC / controller", "Engineering workstation", "Mitsubishi Electric"),
    5094: P("HART-IP", "I/O module / field device"), 4911: P("Niagara Fox (TLS)", "Building automation controller"),
    18245: P("GE SRTP", "PLC / controller", None, "GE"), 1962: P("PCWorx", "PLC / controller", None, "Phoenix Contact"),
    789: P("Red Lion Crimson", "HMI / SCADA", None, "Red Lion"), 20547: P("ProConOS", "PLC / controller"),
    2455: P("CODESYS", "PLC / controller"), 1217: P("CODESYS gateway", "PLC / controller"),
    11740: P("CODESYS V3", "PLC / controller"), 1200: P("CODESYS V2", "PLC / controller"),
    4000: P("Emerson ROC Plus", "RTU / outstation", None, "Emerson"), 5450: P("OSIsoft PI", "Historian / data server"),
    1089: P("Foundation Fieldbus HSE", "I/O module / field device"),
    1090: P("Foundation Fieldbus HSE", "I/O module / field device"),
    1091: P("Foundation Fieldbus HSE", "I/O module / field device"),
    135: P("MS-RPC / DCOM (OPC Classic)", "Windows host"), 1883: it.mqtt, 8883: P("MQTT over TLS"),
    21: it.ftp, 23: it.telnet, 22: it.ssh, 80: it.http, 8080: it.http, 8000: it.http, 8081: it.http, 8888: it.http,
    3389: it.rdp, 445: it.smb, 139: it.smb, 5900: it.vnc, 5901: it.vnc, 5902: it.vnc, 5800: it.http,
    443: it.tls, 8443: it.tls, 4443: it.tls, 636: it.tls, 993: it.tls, 995: it.tls,
    5938: P("TeamViewer"), 7070: P("AnyDesk"), 6568: P("AnyDesk"), 4899: P("Radmin"), 6783: P("Splashtop"),
    8040: P("ScreenConnect"), 8041: P("ScreenConnect"), 21115: P("RustDesk"), 21116: P("RustDesk"),
    21117: P("RustDesk"), 5985: P("WinRM", "Windows host"), 5986: P("WinRM (TLS)", "Windows host"),
    88: P("Kerberos", "Domain controller"), 389: P("LDAP", "Domain controller"), 3268: P("LDAP global catalog", "Domain controller"),
    1433: P("Microsoft SQL Server", "Historian / data server"), 3306: P("MySQL", "IT server"), 5432: P("PostgreSQL", "IT server"),
    1521: P("Oracle", "IT server"), 9100: P("Printer (JetDirect)", "Printer"), 631: P("IPP printing", "Printer"),
    515: P("LPD printing", "Printer"), 554: P("RTSP video", "Camera"), 25: P("SMTP", "IT server"), 53: P("DNS (TCP)", "IT server"),
    3128: P("HTTP proxy", "IT server"), 1080: P("SOCKS proxy", "IT server"),
}
UDP = {
    47808: ot.bacnet, 44818: ot.enip_udp, 2222: P("EtherNet/IP implicit I/O"), 20000: ot.dnp3_udp, 9600: ot.fins_udp,
    48899: ot.ads_udp, 34964: ot.pnio_cm, 4713: ot.c37118, 5006: ot.melsec_mc_udp,
    5560: P("MELSOFT (GX Works engineering)", "PLC / controller", "Engineering workstation", "Mitsubishi Electric"),
    5094: P("HART-IP"), 3671: P("KNXnet/IP", "Building automation controller"), 1089: P("Foundation Fieldbus HSE"),
    161: it.snmp, 162: it.snmp, 67: it.dhcp, 68: it.dhcp, 53: it.dns, 5353: lambda c, f, p, t: it.dns(c, f, p, t, True),
    5355: lambda c, f, p, t: it.dns(c, f, p, t, True), 137: it.nbns, 1900: it.ssdp, 123: it.ntp, 69: it.tftp,
    514: P("Syslog", "IT server"), 5938: P("TeamViewer"), 1194: P("OpenVPN"), 51820: P("WireGuard"),
    500: P("IKE (IPsec VPN)"), 4500: P("IPsec NAT-T"), 3702: P("WS-Discovery"),
}
OT_PROTOCOLS = {"Modbus/TCP", "Modbus UMAS (Schneider Electric)", "S7comm", "S7comm-plus", "ISO-TSAP (S7/MMS)",
                "IEC 61850 MMS", "EtherNet/IP", "EtherNet/IP implicit I/O", "DNP3", "IEC 60870-5-104", "BACnet/IP",
                "OPC UA", "Omron FINS", "MELSEC MC protocol", "MELSOFT (GX Works engineering)", "Beckhoff ADS/AMS",
                "Beckhoff ADS discovery", "Niagara Fox", "Niagara Fox (TLS)", "IEEE C37.118 synchrophasor", "HART-IP",
                "GE SRTP", "PCWorx", "Red Lion Crimson", "ProConOS", "CODESYS", "CODESYS gateway", "CODESYS V3",
                "CODESYS V2", "Emerson ROC Plus", "Foundation Fieldbus HSE", "KNXnet/IP", "PROFINET",
                "PROFINET RT (cyclic I/O)", "PROFINET IO-CM", "IEC 61850 GOOSE", "IEC 61850 Sampled Values",
                "MQTT", "OSIsoft PI", "MS-RPC / DCOM (OPC Classic)"}
REMOTE_ACCESS = {"RDP", "VNC", "TeamViewer", "AnyDesk", "Radmin", "Splashtop", "ScreenConnect", "RustDesk",
                 "Telnet", "SSH", "WinRM", "WinRM (TLS)"}
KNOWN_PORTS = set(TCP) | set(UDP)
OT_SERVER_PORTS = {502, 102, 44818, 20000, 2404, 4840, 47808, 9600, 48898, 48899, 34964, 4712, 1911, 5007}
L2_DISSECTORS = {0x0806: it.arp, 0x88CC: it.lldp, 0x8892: ot.profinet, 0x88B8: ot.goose, 0x88BA: ot.sampled_values}

ROLE_KIND = {"PLC / controller": "ot", "RTU / outstation": "ot", "IED / protection relay": "ot",
             "I/O module / field device": "ot", "Drive": "ot", "HMI / SCADA": "ot", "Engineering workstation": "ot",
             "Historian / data server": "ot", "Building automation controller": "ot", "PMU": "ot",
             "Phasor data concentrator": "ot", "Protocol gateway": "ot", "Network switch": "network",
             "Router / gateway": "network", "Windows host": "it", "Domain controller": "it", "IT server": "it",
             "Printer": "it", "Camera": "it", "Linux/Unix host": "it", "Internet host": "external"}
ROLE_LEVEL = {"I/O module / field device": "0", "Drive": "0", "PLC / controller": "1", "RTU / outstation": "1",
              "IED / protection relay": "1", "Building automation controller": "1", "PMU": "1",
              "Protocol gateway": "1", "HMI / SCADA": "2", "Engineering workstation": "2",
              "Phasor data concentrator": "2", "Historian / data server": "3", "Windows host": "4",
              "Domain controller": "4", "IT server": "4", "Printer": "4", "Camera": "4", "Linux/Unix host": "4",
              "Internet host": "5"}
IDENTITY_FIELDS = ("vendor", "model", "order_number", "firmware", "hardware", "serial", "name", "hostname", "os",
                   "device_type", "product_code", "module_type", "software", "description")


def _net(ip: str):
    try:
        return ipaddress.ip_address(ip.split("%")[0])
    except ValueError:
        return None


# --------------------------------------------------------------------------- #
# Asset
# --------------------------------------------------------------------------- #
class Asset:
    __slots__ = ("key", "ips", "macs", "vlans", "first", "last", "tx_pkts", "rx_pkts", "tx_bytes", "rx_bytes",
                 "ident", "roles", "served", "used", "notes", "peers", "modbus_units")

    def __init__(self, key: str):
        self.key = key
        self.ips, self.macs, self.vlans = set(), set(), set()
        self.first = self.last = None
        self.tx_pkts = self.rx_pkts = self.tx_bytes = self.rx_bytes = 0
        self.ident: Dict[str, Dict[str, list]] = defaultdict(dict)    # field -> value -> [conf, count, sources]
        self.roles: Dict[str, list] = {}                               # role -> [score, reasons]
        self.served: Dict[str, set] = {}                               # protocol -> ports
        self.used: set = set()
        self.notes: Dict[str, set] = defaultdict(set)
        self.peers: set = set()
        self.modbus_units: set = set()

    def seen(self, ts: float):
        if ts:
            self.first = ts if self.first is None or ts < self.first else self.first
            self.last = ts if self.last is None or ts > self.last else self.last

    def merge(self, o: "Asset"):
        self.ips |= o.ips
        self.macs |= o.macs
        self.vlans |= o.vlans
        for ts in (o.first, o.last):
            self.seen(ts)
        self.tx_pkts += o.tx_pkts
        self.rx_pkts += o.rx_pkts
        self.tx_bytes += o.tx_bytes
        self.rx_bytes += o.rx_bytes
        for fld, vals in o.ident.items():
            for v, (c, n, src) in vals.items():
                cur = self.ident[fld].get(v)
                if cur:
                    cur[0], cur[1] = max(cur[0], c), cur[1] + n
                    cur[2] |= src
                else:
                    self.ident[fld][v] = [c, n, set(src)]
        for r, (s, why) in o.roles.items():
            cur = self.roles.setdefault(r, [0, []])
            cur[0] += s
            cur[1] += [w for w in why if w not in cur[1]][:6]
        for p, ports in o.served.items():
            self.served.setdefault(p, set()).update(ports)
        self.used |= o.used
        for k, v in o.notes.items():
            self.notes[k] |= v
        self.peers |= o.peers
        self.modbus_units |= o.modbus_units

    def best(self, fld: str):
        vals = self.ident.get(fld)
        if not vals:
            return None, 0, []
        v, (c, _n, src) = max(vals.items(), key=lambda kv: (kv[1][0], kv[1][1]))
        return v, c, sorted(src)


# --------------------------------------------------------------------------- #
# Analyzer
# --------------------------------------------------------------------------- #
class Analyzer:
    def __init__(self, settings: Optional[dict] = None, limits: Optional[dict] = None):
        self.settings = settings or {}
        lim = {"max_assets": 50000, "max_flows": 300000, "max_ops": 200000, "max_conn": 400000}
        lim.update(limits or {})
        self.lim = lim
        self.assets: Dict[str, Asset] = {}
        self.flows: Dict[tuple, list] = {}
        self.ops: Dict[tuple, dict] = {}
        self.creds: Dict[tuple, dict] = {}
        self.remote: Dict[tuple, dict] = {}
        self.l2: Dict[tuple, int] = Counter()
        self.ip_macs: Dict[str, Counter] = defaultdict(Counter)        # IP -> MACs seen as its source
        self.mac_ips: Dict[str, set] = defaultdict(set)
        self.bindings: Dict[str, Dict[str, str]] = defaultdict(dict)   # IP -> {MAC: how}
        self.arp_claims: Dict[str, Dict[str, list]] = defaultdict(dict)  # IP -> MAC -> [first, last, count]
        self.arp_requests: Dict[str, set] = defaultdict(set)
        self.gratuitous: Counter = Counter()
        self.syns: Dict[str, set] = defaultdict(set)
        self.synacks: set = set()
        self.echo: Dict[str, set] = defaultdict(set)
        self.dns_names: Dict[str, set] = defaultdict(set)
        self.queries: Dict[str, set] = defaultdict(set)
        self.sni_names: Dict[str, set] = defaultdict(set)
        self.http_hosts: Dict[str, set] = defaultdict(set)
        self.conn_dir: Dict[tuple, bool] = {}
        self.conn_handler: Dict[tuple, object] = {}
        self.cstate: Dict[tuple, dict] = {}
        self.pending: Dict[tuple, object] = {}
        self.tcp = net.TcpTracker(lim["max_conn"])
        self.custom_tcp: Dict[int, object] = {}
        self.custom_udp: Dict[int, object] = {}
        self.stats = Counter()
        self.errors: Counter = Counter()
        self.first_ts = self.last_ts = None
        self.files: List[dict] = []
        self.tables = ref_tables()
        self._apply_custom_ports()

    # ---- configuration ------------------------------------------------- #
    def _apply_custom_ports(self):
        names = {"modbus": (ot.modbus_tcp, None), "s7": (ot.iso_tsap, None), "enip": (ot.enip_tcp, ot.enip_udp),
                 "dnp3": (ot.dnp3_tcp, ot.dnp3_udp), "iec104": (ot.iec104, None), "opcua": (ot.opcua, None),
                 "bacnet": (None, ot.bacnet), "fins": (ot.fins_tcp, ot.fins_udp), "mqtt": (it.mqtt, None),
                 "http": (it.http, None), "melsec": (ot.melsec_mc, ot.melsec_mc_udp), "ads": (ot.ads_tcp, None)}
        for name, ports in (self.settings.get("custom_ports") or {}).items():
            tcp_fn, udp_fn = names.get(name, (None, None))
            for port in ports or []:
                try:
                    port = int(port)
                except (TypeError, ValueError):
                    continue
                if tcp_fn:
                    self.custom_tcp[port] = tcp_fn
                if udp_fn:
                    self.custom_udp[port] = udp_fn

    # ---- the API dissectors use ---------------------------------------- #
    def asset(self, host: str) -> Optional[Asset]:
        if not host or host in ("broadcast", "multicast"):
            return None
        a = self.assets.get(host)
        if a is None:
            if len(self.assets) >= self.lim["max_assets"]:
                self.stats["assets_dropped"] += 1
                return None
            a = self.assets[host] = Asset(host)
            if not host.startswith("mac:"):
                a.ips.add(host)
            else:
                a.macs.add(host[4:])
        return a

    def identity(self, host, field, value, source, conf):
        if value in (None, "") or not host:
            return
        a = self.asset(host)
        if a is None:
            return
        value = str(value).strip()[:200]
        cur = a.ident[field].get(value)
        if cur:
            cur[0] = max(cur[0], conf)
            cur[1] += 1
            cur[2].add(source)
        elif len(a.ident[field]) < 12:
            a.ident[field][value] = [conf, 1, {source}]

    def role(self, host, role, reason, weight):
        a = self.asset(host)
        if a is None:
            return
        cur = a.roles.setdefault(role, [0, []])
        cur[0] += weight if reason not in cur[1] else 0
        if reason not in cur[1] and len(cur[1]) < 6:
            cur[1].append(reason)

    def service(self, server, proto, port, transport):
        a = self.asset(server)
        if a is not None:
            a.served.setdefault(proto, set()).add(f"{transport}/{port}" if port else transport)

    def client(self, host, proto):
        a = self.asset(host)
        if a is not None:
            a.used.add(proto)

    def note(self, host, key, value):
        a = self.asset(host)
        if a is not None and len(a.notes[key]) < 20:
            a.notes[key].add(str(value)[:200])

    def op(self, client, server, proto, kind, detail, f, quiet=False):
        key = (client, server, proto, kind)
        o = self.ops.get(key)
        ts = f.ts if f is not None else 0
        if o is None:
            if len(self.ops) >= self.lim["max_ops"]:
                self.stats["ops_dropped"] += 1
                return
            o = self.ops[key] = {"count": 0, "first": ts, "last": ts, "details": Counter(), "quiet": quiet}
        o["count"] += 1
        o["first"] = min(o["first"], ts) if o["first"] else ts
        o["last"] = max(o["last"], ts)
        d = o["details"]
        if detail in d or len(d) < 25:
            d[detail] += 1
        else:
            d["(other operations of this kind)"] += 1

    def cred(self, client, server, proto, user, how, f, default=False, no_auth=False):
        key = (client, server, proto, how)
        c = self.creds.get(key)
        if c is None:
            c = self.creds[key] = {"client": client, "server": server, "protocol": proto, "how": how, "users": set(),
                                   "count": 0, "first": f.ts, "last": f.ts, "default": default, "no_auth": no_auth}
        c["count"] += 1
        c["last"] = f.ts
        if user and len(c["users"]) < 10:
            c["users"].add(user[:64])

    def remote_tool(self, client, server, name, f):
        r = self.remote.setdefault((client, name), {"client": client, "server": server, "name": name, "count": 0,
                                                    "first": f.ts, "last": f.ts})
        r["count"] += 1
        r["last"] = f.ts

    def pending_put(self, key, val):
        if len(self.pending) > 20000:
            self.pending.clear()
        self.pending[key] = val

    def pending_pop(self, key):
        return self.pending.pop(key, None)

    def conn_state(self, key, name, value=None):
        st = self.cstate.get(key)
        if value is None:
            return st.get(name) if st else None
        if st is None:
            if len(self.cstate) > 50000:
                self.cstate.clear()
            st = self.cstate[key] = {}
        st[name] = value
        return value

    def ref(self, table, key, default):
        return self.tables.get(table, {}).get(str(key), default)

    def is_broadcast(self, f) -> bool:
        if f.dmac is not None and f.dmac[0] & 1:
            return True
        return bool(f.dst and (f.dst.endswith(".255") or f.dst.startswith(("224.", "239.", "ff"))))

    def l2host(self, mac: bytes) -> str:
        m = net.mac(mac)
        return "mac:" + m

    def bind_ip(self, mac: bytes, ip: str, how: str):
        if ip and ip != "0.0.0.0" and mac and not mac[0] & 1:
            self.bindings[ip][net.mac(mac)] = how

    def arp(self, sha, spa, op, tpa, f):
        m = net.mac(sha)
        if spa == "0.0.0.0" or sha[0] & 1:
            return
        self.bind_ip(sha, spa, "ARP")
        c = self.arp_claims[spa].get(m)
        if c is None:
            self.arp_claims[spa][m] = [f.ts, f.ts, 1]
        else:
            c[1], c[2] = f.ts, c[2] + 1
        if spa == tpa:
            self.gratuitous[spa] += 1
        elif op == 1 and len(self.arp_requests[spa]) < 2000:
            self.arp_requests[spa].add(tpa)
        a = self.asset(spa)
        if a is not None:
            a.macs.add(m)
            a.seen(f.ts)

    def modbus_unit(self, server, uid):
        a = self.asset(server)
        if a is not None and len(a.modbus_units) < 256:
            a.modbus_units.add(uid)

    def dns_query(self, host, name):
        if len(self.queries[host]) < 200:
            self.queries[host].add(name)

    def dns_answer(self, ip, name):
        if len(self.dns_names[ip]) < 10:
            self.dns_names[ip].add(name)

    def sni(self, client, server, name):
        if len(self.sni_names[server]) < 10:
            self.sni_names[server].add(name)
        self.note(client, "tls_server_names", name)

    def http_host(self, client, server, host):
        if len(self.http_hosts[server]) < 10:
            self.http_hosts[server].add(host)

    # ---- reading ---------------------------------------------------------- #
    def read_file(self, path: str, name: str = "", progress=None, limit: int = 1 << 40):
        kind = pcap.kind(path)
        if not kind:
            raise pcap.CaptureError("not a pcap or pcapng capture")
        size = os.path.getsize(path)
        start = time.time()
        n0 = self.stats["packets"]
        t0, t1 = None, None
        for ts, lt, data in pcap.read(path, limit=limit, progress=(lambda pos: progress(pos, size)) if progress else None):
            f = net.decode(ts, lt, data)
            self.stats["packets"] += 1
            self.stats["bytes"] += len(data)
            if f is None:
                self.stats["undecoded"] += 1
                continue
            if ts:
                t0 = ts if t0 is None or ts < t0 else t0
                t1 = ts if t1 is None or ts > t1 else t1
            try:
                self.frame(f)
            except Exception as exc:  # noqa: BLE001 - one bad packet must not stop the analysis
                self.errors[type(exc).__name__] += 1
        if t0 is not None:
            self.first_ts = t0 if self.first_ts is None else min(self.first_ts, t0)
            self.last_ts = t1 if self.last_ts is None else max(self.last_ts, t1)
        self.files.append({"name": name or os.path.basename(path), "format": kind, "bytes": size,
                           "packets": self.stats["packets"] - n0, "first": t0, "last": t1,
                           "seconds": round(time.time() - start, 1)})

    def frame(self, f: net.Frame):
        if f.ipver == 0:
            self._l2(f)
            return
        src, dst = f.src, f.dst
        if src in ("0.0.0.0", "::"):
            if f.proto == 17 and f.dport == 67:
                it.dhcp(self, f, f.payload, True)
            return
        a = self.asset(src)
        bcast = self.is_broadcast(f)
        if a is not None:
            a.seen(f.ts)
            a.tx_pkts += 1
            a.tx_bytes += f.length
            if f.vlan is not None:
                a.vlans.add(f.vlan)
            if f.smac is not None and not f.smac[0] & 1:
                m = net.mac(f.smac)
                self.ip_macs[src][m] += 1
                if len(self.mac_ips[m]) < 64:
                    self.mac_ips[m].add(src)
        if not bcast:
            b = self.assets.get(dst)
            if b is not None:
                b.rx_pkts += 1
                b.rx_bytes += f.length
            if a is not None and len(a.peers) < 2000:
                a.peers.add(dst)
        if f.frag:
            self._flow(f, None)
            return
        if f.proto == 6:
            self._tcp(f)
        elif f.proto == 17:
            self._udp(f, bcast)
        elif f.proto in (1, 58):
            if f.icmp_type in (8, 128) and len(self.echo[src]) < 5000:
                self.echo[src].add(dst)
            self._flow(f, True)
        else:
            self._flow(f, True)

    def _l2(self, f):
        if f.etype == 0 and f.llc:
            if f.llc[:2] == b"\x42\x42":
                it.stp(self, f)
                self.l2[("STP", net.mac(f.smac))] += 1
            elif f.llc[:3] == b"\xaa\xaa\x03" and f.llc[3:8] == b"\x00\x00\x0c\x20\x00":
                it.cdp(self, f)
                self.l2[("CDP", net.mac(f.smac))] += 1
            return
        fn = L2_DISSECTORS.get(f.etype)
        name = net.L2_PROTOCOLS.get(f.etype)
        if f.smac is not None and name:
            self.l2[(name, net.mac(f.smac))] += 1
            h = self.asset("mac:" + net.mac(f.smac))
            if h is not None:
                h.seen(f.ts)
                h.tx_pkts += 1
                h.tx_bytes += f.length
                if f.vlan is not None:
                    h.vlans.add(f.vlan)
                if f.etype in (0x88A4, 0x88AB, 0x88CD):
                    h.served.setdefault(name, set()).add("ethernet")
        if fn:
            fn(self, f)

    def _orient(self, f) -> bool:
        """True when the packet goes from client to server."""
        k = (f.src, f.sport, f.dst, f.dport)
        c = self.conn_dir.get(k)
        if c is not None:
            return c
        rk = (f.dst, f.dport, f.src, f.sport)
        c = self.conn_dir.get(rk)
        if c is not None:
            return not c
        if f.proto == 6 and f.flags & net.SYN:
            c = not f.flags & net.ACK
        else:
            dk, sk = f.dport in KNOWN_PORTS or f.dport in self.custom_tcp, f.sport in KNOWN_PORTS or f.sport in self.custom_tcp
            if dk != sk:
                c = dk
            elif (f.dport in OT_SERVER_PORTS) != (f.sport in OT_SERVER_PORTS):
                c = f.dport in OT_SERVER_PORTS
            else:
                c = f.dport <= f.sport
        if len(self.conn_dir) >= self.lim["max_conn"]:
            self.conn_dir.clear()
        self.conn_dir[k] = c
        return c

    def _flow(self, f, to_srv):
        if to_srv is None:
            to_srv = f.dport <= f.sport
        client, server = (f.src, f.dst) if to_srv else (f.dst, f.src)
        port = (f.dport if to_srv else f.sport) if f.proto in (6, 17) else 0
        if self.is_broadcast(f):
            server = "multicast" if f.dst.startswith(("224.", "239.", "ff")) else "broadcast"
        key = (client, server, f.proto, port)
        fl = self.flows.get(key)
        if fl is None:
            if len(self.flows) >= self.lim["max_flows"]:
                self.stats["flows_dropped"] += 1
                return
            fl = self.flows[key] = [0, 0, f.ts, f.ts, set()]
        fl[0] += 1
        fl[1] += f.length
        fl[3] = f.ts
        return fl

    def _tcp(self, f):
        to_srv = self._orient(f)
        fl = self._flow(f, to_srv)
        sport = f.dport if to_srv else f.sport
        if f.flags & net.SYN:
            if not f.flags & net.ACK:
                s = self.syns[f.src]
                if len(s) < 20000:
                    s.add((f.dst, f.dport))
            else:
                if len(self.synacks) < 500000:
                    self.synacks.add((f.dst, f.src, f.sport))
        h = self.tcp.add(f)
        if h is None:
            if f.flags & (net.FIN | net.RST) and not f.payload:
                pass
            return
        ckey = (f.src, f.sport, f.dst, f.dport) if to_srv else (f.dst, f.dport, f.src, f.sport)
        fn = self.conn_handler.get(ckey)
        if fn is None:
            fn = self.custom_tcp.get(sport) or TCP.get(sport)
            if fn is None:
                fn = self._sniff_tcp(bytes(h.buf[:16]))
            if fn is None:
                fn = False
            if len(self.conn_handler) > self.lim["max_conn"]:
                self.conn_handler.clear()
            self.conn_handler[ckey] = fn
        if fn is False:
            h.buf.clear()
            return
        if fl is not None and len(fl[4]) < 4:
            fl[4].add(getattr(fn, "__name__", "app"))
        try:
            fn(self, h, f, to_srv)
        except Exception as exc:  # noqa: BLE001
            self.errors[f"{getattr(fn, '__name__', 'dissector')}: {type(exc).__name__}"] += 1
            h.buf.clear()
            h.state = None

    @staticmethod
    def _sniff_tcp(b: bytes):
        if len(b) >= 7 and b[0] == 3 and b[1] == 0 and b[5] in (0xE0, 0xD0, 0xF0):
            return ot.iso_tsap
        if len(b) >= 3 and b[0] == 0x16 and b[1] == 3 and b[2] <= 4:
            return it.tls
        if b.startswith(it.HTTP_METHODS) or b.startswith(b"HTTP/1."):
            return it.http
        if b.startswith(b"SSH-"):
            return it.ssh
        if b.startswith(b"RFB "):
            return it.vnc
        if b[:4] == b"FINS":
            return ot.fins_tcp
        return None

    def _udp(self, f, bcast):
        to_srv = self._orient(f)
        self._flow(f, to_srv)
        port = f.dport if to_srv else f.sport
        fn = self.custom_udp.get(port) or UDP.get(port) or UDP.get(f.dport) or UDP.get(f.sport)
        if fn is None:
            if f.payload[:2] == b"\x05\x64":
                fn = ot.dnp3_udp
            elif f.payload[:1] == b"\x81" and len(f.payload) > 4 and f.payload[2:4] == len(f.payload).to_bytes(2, "big"):
                fn = ot.bacnet
            else:
                return
        try:
            fn(self, f, f.payload, to_srv)
        except Exception as exc:  # noqa: BLE001
            self.errors[f"{getattr(fn, '__name__', 'dissector')}: {type(exc).__name__}"] += 1

    # ---- results ----------------------------------------------------------- #
    def finish(self) -> dict:
        """Resolve addresses, merge layer-2 identities, infer roles. Returns the inventory dict."""
        from . import inventory
        return inventory.build(self)
