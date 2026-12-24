"""
it_protocols.py - passive dissectors for the IT and infrastructure protocols found in control networks.

They name hosts (DHCP, NetBIOS, mDNS, LLDP, CDP, SNMP, NTLMSSP), fingerprint software (HTTP, SSH,
FTP, SSDP banners), map remote access (RDP, VNC, TeamViewer, AnyDesk, SSH, Telnet) and notice
credentials sent in clear text. Credential values are never kept - only that they were sent, the
protocol and, where the protocol shows it, the user name.
"""
import base64
import re
import struct

from .ot_protocols import ber, ends, printable_runs, text

# --------------------------------------------------------------------------- #
# Layer 2: ARP, LLDP, CDP, STP
# --------------------------------------------------------------------------- #


def arp(ctx, f):
    d = f.l2
    if len(d) < 28 or d[0:4] != b"\x00\x01\x08\x00":
        return
    op = (d[6] << 8) | d[7]
    sha, spa, tpa = d[8:14], ".".join(str(x) for x in d[14:18]), ".".join(str(x) for x in d[24:28])
    ctx.arp(sha, spa, op, tpa, f)


LLDP_CAPS = {0x0004: "bridge", 0x0010: "router", 0x0008: "WLAN access point", 0x0020: "telephone",
             0x0080: "station"}


def lldp(ctx, f):
    d = f.l2
    host = ctx.l2host(f.smac)
    i = 0
    caps = 0
    while i + 2 <= len(d):
        t, ln = d[i] >> 1, ((d[i] & 1) << 8) | d[i + 1]
        v = d[i + 2:i + 2 + ln]
        i += 2 + ln
        if t == 0:
            break
        if t == 1 and v and v[0] == 7:                      # chassis ID, locally assigned (PROFINET: station name)
            name = text(v[1:])
            if name:
                ctx.identity(host, "name", name, "LLDP chassis ID", 3)
        elif t == 5:
            ctx.identity(host, "hostname", text(v), "LLDP system name", 4)
        elif t == 6:
            desc = text(v)
            if desc:
                ctx.identity(host, "description", desc, "LLDP system description", 4)
                _describe(ctx, host, desc, "LLDP system description")
        elif t == 7 and len(v) >= 4:
            caps = struct.unpack(">H", v[2:4])[0]           # enabled capabilities
        elif t == 8 and len(v) >= 6 and v[1] == 1 and v[0] == 5:
            ctx.bind_ip(f.smac, ".".join(str(x) for x in v[2:6]), "LLDP management address")
    ctx.service(host, "LLDP", 0, "ethernet")
    if caps & 0x0010:
        ctx.role(host, "Router / gateway", "LLDP capability: router", 3)
    elif caps & 0x0004:
        ctx.role(host, "Network switch", "LLDP capability: bridge", 3)


def _describe(ctx, host, desc, source):
    """Pick firmware and OS hints out of free-text system descriptions."""
    m = re.search(r"\b(?:FW|Firmware|Software|SW|Version)[:\s]+V?([0-9][\w.()-]*)", desc, re.I)
    if m:
        ctx.identity(host, "firmware", m.group(1), source, 3)
    low = desc.lower()
    for word, os_name in (("windows", "Windows"), ("linux", "Linux"), ("vxworks", "VxWorks"), ("cisco ios", "Cisco IOS"),
                          ("junos", "Junos"), ("hirschmann", "Hirschmann HiOS"), ("routeros", "RouterOS")):
        if word in low:
            ctx.identity(host, "os", os_name, source, 3)
            break


def cdp(ctx, f):
    d = f.llc
    if not d or len(d) < 12 or d[:3] != b"\xaa\xaa\x03" or d[3:6] != b"\x00\x00\x0c" or d[6:8] != b"\x20\x00":
        return
    host = ctx.l2host(f.smac)
    i = 12
    while i + 4 <= len(d):
        t, ln = struct.unpack(">HH", d[i:i + 4])
        if ln < 4:
            break
        v = d[i + 4:i + ln]
        i += ln
        if t == 1:
            ctx.identity(host, "hostname", text(v), "CDP device ID", 4)
        elif t == 5:
            desc = text(v)
            ctx.identity(host, "description", desc, "CDP software version", 4)
            _describe(ctx, host, desc, "CDP software version")
        elif t == 6:
            ctx.identity(host, "model", text(v), "CDP platform", 4)
            ctx.identity(host, "vendor", "Cisco", "CDP", 3)
        elif t == 4 and len(v) >= 4:
            caps = struct.unpack(">I", v[:4])[0]
            if caps & 0x01:
                ctx.role(host, "Router / gateway", "CDP capability: router", 3)
            elif caps & 0x08 or caps & 0x02:
                ctx.role(host, "Network switch", "CDP capability: switch", 3)
        elif t == 2 and len(v) >= 13 and v[4:6] == b"\x01\x01" and v[6] == 0xCC:
            ctx.bind_ip(f.smac, ".".join(str(x) for x in v[9:13]), "CDP address")
    ctx.service(host, "CDP", 0, "ethernet")


def stp(ctx, f):
    d = f.llc
    if d and len(d) >= 7 and d[0] == 0x42 and d[1] == 0x42:
        host = ctx.l2host(f.smac)
        ctx.role(host, "Network switch", "sends spanning-tree BPDUs", 3)
        ctx.service(host, "STP", 0, "ethernet")


# --------------------------------------------------------------------------- #
# Naming: DHCP, DNS/mDNS/LLMNR, NetBIOS, SSDP
# --------------------------------------------------------------------------- #
def dhcp(ctx, f, p, to_srv):
    if len(p) < 240 or p[236:240] != b"\x63\x82\x53\x63":
        return
    op, chaddr = p[0], p[28:34]
    yiaddr = ".".join(str(x) for x in p[16:20])
    opts, i = {}, 240
    while i < len(p) and p[i] != 255:
        if p[i] == 0:
            i += 1
            continue
        if i + 2 > len(p):
            break
        opts[p[i]] = p[i + 2:i + 2 + p[i + 1]]
        i += 2 + p[i + 1]
    mtype = opts.get(53, b"\x00")[0]
    host = ctx.l2host(chaddr)
    if op == 1:
        if 12 in opts:
            ctx.identity(host, "hostname", text(opts[12]), "DHCP host name", 3)
        if 60 in opts:
            vc = text(opts[60])
            ctx.identity(host, "dhcp_vendor_class", vc, "DHCP vendor class", 3)
            if vc.startswith("MSFT"):
                ctx.identity(host, "os", "Windows", "DHCP vendor class", 2)
            elif vc.startswith(("udhcp", "dhcpcd", "android")):
                ctx.identity(host, "os", "Linux (embedded)" if vc.startswith("udhcp") else "Linux", "DHCP vendor class", 2)
    elif op == 2 and mtype == 5 and yiaddr != "0.0.0.0":
        ctx.bind_ip(chaddr, yiaddr, "DHCP lease")
        ctx.role(f.src, "IT server", "DHCP server", 1)
        ctx.service(f.src, "DHCP", 67, "udp")


def _dns_name(b, i, depth=0):
    labels = []
    while i < len(b) and depth < 10:
        n = b[i]
        if n == 0:
            return ".".join(labels), i + 1
        if n & 0xC0 == 0xC0:
            if i + 1 >= len(b):
                break
            ptr = ((n & 0x3F) << 8) | b[i + 1]
            rest, _ = _dns_name(b, ptr, depth + 1)
            return ".".join(labels + ([rest] if rest else [])), i + 2
        labels.append(b[i + 1:i + 1 + n].decode("latin-1", "replace"))
        i += 1 + n
    return ".".join(labels), len(b)


def dns(ctx, f, p, to_srv, mdns=False):
    if len(p) < 12:
        return
    flags, qd, an, ns, ar = struct.unpack(">HHHHH", p[2:12])
    i = 12
    names = []
    for _ in range(min(qd, 10)):
        name, i = _dns_name(p, i)
        i += 4
        names.append(name)
    is_resp = flags & 0x8000
    if not is_resp and not mdns:
        for n in names:
            ctx.dns_query(f.src, n)
        ctx.service(f.dst, "DNS", 53, "udp")
        return
    for _ in range(min(an + ns + ar, 60)):
        if i >= len(p):
            break
        name, i = _dns_name(p, i)
        if i + 10 > len(p):
            break
        rtype, _cls, _ttl, rdlen = struct.unpack(">HHIH", p[i:i + 10])
        rd = p[i + 10:i + 10 + rdlen]
        i += 10 + rdlen
        if rtype == 1 and rdlen == 4:
            ip = ".".join(str(x) for x in rd)
            if mdns and name.endswith(".local") and "._" not in name:
                ctx.identity(ip, "hostname", name[:-6], "mDNS", 3)
            elif not mdns:
                ctx.dns_answer(ip, name)
        elif rtype == 12 and mdns:
            svc = _dns_name(p, i - rdlen)[0]
            if svc:
                ctx.note(f.src, "mdns_service", name)


def nbns(ctx, f, p, to_srv):
    if len(p) < 50:
        return
    flags, qd, an, _ns, ar = struct.unpack(">HHHHH", p[2:12])
    op = (flags >> 11) & 0xF
    if p[12] != 32:
        return
    enc = p[13:45]
    raw = bytes(((enc[k] - 65) << 4) | (enc[k + 1] - 65) for k in range(0, 32, 2) if 65 <= enc[k] <= 80)
    if len(raw) != 16:
        return
    name, suffix = text(raw[:15]), raw[15]
    if op == 5 and ar and suffix in (0x00, 0x20):          # name registration: the sender owns the name
        ctx.identity(f.src, "hostname", name, "NetBIOS name registration", 3)
        ctx.identity(f.src, "os", "Windows", "NetBIOS name service", 1)
    elif op == 5 and suffix == 0x1C:
        ctx.role(f.src, "Domain controller", f"registers the domain controller name for {name}", 3)


def ssdp(ctx, f, p, to_srv):
    head = p[:1500].decode("latin-1", "replace")
    for line in head.split("\r\n"):
        k, _, v = line.partition(":")
        if k.strip().lower() == "server" and v.strip():
            ctx.identity(f.src, "upnp_server", v.strip()[:120], "SSDP announcement", 2)
    ctx.op(f.src, "multicast" if ctx.is_broadcast(f) else f.dst, "SSDP", "discovery",
           "UPnP announcement" if head.startswith("NOTIFY") else "UPnP search" if head.startswith("M-SEARCH") else "UPnP",
           f, quiet=True)


# --------------------------------------------------------------------------- #
# SNMP
# --------------------------------------------------------------------------- #
SYS_DESCR = bytes.fromhex("2b06010201010100")
SYS_OBJECTID = bytes.fromhex("2b06010201010200")
SYS_NAME = bytes.fromhex("2b06010201010500")
DEFAULT_COMMUNITIES = {"public", "private"}


def snmp(ctx, f, p, to_srv):
    top = ber(p, 0)
    if not top or top[0] != 0x30:
        return
    ver = ber(p, top[2])
    if not ver or ver[0] != 0x02:
        return
    version = int.from_bytes(p[ver[2]:ver[3]], "big")
    client, server = ends(f, to_srv)
    if version == 3:
        ctx.service(server, "SNMPv3", 161, "udp")
        ctx.client(client, "SNMPv3")
        return
    com = ber(p, ver[3])
    pdu = ber(p, com[3]) if com else None
    if not pdu:
        return
    label = "SNMPv1" if version == 0 else "SNMPv2c"
    ptype = pdu[0]
    if ptype in (0xA4, 0xA7, 0xA6):                         # traps go from the agent to the manager
        ctx.service(f.dst, f"{label} trap receiver", 162, "udp")
        ctx.op(f.src, f.dst, "SNMP", "other", f"{label} trap", f, quiet=True)
        return
    ctx.service(server, label, 161, "udp")
    ctx.client(client, label)
    if to_srv:
        community = p[com[2]:com[3]].decode("latin-1", "replace")
        default = community in DEFAULT_COMMUNITIES
        ctx.cred(client, server, label, "",
                 f"community string in clear text{' (default community ' + repr(community) + ')' if default else ''}",
                 f, default=default)
        if ptype == 0xA3:
            ctx.op(client, server, "SNMP", "config", f"{label} SET", f)
        else:
            ctx.op(client, server, "SNMP", "read", f"{label} {'GET' if ptype == 0xA0 else 'GETNEXT/BULK'}", f, quiet=True)
        return
    # response: look for system description / name in the varbinds
    for oid, field in ((SYS_DESCR, "description"), (SYS_NAME, "hostname"), (SYS_OBJECTID, "snmp_object_id")):
        k = p.find(b"\x06" + bytes([len(oid)]) + oid)
        if k < 0:
            continue
        v = ber(p, k + 2 + len(oid))
        if not v:
            continue
        raw = p[v[2]:v[3]]
        if field == "snmp_object_id" and v[0] == 0x06:
            val = _oid(raw)
        else:
            val = text(raw)
        if val:
            ctx.identity(server, field, val, "SNMP system group", 4)
            if field == "description":
                _describe(ctx, server, val, "SNMP sysDescr")


def _oid(b):
    if not b:
        return ""
    parts = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    return ".".join(str(x) for x in parts)


# --------------------------------------------------------------------------- #
# Text protocols: HTTP, FTP, Telnet, SSH, SMTP-like banners
# --------------------------------------------------------------------------- #
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")


def http(ctx, h, f, to_srv):
    buf = h.buf
    if len(buf) > 65536:
        buf.clear()
        return
    k = buf.find(b"\r\n\r\n")
    if k < 0:
        if len(buf) > 8192:
            buf.clear()
        return
    head = bytes(buf[:k]).decode("latin-1", "replace")
    del buf[:]
    client, server = ends(f, to_srv)
    lines = head.split("\r\n")
    hdrs = {}
    for line in lines[1:]:
        a, _, b = line.partition(":")
        hdrs[a.strip().lower()] = b.strip()
    if to_srv and lines[0].encode()[:8].startswith(HTTP_METHODS):
        ctx.service(server, "HTTP", f.dport, "tcp")
        ctx.client(client, "HTTP")
        ua = hdrs.get("user-agent")
        if ua:
            ctx.note(client, "user_agent", ua[:160])
            if "Windows NT" in ua:
                ctx.identity(client, "os", "Windows", "HTTP User-Agent", 1)
        host = hdrs.get("host")
        if host:
            ctx.http_host(client, server, host)
        auth = hdrs.get("authorization", "")
        if auth.lower().startswith("basic "):
            try:
                user = base64.b64decode(auth[6:].strip()).decode("latin-1").split(":", 1)[0]
            except (ValueError, UnicodeDecodeError):
                user = ""
            ctx.cred(client, server, "HTTP", user, "HTTP Basic authentication over unencrypted HTTP", f)
        elif auth.lower().startswith(("ntlm ", "negotiate ")):
            ntlmssp(ctx, f, to_srv, _b64(auth.split(" ", 1)[1]))
        method, _, rest = lines[0].partition(" ")
        if method in ("PUT", "POST") and any(x in rest.lower() for x in ("firmware", "upgrade", "update", ".bin", ".img")):
            ctx.op(client, server, "HTTP", "firmware", f"{method} {rest.split(' ')[0][:80]}", f)
    elif lines[0].startswith("HTTP/1."):
        srv = hdrs.get("server")
        if srv:
            ctx.identity(f.src, "web_server", srv[:120], "HTTP Server header", 3)
            if "Microsoft-IIS" in srv:
                ctx.identity(f.src, "os", "Windows", "HTTP Server header", 2)
        www = hdrs.get("www-authenticate", "")
        if www.lower().startswith("basic"):
            ctx.note(f.src, "http_basic_auth", "yes")


def _b64(s):
    s = s.strip()
    try:
        return base64.b64decode(s + "=" * (-len(s) % 4))
    except ValueError:
        return b""


FIRMWARE_EXT = (".bin", ".img", ".fw", ".hex", ".rom", ".upd", ".pkg", ".ipk", ".swu", ".dfu")


def ftp(ctx, h, f, to_srv):
    buf = h.buf
    client, server = ends(f, to_srv)
    while True:
        k = buf.find(b"\n")
        if k < 0:
            if len(buf) > 4096:
                buf.clear()
            return
        line = bytes(buf[:k]).decode("latin-1", "replace").strip()
        del buf[:k + 1]
        ctx.service(server, "FTP", 21, "tcp")
        if not to_srv:
            if line.startswith("220") and len(line) > 4:
                ctx.identity(server, "ftp_banner", line[4:120].strip("- "), "FTP banner", 3)
            continue
        ctx.client(client, "FTP")
        cmd, _, arg = line.partition(" ")
        cmd = cmd.upper()
        st = ctx.conn_state(("ftp", client, server), "user")
        if cmd == "USER":
            ctx.conn_state(("ftp", client, server), "user", arg[:64])
        elif cmd == "PASS":
            user = st or ""
            ctx.cred(client, server, "FTP", user, "FTP login in clear text" +
                     (" (anonymous)" if user.lower() in ("anonymous", "ftp") else ""), f)
        elif cmd in ("STOR", "STOU", "APPE"):
            name = arg[:100]
            kind = "firmware" if name.lower().endswith(FIRMWARE_EXT) else "file_write"
            ctx.op(client, server, "FTP", kind, f"Upload {name}", f)
        elif cmd == "RETR":
            ctx.op(client, server, "FTP", "file_read", f"Download {arg[:100]}", f)
        elif cmd in ("DELE", "RMD"):
            ctx.op(client, server, "FTP", "file_delete", f"Delete {arg[:100]}", f)


def telnet(ctx, h, f, to_srv):
    buf = h.buf
    client, server = ends(f, to_srv)
    ctx.service(server, "Telnet", f.dport if to_srv else f.sport, "tcp")
    ctx.client(client, "Telnet")
    key = ("telnet", client, server)
    if not ctx.conn_state(key, "seen"):
        ctx.conn_state(key, "seen", True)
        ctx.cred(client, server, "Telnet", "", "Telnet session: everything typed, including passwords, is in clear text", f)
        ctx.op(client, server, "Telnet", "session", "Telnet session", f)
    if not to_srv and not ctx.conn_state(key, "banner"):
        clean = bytes(b for b in bytes(buf) if b < 0xF0 or b > 0xFF)
        for run in printable_runs(clean, 6):
            ctx.identity(server, "telnet_banner", run.strip()[:120], "Telnet banner", 2)
            ctx.conn_state(key, "banner", True)
            break
    buf.clear()


def ssh(ctx, h, f, to_srv):
    buf = h.buf
    client, server = ends(f, to_srv)
    if buf.startswith(b"SSH-"):
        k = buf.find(b"\n")
        if k > 0:
            banner = bytes(buf[:k]).decode("latin-1", "replace").strip()
            if to_srv:
                ctx.note(client, "ssh_client", banner[:100])
            else:
                ctx.identity(server, "ssh_banner", banner[:100], "SSH banner", 3)
                low = banner.lower()
                for word, os_name in (("ubuntu", "Linux (Ubuntu)"), ("debian", "Linux (Debian)"),
                                      ("raspbian", "Linux (Raspberry Pi OS)"), ("windows", "Windows"),
                                      ("cisco", "Cisco IOS"), ("dropbear", "Linux (embedded)")):
                    if word in low:
                        ctx.identity(server, "os", os_name, "SSH banner", 2)
                        break
    ctx.service(server, "SSH", f.dport if to_srv else f.sport, "tcp")
    ctx.client(client, "SSH")
    ctx.op(client, server, "SSH", "session", "SSH session", f, quiet=True)
    buf.clear()


# --------------------------------------------------------------------------- #
# TLS (any port), RDP, SMB / NTLMSSP, VNC, MQTT, TFTP
# --------------------------------------------------------------------------- #
REMOTE_SNI = ("teamviewer.com", "anydesk.com", "screenconnect.com", "connectwise", "logmein.com", "logme.in",
              "gotomypc", "splashtop.com", "rustdesk.com", "remotepc.com", "bomgar", "beyondtrustcloud.com",
              "ngrok.io", "ngrok-free.app", "ngrok.app", "tailscale.com", "zerotier.com", "dwservice.net",
              "supremocontrol", "getscreen.me", "meshcentral", "remoteutilities", "zoho.com/assist",
              "assist.zoho", "parsec.app", "nomachine.com")
TLS_NAMES = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1", 0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}


def tls(ctx, h, f, to_srv):
    buf = h.buf
    client, server = ends(f, to_srv)
    port = f.dport if to_srv else f.sport
    while len(buf) >= 5:
        if buf[0] not in (0x14, 0x15, 0x16, 0x17) or buf[1] != 3:
            buf.clear()
            return
        ln = struct.unpack(">H", buf[3:5])[0]
        if len(buf) < 5 + ln:
            if len(buf) > 20000:
                buf.clear()
            return
        rec = bytes(buf[5:5 + ln])
        rtype = buf[0]
        del buf[:5 + ln]
        if rtype != 0x16 or not rec:
            if rtype == 0x17:
                buf.clear()
                return
            continue
        ctx.service(server, "TLS", port, "tcp")
        ctx.client(client, "TLS")
        if rec[0] == 1 and to_srv:
            sni = _client_hello_sni(rec)
            if sni:
                ctx.sni(client, server, sni)
                low = sni.lower()
                if any(x in low for x in REMOTE_SNI):
                    ctx.op(client, server, "Remote access", "session", f"Remote-access service {sni}", f)
                    ctx.remote_tool(client, server, sni, f)
        elif rec[0] == 2 and not to_srv and len(rec) >= 6:
            ver = struct.unpack(">H", rec[4:6])[0]
            sv = _server_hello_version(rec)
            ctx.identity(server, "tls_version", TLS_NAMES.get(sv or ver, hex(sv or ver)), "TLS ServerHello", 4)


def _client_hello_sni(r):
    try:
        i = 4 + 2 + 32
        i += 1 + r[i]
        i += 2 + struct.unpack(">H", r[i:i + 2])[0]
        i += 1 + r[i]
        end = i + 2 + struct.unpack(">H", r[i:i + 2])[0]
        i += 2
        while i + 4 <= end:
            et, el = struct.unpack(">HH", r[i:i + 4])
            if et == 0 and el > 5:
                n = struct.unpack(">H", r[i + 7:i + 9])[0]
                return r[i + 9:i + 9 + n].decode("ascii", "replace")
            i += 4 + el
    except (IndexError, struct.error):
        return None
    return None


def _server_hello_version(r):
    try:
        i = 4 + 2 + 32
        i += 1 + r[i]
        i += 3
        end = i + 2 + struct.unpack(">H", r[i:i + 2])[0]
        i += 2
        while i + 4 <= end:
            et, el = struct.unpack(">HH", r[i:i + 4])
            if et == 43 and el == 2:
                return struct.unpack(">H", r[i + 4:i + 6])[0]
            i += 4 + el
    except (IndexError, struct.error):
        return None
    return None


def rdp(ctx, h, f, to_srv):
    buf = h.buf
    client, server = ends(f, to_srv)
    ctx.service(server, "RDP", f.dport if to_srv else f.sport, "tcp")
    ctx.client(client, "RDP")
    key = ("rdp", client, server)
    if buf[:1] == b"\x03" and len(buf) >= 11:
        x224 = bytes(buf[4:])
        if to_srv and len(x224) > 1 and x224[1] & 0xF0 == 0xE0:
            user = ""
            k = x224.find(b"mstshash=")
            if k >= 0:
                user = x224[k + 9:x224.find(b"\r\n", k)].decode("latin-1", "replace")[:64]
            ctx.op(client, server, "RDP", "session", f"Remote desktop connection{' as ' + user if user else ''}", f)
            ctx.conn_state(key, "user", user)
        elif not to_srv and len(x224) >= 15 and x224[1] & 0xF0 == 0xD0:
            neg = x224[7:]
            if len(neg) >= 8 and neg[0] == 2:
                proto = struct.unpack("<I", neg[4:8])[0]
                ctx.identity(server, "rdp_security", {0: "standard RDP security (no TLS/NLA)", 1: "TLS",
                                                      2: "NLA (CredSSP)", 8: "RDSTLS"}.get(proto, str(proto)),
                             "RDP negotiation", 4)
    ctx.identity(server, "os", "Windows", "RDP server", 1)
    buf.clear()


def smb(ctx, h, f, to_srv):
    buf = h.buf
    client, server = ends(f, to_srv)
    ctx.service(server, "SMB", f.dport if to_srv else f.sport, "tcp")
    ctx.client(client, "SMB")
    data = bytes(buf)
    buf.clear()
    if len(data) > 8:
        body = data[4:]
        if body[:4] == b"\xffSMB" and len(body) > 5 and body[4] == 0x72 and not to_srv:
            ctx.identity(server, "smb_dialect", "SMBv1", "SMB negotiate response", 5)
        elif body[:4] == b"\xfeSMB" and len(body) > 72 and not to_srv and body[12:14] == b"\x00\x00":
            dialect = struct.unpack("<H", body[64 + 4:64 + 6])[0] if len(body) >= 70 else 0
            if dialect in (0x0202, 0x0210, 0x0300, 0x0302, 0x0311):
                ctx.identity(server, "smb_dialect", f"SMB {dialect >> 8}.{(dialect & 0xFF) >> 4}.{dialect & 0x0F}",
                             "SMB2 negotiate response", 5)
    k = data.find(b"NTLMSSP\x00")
    if k >= 0:
        ntlmssp(ctx, f, to_srv, data[k:])
    ctx.identity(server, "os", "Windows", "SMB server", 1)


WIN_NT = {(5, 1): "Windows XP", (5, 2): "Windows XP x64 / Server 2003", (6, 0): "Windows Vista / Server 2008",
          (6, 1): "Windows 7 / Server 2008 R2", (6, 2): "Windows 8 / Server 2012",
          (6, 3): "Windows 8.1 / Server 2012 R2", (10, 0): "Windows 10/11 / Server 2016+"}


def ntlmssp(ctx, f, to_srv, b):
    if len(b) < 12 or b[:8] != b"NTLMSSP\x00":
        return
    mtype = struct.unpack("<I", b[8:12])[0]
    client, server = ends(f, to_srv)

    def sbuf(off):
        if off + 8 > len(b):
            return b""
        ln, _mx, o = struct.unpack("<HHI", b[off:off + 8])
        return b[o:o + ln]

    def u16(x):
        return x.decode("utf-16-le", "replace").strip("\x00")

    def version(off, host):
        if off + 8 <= len(b):
            maj, mi, build = b[off], b[off + 1], struct.unpack("<H", b[off + 2:off + 4])[0]
            if maj in (5, 6, 10):
                ctx.identity(host, "os", f"{WIN_NT.get((maj, mi), 'Windows')} (NT {maj}.{mi} build {build})",
                             "NTLMSSP version", 4)
                ctx.identity(host, "os_version", f"{maj}.{mi}.{build}", "NTLMSSP version", 4)

    if mtype == 2 and len(b) >= 56:                         # challenge: describes the server
        flags = struct.unpack("<I", b[20:24])[0]
        info = sbuf(40)
        i = 0
        while i + 4 <= len(info):
            av, ln = struct.unpack("<HH", info[i:i + 4])
            if av == 0:
                break
            v = u16(info[i + 4:i + 4 + ln])
            if av == 1:
                ctx.identity(server, "hostname", v, "NTLMSSP challenge", 4)
            elif av == 2:
                ctx.identity(server, "domain", v, "NTLMSSP challenge", 4)
            elif av == 3:
                ctx.identity(server, "fqdn", v, "NTLMSSP challenge", 4)
            i += 4 + ln
        if flags & 0x02000000:
            version(48, server)
    elif mtype == 3 and len(b) >= 64:                       # authenticate: describes the client and user
        dom, user, ws = u16(sbuf(28)), u16(sbuf(36)), u16(sbuf(44))
        if ws:
            ctx.identity(client, "hostname", ws, "NTLMSSP authenticate", 4)
        if dom:
            ctx.identity(client, "domain", dom, "NTLMSSP authenticate", 3)
        if user:
            ctx.note(client, "logon_user", f"{dom}\\{user}" if dom else user)
            ctx.op(client, server, "NTLM", "auth", f"NTLM logon as {dom + chr(92) if dom else ''}{user}", f, quiet=True)
        flags = struct.unpack("<I", b[60:64])[0]
        if flags & 0x02000000:
            version(72, client)


def vnc(ctx, h, f, to_srv):
    buf = h.buf
    client, server = ends(f, to_srv)
    ctx.service(server, "VNC", f.dport if to_srv else f.sport, "tcp")
    ctx.client(client, "VNC")
    key = ("vnc", client, server)
    if not to_srv:
        st = ctx.conn_state(key, "step") or 0
        data = bytes(buf)
        if st == 0 and data.startswith(b"RFB "):
            ver = data[4:11].decode("latin-1", "replace")
            ctx.identity(server, "vnc_version", ver, "VNC handshake", 4)
            ctx.conn_state(key, "ver", ver)
            ctx.conn_state(key, "step", 1)
            data = data[12:]
        if (ctx.conn_state(key, "step") or 0) == 1 and data:
            ver = ctx.conn_state(key, "ver") or ""
            types = []
            if ver.startswith("003.003") and len(data) >= 4:
                types = [struct.unpack(">I", data[:4])[0]]
            elif data[0] and len(data) >= 1 + data[0]:
                types = list(data[1:1 + data[0]])
            if types:
                ctx.conn_state(key, "step", 2)
                if types == [1]:
                    ctx.op(client, server, "VNC", "session", "VNC session without authentication", f)
                    ctx.cred(client, server, "VNC", "", "VNC server accepts connections without any password", f,
                             no_auth=True)
                else:
                    ctx.op(client, server, "VNC", "session", "VNC session", f)
    buf.clear()


def mqtt(ctx, h, f, to_srv):
    buf = h.buf
    client, server = ends(f, to_srv)
    ctx.service(server, "MQTT", f.dport if to_srv else f.sport, "tcp")
    ctx.client(client, "MQTT")
    while len(buf) >= 2:
        mul, rem, i = 1, 0, 1
        while i < len(buf) and i < 5:
            rem += (buf[i] & 0x7F) * mul
            mul *= 128
            i += 1
            if not buf[i - 1] & 0x80:
                break
        if len(buf) < i + rem:
            if len(buf) > 65536:
                buf.clear()
            return
        pkt = bytes(buf[:i + rem])
        del buf[:i + rem]
        ptype = pkt[0] >> 4
        body = pkt[i:]
        if ptype == 1 and to_srv and len(body) >= 10:
            n = struct.unpack(">H", body[:2])[0]
            j = 2 + n
            if j + 4 > len(body):
                continue
            flags = body[j + 1]
            j += 4
            parts = []
            for _ in range(5):
                if j + 2 > len(body):
                    break
                n = struct.unpack(">H", body[j:j + 2])[0]
                parts.append(body[j + 2:j + 2 + n])
                j += 2 + n
            cid = text(parts[0]) if parts else ""
            idx = 3 if flags & 0x04 else 1
            user = text(parts[idx]) if flags & 0x80 and len(parts) > idx else ""
            ctx.op(client, server, "MQTT", "session", f"MQTT connect (client id {cid or '-'})", f)
            if flags & 0x40 and f.dport != 8883:
                ctx.cred(client, server, "MQTT", user, "MQTT user name and password in clear text", f)
        elif ptype == 3 and len(body) >= 2:
            n = struct.unpack(">H", body[:2])[0]
            topic = body[2:2 + n].decode("utf-8", "replace")
            ctx.op(client if to_srv else server, server, "MQTT", "write" if to_srv else "read",
                   f"Publish {topic[:60]}", f, quiet=True)


def tftp(ctx, f, p, to_srv):
    if len(p) < 4 or p[0] != 0 or p[1] not in (1, 2):
        return
    name = text(p[2:p.find(b"\x00", 2)])
    ctx.service(f.dst, "TFTP", 69, "udp")
    ctx.client(f.src, "TFTP")
    if p[1] == 2:
        kind = "firmware" if name.lower().endswith(FIRMWARE_EXT) else "file_write"
        ctx.op(f.src, f.dst, "TFTP", kind, f"Write {name[:100]}", f)
    else:
        ctx.op(f.src, f.dst, "TFTP", "file_read", f"Read {name[:100]}", f)


def ntp(ctx, f, p, to_srv):
    if len(p) >= 48:
        mode = p[0] & 7
        if mode == 3:
            ctx.service(f.dst, "NTP", 123, "udp")
            ctx.client(f.src, "NTP")
        elif mode == 4:
            ctx.service(f.src, "NTP", 123, "udp")
