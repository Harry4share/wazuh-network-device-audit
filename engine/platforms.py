"""
platforms.py - declarative multi-vendor support for netaudit.

Each platform declares: how to recognise its config, how to read hostname and
version, the device role, features in use (for CVE relevance), its NVD product,
and its checks. A check is either a declarative Rule (regex present / absent)
carrying its own corrected configuration, or a custom function for things that
need structure (firewall policies, line blocks, XML).

Platforms here:
  Firewalls  Palo Alto PAN-OS, Cisco ASA, Juniper SRX (Junos), Check Point Gaia (OS)
  Switches   Cisco NX-OS, Arista EOS, Aruba AOS-CX, Aruba/HPE ProCurve (AOS-S), Huawei VRP
  Routers    Juniper Junos, MikroTik RouterOS, VyOS / Ubiquiti EdgeOS
  Wireless   Cisco WLC (AireOS); MikroTik wireless profiles
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

# --------------------------------------------------------------------------- #
# Generic line-based config
# --------------------------------------------------------------------------- #


class LineCfg:
    def __init__(self, text: str, lines: Optional[List[Tuple[int, str]]] = None, blocks: bool = False):
        self.text = text
        self.lines = lines if lines is not None else [
            (i + 1, l.strip()) for i, l in enumerate(text.splitlines()) if l.strip()]
        self.ios = None
        if blocks:
            from netaudit import IOSConfig
            self.ios = IOSConfig(re.sub(r"(?m)^\s*#\s*$", "!", text))
        self.x: Dict[str, object] = {}

    def iter(self, pattern: str):
        rx = re.compile(pattern, re.I)
        for n, l in self.lines:
            m = rx.match(l)
            if m:
                yield n, l, m

    def has(self, pattern: str) -> bool:
        return next(self.iter(pattern), None) is not None

    def first(self, pattern: str, group: int = 1, default: str = "") -> str:
        hit = next(self.iter(pattern), None)
        if not hit:
            return default
        return (hit[2].group(group) if hit[2].groups() else hit[1]).strip().strip('"\'')


@dataclass
class Rule:
    id: str
    sev: str
    cat: str
    title: str
    kind: str                 # "present" | "absent"
    pattern: str
    rec: str
    fix: str = ""
    cond: object = None       # regex that must be present, or callable(cfg) -> bool
    each: bool = True         # present: one finding per matching line
    ev: str = ""              # evidence text for absent rules


def _cond_ok(cfg, cond) -> bool:
    if cond is None:
        return True
    if callable(cond):
        return bool(cond(cfg))
    return cfg.has(cond)


def run_rules(cfg: LineCfg, r, rules: List[Rule]):
    from netaudit import redact
    for ru in rules:
        if not _cond_ok(cfg, ru.cond):
            continue
        if ru.kind == "present":
            for n, l, m in list(cfg.iter(ru.pattern))[: (40 if ru.each else 1)]:
                g = [x or "" for x in m.groups()]
                kw = {"line": l, "dele": re.sub(r"^set ", "delete ", l)}
                r.add(ru.id, ru.title.format(*g, **kw), ru.sev, ru.cat, redact(l), ru.rec.format(*g, **kw), n)
                r.findings[-1].fix = ru.fix.format(*g, **kw) if ru.fix else ""
        elif not cfg.has(ru.pattern):
            r.add(ru.id, ru.title, ru.sev, ru.cat, ru.ev or "not configured", ru.rec)
            r.findings[-1].fix = ru.fix


@dataclass
class Platform:
    id: str
    label: str
    kinds: str
    detect: Callable[[str], bool]
    parse: Callable[[str], object]
    hostname: Callable[[object], str]
    version: Callable[[object], str]
    role: Callable[[object], str]
    features: Callable[[object], Dict[str, bool]]
    cpe: Callable[[str], Optional[Tuple[str, str]]]
    rules: List[Rule] = field(default_factory=list)
    custom: List[Callable] = field(default_factory=list)
    version_hint: str = ""
    comment: str = "!"
    prologue: str = ""
    epilogue: str = ""
    ext: str = "txt"
    devinfo: Callable[[object], Dict[str, str]] = lambda c: {}   # manufacturer / model when the config records them


REGISTRY: Dict[str, Platform] = {}


def register(p: Platform):
    REGISTRY[p.id] = p
    return p


def detect(text: str) -> Optional[str]:
    head = text[:200000]
    for p in REGISTRY.values():
        try:
            if p.detect(head):
                return p.id
        except Exception:  # noqa: BLE001
            continue
    return None


def audit(pid: str, text: str, source: str):
    from netaudit import DeviceReport
    p = REGISTRY[pid]
    cfg = p.parse(text)
    r = DeviceReport(source, pid, p.hostname(cfg) or "unknown", p.label, p.version(cfg) or "")
    try:
        r.role, r.features = p.role(cfg), p.features(cfg)
    except Exception:  # noqa: BLE001
        pass
    try:
        r.devinfo = {k: v for k, v in p.devinfo(cfg).items() if v}
    except Exception:  # noqa: BLE001
        r.devinfo = {}
    if isinstance(cfg, LineCfg):
        run_rules(cfg, r, p.rules)
    for fn in p.custom:
        try:
            fn(cfg, r)
        except Exception as exc:  # noqa: BLE001
            r.add("X-ERR", f"Check {fn.__name__} failed", "info", "Tool", repr(exc), "Report this config pattern.")
    return r


def _add(r, cid, title, sev, cat, ev, rec, fix="", line=None, table=None):
    r.add(cid, title, sev, cat, ev, rec, line)
    r.findings[-1].fix = fix
    if table and table.get("rows"):
        r.findings[-1].table = table


def short(items, n=10):
    return ", ".join(items[:n]) + (f" (+{len(items) - n} more)" if len(items) > n else "")


UNTRUST = re.compile(r"untrust|outside|internet|wan|external|public|isp", re.I)
DEFAULTS = r"(public|private|cisco|community|snmp|admin|manager|secret|test|default)"


# --------------------------------------------------------------------------- #
# Cisco ASA
# --------------------------------------------------------------------------- #
def _asa_outside(cfg: LineCfg) -> set:
    names = set()
    for b in cfg.ios.interfaces():
        nm = b.child(r"nameif\s+(\S+)")
        if not nm:
            continue
        name = nm.text.split()[1]
        sl = b.child(r"security-level\s+(\d+)")
        if (sl and sl.text.split()[1] == "0") or UNTRUST.search(name):
            names.add(name)
    return names


def asa_acl(cfg: LineCfg, r):
    """ASA-POL-001..003  Access lists bound to interfaces"""
    bound: Dict[str, Tuple[str, str]] = {}
    for _, l, m in cfg.iter(r"access-group (\S+) (in|out) interface (\S+)"):
        bound[m.group(1)] = (m.group(2), m.group(3))
    outside = _asa_outside(cfg)
    rx = r"access-list (\S+) (?:line \d+ )?extended permit (\S+)(?: object(?:-group)? \S+)? (any[46]?) (any[46]?)(.*)$"
    for n, l, m in cfg.iter(rx):
        acl, proto, rest = m.group(1), m.group(2), m.group(5).strip()
        d, iface = bound.get(acl, ("", ""))
        all_svc = proto == "ip" and not re.search(r"\beq\b|\brange\b|object-group", rest)
        if d == "in" and iface in outside:
            _add(r, "ASA-POL-001", f"ACL {acl} on outside interface {iface} permits any to any"
                 + (" (all protocols)" if all_svc else ""), "critical" if all_svc else "high",
                 "Firewall policy", l, "Permit only the published services to specific internal hosts.",
                 f"no {l}\naccess-list {acl} extended permit tcp any host <SERVER-IP> eq https", n)
        elif all_svc:
            _add(r, "ASA-POL-002", f"ACL {acl} permits any to any on all protocols"
                 + (f" ({iface} {d})" if iface else ""), "medium", "Firewall policy", l,
                 "Replace with specific sources, destinations and services (egress filtering).",
                 f"no {l}\naccess-list {acl} extended permit tcp <SOURCE> any eq https", n)


def asa_webvpn(cfg: LineCfg, r):
    """ASA-VPN-004  Clientless / AnyConnect portal exposure"""
    for b in cfg.ios.top(r"webvpn$"):
        for ch in b.children:
            m = re.match(r"enable (\S+)", ch.text)
            if m:
                _add(r, "ASA-VPN-004", f"WebVPN / AnyConnect portal enabled on {m.group(1)}", "high", "Remote access",
                     ch.text, "The ASA web services have several CISA KEV entries. Keep the image current, require "
                     "MFA, disable clientless portal features you don't use, and restrict sources where possible.",
                     f"webvpn\n no enable {m.group(1)}   ! only if remote access is not needed", ch.lineno)
                cfg.x["webvpn"] = True


ASA_SNMPV3 = ("snmp-server group NMS v3 priv\nsnmp-server user nms-ro NMS v3 auth sha256 <AUTH-PASS> priv aes 256 <PRIV-PASS>\n"
              "snmp-server host <INTERFACE> <NMS-IP> version 3 nms-ro")
register(Platform(
    id="cisco_asa", label="Cisco ASA", kinds="firewall",
    detect=lambda t: bool(re.search(r"^:?\s*ASA Version \S+", t, re.M)),
    parse=lambda t: LineCfg(t, blocks=True),
    hostname=lambda c: c.first(r"hostname (\S+)"),
    version=lambda c: c.first(r":?\s*ASA Version (\S+)"),
    role=lambda c: "firewall",
    features=lambda c: {"ssl_vpn": c.has(r"webvpn$") and c.has(r"enable \S+$"),
                        "web_ui": c.has(r"http server enable"), "ssh": c.has(r"ssh \S+ \S+ \S+$"),
                        "snmp": c.has(r"snmp-server (community|host|user)"), "telnet": c.has(r"telnet \S+ \S+ \S+$"),
                        "ike_ipsec": c.has(r"crypto ikev[12] enable")},
    cpe=lambda v: ("cisco", "adaptive_security_appliance_software"),
    version_hint="Use the full image version from 'show version', e.g. 9.18(4)22.",
    prologue="configure terminal", epilogue="end\nwrite memory",
    rules=[
        Rule("ASA-MGMT-001", "high", "Management plane", "Telnet management allowed from {0} {1} on {2}", "present",
             r"telnet (\d\S*) (\d\S*) (\S+)$", "Remove Telnet; use SSH from the management subnet only.",
             "no telnet {0} {1} {2}"),
        Rule("ASA-MGMT-002", "high", "Management plane", "SSH allowed from any address on {0}", "present",
             r"ssh 0\.0\.0\.0 0\.0\.0\.0 (\S+)$", "Restrict SSH to the management subnet.",
             "no ssh 0.0.0.0 0.0.0.0 {0}\nssh <MGMT-SUBNET> <MASK> {0}"),
        Rule("ASA-MGMT-003", "high", "Management plane", "ASDM/HTTPS management allowed from any address on {0}",
             "present", r"http 0\.0\.0\.0 0\.0\.0\.0 (\S+)$", "Restrict ASDM to the management subnet.",
             "no http 0.0.0.0 0.0.0.0 {0}\nhttp <MGMT-SUBNET> <MASK> {0}"),
        Rule("ASA-MGMT-004", "high", "Cryptography", "SSH version 1 permitted", "present", r"ssh version 1$",
             "Allow SSHv2 only.", "ssh version 2"),
        Rule("ASA-MGMT-005", "medium", "Cryptography", "Weak SSH key exchange (DH group 1)", "present",
             r"ssh key-exchange group dh-group1-sha1", "Use DH group 14 or stronger.",
             "ssh key-exchange group dh-group14-sha256"),
        Rule("ASA-MGMT-006", "low", "Management plane", "Console never times out", "present", r"console timeout 0$",
             "Set a console timeout.", "console timeout 10"),
        Rule("ASA-AUTH-001", "medium", "Authentication", "SSH/ASDM logins not bound to AAA", "absent",
             r"aaa authentication (ssh|http) console", "Authenticate management sessions via AAA (LOCAL or TACACS+).",
             "aaa authentication ssh console LOCAL\naaa authentication http console LOCAL",
             ev="no 'aaa authentication ssh|http console'"),
        Rule("ASA-AUTH-002", "medium", "Authentication", "User '{0}' stored with the legacy MD5 hash", "present",
             r"username (\S+) password \S+ encrypted", "Re-enter the password so the ASA stores a PBKDF2 hash.",
             "username {0} password <STRONG-PASSWORD> privilege 15"),
        Rule("ASA-AUTH-003", "low", "Governance", "No login banner", "absent", r"banner (login|motd|asdm) ",
             "Add an authorised-use banner.", "banner login Authorised access only. Activity is logged.",
             ev="no banner configured"),
        Rule("ASA-SNMP-001", "critical", "SNMP", "SNMP community is a well-known default ('{0}')", "present",
             r"snmp-server (?:host \S+ \S+ )?community " + DEFAULTS + r"\b",
             "Remove the default community; use SNMPv3 with auth and privacy.",
             "no snmp-server community {0}\n" + ASA_SNMPV3),
        Rule("ASA-SNMP-002", "medium", "SNMP", "SNMPv1/v2c communities in use (cleartext)", "present",
             r"snmp-server (?:host \S+ \S+ )?community ", "Migrate to SNMPv3 authPriv.", ASA_SNMPV3, each=False),
        Rule("ASA-LOG-001", "medium", "Logging", "Logging not enabled", "absent", r"logging enable$",
             "Enable logging.", "logging enable\nlogging timestamp\nlogging trap informational",
             ev="no 'logging enable'"),
        Rule("ASA-LOG-002", "medium", "Logging", "No remote syslog server", "absent", r"logging host ",
             "Send logs to the SIEM.", "logging host <INTERFACE> <SYSLOG-IP>", ev="no 'logging host'"),
        Rule("ASA-LOG-003", "low", "Logging", "Log timestamps disabled", "absent", r"logging timestamp",
             "Add timestamps to logs.", "logging timestamp", ev="no 'logging timestamp'"),
        Rule("ASA-LOG-004", "medium", "Logging", "No NTP server", "absent", r"ntp server ",
             "Synchronise time for log correlation.", "ntp server <NTP-IP> source <INTERFACE>", ev="no 'ntp server'"),
        Rule("ASA-VPN-001", "medium", "Cryptography", "IKEv1 enabled on {0}", "present", r"crypto ikev1 enable (\S+)$",
             "Migrate tunnels to IKEv2, then disable IKEv1.", "no crypto ikev1 enable {0}   ! after migrating peers"),
        Rule("ASA-VPN-002", "high", "Cryptography", "Transform set '{0}' uses DES/3DES or MD5", "present",
             r"crypto ipsec ikev1 transform-set (\S+) .*(esp-des|esp-3des|esp-md5-hmac)",
             "Use AES-256 with SHA-256 (IKEv2 proposals).",
             "crypto ipsec ikev2 ipsec-proposal AES256\n protocol esp encryption aes-256\n protocol esp integrity sha-256"),
        Rule("ASA-VPN-003", "medium", "Cryptography", "IKE policy uses weak crypto", "present",
             r"(encryption (?:des|3des)|hash (?:md5|sha)|group (?:1|2|5))$",
             "Use AES-256, SHA-256+ and DH group 14+ (19/20 preferred).",
             "! in each crypto ikev2 policy:\n encryption aes-256\n integrity sha256\n group 20 19 14",
             cond=r"crypto ikev[12] policy"),
        Rule("ASA-SVC-001", "low", "Data plane", "ICMP permitted to {0} from any", "present",
             r"icmp permit any (\S*(?:outside|internet|wan)\S*)$", "Allow only echo-reply/unreachable if needed.",
             "no icmp permit any {0}"),
    ],
    custom=[asa_acl, asa_webvpn],
))

# --------------------------------------------------------------------------- #
# Cisco NX-OS
# --------------------------------------------------------------------------- #
register(Platform(
    id="cisco_nxos", label="Cisco NX-OS", kinds="switch",
    detect=lambda t: bool(re.search(r"^feature \S+", t, re.M) and re.search(r"^version \d", t, re.M)),
    parse=lambda t: LineCfg(t, blocks=True),
    hostname=lambda c: c.first(r"(?:hostname|switchname) (\S+)"),
    version=lambda c: c.first(r"version (\S+)"),
    role=lambda c: "switch",
    features=lambda c: {"telnet": c.has(r"feature telnet$"), "web_ui": c.has(r"feature nxapi"),
                        "snmp": c.has(r"snmp-server (community|user)"), "ssh": not c.has(r"no feature ssh")},
    cpe=lambda v: ("cisco", "nx-os"),
    version_hint="Check the full release from 'show version', e.g. 10.3(4a).",
    prologue="configure terminal", epilogue="end\ncopy running-config startup-config",
    rules=[
        Rule("NX-MGMT-001", "high", "Management plane", "Telnet server enabled", "present", r"feature telnet$",
             "Disable Telnet; use SSH.", "no feature telnet"),
        Rule("NX-MGMT-002", "high", "Management plane", "NX-API over cleartext HTTP (port {0})", "present",
             r"nxapi http port (\d+)", "Disable NX-API HTTP; use HTTPS if NX-API is required.", "no nxapi http"),
        Rule("NX-MGMT-003", "high", "Management plane", "VTY lines not restricted by an access-class", "absent",
             r"access-class \S+ in", "Restrict VTY access to the management subnet.",
             "ip access-list MGMT\n  10 permit ip <MGMT-SUBNET> any\nline vty\n  access-class MGMT in",
             ev="no 'access-class ... in' under line vty"),
        Rule("NX-MGMT-004", "medium", "Management plane", "Sessions never time out", "present", r"exec-timeout 0$",
             "Set an idle timeout.", "line vty\n  exec-timeout 10\nline console\n  exec-timeout 10"),
        Rule("NX-AUTH-001", "medium", "Authentication", "Password strength check disabled", "present",
             r"no password strength-check", "Re-enable password strength checking.", "password strength-check"),
        Rule("NX-AUTH-002", "medium", "Authentication", "No central AAA (TACACS+/RADIUS)", "absent",
             r"(tacacs-server|radius-server) host ", "Authenticate admins centrally with a local fallback.",
             "feature tacacs+\ntacacs-server host <TACACS-IP> key <KEY>\naaa group server tacacs+ TAC\n  server <TACACS-IP>\n"
             "  use-vrf management\naaa authentication login default group TAC local", ev="no tacacs/radius host"),
        Rule("NX-AUTH-003", "low", "Governance", "No login banner", "absent", r"banner motd",
             "Add an authorised-use banner.", "banner motd #Authorised access only. Activity is logged.#",
             ev="no 'banner motd'"),
        Rule("NX-SNMP-001", "critical", "SNMP", "SNMP community is a well-known default ('{0}')", "present",
             r"snmp-server community " + DEFAULTS + r"\b", "Remove it; use SNMPv3 users.",
             "no snmp-server community {0}\nsnmp-server user nms network-operator auth sha <AUTH-PASS> priv aes-128 <PRIV-PASS>"),
        Rule("NX-SNMP-002", "high", "SNMP", "SNMP community '{0}' has write access (network-admin)", "present",
             r"snmp-server community (\S+) group network-admin", "Use read-only communities.",
             "snmp-server community {0} group network-operator"),
        Rule("NX-SNMP-003", "high", "SNMP", "SNMP communities not restricted by ACL", "absent",
             r"snmp-server community \S+ use-(ipv4)?acl", "Apply an ACL of NMS hosts to every community.",
             "ip access-list SNMP-ACL\n  10 permit udp <NMS-IP>/32 any eq snmp\nsnmp-server community <COMMUNITY> use-ipv4acl SNMP-ACL",
             cond=r"snmp-server community ", ev="no use-acl on communities"),
        Rule("NX-LOG-001", "medium", "Logging", "No remote syslog server", "absent", r"logging server ",
             "Send logs to the SIEM.", "logging server <SYSLOG-IP> 6 use-vrf management", ev="no 'logging server'"),
        Rule("NX-LOG-002", "medium", "Logging", "No NTP server", "absent", r"ntp server ",
             "Synchronise time.", "ntp server <NTP-IP> use-vrf management", ev="no 'ntp server'"),
        Rule("NX-SVC-001", "low", "Services", "Bash shell feature enabled", "present", r"feature bash-shell",
             "Disable unless required.", "no feature bash-shell"),
    ],
))

# --------------------------------------------------------------------------- #
# Arista EOS
# --------------------------------------------------------------------------- #
def eos_mgmt(cfg: LineCfg, r):
    """ARI-MGMT-001..003  Management services (telnet, eAPI, SSH ACL)"""
    for b in cfg.ios.top(r"management telnet$"):
        if b.has(r"no shutdown"):
            _add(r, "ARI-MGMT-001", "Telnet management enabled", "high", "Management plane", "management telnet / no shutdown",
                 "Disable Telnet.", "management telnet\n   shutdown", b.lineno)
    for b in cfg.ios.top(r"management api http-commands$"):
        if b.has(r"no shutdown") and b.has(r"protocol http$"):
            _add(r, "ARI-MGMT-002", "eAPI enabled over cleartext HTTP", "high", "Management plane",
                 "management api http-commands / protocol http", "Use HTTPS only for eAPI.",
                 "management api http-commands\n   no protocol http\n   protocol https", b.lineno)
    for b in cfg.ios.top(r"management ssh$"):
        if not b.has(r"ip access-group"):
            _add(r, "ARI-MGMT-003", "SSH not restricted by an ACL", "medium", "Management plane", "management ssh without ip access-group",
                 "Restrict SSH to management hosts.",
                 "ip access-list standard MGMT\n   10 permit <MGMT-SUBNET>\nmanagement ssh\n   ip access-group MGMT in", b.lineno)


register(Platform(
    id="arista_eos", label="Arista EOS", kinds="switch, router",
    detect=lambda t: bool(re.search(r"^! device: .*EOS-|^management api http-commands|^transceiver qsfp default-mode", t, re.M)),
    parse=lambda t: LineCfg(t, blocks=True),
    hostname=lambda c: c.first(r"hostname (\S+)"),
    version=lambda c: c.first(r"! device: .*EOS-([\w.]+)"),
    role=lambda c: "switch" if c.has(r"switchport") else "router",
    features=lambda c: {"ssh": True, "snmp": c.has(r"snmp-server (community|user)"),
                        "web_ui": c.has(r"management api http-commands"), "telnet": c.has(r"management telnet")},
    cpe=lambda v: ("arista", "eos"),
    version_hint="Check the release from 'show version', e.g. 4.31.2F.",
    prologue="configure", epilogue="end\nwrite memory",
    rules=[
        Rule("ARI-AUTH-001", "critical", "Authentication", "User '{0}' has no password", "present",
             r"username (\S+) .*\bnopassword\b", "Set a strong secret or remove the account.",
             "username {0} secret <STRONG-PASSWORD>"),
        Rule("ARI-AUTH-002", "high", "Authentication", "User '{0}' password stored in cleartext", "present",
             r"username (\S+) .*\bsecret 0 ", "Re-enter as a hashed secret.", "username {0} secret sha512 <HASH>  ! or: secret <PASSWORD>"),
        Rule("ARI-AUTH-003", "medium", "Authentication", "No central AAA (TACACS+/RADIUS)", "absent",
             r"(tacacs-server|radius-server) host ", "Authenticate admins centrally with local fallback.",
             "tacacs-server host <TACACS-IP> key <KEY>\naaa group server tacacs+ TAC\n   server <TACACS-IP>\n"
             "aaa authentication login default group TAC local", ev="no tacacs/radius host"),
        Rule("ARI-AUTH-004", "low", "Governance", "No login banner", "absent", r"banner (login|motd)",
             "Add an authorised-use banner.", "banner login\nAuthorised access only. Activity is logged.\nEOF",
             ev="no banner"),
        Rule("ARI-SNMP-001", "critical", "SNMP", "SNMP community is a well-known default ('{0}')", "present",
             r"snmp-server community " + DEFAULTS + r"\b", "Remove it; use SNMPv3.",
             "no snmp-server community {0}\nsnmp-server group NMS v3 priv\nsnmp-server user nms NMS v3 auth sha256 <AUTH-PASS> priv aes <PRIV-PASS>"),
        Rule("ARI-SNMP-002", "high", "SNMP", "SNMP community '{0}' has write access", "present",
             r"snmp-server community (\S+)(?: view \S+)? rw\b", "Use read-only communities.", "snmp-server community {0} ro SNMP-MGRS"),
        Rule("ARI-SNMP-003", "high", "SNMP", "SNMP community '{0}' not restricted by ACL", "present",
             r"snmp-server community (\S+)(?: view \S+)? (ro|rw)$", "Apply an ACL of NMS hosts.",
             "ip access-list standard SNMP-MGRS\n   10 permit <NMS-IP>/32\nsnmp-server community {0} {1} SNMP-MGRS"),
        Rule("ARI-LOG-001", "medium", "Logging", "No remote syslog server", "absent", r"logging host ",
             "Send logs to the SIEM.", "logging host <SYSLOG-IP>\nlogging vrf MGMT host <SYSLOG-IP>", ev="no 'logging host'"),
        Rule("ARI-LOG-002", "medium", "Logging", "No NTP server", "absent", r"ntp server ",
             "Synchronise time.", "ntp server <NTP-IP>", ev="no 'ntp server'"),
        Rule("ARI-L2-001", "low", "Layer 2", "BPDU Guard not enabled by default on edge ports", "absent",
             r"spanning-tree edge-port bpduguard default", "Protect edge ports from rogue switches.",
             "spanning-tree edge-port bpduguard default", cond=r"switchport", ev="no edge-port bpduguard default"),
    ],
    custom=[eos_mgmt],
))

# --------------------------------------------------------------------------- #
# Aruba AOS-CX
# --------------------------------------------------------------------------- #
register(Platform(
    id="aruba_aoscx", label="Aruba AOS-CX", kinds="switch",
    detect=lambda t: bool(re.search(r"^\ufeff?!Version (?:Aruba)?AOS-CX|^!export-password", t, re.M)),
    parse=lambda t: LineCfg(t, blocks=True),
    hostname=lambda c: c.first(r"hostname (\S+)"),
    version=lambda c: c.first(r"!Version (?:Aruba)?AOS-CX (?:[A-Z]+\.)?(\d+\.\d+\.\d+)"),
    role=lambda c: "switch",
    features=lambda c: {"web_ui": c.has(r"https-server vrf"), "ssh": c.has(r"ssh server vrf"),
                        "snmp": c.has(r"snmp-server (community|vrf)")},
    cpe=lambda v: ("arubanetworks", "arubaos-cx"),
    version_hint="Enter the release from 'show version', e.g. 10.13.1010.",
    prologue="configure terminal", epilogue="end\nwrite memory",
    rules=[
        Rule("CX-AUTH-001", "low", "Authentication", "Default 'admin' account in use", "present",
             r"user admin group administrators", "Create named administrators, then remove the shared admin.",
             "user <NAMED-ADMIN> group administrators password plaintext <STRONG-PASSWORD>\n! after testing: no user admin",
             each=False),
        Rule("CX-AUTH-002", "medium", "Authentication", "No central AAA (TACACS+/RADIUS)", "absent",
             r"(radius-server|tacacs-server) host ", "Authenticate admins centrally with local fallback.",
             "tacacs-server host <TACACS-IP> key plaintext <KEY> vrf mgmt\naaa group server tacacs TAC\n    server <TACACS-IP> vrf mgmt\n"
             "aaa authentication login default group TAC local", ev="no tacacs/radius host"),
        Rule("CX-AUTH-003", "low", "Governance", "No login banner", "absent", r"banner (motd|exec)",
             "Add an authorised-use banner.", "banner motd !\nAuthorised access only. Activity is logged.\n!", ev="no banner"),
        Rule("CX-MGMT-001", "medium", "Management plane", "REST API allows read-write access", "present",
             r"https-server rest access-mode read-write", "Use read-only unless automation needs writes.",
             "https-server rest access-mode read-only"),
        Rule("CX-MGMT-002", "low", "Management plane", "Web UI/REST reachable on the default (data) VRF", "present",
             r"https-server vrf default", "Serve management on the mgmt VRF only.", "no https-server vrf default\nhttps-server vrf mgmt"),
        Rule("CX-MGMT-003", "low", "Management plane", "SSH reachable on the default (data) VRF", "present",
             r"ssh server vrf default", "Serve SSH on the mgmt VRF only.", "no ssh server vrf default\nssh server vrf mgmt"),
        Rule("CX-SNMP-001", "critical", "SNMP", "SNMP community is a well-known default ('{0}')", "present",
             r"snmp-server community " + DEFAULTS + r"\b", "Remove it; use SNMPv3.",
             "no snmp-server community {0}\nsnmpv3 user nms auth sha auth-pass plaintext <AUTH-PASS> priv aes priv-pass plaintext <PRIV-PASS>"),
        Rule("CX-LOG-001", "medium", "Logging", "No remote syslog server", "absent", r"logging \d+\.\d+\.\d+\.\d+",
             "Send logs to the SIEM.", "logging <SYSLOG-IP> vrf mgmt", ev="no 'logging <ip>'"),
        Rule("CX-LOG-002", "medium", "Logging", "No NTP server", "absent", r"ntp server ",
             "Synchronise time.", "ntp server <NTP-IP> iburst\nntp enable\nntp vrf mgmt", ev="no 'ntp server'"),
    ],
))

# --------------------------------------------------------------------------- #
# Aruba / HPE ProCurve (ArubaOS-Switch)
# --------------------------------------------------------------------------- #
register(Platform(
    id="aruba_aos_switch", label="Aruba/HPE ProCurve (AOS-S)", kinds="switch",
    detect=lambda t: bool(re.search(r"^; \S+ Configuration Editor; Created on release #", t, re.M)),
    parse=lambda t: LineCfg(t, blocks=True),
    hostname=lambda c: c.first(r'hostname "?([^"]+)"?'),
    version=lambda c: c.first(r"; \S+ Configuration Editor; Created on release #(\S+)"),
    role=lambda c: "switch",
    features=lambda c: {"telnet": not c.has(r"no telnet-server"), "web_ui": not c.has(r"no web-management"),
                        "snmp": c.has(r"snmp-server community"), "ssh": True},
    cpe=lambda v: ("arubanetworks", "arubaos-switch"),
    version_hint="Release is read from the config header (e.g. YA.16.11.0015); confirm with 'show version'.",
    prologue="configure", epilogue="write memory",
    rules=[
        Rule("AOS-MGMT-001", "high", "Management plane", "Telnet server enabled (factory default)", "absent",
             r"no telnet-server", "Disable Telnet; use SSH.", "no telnet-server", ev="no 'no telnet-server'"),
        Rule("AOS-MGMT-002", "high", "Management plane", "Web management over cleartext HTTP (factory default)", "absent",
             r"(no web-management$|web-management ssl)", "Use HTTPS or disable the web UI.",
             "crypto pki enroll-self-signed certificate-name WEB subject common-name <HOSTNAME>\nweb-management ssl\nno web-management plaintext",
             ev="no 'web-management ssl' / 'no web-management'"),
        Rule("AOS-MGMT-003", "high", "Management plane", "No authorized-managers list (management from any IP)", "absent",
             r"ip authorized-managers ", "Restrict management to the admin subnet.",
             "ip authorized-managers <MGMT-NET> <MASK> access manager", ev="no 'ip authorized-managers'"),
        Rule("AOS-SNMP-001", "critical", "SNMP", "SNMP community is a well-known default ('{0}')", "present",
             r'snmp-server community "' + DEFAULTS + r'"', "Remove the factory community; use SNMPv3.",
             'no snmp-server community "{0}"\nsnmpv3 enable\nsnmpv3 only'),
        Rule("AOS-SNMP-002", "high", "SNMP", "SNMP community '{0}' is unrestricted (write)", "present",
             r'snmp-server community "([^"]+)"(?: \w+)? unrestricted', "Use restricted (read-only) communities.",
             'snmp-server community "{0}" operator restricted'),
        Rule("AOS-AUTH-001", "medium", "Authentication", "No central AAA for SSH logins", "absent",
             r"aaa authentication (ssh|login) ", "Authenticate admins centrally with local fallback.",
             "radius-server host <RADIUS-IP> key <KEY>\naaa authentication ssh login radius local\naaa authentication ssh enable radius local",
             ev="no 'aaa authentication ssh'"),
        Rule("AOS-AUTH-002", "low", "Governance", "No login banner", "absent", r"banner motd",
             "Add an authorised-use banner.", 'banner motd "Authorised access only. Activity is logged."', ev="no banner"),
        Rule("AOS-LOG-001", "medium", "Logging", "No remote syslog server", "absent", r"logging \d",
             "Send logs to the SIEM.", "logging <SYSLOG-IP>", ev="no 'logging <ip>'"),
        Rule("AOS-LOG-002", "medium", "Logging", "No time synchronisation", "absent", r"(sntp server|timesync|ntp server)",
             "Synchronise time.", "timesync ntp\nntp unicast\nntp server <NTP-IP> iburst\nntp enable", ev="no ntp/sntp"),
        Rule("AOS-L2-001", "low", "Layer 2", "Spanning tree disabled", "absent", r"spanning-tree$",
             "Enable spanning tree for loop protection.", "spanning-tree", ev="no 'spanning-tree'"),
        Rule("AOS-L2-002", "medium", "Layer 2", "DHCP snooping not enabled", "absent", r"dhcp-snooping$",
             "Block rogue DHCP servers.", "dhcp-snooping\ndhcp-snooping vlan <VLANS>\ninterface <UPLINK>\n   dhcp-snooping trust",
             ev="no 'dhcp-snooping'"),
    ],
))

# --------------------------------------------------------------------------- #
# Huawei VRP
# --------------------------------------------------------------------------- #
def vrp_vty(cfg: LineCfg, r):
    """HW-MGMT-004..007  VTY user interfaces"""
    for b in cfg.ios.top(r"user-interface (vty|maint-vty)"):
        p = b.child(r"protocol inbound (\S+)")
        if p and p.text.split()[-1] in ("telnet", "all"):
            _add(r, "HW-MGMT-004", f"{b.text}: Telnet accepted", "high", "Management plane", p.text,
                 "Accept SSH only.", f"{b.text}\n protocol inbound ssh", p.lineno)
        if not b.has(r"acl \d+ inbound|acl name \S+ inbound|acl ipv6"):
            _add(r, "HW-MGMT-005", f"{b.text}: no source ACL", "high", "Management plane", b.text,
                 "Restrict VTY access to the management subnet.",
                 f"acl number 2000\n rule 5 permit source <MGMT-NET> <WILDCARD>\n rule 10 deny\n{b.text}\n acl 2000 inbound", b.lineno)
        if b.has(r"idle-timeout 0 0"):
            _add(r, "HW-MGMT-006", f"{b.text}: sessions never time out", "medium", "Management plane", "idle-timeout 0 0",
                 "Set an idle timeout.", f"{b.text}\n idle-timeout 10 0", b.lineno)
        if b.has(r"authentication-mode (password|none)"):
            _add(r, "HW-MGMT-007", f"{b.text}: shared password or no authentication", "high", "Authentication",
                 b.child(r"authentication-mode").text, "Use AAA with per-user accounts.",
                 f"{b.text}\n authentication-mode aaa", b.lineno)


register(Platform(
    id="huawei_vrp", label="Huawei VRP", kinds="switch, router",
    detect=lambda t: bool(re.search(r"^\s?sysname \S+", t, re.M) and re.search(r"^(#|return)\s*$", t, re.M)
                          and not COMWARE.search(t[:4000])),
    parse=lambda t: LineCfg(t, blocks=True),
    hostname=lambda c: c.first(r"sysname (\S+)"),
    version=lambda c: c.first(r"!?Software Version (\S+)"),
    role=lambda c: "switch" if c.has(r"port link-type") else "router",
    features=lambda c: {"telnet": c.has(r"telnet (ipv6 )?server enable"), "ssh": c.has(r"stelnet server enable"),
                        "web_ui": c.has(r"http (secure-)?server enable"), "snmp": c.has(r"snmp-agent")},
    cpe=lambda v: None,
    version_hint="Huawei CVEs are tracked per product firmware in NVD; enter vendor:product (e.g. huawei:s5700_firmware).",
    comment="#", prologue="system-view", epilogue="return\nsave",
    rules=[
        Rule("HW-MGMT-001", "high", "Management plane", "Telnet server enabled", "present",
             r"telnet (?:ipv6 )?server enable", "Disable Telnet; use STelnet (SSH).", "undo telnet server enable\nstelnet server enable"),
        Rule("HW-MGMT-002", "high", "Management plane", "Cleartext HTTP server enabled", "present", r"http server enable",
             "Use HTTPS only, or disable the web server.", "undo http server enable\nhttp secure-server enable"),
        Rule("HW-MGMT-003", "medium", "Management plane", "FTP server enabled", "present", r"ftp (?:ipv6 )?server enable",
             "Use SFTP instead.", "undo ftp server enable\nsftp server enable"),
        Rule("HW-AUTH-001", "high", "Authentication", "Local user '{0}' may log in over Telnet", "present",
             r"local-user (\S+) service-type .*\btelnet\b", "Allow SSH only.", "aaa\n local-user {0} service-type ssh"),
        Rule("HW-AUTH-002", "low", "Governance", "No login banner", "absent", r"header (login|shell) information",
             "Add an authorised-use banner.", 'header login information "Authorised access only. Activity is logged."', ev="no header"),
        Rule("HW-SNMP-001", "medium", "SNMP", "SNMP {0} enabled (cleartext communities)", "present",
             r"snmp-agent sys-info version (v1|v2c|all|v1 v2c|v2c v3|v1 v2c v3)", "Use SNMPv3 only.",
             "snmp-agent sys-info version v3\nundo snmp-agent sys-info version v1 v2c"),
        Rule("HW-SSH-001", "medium", "Cryptography", "SSH server allows weak ciphers", "present",
             r"ssh server cipher .*(3des|des_cbc|aes128_cbc|aes256_cbc|arcfour)", "Use CTR/GCM ciphers.",
             "ssh server cipher aes256_ctr aes128_ctr"),
        Rule("HW-LOG-001", "medium", "Logging", "No remote syslog server", "absent", r"info-center loghost ",
             "Send logs to the SIEM.", "info-center loghost <SYSLOG-IP>", ev="no 'info-center loghost'"),
        Rule("HW-LOG-002", "medium", "Logging", "No NTP server", "absent", r"ntp-service unicast-server ",
             "Synchronise time.", "ntp-service unicast-server <NTP-IP>", ev="no 'ntp-service unicast-server'"),
    ],
    custom=[vrp_vty],
))

# --------------------------------------------------------------------------- #
# Juniper Junos (SRX / EX / MX) and VyOS / EdgeOS: brace configs -> set lines
# --------------------------------------------------------------------------- #


def braces_to_set(text: str) -> List[Tuple[int, str]]:
    """Convert hierarchical Junos/VyOS config to 'set' statements (keeps 'set' input as-is)."""
    if re.search(r"^set \S+", text, re.M):
        return [(i + 1, l.strip()) for i, l in enumerate(text.splitlines()) if l.strip().startswith("set ")]
    # Tokenise on braces and terminators instead of lines, so compact blocks such as
    # "ntp { server 10.0.0.5; }" parse the same as the multi-line form. Junos ends a
    # statement with ';', VyOS/EdgeOS with a newline; both are handled. Statements and
    # blocks marked "inactive:" are not applied by the device, so they are skipped.
    out: List[Tuple[int, str]] = []
    stack: List[Tuple[str, bool]] = []          # (block name, inactive)
    buf, buf_line, line, depth_sq = [], 1, 1, 0
    i, n = 0, len(text)

    def parent_inactive() -> bool:
        return any(flag for _, flag in stack)

    def flush():
        nonlocal buf
        stmt = "".join(buf).strip()
        buf = []
        if not stmt:
            return
        inactive = bool(re.match(r"^inactive:\s*", stmt))
        stmt = re.sub(r"^(inactive|protect):\s*", "", stmt)
        if inactive or parent_inactive():
            return
        path = [name for name, _ in stack]
        m = re.match(r"^(.*?)\s*\[\s*(.*?)\s*\]$", stmt, re.S)
        if m:
            for item in m.group(2).split():
                out.append((buf_line, "set " + " ".join(path + [m.group(1), item])))
        else:
            out.append((buf_line, "set " + " ".join(path + [re.sub(r"\s+", " ", stmt)])))

    while i < n:
        ch = text[i]
        if ch == "/" and text.startswith("/*", i):
            end = text.find("*/", i + 2)
            end = n if end < 0 else end + 2
            line += text.count("\n", i, end)
            i = end
            continue
        if ch == "#" and (not "".join(buf).strip() or text.startswith("##", i)):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        if ch == '"':
            end = i + 1
            while end < n and text[end] != '"':
                end += 2 if text[end] == "\\" else 1
            if not "".join(buf).strip():
                buf_line = line
            buf.append(text[i:end + 1])
            line += text.count("\n", i, end + 1)
            i = end + 1
            continue
        if ch == "[":
            depth_sq += 1
        elif ch == "]":
            depth_sq = max(0, depth_sq - 1)
        if ch == "{":
            name = "".join(buf).strip()
            buf = []
            inactive = bool(re.match(r"^inactive:\s*", name))
            stack.append((re.sub(r"^(inactive|protect):\s*", "", name), inactive))
        elif ch == "}":
            flush()
            if stack:
                stack.pop()
        elif ch == ";" or (ch == "\n" and depth_sq == 0):
            flush()
        else:
            if not buf and not ch.isspace():
                buf_line = line
            if buf or not ch.isspace():
                buf.append(ch)
        if ch == "\n":
            line += 1
        i += 1
    flush()
    return out


def junos_policies(cfg: LineCfg, r):
    """JUN-POL-001..003  SRX security policies"""
    pol: Dict[Tuple[str, str, str], dict] = {}
    for n, l, m in cfg.iter(r"set security policies (?:from-zone (\S+) to-zone (\S+)|(global)) policy (\S+) (match|then) (.*)$"):
        fz, tz = (m.group(1), m.group(2)) if m.group(1) else ("any", "any")
        key = (fz, tz, m.group(4))
        p = pol.setdefault(key, {"src": set(), "dst": set(), "app": set(), "then": [], "line": n})
        rest = m.group(6)
        mm = re.match(r"(source-address|destination-address|application) (\S+)", rest)
        if m.group(5) == "match" and mm:
            p[{"source-address": "src", "destination-address": "dst", "application": "app"}[mm.group(1)]].add(mm.group(2).strip('"'))
        elif m.group(5) == "then":
            p["then"].append(rest)
    for (fz, tz, name), p in pol.items():
        permit = any(t.startswith("permit") for t in p["then"])
        if not permit:
            continue
        anyall = "any" in p["src"] and "any" in p["dst"] and ("any" in p["app"] or not p["app"])
        base = (f"security policies from-zone {fz} to-zone {tz} policy {name}" if fz != "any" or tz != "any"
                else f"security policies global policy {name}")
        ev = f"{fz} -> {tz} policy {name}: src={','.join(sorted(p['src']))} dst={','.join(sorted(p['dst']))} app={','.join(sorted(p['app']))} permit"
        if anyall and UNTRUST.search(fz):
            _add(r, "JUN-POL-001", f"Policy {name} permits any traffic from {fz}", "critical", "Firewall policy", ev,
                 "Allow only published applications to specific hosts.",
                 f"delete {base} match application any\nset {base} match application <JUNOS-APP>\n"
                 f"delete {base} match destination-address any\nset {base} match destination-address <SERVER-OBJECT>", p["line"])
        elif anyall and UNTRUST.search(tz):
            _add(r, "JUN-POL-002", f"Policy {name} permits all traffic to {tz} (no egress filtering)", "medium",
                 "Firewall policy", ev, "Restrict outbound applications (DNS, HTTP/HTTPS, NTP).",
                 f"delete {base} match application any\nset {base} match application [ junos-dns-udp junos-http junos-https junos-ntp ]",
                 p["line"])
        elif anyall:
            _add(r, "JUN-POL-003", f"Policy {name} permits any-to-any between {fz} and {tz}", "high", "Firewall policy", ev,
                 "Replace with specific address-book entries and applications.",
                 f"! tighten match source-address / destination-address / application on {name}", p["line"])
        if not any(t.startswith("log") or "log session" in t for t in p["then"]):
            _add(r, "JUN-POL-004", f"Policy {name} ({fz} -> {tz}) does not log sessions", "low", "Logging", ev,
                 "Log session close for permitted traffic.", f"set {base} then log session-close", p["line"])


def junos_snmp_clients(cfg: LineCfg, r):
    """JUN-SNMP-003  SNMP community without client restriction"""
    comms = {m.group(1) for _, _, m in cfg.iter(r"set snmp community (\S+)")}
    for c in sorted(comms):
        if not cfg.has(rf"set snmp community {re.escape(c)} (clients|client-list-name) "):
            _add(r, "JUN-SNMP-003", f"SNMP community '{c}' accepts any client", "high", "SNMP", f"community {c} without clients",
                 "Restrict to the NMS addresses.", f"set snmp community {c} clients <NMS-IP>/32")


register(Platform(
    id="junos", label="Juniper Junos (SRX/EX/MX)", kinds="firewall, switch, router",
    detect=lambda t: bool(re.search(r"^set version \S+|^version \d+\.\d+R?\S*;", t, re.M)
                          and re.search(r"host-name|system \{|^set system ", t, re.M)),
    parse=lambda t: LineCfg(t, lines=braces_to_set(t)),
    hostname=lambda c: c.first(r"set system host-name (\S+)"),
    version=lambda c: c.first(r"set version (\S+)"),
    role=lambda c: "firewall" if c.has(r"set security (zones|policies)") else
                   ("switch" if c.has(r"set (vlans|ethernet-switching-options|interfaces \S+ unit \d+ family ethernet-switching)") else "router"),
    features=lambda c: {"web_ui": c.has(r"set system services web-management"), "ssh": c.has(r"set system services ssh"),
                        "telnet": c.has(r"set system services telnet"), "snmp": c.has(r"set snmp "),
                        "ike_ipsec": c.has(r"set security ike gateway")},
    cpe=lambda v: ("juniper", "junos"),
    version_hint="Use the full release from 'show version', e.g. 21.4R3-S5.",
    comment="#", prologue="configure", epilogue="commit check\ncommit confirmed 5\n# verify access, then: commit", ext="set",
    rules=[
        Rule("JUN-MGMT-001", "high", "Management plane", "Telnet service enabled", "present", r"set system services telnet",
             "Disable Telnet; use SSH.", "delete system services telnet", each=False),
        Rule("JUN-MGMT-002", "medium", "Management plane", "FTP service enabled", "present", r"set system services ftp",
             "Use SCP/SFTP instead.", "delete system services ftp", each=False),
        Rule("JUN-MGMT-003", "high", "Management plane", "J-Web over cleartext HTTP", "present",
             r"set system services web-management http(?!s)", "Disable HTTP J-Web.", "delete system services web-management http",
             each=False),
        Rule("JUN-MGMT-004", "medium", "Management plane", "J-Web (web management) enabled", "present",
             r"set system services web-management https", "J-Web has CISA KEV entries; disable it or bind to a management interface.",
             "delete system services web-management\n# or: set system services web-management https interface <MGMT-IF>", each=False),
        Rule("JUN-MGMT-005", "high", "Authentication", "SSH allows direct root login", "present",
             r"set system services ssh root-login allow", "Deny root over SSH.", "set system services ssh root-login deny"),
        Rule("JUN-MGMT-006", "high", "Cryptography", "SSHv1 permitted", "present", r"set system services ssh protocol-version .*v1",
             "Allow SSHv2 only.", "delete system services ssh protocol-version v1\nset system services ssh protocol-version v2"),
        Rule("JUN-ZONE-001", "high", "Management plane", "Zone {0} accepts {1} to the device (host-inbound)", "present",
             r"set security zones security-zone (\S*(?:untrust|outside|internet|wan|external)\S*) (?:interfaces \S+ )?host-inbound-traffic system-services (all|telnet|https|http|ssh|ftp|snmp)\b",
             "Do not allow management services on Internet-facing zones.", "{dele}"),
        Rule("JUN-AUTH-001", "medium", "Authentication", "No central authentication (TACACS+/RADIUS)", "absent",
             r"set system (tacplus-server|radius-server) ", "Authenticate admins centrally with local fallback.",
             "set system tacplus-server <TACACS-IP> secret <KEY>\nset system authentication-order [ tacplus password ]",
             ev="no tacplus/radius server"),
        Rule("JUN-AUTH-002", "low", "Authentication", "No login retry limits", "absent", r"set system login retry-options",
             "Slow down brute force.", "set system login retry-options tries-before-disconnect 3 backoff-threshold 2 lockout-period 5",
             ev="no retry-options"),
        Rule("JUN-AUTH-003", "low", "Governance", "No login banner", "absent", r"set system login message",
             "Add an authorised-use banner.", 'set system login message "Authorised access only. Activity is logged."',
             ev="no login message"),
        Rule("JUN-AUTH-004", "medium", "Authentication", "No minimum password length", "absent",
             r"set system login password minimum-length", "Enforce a minimum length.",
             "set system login password minimum-length 12", ev="no password minimum-length"),
        Rule("JUN-SNMP-001", "critical", "SNMP", "SNMP community is a well-known default ('{0}')", "present",
             r"set snmp community " + DEFAULTS + r"\b", "Remove it; use SNMPv3.",
             "delete snmp community {0}\nset snmp v3 usm local-engine user nms authentication-sha256 authentication-password <AUTH-PASS>\n"
             "set snmp v3 usm local-engine user nms privacy-aes128 privacy-password <PRIV-PASS>", each=False),
        Rule("JUN-SNMP-002", "high", "SNMP", "SNMP community '{0}' has write access", "present",
             r"set snmp community (\S+) authorization read-write", "Use read-only.", "set snmp community {0} authorization read-only"),
        Rule("JUN-LOG-001", "medium", "Logging", "No remote syslog host", "absent", r"set system syslog host ",
             "Send logs to the SIEM.", "set system syslog host <SYSLOG-IP> any notice\nset system syslog host <SYSLOG-IP> authorization info",
             ev="no syslog host"),
        Rule("JUN-LOG-002", "medium", "Logging", "No NTP server", "absent", r"set system ntp server ",
             "Synchronise time.", "set system ntp server <NTP-IP>", ev="no ntp server"),
        Rule("JUN-CP-001", "medium", "Control plane", "No lo0 input filter protecting the routing engine", "absent",
             r"set interfaces lo0 unit 0 family inet filter input ", "Filter traffic to the RE (management, routing protocols).",
             "set firewall family inet filter PROTECT-RE term MGMT from source-address <MGMT-SUBNET>\n"
             "set firewall family inet filter PROTECT-RE term MGMT then accept\n"
             "# add terms for BGP/OSPF/NTP/DNS your device needs, then:\n"
             "set firewall family inet filter PROTECT-RE term DEFAULT then discard\n"
             "set interfaces lo0 unit 0 family inet filter input PROTECT-RE", ev="no lo0 input filter"),
        Rule("JUN-VPN-001", "medium", "Cryptography", "IKE proposal '{0}' uses a weak algorithm", "present",
             r"set security ike proposal (\S+) (?:encryption-algorithm (?:3des-cbc|des-cbc)|authentication-algorithm (?:md5|sha1)|dh-group (?:group1|group2|group5))$",
             "Use AES-256-GCM (IKEv2) and DH group 19/20.",
             "set security ike proposal {0} encryption-algorithm aes-256-gcm\nset security ike proposal {0} dh-group group20"),
        Rule("JUN-VPN-002", "medium", "Cryptography", "IPsec proposal '{0}' uses a weak algorithm", "present",
             r"set security ipsec proposal (\S+) (?:encryption-algorithm (?:3des-cbc|des-cbc)|authentication-algorithm (?:hmac-md5-96|hmac-sha1-96))$",
             "Use AES-256-GCM.", "set security ipsec proposal {0} encryption-algorithm aes-256-gcm\ndelete security ipsec proposal {0} authentication-algorithm"),
    ],
    custom=[junos_policies, junos_snmp_clients],
))


register(Platform(
    id="vyos_edgeos", label="VyOS / Ubiquiti EdgeOS", kinds="router, firewall",
    detect=lambda t: bool(re.search(r"vyatta-config-version|vyos-config-version|Release version: v", t)
                          or re.search(r"^set interfaces ethernet eth\d", t, re.M)),
    parse=lambda t: LineCfg(t, lines=braces_to_set(t)),
    hostname=lambda c: c.first(r"set system host-name (\S+)"),
    version=lambda c: (re.search(r"Release version: v?([\d.]+)", c.text) or re.search(r"// Release version: ([\d.]+)", c.text) or [None, ""])[1] or "",
    role=lambda c: "router",
    features=lambda c: {"telnet": c.has(r"set service telnet"), "ssh": c.has(r"set service ssh"),
                        "web_ui": c.has(r"set service (gui|https)"), "snmp": c.has(r"set service snmp")},
    cpe=lambda v: ("vyos", "vyos"),
    version_hint="EdgeOS/VyOS: confirm with 'show version'. For EdgeOS set the lookup to ui:edgeos if NVD returns nothing.",
    comment="#", prologue="configure", epilogue="commit\nsave", ext="set",
    rules=[
        Rule("VY-MGMT-001", "high", "Management plane", "Telnet service enabled", "present", r"set service telnet",
             "Disable Telnet.", "delete service telnet", each=False),
        Rule("VY-MGMT-002", "medium", "Authentication", "SSH password authentication allowed", "absent",
             r"set service ssh disable-password-authentication", "Use SSH keys only.",
             "# add keys first: set system login user <USER> authentication public-keys <NAME> key <KEY>\n"
             "set service ssh disable-password-authentication", cond=r"set service ssh", ev="password auth enabled"),
        Rule("VY-MGMT-003", "low", "Management plane", "SSH listens on all addresses", "absent", r"set service ssh listen-address",
             "Bind SSH to the management address.", "set service ssh listen-address <MGMT-IP>", cond=r"set service ssh",
             ev="no listen-address"),
        Rule("VY-MGMT-004", "medium", "Cryptography", "Web GUI allows older ciphers", "present", r"set service gui older-ciphers enable",
             "Disable legacy ciphers.", "set service gui older-ciphers disable"),
        Rule("VY-AUTH-001", "high", "Authentication", "Default '{0}' user account present", "present",
             r"set system login user (ubnt|vyos) ", "Create a named admin and remove the default account.",
             "set system login user <NAMED-ADMIN> authentication plaintext-password <STRONG-PASSWORD>\n# log in as it, then:\ndelete system login user {0}",
             each=False),
        Rule("VY-SNMP-001", "critical", "SNMP", "SNMP community is a well-known default ('{0}')", "present",
             r"set service snmp community " + DEFAULTS + r"\b", "Remove it.", "delete service snmp community {0}", each=False),
        Rule("VY-LOG-001", "medium", "Logging", "No remote syslog host", "absent", r"set system syslog host ",
             "Send logs to the SIEM.", "set system syslog host <SYSLOG-IP> facility all level notice", ev="no syslog host"),
        Rule("VY-LOG-002", "medium", "Logging", "No NTP server", "absent", r"set (system|service) ntp server ",
             "Synchronise time.", "set system ntp server <NTP-IP>   # VyOS 1.4+: set service ntp server <NTP-IP>", ev="no ntp server"),
        Rule("VY-FW-001", "critical", "Firewall policy", "Firewall ruleset '{0}' accepts by default", "present",
             r"set firewall name (\S+) default-action accept", "Default-deny, then allow established/related and required services.",
             "set firewall name {0} default-action drop"),
        Rule("VY-FW-002", "high", "Firewall policy", "No firewall ruleset applied to any interface", "absent",
             r"set (interfaces \S+ \S+ .*firewall (in|local)|firewall ipv4 (input|forward) filter)",
             "Apply WAN_IN / WAN_LOCAL rulesets to the WAN interface.",
             "set interfaces ethernet <WAN-IF> firewall in name WAN_IN\nset interfaces ethernet <WAN-IF> firewall local name WAN_LOCAL",
             cond=r"set firewall ", ev="rulesets defined but not attached"),
    ],
))

# --------------------------------------------------------------------------- #
# MikroTik RouterOS (/export)
# --------------------------------------------------------------------------- #


def mikrotik_lines(text: str) -> List[Tuple[int, str]]:
    out, section, buf, start = [], "", "", 0
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        if buf:
            buf += " " + line.strip()
        else:
            buf, start = line, i
        if buf.endswith("\\"):
            buf = buf[:-1].rstrip()
            continue
        s, buf = re.sub(r"\s+", " ", buf.strip()), ""
        if not s or s.startswith("#"):
            continue
        if s.startswith("/"):
            m = re.match(r"^(/[\w\-/ ]+?)(?:\s+(set|add|remove|disable|enable)\b(.*))?$", s)
            if m:
                section = m.group(1).strip()
                if m.group(2):
                    out.append((start, f"{section} {m.group(2)}{m.group(3)}"))
            continue
        out.append((start, f"{section} {s}"))
    return out


def mt_snmp(cfg: LineCfg, r):
    """MT-SNMP-001  SNMP with the default community"""
    if cfg.has(r"/snmp set .*enabled=yes"):
        renamed = cfg.has(r"/snmp community set (?:\[ find default=yes \]|0) .*name=(?!public\b)")
        if cfg.has(r"/snmp community (?:set|add) .*name=public\b") or not renamed:
            _add(r, "MT-SNMP-001", "SNMP enabled with the default community 'public'", "critical", "SNMP",
                 "/snmp enabled, default community not renamed", "Rename the community, restrict addresses, or use SNMPv3.",
                 "/snmp community set [ find default=yes ] name=<LONG-RANDOM> addresses=<NMS-IP>/32\n"
                 "# better: authentication-protocol=SHA1 encryption-protocol=AES security=private")


def mt_users_note(cfg: LineCfg, r):
    """MT-AUTH-001  Users are not part of /export"""
    _add(r, "MT-AUTH-001", "User accounts are not in the export", "info", "Authentication", "/user is not exported",
         "Run '/user print' and confirm the default 'admin' has a strong password or is replaced by a named account.",
         "/user add name=<NAMED-ADMIN> group=full password=<STRONG-PASSWORD>\n/user disable admin")


def _mt_svc(name: str) -> str:
    return rf"/ip service set (?:{name}|\[ find name={name} \]) .*disabled=yes"


register(Platform(
    id="mikrotik", label="MikroTik RouterOS", kinds="router, switch, access point",
    detect=lambda t: bool(re.search(r"^# .*by RouterOS \S+", t, re.M) or re.search(r"^/(ip|interface|system) \w", t, re.M)),
    parse=lambda t: LineCfg(t, lines=mikrotik_lines(t)),
    hostname=lambda c: c.first(r"/system identity set name=\"?([^\" ]+)"),
    version=lambda c: (re.search(r"by RouterOS (\S+)", c.text) or [None, ""])[1],
    role=lambda c: "access point" if c.has(r"/interface (wireless|wifi) (set|add)") else "router",
    features=lambda c: {"telnet": not c.has(_mt_svc("telnet")), "web_ui": not c.has(_mt_svc("www")),
                        "ssh": not c.has(_mt_svc("ssh")), "winbox": not c.has(_mt_svc("winbox")),
                        "snmp": c.has(r"/snmp set .*enabled=yes")},
    cpe=lambda v: ("mikrotik", "routeros"),
    version_hint="Version is read from the export header; confirm with '/system resource print'. Export with '/export' (v7: '/export show-sensitive' not needed).",
    comment="#", ext="rsc",
    rules=[
        Rule("MT-MGMT-001", "high", "Management plane", "Telnet service enabled (default)", "absent", _mt_svc("telnet"),
             "Disable Telnet.", "/ip service set telnet disabled=yes", ev="telnet not disabled in /ip service"),
        Rule("MT-MGMT-002", "medium", "Management plane", "FTP service enabled (default)", "absent", _mt_svc("ftp"),
             "Disable FTP.", "/ip service set ftp disabled=yes", ev="ftp not disabled"),
        Rule("MT-MGMT-003", "high", "Management plane", "WebFig over cleartext HTTP (www) enabled (default)", "absent", _mt_svc("www"),
             "Disable www; use www-ssl with a certificate if needed.", "/ip service set www disabled=yes", ev="www not disabled"),
        Rule("MT-MGMT-004", "medium", "Management plane", "RouterOS API enabled (default)", "absent", _mt_svc("api"),
             "Disable the API unless automation needs it (prefer api-ssl).", "/ip service set api disabled=yes", ev="api not disabled"),
        Rule("MT-MGMT-005", "medium", "Management plane", "Winbox/SSH not restricted to management addresses", "absent",
             r"/ip service set (?:winbox|ssh|\[ find name=(?:winbox|ssh) \]) .*address=\S",
             "Restrict management services to the admin subnet.",
             "/ip service set winbox address=<MGMT-SUBNET>\n/ip service set ssh address=<MGMT-SUBNET>", ev="no address= on winbox/ssh"),
        Rule("MT-MGMT-006", "medium", "Management plane", "MAC-Telnet/MAC-Winbox available on all interfaces", "absent",
             r"/tool mac-server set .*allowed-interface-list=(?!all\b)", "Limit MAC-layer access to the LAN or disable it.",
             "/tool mac-server set allowed-interface-list=none\n/tool mac-server mac-winbox set allowed-interface-list=LAN",
             ev="mac-server allowed on all interfaces"),
        Rule("MT-MGMT-007", "low", "Management plane", "Neighbour discovery on all interfaces", "absent",
             r"/ip neighbor discovery-settings set .*discover-interface-list=(?!all\b)", "Limit discovery to the LAN.",
             "/ip neighbor discovery-settings set discover-interface-list=LAN", ev="discovery on all interfaces"),
        Rule("MT-MGMT-008", "medium", "Cryptography", "SSH strong crypto not enforced", "absent", r"/ip ssh set .*strong-crypto=yes",
             "Disable weak SSH algorithms.", "/ip ssh set strong-crypto=yes", ev="strong-crypto not set"),
        Rule("MT-FW-001", "critical", "Firewall policy", "No input-chain drop rule: router services exposed on every interface",
             "absent", r"/ip firewall filter add (?=.*\bchain=input\b)(?=.*\baction=drop\b)",
             "Add a default-drop input chain after allowing established/related and LAN management.",
             "/ip firewall filter add chain=input connection-state=established,related action=accept\n"
             "/ip firewall filter add chain=input connection-state=invalid action=drop\n"
             "/ip firewall filter add chain=input in-interface-list=LAN action=accept\n"
             '/ip firewall filter add chain=input action=drop comment="drop all else"', ev="no chain=input action=drop"),
        Rule("MT-FW-002", "medium", "Services", "DNS resolver answers remote requests", "present",
             r"/ip dns set .*allow-remote-requests=yes", "Without an input-chain block on WAN this is an open resolver.",
             "/ip firewall filter add chain=input in-interface-list=WAN protocol=udp dst-port=53 action=drop\n"
             "/ip firewall filter add chain=input in-interface-list=WAN protocol=tcp dst-port=53 action=drop", each=False),
        Rule("MT-SVC-001", "high", "Services", "SOCKS proxy enabled", "present", r"/ip socks set .*enabled=yes",
             "Disable unless required; it is abused for proxying attacks.", "/ip socks set enabled=no", each=False),
        Rule("MT-SVC-002", "medium", "Services", "Web proxy enabled", "present", r"/ip proxy set .*enabled=yes",
             "Disable unless required.", "/ip proxy set enabled=no", each=False),
        Rule("MT-SVC-003", "medium", "Services", "UPnP enabled", "present", r"/ip upnp set .*enabled=yes",
             "Disable UPnP on routers.", "/ip upnp set enabled=no", each=False),
        Rule("MT-LOG-001", "medium", "Logging", "No remote syslog action", "absent", r"/system logging action (?:add|set) .*target=remote",
             "Send logs to the SIEM.", "/system logging action add name=siem target=remote remote=<SYSLOG-IP>\n"
             "/system logging add action=siem topics=info\n/system logging add action=siem topics=critical,error,warning",
             ev="no remote logging action"),
        Rule("MT-LOG-002", "medium", "Logging", "NTP client not enabled", "absent", r"/system ntp client set .*enabled=yes",
             "Synchronise time.", "/system ntp client set enabled=yes\n/system ntp client servers add address=<NTP-IP>   # v6: primary-ntp=<NTP-IP>",
             ev="ntp client disabled"),
        Rule("MT-WLAN-001", "medium", "Wireless", "Wireless security allows WPA (v1) or TKIP", "present",
             r"/interface (?:wireless security-profiles|wifi security) (?:set|add) (?=.*(?:authentication-types=\S*\bwpa-psk\b|ciphers=\S*tkip))",
             "Use WPA2/WPA3 with AES-CCMP only.",
             "# on the profile: authentication-types=wpa2-psk unicast-ciphers=aes-ccm group-ciphers=aes-ccm"),
        Rule("MT-WLAN-002", "high", "Wireless", "Wireless security profile without encryption", "present",
             r"/interface wireless security-profiles (?:set|add) (?=.*\bmode=none\b)(?=.*\bname=)",
             "Use dynamic-keys with WPA2/WPA3.", "# on the profile: mode=dynamic-keys authentication-types=wpa2-psk,wpa3-psk"),
    ],
    custom=[mt_snmp, mt_users_note],
))

# --------------------------------------------------------------------------- #
# Cisco Wireless LAN Controller (AireOS)
# --------------------------------------------------------------------------- #
register(Platform(
    id="cisco_wlc", label="Cisco WLC (AireOS)", kinds="wireless controller",
    detect=lambda t: len(re.findall(r"^config (wlan|network|sysname|snmp|radius|interface) ", t, re.M)) >= 3,
    parse=lambda t: LineCfg(t),
    hostname=lambda c: c.first(r"config sysname (\S+)"),
    version=lambda c: c.first(r"Product Version\.+ (\S+)"),
    role=lambda c: "wireless controller",
    features=lambda c: {"web_ui": c.has(r"config network (webmode|secureweb) enable"), "telnet": c.has(r"config network telnet enable"),
                        "snmp": c.has(r"config snmp "), "ssh": not c.has(r"config network ssh disable")},
    cpe=lambda v: ("cisco", "wireless_lan_controller_software"),
    version_hint="Enter the release from 'show sysinfo' (Product Version), e.g. 8.10.190.0.",
    comment="#", epilogue="save config",
    rules=[
        Rule("WLC-MGMT-001", "high", "Management plane", "Telnet management enabled", "present", r"config network telnet enable",
             "Disable Telnet.", "config network telnet disable"),
        Rule("WLC-MGMT-002", "high", "Management plane", "Cleartext HTTP web management enabled", "present",
             r"config network webmode enable", "Use HTTPS only.", "config network webmode disable\nconfig network secureweb enable"),
        Rule("WLC-SNMP-001", "critical", "SNMP", "SNMP community is a well-known default ('{0}')", "present",
             r"config snmp community create " + DEFAULTS + r"\b", "Delete it; use SNMPv3.",
             "config snmp community delete {0}\nconfig snmp v3user create nms rw hmacsha aescfb128 <AUTH-KEY> <PRIV-KEY>"),
        Rule("WLC-SNMP-002", "medium", "SNMP", "SNMPv2c enabled", "present", r"config snmp version v2c enable",
             "Use SNMPv3 only.", "config snmp version v2c disable"),
        Rule("WLC-LOG-001", "medium", "Logging", "No syslog server", "absent", r"config logging syslog host ",
             "Send logs to the SIEM.", "config logging syslog host <SYSLOG-IP>", ev="no syslog host"),
        Rule("WLC-LOG-002", "medium", "Logging", "No NTP server", "absent", r"config time ntp server ",
             "Synchronise time.", "config time ntp server 1 <NTP-IP>", ev="no ntp server"),
        Rule("WLC-WLAN-001", "high", "Wireless", "WLAN {0} has WPA/WPA2 disabled (open)", "present",
             r"config wlan security wpa disable (\d+)", "Encrypt the WLAN (guest WLANs: isolate and use web-auth or OWE).",
             "config wlan disable {0}\nconfig wlan security wpa enable {0}\nconfig wlan security wpa wpa2 enable {0}\n"
             "config wlan security wpa wpa2 ciphers aes enable {0}\nconfig wlan enable {0}"),
        Rule("WLC-WLAN-002", "medium", "Wireless", "WLAN {0} allows WPA (v1)", "present", r"config wlan security wpa wpa1 enable (\d+)",
             "Disable WPA1.", "config wlan disable {0}\nconfig wlan security wpa wpa1 disable {0}\nconfig wlan enable {0}"),
        Rule("WLC-WLAN-003", "medium", "Wireless", "WLAN {0} allows TKIP", "present",
             r"config wlan security wpa wpa2 ciphers tkip enable (\d+)", "Use AES-CCMP only.",
             "config wlan disable {0}\nconfig wlan security wpa wpa2 ciphers tkip disable {0}\nconfig wlan enable {0}"),
        Rule("WLC-AUTH-001", "medium", "Authentication", "No TACACS+ management authentication", "absent",
             r"config tacacs (auth|athr) add", "Authenticate admins centrally.",
             "config tacacs auth add 1 <TACACS-IP> 49 ascii <KEY>\nconfig aaa auth mgmt tacacs local", ev="no tacacs servers"),
    ],
))

# --------------------------------------------------------------------------- #
# Check Point Gaia (OS-level; security policy lives on the management server)
# --------------------------------------------------------------------------- #
register(Platform(
    id="checkpoint_gaia", label="Check Point Gaia (OS)", kinds="firewall",
    detect=lambda t: bool(re.search(r"^set (net-access|expert-password|web ssl-port|password-controls|inactivity-timeout)", t, re.M)
                          and re.search(r"^set hostname ", t, re.M)),
    parse=lambda t: LineCfg(t),
    hostname=lambda c: c.first(r"set hostname (\S+)"),
    version=lambda c: "",
    role=lambda c: "firewall",
    features=lambda c: {"telnet": c.has(r"set net-access telnet on"), "web_ui": True, "ssh": True,
                        "snmp": c.has(r"set snmp agent on")},
    cpe=lambda v: ("checkpoint", "gaia_os"),
    version_hint="Enter the Gaia release from 'show version all' (e.g. R81.20). Security policy is reviewed on the management server.",
    comment="#", epilogue="save config",
    rules=[
        Rule("CP-MGMT-001", "high", "Management plane", "Telnet enabled", "present", r"set net-access telnet on",
             "Disable Telnet.", "set net-access telnet off"),
        Rule("CP-MGMT-002", "high", "Management plane", "Gaia Portal/SSH allowed from any host", "present",
             r"add allowed-client host any-host", "Restrict management to the admin network.",
             "add allowed-client network ipv4-address <MGMT-NET> mask-length <LEN>\ndelete allowed-client host any-host"),
        Rule("CP-MGMT-003", "low", "Management plane", "No CLI inactivity timeout", "absent", r"set inactivity-timeout ",
             "Set an idle timeout.", "set inactivity-timeout 10", ev="no inactivity-timeout"),
        Rule("CP-AUTH-001", "medium", "Authentication", "Weak password complexity policy", "absent",
             r"set password-controls complexity [34]", "Enforce complexity and length.",
             "set password-controls complexity 3\nset password-controls min-password-length 12", ev="complexity below 3"),
        Rule("CP-AUTH-002", "low", "Governance", "Login banner disabled", "absent", r"set message banner on",
             "Enable an authorised-use banner.", 'set message banner on msgvalue "Authorised access only. Activity is logged."',
             ev="no banner"),
        Rule("CP-SNMP-001", "critical", "SNMP", "SNMP community is a well-known default ('{0}')", "present",
             r"add snmp community " + DEFAULTS + r" ", "Delete it; use SNMPv3 only.",
             "delete snmp community {0}\nset snmp version v3-Only\n# add an SNMPv3 user with authPriv per the Gaia admin guide"),
        Rule("CP-SNMP-002", "medium", "SNMP", "SNMPv1/v2c allowed", "present", r"set snmp version (any|v1-v2-v3)",
             "Use SNMPv3 only.", "set snmp version v3-Only"),
        Rule("CP-LOG-001", "medium", "Logging", "No remote syslog server (OS logs)", "absent", r"add syslog log-remote-address ",
             "Send OS logs to the SIEM (firewall logs go via the log server).", "add syslog log-remote-address <SYSLOG-IP> level info",
             ev="no remote syslog"),
        Rule("CP-LOG-002", "medium", "Logging", "NTP not active", "absent", r"set ntp (active on|server)",
             "Synchronise time.", "set ntp active on\nset ntp server primary <NTP-IP> version 4", ev="ntp not active"),
    ],
))

# --------------------------------------------------------------------------- #
# Palo Alto PAN-OS (XML running config)
# --------------------------------------------------------------------------- #


class PanCfg:
    def __init__(self, text: str):
        self.root = ET.fromstring(text.encode("utf-8"))
        self.version = self.root.get("version", "")
        self.dev = self.root.find("./devices/entry") if self.root.find("./devices/entry") is not None else ET.Element("x")
        self.sys = self.dev.find("./deviceconfig/system")
        if self.sys is None:
            self.sys = ET.Element("system")
        self.vsys = self.dev.findall("./vsys/entry")
        self.untrust = set()
        self.untrust_if = set()
        for v in self.vsys:
            for z in v.findall("./zone/entry"):
                if UNTRUST.search(z.get("name", "")):
                    self.untrust.add(z.get("name"))
                    self.untrust_if |= {m.text for m in z.findall(".//member") if m.text}

    def t(self, el, path, default=""):
        return ((el.findtext(path) if el is not None else None) or default).strip()


def _members(e, tag):
    return [m.text for m in e.findall(f"./{tag}/member") if m.text]


def pan_system(c: PanCfg, r):
    """PAN-MGMT-001..006, PAN-AUTH-001..003, PAN-SNMP, PAN-LOG  Device settings"""
    s = c.sys
    if c.t(s, "service/disable-telnet") == "no":
        _add(r, "PAN-MGMT-001", "Telnet enabled on the management interface", "high", "Management plane",
             "deviceconfig/system/service/disable-telnet = no", "Disable Telnet.", "set deviceconfig system service disable-telnet yes")
    if c.t(s, "service/disable-http") == "no":
        _add(r, "PAN-MGMT-002", "HTTP enabled on the management interface", "high", "Management plane",
             "deviceconfig/system/service/disable-http = no", "Use HTTPS only.", "set deviceconfig system service disable-http yes")
    if s.find("permitted-ip/entry") is None:
        _add(r, "PAN-MGMT-003", "Management interface accepts any source (no permitted IPs)", "high", "Management plane",
             "deviceconfig/system/permitted-ip empty",
             "Restrict the management interface to admin subnets. PAN-OS management-interface CVEs are in CISA KEV.",
             "set deviceconfig system permitted-ip <MGMT-SUBNET>")
    to = c.t(c.dev, "deviceconfig/setting/management/idle-timeout")
    if not to or (to.isdigit() and int(to) > 15):
        _add(r, "PAN-MGMT-005", f"Admin idle timeout is {to or 'default (60)'} minutes", "low", "Management plane",
             f"idle-timeout = {to or 'unset'}", "Set 15 minutes or less.", "set deviceconfig setting management idle-timeout 15")
    if not c.t(s, "login-banner"):
        _add(r, "PAN-MGMT-006", "No login banner", "low", "Governance", "login-banner empty", "Add an authorised-use banner.",
             'set deviceconfig system login-banner "Authorised access only. Activity is logged."')
    if c.root.find("./mgt-config/users/entry[@name='admin']") is not None:
        _add(r, "PAN-AUTH-001", "Default 'admin' account present", "low", "Authentication", "mgt-config/users/admin",
             "Create named administrators, then remove or lock the default admin.",
             "set mgt-config users <NAMED-ADMIN> permissions role-based superuser yes\n"
             "set mgt-config users <NAMED-ADMIN> password\n# after testing: delete mgt-config users admin")
    if c.t(c.root, "mgt-config/password-complexity/enabled") != "yes":
        _add(r, "PAN-AUTH-002", "Password complexity not enforced", "medium", "Authentication",
             "mgt-config/password-complexity disabled", "Enforce length and complexity for local admins.",
             "set mgt-config password-complexity enabled yes minimum-length 12 minimum-uppercase-letters 1 "
             "minimum-lowercase-letters 1 minimum-numeric-letters 1 minimum-special-characters 1")
    if not c.t(s, "authentication-profile"):
        _add(r, "PAN-AUTH-003", "Administrators authenticate locally (no RADIUS/SAML/MFA profile)", "medium", "Authentication",
             "deviceconfig/system/authentication-profile empty",
             "Use an authentication profile backed by RADIUS/SAML with MFA for admins.",
             "set deviceconfig system authentication-profile <AUTH-PROFILE>")
    v2 = s.find("snmp-setting/access-setting/version/v2c")
    if v2 is not None:
        comm = c.t(v2, "snmp-community-string")
        if comm.lower() in {"public", "private", "community", "snmp", "default", "test"}:
            _add(r, "PAN-SNMP-001", f"SNMP community is a well-known default ('{comm}')", "critical", "SNMP",
                 f"snmp v2c community {comm}", "Use SNMPv3.",
                 "# Device > Setup > Operations > SNMP Setup: Version = V3, add a user with SHA/AES")
        _add(r, "PAN-SNMP-002", "SNMPv2c in use (cleartext community)", "medium", "SNMP", "snmp-setting version v2c",
             "Migrate to SNMPv3.", "# Device > Setup > Operations > SNMP Setup: Version = V3")
    if c.root.find("./shared/log-settings/syslog/entry") is None:
        _add(r, "PAN-LOG-001", "No syslog server profile", "medium", "Logging", "shared/log-settings/syslog empty",
             "Forward system, config and traffic logs to the SIEM.",
             "set shared log-settings syslog SIEM server s1 server <SYSLOG-IP> transport UDP port 514 format BSD facility LOG_USER")
    if not c.t(s, "ntp-servers/primary-ntp-server/ntp-server-address"):
        _add(r, "PAN-LOG-002", "No NTP server", "medium", "Logging", "ntp-servers empty", "Synchronise time.",
             "set deviceconfig system ntp-servers primary-ntp-server ntp-server-address <NTP-IP>")


def pan_mgmt_profiles(c: PanCfg, r):
    """PAN-MGMT-004, PAN-MGMT-007  Interface management profiles"""
    profiles = {e.get("name"): e for e in c.dev.findall("./network/profiles/interface-management-profile/entry")}
    attached: Dict[str, List[str]] = {}
    for e in c.dev.findall("./network/interface/ethernet/entry") + c.dev.findall("./network/interface/ethernet/entry/layer3/units/entry") \
            + c.dev.findall("./network/interface/aggregate-ethernet/entry"):
        prof = e.findtext("./layer3/interface-management-profile") or e.findtext("./interface-management-profile")
        if prof:
            attached.setdefault(prof.strip(), []).append(e.get("name"))
    for name, e in profiles.items():
        on = [k for k in ("telnet", "http", "https", "ssh", "snmp", "response-pages", "userid-service")
              if (e.findtext(k) or "").strip() == "yes"]
        ifs = attached.get(name, [])
        wan = [i for i in ifs if i in c.untrust_if]
        weak = [k for k in on if k in ("telnet", "http")]
        if weak:
            _add(r, "PAN-MGMT-004", f"Management profile '{name}' allows {'/'.join(weak)}", "high", "Management plane",
                 f"profile {name}: {', '.join(on)}; interfaces {short(ifs) or 'none'}", "Remove cleartext services.",
                 "\n".join(f"set network profiles interface-management-profile {name} {k} no" for k in weak))
        if wan and {"https", "ssh"} & set(on):
            _add(r, "PAN-MGMT-007", f"Device management (HTTPS/SSH) enabled on Internet-facing interface(s) via '{name}'",
                 "critical", "Management plane", f"profile {name} on {short(wan)}",
                 "Never expose the management web interface to the Internet (CISA KEV: PAN-OS management interface).",
                 "\n".join(f"set network profiles interface-management-profile {name} {k} no"
                           for k in ("https", "ssh") if k in on))
            c.__dict__["admin_on_wan"] = True


def pan_rules(c: PanCfg, r):
    """PAN-POL-001..008  Security rulebase"""
    for v in c.vsys:
        catch: List[Tuple[set, set, str]] = []
        for e in v.findall("./rulebase/security/rules/entry"):
            n = e.get("name")
            fr, to = set(_members(e, "from")), set(_members(e, "to"))
            src, dst, app, svc = (set(_members(e, k)) for k in ("source", "destination", "application", "service"))
            action = (e.findtext("action") or "").strip()
            rule = f'rulebase security rules "{n}"'
            ev = (f"{n}: {','.join(sorted(fr))} -> {','.join(sorted(to))} src={','.join(sorted(src))} "
                  f"dst={','.join(sorted(dst))} app={','.join(sorted(app))} svc={','.join(sorted(svc))} {action}")
            if (e.findtext("disabled") or "").strip() == "yes":
                _add(r, "PAN-POL-005", f"Disabled rule '{n}' (rulebase clutter)", "info", "Firewall policy", ev,
                     "Delete disabled rules after confirming with the owner.", f"delete {rule}")
                continue
            for cf, ct, cn in catch:
                if ("any" in cf or fr <= cf) and ("any" in ct or to <= ct):
                    _add(r, "PAN-POL-008", f"Rule '{n}' is shadowed by '{cn}' above it", "medium", "Firewall policy", ev,
                         "Reorder or remove.", f'move {rule} before "{cn}"')
                    break
            any_all = "any" in src and "any" in dst and "any" in app and "any" in svc
            inbound = bool(fr & c.untrust) or "any" in fr
            outbound = bool(to & c.untrust) and not inbound
            if any_all:
                catch.append((fr, to, n))
            if action != "allow":
                continue
            if inbound and "any" in src and "any" in app:
                _add(r, "PAN-POL-001", f"Rule '{n}' allows any application from the Internet", "critical", "Firewall policy", ev,
                     "Allow only the published applications to specific servers.",
                     f"set {rule} application <APP>\nset {rule} service application-default\nset {rule} destination <SERVER-OBJECT>")
            elif any_all and outbound:
                _add(r, "PAN-POL-002", f"Rule '{n}' allows all outbound traffic (no egress control)", "medium", "Firewall policy", ev,
                     "Restrict outbound applications and attach URL/threat profiles.",
                     f"set {rule} application [ dns ssl web-browsing ntp ]\nset {rule} service application-default")
            elif any_all:
                _add(r, "PAN-POL-003", f"Rule '{n}' is any-to-any on all applications", "high", "Firewall policy", ev,
                     "Replace with specific zones, addresses and applications.", f"# tighten source/destination/application on '{n}'")
            elif "any" in svc and "any" not in app:
                _add(r, "PAN-POL-004", f"Rule '{n}' uses service 'any' (apps on non-standard ports)", "low", "Firewall policy", ev,
                     "Use application-default.", f"set {rule} service application-default")
            if (e.findtext("log-end") or "yes").strip() == "no":
                _add(r, "PAN-POL-006", f"Rule '{n}' does not log at session end", "medium", "Logging", ev,
                     "Log session end on allow rules.", f"set {rule} log-end yes")
            if inbound and e.find("./profile-setting/group/member") is None and e.find("./profile-setting/profiles") is None:
                _add(r, "PAN-POL-007", f"Inbound rule '{n}' has no security profiles (no threat prevention)", "medium",
                     "Firewall policy", ev, "Attach a security profile group (AV, vulnerability, spyware, URL, WildFire).",
                     f"set {rule} profile-setting group <PROFILE-GROUP>")


def _pan_features(c: PanCfg) -> Dict[str, bool]:
    gp = c.root.find(".//global-protect-portal/entry") is not None or c.root.find(".//global-protect-gateway/entry") is not None
    wan_mgmt = False
    for e in c.dev.findall("./network/profiles/interface-management-profile/entry"):
        if (e.findtext("https") or "").strip() == "yes":
            wan_mgmt = True
    return {"ssl_vpn": gp, "web_ui": True, "admin_on_wan": wan_mgmt and bool(c.untrust_if),
            "snmp": c.sys.find("snmp-setting") is not None, "ike_ipsec": c.root.find(".//ike/gateway/entry") is not None}


register(Platform(
    id="panos", label="Palo Alto PAN-OS", kinds="firewall",
    detect=lambda t: bool(re.search(r"<config version=\"\d", t[:2000]) and "<devices>" in t),
    parse=lambda t: PanCfg(t),
    hostname=lambda c: c.t(c.sys, "hostname") or "unknown",
    version=lambda c: c.version,
    role=lambda c: "firewall",
    features=_pan_features,
    cpe=lambda v: ("paloaltonetworks", "pan-os"),
    version_hint="The config records the major version only. Enter the exact release from the Dashboard, e.g. 10.2.9-h1.",
    comment="#", prologue="configure", epilogue="validate full\ncommit", ext="set",
    custom=[pan_system, pan_mgmt_profiles, pan_rules],
))


def detection_order() -> List[str]:
    return list(REGISTRY.keys())


# --------------------------------------------------------------------------- #
# SonicWall SonicOS 6.5 / 7.x  (.exp export: base64 of URL-encoded key=value&...)
# Key names follow SonicOS 7.x exports: indexed lists use _N suffixes
# (policyAction_N, zoneObjId_N, iface_name_N ...).
# --------------------------------------------------------------------------- #
import base64 as _b64
import io as _io
import urllib.parse as _up
import zipfile as _zip

SW_KEYS = re.compile(r"(?:^|[&\n])(firewallName|buildNum|shortProdName|policyAction_0|zoneObjId_0|iface_name_0|checksumVersion)=")
SW_ACTIONS = {"0": "deny", "1": "discard", "2": "allow", "3": "deny"}
SW_MARK = "# netaudit: sonicwall-exp decoded\n"


def unwrap_bytes(data: bytes, name: str = "") -> Optional[str]:
    """Binary uploads: a SonicWall .zip download -> the .exp text inside."""
    if data[:2] == b"PK":
        try:
            with _zip.ZipFile(_io.BytesIO(data)) as zf:
                members = [n for n in zf.namelist() if n.lower().endswith(".exp")] or \
                          [n for n in zf.namelist() if not n.endswith("/")]
                if members:
                    return zf.read(members[0]).decode("latin-1")
        except _zip.BadZipFile:
            return None
    return None


def sw_decode(text: str) -> Optional[str]:
    """Return decoded 'key=value&...' text, or None if this is not a SonicWall export."""
    t = text.strip()
    if t.startswith(SW_MARK.strip()):
        return t
    if SW_KEYS.search(t[:400000]):
        return t                                    # already decoded (& or newline separated)
    head = t[:6000]
    if len(t) < 200 or not re.fullmatch(r"[A-Za-z0-9+/=\s&]+", head):
        return None
    body = re.sub(r"[^A-Za-z0-9+/=]", "", t.rstrip("&\r\n "))
    body += "=" * (-len(body) % 4)
    try:
        dec = _b64.b64decode(body, validate=False).decode("latin-1")
    except (ValueError, _b64.binascii.Error):
        return None
    return dec if SW_KEYS.search(dec[:400000]) else None


def _truthy(v: str) -> bool:
    return (v or "").strip().lower() in ("1", "on", "true", "yes", "enable", "enabled")


class SonicCfg:
    def __init__(self, text: str):
        dec = sw_decode(text) or ""
        self.flat: Dict[str, str] = {}
        for pair in re.split(r"[&\n]", dec):
            if not pair or pair.startswith("#"):
                continue
            k, _, v = pair.partition("=")
            if k:
                self.flat[k.strip()] = _up.unquote(v)
        g = self.flat.get
        self.zones = {}
        for i in self.idx("zoneObjId"):
            self.zones[self.v("zoneObjId", i)] = {"type": self.v("zoneObjZoneType", i), "idp": self.v("zoneObjMyIDPProfile", i)}
        self.wan_zones = {z for z in self.zones if z.upper() == "WAN" or UNTRUST.search(z)} or {"WAN"}
        self.ifaces = [{"name": self.v("iface_name", i), "zone": self.v("interface_Zone", i),
                        "https": self.v("iface_https_mgmt", i), "http": self.v("iface_http_mgmt", i),
                        "ssh": self.v("iface_ssh_mgmt", i), "ping": self.v("iface_ping_mgmt", i),
                        "snmp": self.v("iface_snmp_mgmt", i)} for i in self.idx("iface_name")]
        self.rules = []
        for i in self.idx("policyAction"):
            any_ = lambda x: (x or "").strip().lower() in ("", "any")  # noqa: E731
            src, dst, svc = self.v("policySrcNet", i), self.v("policyDstNet", i), self.v("policyDstSvc", i)
            self.rules.append({
                "i": i, "name": self.v("policyName", i) or self.v("policyComment", i) or f"rule {i}",
                "action": SW_ACTIONS.get(self.v("policyAction", i), self.v("policyAction", i)),
                "enabled": self.v("policyEnabled", i, "1").strip().lower() in ("1", "on", "true", "yes", "enable", "enabled"),
                "sz": self.v("policySrcZone", i), "dz": self.v("policyDstZone", i),
                "src": src or "Any", "dst": dst or "Any", "svc": svc or "Any",
                "any_src": any_(src), "any_dst": any_(dst), "any_svc": any_(svc),
                "geo": self.v("policyGeoIpBlock", i) == "1"})
        build = g("buildNum", "") or g("firmwareVersion", "")
        m = re.search(r"(\d+\.\d+\.\d+-\d+)", build) or re.search(r"(\d+\.\d+\.\d+-\d+)",
                                                                   " ".join(v for k, v in self.flat.items() if "ersion" in k)[:5000])
        self.version = m.group(1) if m else ""

    VIRTUAL_ZONES = ("VPN", "SSLVPN", "MULTICAST")

    def mgmt_on(self, svc: str, zone: str = "") -> bool:
        """Is <svc> management ticked on any interface (in <zone>, if given) and allowed globally?"""
        key = {"http": "http", "https": "https", "ssh": "ssh", "snmp": "snmp", "ping": "ping"}.get(svc.lower())
        if key == "http" and self.flat.get("allowHttpMgmt", "on").strip().lower() in ("off", "0"):
            return False                     # Device > Administration: 'Allow management via HTTP' unticked
        return any(_truthy(f[key]) for f in self.ifaces if key and (not zone or f["zone"] == zone))

    @property
    def live_zones(self) -> set:
        """Zones with at least one interface, plus the virtual VPN zones."""
        return {f["zone"] for f in self.ifaces if f["zone"]} | set(self.VIRTUAL_ZONES) if self.ifaces else set(self.zones)

    def zone_live(self, z: str) -> bool:
        return not self.ifaces or not z or z in self.live_zones

    def idx(self, base: str):
        i = 0
        while f"{base}_{i}" in self.flat:
            yield i
            i += 1

    def v(self, base: str, i: int, default: str = "") -> str:
        return self.flat.get(f"{base}_{i}", default)

    def keys_like(self, pattern: str) -> Dict[str, str]:
        rx = re.compile(pattern, re.I)
        return {k: v for k, v in self.flat.items() if rx.search(k)}


SW_RULES_PATH = "Policy > Rules and Policies > Access Rules"
SW_RULE_COLS = ["Rule", "From > To", "Source", "Destination", "Service", "Action", "Status"]


def sw_table(rules) -> dict:
    return {"columns": SW_RULE_COLS,
            "rows": [[ru["name"], f"{ru['sz'] or '?'} > {ru['dz'] or '?'}", ru["src"], ru["dst"], ru["svc"],
                      ru["action"].capitalize(), "Enabled" if ru["enabled"] else "Disabled"] for ru in rules]}
SW_IF_PATH = "Network > System > Interfaces"
SW_MGMT_SVC = re.compile(r"(HTTPS?|SSH|SNMP|Ping) Management", re.I)


def sw_management(c: SonicCfg, r):
    """SW-MGMT-001..005  Management exposure (interfaces and management access rules)"""
    for f in c.ifaces:
        on = [k for k in ("https", "http", "ssh", "snmp", "ping") if _truthy(f[k])]
        if not on:
            continue
        wan = f["zone"] in c.wan_zones
        ev = f"{f['name']} (zone {f['zone'] or '?'}): management {', '.join(on)}"
        if _truthy(f["http"]):
            _add(r, "SW-MGMT-002", f"Cleartext HTTP management enabled on {f['name']}", "high", "Management plane", ev,
                 "Use HTTPS management only.", f"{SW_IF_PATH} > edit {f['name']} > Management: untick HTTP.")
        if wan and set(on) & {"https", "ssh", "snmp", "http"}:
            _add(r, "SW-MGMT-001", f"Firewall management enabled on Internet-facing interface {f['name']}", "high",
                 "Management plane", ev,
                 "Manage from LAN or over VPN. If WAN management is unavoidable, restrict the auto-created management "
                 "rules to admin source IPs.",
                 f"{SW_IF_PATH} > edit {f['name']} > Management: untick {', '.join(k.upper() for k in on if k != 'ping')}.")
        if wan and _truthy(f["ping"]):
            _add(r, "SW-MGMT-004", f"Ping management enabled on {f['name']} (WAN)", "low", "Management plane", ev,
                 "Disable unless operationally required.", f"{SW_IF_PATH} > edit {f['name']} > Management: untick Ping.")
    groups: Dict[Tuple[str, str, bool, bool, bool], List[dict]] = {}
    for ru in c.rules:
        if ru["action"] != "allow" or not SW_MGMT_SVC.search(ru["svc"]) or not ru["any_src"]:
            continue
        svc = SW_MGMT_SVC.search(ru["svc"]).group(1)
        if svc.lower() == "ping" and ru["sz"] not in c.wan_zones:
            continue
        live = (c.mgmt_on(svc, ru["sz"]) or not c.ifaces) and c.zone_live(ru["sz"])
        groups.setdefault((ru["sz"], ru["svc"], live, ru["sz"] in c.wan_zones, ru["enabled"]), []).append(ru)
    for (zone, svcname, live, wan, enabled), rules in groups.items():
        svc = SW_MGMT_SVC.search(svcname).group(1)
        tbl = sw_table(rules)
        ev = (f"{len(rules)} {'disabled ' if not enabled else ''}access rule{'s' if len(rules) != 1 else ''} in zone "
              f"{zone} allow {svcname} to the firewall from any address (listed below)")
        if not enabled:
            sev = ("critical" if wan else "medium" if svc.lower() in ("https", "ssh") else "high") if live else "low"
            _add(r, "SW-MGMT-003" if wan else "SW-MGMT-005",
                 f"{svcname} allowed from {'ANY Internet source' if wan else f'any host in zone {zone}'} (rule disabled)",
                 "low" if sev != "low" else "info", "Management plane",
                 f"RULE DISABLED - passes no traffic now; would be {sev.upper()} if re-enabled. {ev}.",
                 "Delete the disabled rule, or restrict its Source before anyone re-enables it.",
                 f"{SW_RULES_PATH}: {zone} rules for '{svcname}': delete, or set Source = admin address object.", table=tbl)
            continue
        if not live:
            why = ("'Allow management via HTTP' is off (Device > Settings > Administration)" if svc.lower() == "http"
                   and c.flat.get("allowHttpMgmt", "").lower() in ("off", "0") else
                   f"zone {zone} has no interface" if not c.zone_live(zone) else
                   f"{svc.upper()} management is not ticked on any {zone} interface")
            ev += f". Not in effect: {why}; the rules become active again if that changes"
        title = f"{svcname} allowed from any host in zone {zone}" + ("" if live else " (rules not in effect)")
        if wan:
            _add(r, "SW-MGMT-003", title.replace(f"any host in zone {zone}", "ANY Internet source"),
                 "critical" if live else "low", "Management plane", ev,
                 "SonicOS management has had pre-auth flaws listed in CISA KEV. Never expose it to any source.",
                 f"{SW_RULES_PATH}: WAN -> WAN '{svcname}': set Source to an address object of admin IPs, "
                 f"or disable management on the WAN interface ({SW_IF_PATH}).", table=tbl)
        else:
            _add(r, "SW-MGMT-005", title, ("medium" if svc.lower() in ("https", "ssh") else "high") if live else "low",
                 "Management plane", ev,
                 "Limit management to an admin subnet or jump host." if live else
                 "Remove the leftover rules so the rule base matches the real configuration.",
                 f"{SW_RULES_PATH}: {zone} rules for '{svcname}': Source = admin address object"
                 + ("." if live else f", or untick {svc.upper()} on the interfaces so SonicOS removes them."), table=tbl)


def sw_admin(c: SonicCfg, r):
    """SW-AUTH-001..003  Administrator account, MFA, central authentication"""
    name = c.flat.get("adminName", "admin") or "admin"
    if name.lower() == "admin":
        _add(r, "SW-AUTH-001", "Built-in administrator still named 'admin'", "low", "Authentication", f"adminName = {name}",
             "Rename the built-in admin and use named accounts for day-to-day work.",
             "Device > Settings > Administration > Firewall Administrator: change the Administrator Name.")
    otp = _truthy(c.flat.get("adminLoginOtpRequire", "")) or _truthy(c.flat.get("adminOtpReq", "")) or \
        any(_int(v, 0) > 0 for v in c.keys_like(r"^userObjOtpReq_0$").values())
    if not otp:
        _add(r, "SW-AUTH-002", "No one-time password (TOTP) required for the administrator", "medium", "Authentication",
             "One-time password method = Disabled (adminLoginOtpRequire / userObjOtpReq_0)", "Require TOTP for administrator logins.",
             "Device > Settings > Administration: set One-Time Password Method = TOTP for the administrator; "
             "bind the authenticator app at the next login.")
    if c.flat.get("loginFailLockoutEnable", "").strip().lower() in ("off", "0"):
        _add(r, "SW-AUTH-004", "Administrator lockout after failed logins is disabled", "medium", "Authentication",
             f"loginFailLockoutEnable = off (threshold {c.flat.get('loginFailMaxRate', '?')} per "
             f"{c.flat.get('loginFailDuration', '?')} min, lockout {c.flat.get('loginFailLockoutTime', '?')} min if enabled)",
             "Lock out sources after repeated failed logins so passwords can't be guessed at full speed.",
             "Device > Settings > Administration > Login Security: enable 'Enable administrator/user lockout'.")
    radius = any(v.strip() and v.strip() != "0.0.0.0" for k, v in c.keys_like(r"^radiusSrvrHost_\d+$").items())
    ldap = bool(c.flat.get("ldapServerName", "").strip())
    if not radius and not ldap:
        _add(r, "SW-AUTH-003", "No RADIUS/LDAP authentication server configured", "low", "Authentication",
             "no radiusSrvrHost / ldapServerName", "Use central authentication (with MFA) for administrators and VPN users.",
             "Device > Users > Settings: Authentication method = RADIUS or LDAP + Local Users; configure the server.")


class _DisabledRule:
    """Wraps the report so findings about a disabled rule are labelled and scored as such."""
    DOWN = {"critical": "low", "high": "low", "medium": "low", "low": "info", "info": "info"}

    def __init__(self, real, ru):
        self.real, self.ru, self.findings = real, ru, real.findings

    def add(self, cid, title, sev, cat, ev, rec, line=None):
        self.real.add(cid, f"{title} (rule disabled)", self.DOWN.get(sev, sev), cat,
                      f"RULE DISABLED - passes no traffic now; would be {sev.upper()} if re-enabled. {ev}",
                      "Delete the disabled rule, or fix it before anyone re-enables it. " + rec, line)


class _RuleTable:
    """Adds the one-row rule table to each finding raised for the current rule."""

    def __init__(self, inner, real, ru):
        self.inner, self.real, self.ru, self.findings = inner, real, ru, real.findings

    def add(self, *a, **kw):
        self.inner.add(*a, **kw)
        self.real.findings[-1].table = sw_table([self.ru])


def sw_policies(c: SonicCfg, r):
    """SW-POL-001..006  Access rules (disabled rules are analysed and labelled)"""
    r_real = r
    off = [ru for ru in c.rules if not ru["enabled"]]
    if off:
        _add(r, "SW-POL-004", f"{len(off)} of {len(c.rules)} access rules are disabled", "info",
             "Firewall policy", f"{len(off)} disabled access rules (listed below)",
             "Disabled rules pass no traffic. Risky ones are still reported below, marked '(rule disabled)'. Delete "
             "the ones nobody needs, because re-enabling an old rule can silently reopen access.",
             f"{SW_RULES_PATH}: filter on disabled rules and delete those without an owner.", table=sw_table(off))
    dead = [ru for ru in c.rules if ru["enabled"] and not (c.zone_live(ru["sz"]) and c.zone_live(ru["dz"]))]
    if dead:
        zones = sorted({z for ru in dead for z in (ru["sz"], ru["dz"]) if not c.zone_live(z)})
        _add(r, "SW-POL-006", f"{len(dead)} rules belong to zones with no interface ({', '.join(zones)}) (not analysed)",
             "info", "Firewall policy", f"{len(dead)} rules whose zone has no interface (listed below)",
             "No traffic can match these rules until an interface is added to the zone. They are usually SonicOS "
             "defaults; review them before assigning an interface to the zone.", "", table=sw_table(dead))
    geo_all = c.flat.get("geoEnforcement", "") == "1" and c.flat.get("geoEnfBasedOnPolicy", "0") in ("0", "")
    for ru in c.rules:
        ev = f"Access rule '{ru['name']}' (position {ru['i']} in the rule list), shown below"
        loc = f"{SW_RULES_PATH}: {ru['sz']} -> {ru['dz']} '{ru['name']}'"
        if not (c.zone_live(ru["sz"]) and c.zone_live(ru["dz"])):
            continue
        if ru["action"] != "allow" or SW_MGMT_SVC.search(ru["svc"]):
            continue
        r = _RuleTable(_DisabledRule(r_real, ru) if not ru["enabled"] else r_real, r_real, ru)
        inbound = ru["sz"] in c.wan_zones and ru["dz"] not in c.wan_zones
        if inbound and ru["any_src"] and ru["any_dst"] and ru["any_svc"]:
            _add(r, "SW-POL-001", f"Access rule allows ANY traffic from {ru['sz']} to {ru['dz']}", "critical",
                 "Firewall policy", ev, "Allow only published services to specific servers.",
                 f"{loc}: delete the rule, or set Destination = server object and Service = the published service only.")
        elif inbound and ru["any_src"] and ru["any_svc"]:
            _add(r, "SW-POL-002", f"Inbound rule allows all services from any source to {ru['dst']}", "high",
                 "Firewall policy", ev, "Restrict the service (and source where possible).",
                 f"{loc}: set Service to the published service only; consider Geo-IP blocking on the rule.")
        elif inbound and ru["any_src"]:
            geo = ru["geo"] or geo_all
            _add(r, "SW-POL-005", f"Inbound rule open to any source address ({ru['svc']} to {ru['dst']})",
                 "low", "Firewall policy",
                 ev + (". Geo-IP country blocking applies to it (global, all connections)" if geo_all else
                       ". Geo-IP filtering is enabled on the rule" if geo else ". No Geo-IP restriction"),
                 "Limit Source to the partners or agents that need the service; Geo-IP only removes whole countries."
                 if geo else "Restrict sources or enable Geo-IP blocking for published services.",
                 f"{loc}: set Source to an address group of the allowed senders" + ("." if geo else ", or enable Geo-IP filtering."))
        elif ru["dz"] in c.wan_zones and ru["any_src"] and ru["any_dst"] and ru["any_svc"]:
            _add(r, "SW-POL-003", f"Unrestricted outbound rule {ru['sz']} -> {ru['dz']} (no egress filtering)", "medium",
                 "Firewall policy", ev, "Restrict outbound services and keep CFS/App Control/IPS on the zone.",
                 f"{loc}: replace Service Any with a group (DNS, HTTP, HTTPS, NTP); deny the rest.")


def sw_services(c: SonicCfg, r):
    """SW-SEC-001..006  Security services (IPS, botnet, Geo-IP, CFS) and zones"""
    if not _truthy(c.flat.get("isIDPEnabled", "")):
        _add(r, "SW-SEC-001", "Intrusion Prevention disabled globally", "high", "Detection",
             f"isIDPEnabled = {c.flat.get('isIDPEnabled', 'unset')}", "Enable IPS and prevent high/medium priority attacks.",
             "Policy > Security Services > Intrusion Prevention: enable, Prevent All for High and Medium priority.")
    for z, d in c.zones.items():
        if not c.zone_live(z) or z in c.VIRTUAL_ZONES:
            continue
        if (z in c.wan_zones or z.upper() in ("LAN", "DMZ")) and not _truthy(d["idp"]) and d["idp"] in ("", "0", "off"):
            _add(r, "SW-SEC-002", f"IPS not enabled on zone {z}", "medium", "Detection", f"zone {z}: zoneObjMyIDPProfile = {d['idp'] or 'unset'}",
                 "Apply IPS to Internet-facing and server zones.", f"Object > Match Objects > Zones > edit {z}: enable Intrusion Prevention.")
    botnet = c.flat.get("botnetBlock", "") == "1" or any(_truthy(v) for v in c.keys_like(r"^peActObjBotnetBlock_\d+$").values())
    if not botnet:
        _add(r, "SW-SEC-003", "Botnet filter not blocking", "medium", "Detection",
             f"botnetBlock = {c.flat.get('botnetBlock', 'unset')}; no security action profile blocks botnets",
             "Block connections to and from known botnet servers.",
             "Policy > Security Services > Botnet Filter: block connections to/from botnet servers on all interfaces.")
    if c.flat.get("geoEnforcement", "") != "1":
        _add(r, "SW-SEC-004", "Geo-IP filter not enforced", "low", "Detection", f"geoEnforcement = {c.flat.get('geoEnforcement', 'unset')}",
             "Block countries you never do business with, especially for VPN and management.",
             "Policy > Security Services > Geo-IP Filter: enable and select countries to block.")
    if not _truthy(c.flat.get("cfsEnabled", "")):
        _add(r, "SW-SEC-005", "Content filtering (CFS) disabled", "low", "Detection", f"cfsEnabled = {c.flat.get('cfsEnabled', 'unset')}",
             "Enable CFS on user zones.", "Policy > Security Services > Content Filter: enable and apply a profile to LAN zones.")
    if c.flat.get("gmsServerEnable", "") == "1":
        _add(r, "SW-MGMT-006", f"Managed by GMS/NSM at {c.flat.get('gmsServerAddr', '?')}", "info", "Management plane",
             "gmsServerEnable = 1", "Confirm the management server is current and access to it is restricted.", "")


def sw_vpn(c: SonicCfg, r):
    """SW-VPN-001..002  SSL VPN and L2TP exposure"""
    if c.flat.get("SslvpnsDnsServer1", "0.0.0.0") not in ("0.0.0.0", "") or c.keys_like(r"^sslvpn.*Enable$|^sslVpnEnable"):
        port = c.flat.get("sslvpnSvcPort", "4433")
        _add(r, "SW-VPN-001", f"SSL VPN configured (port {port})", "medium", "Remote access",
             f"SSL VPN settings present, port {port}",
             "SonicOS SSLVPN has CISA KEV entries (e.g. CVE-2024-40766, CVE-2024-53704). Keep firmware current, "
             "require MFA (TOTP) for SSLVPN users, restrict sources with Geo-IP, and enable account lockout.",
             "Network > SSL VPN > Server Settings: confirm only needed zones; Device > Users > Settings: require TOTP; "
             "Policy > Security Services > Geo-IP Filter: block unused countries on the WAN -> WAN SSLVPN rule.")
    if _truthy(c.flat.get("L2TPServerEnabled", "")):
        _add(r, "SW-VPN-002", "L2TP server enabled (legacy remote access)", "low", "Remote access", "L2TPServerEnabled = on",
             "Prefer SSL VPN or IKEv2 with MFA.", "Network > IPSec VPN > L2TP Server: disable if unused.")


def sw_unverified(c: SonicCfg, r):
    """SW-LOG-001, SW-SNMP-001  Settings whose export keys vary by firmware"""
    comm = {k: v for k, v in c.keys_like(r"snmp.*(comm|getcomm|trapcomm)").items() if v}
    bad = [k for k, v in comm.items() if v.strip().lower() in ("public", "private")]
    if bad and any(_truthy(v) for v in c.keys_like(r"snmp.*enable").values()):
        wan = any(_truthy(f["snmp"]) and f["zone"] in c.wan_zones for f in c.ifaces)
        lan = [f["name"] for f in c.ifaces if _truthy(f["snmp"]) and f["zone"] not in c.wan_zones]
        rule = [ru["name"] for ru in c.rules if ru["enabled"] and ru["action"] == "allow" and "snmp" in ru["svc"].lower()
                and not SW_MGMT_SVC.search(ru["svc"]) and not ru["name"].startswith("Default Access Rule")
                and re.search(r"\bX\d+\b.*IP|Management IP|Primary IP|Firewall", ru["dst"], re.I)]
        if wan:
            sev, where = "critical", "SNMP management is ticked on an Internet-facing interface"
        elif lan or rule:
            sev, where = "high", "SNMP is reachable from " + ", ".join(lan + [f"rule '{x}'" for x in rule])
        else:
            sev, where = "low", ("SNMP management is not ticked on any interface and no rule allows SNMP, so the "
                                 "firewall cannot be queried now")
        _add(r, "SW-SNMP-001", "SNMP community is a well-known default", sev, "SNMP",
             f"{bad[0]} = {comm[bad[0]].strip().lower()}; {where}",
             "If SNMP monitoring isn't used, disable SNMP. Otherwise use SNMPv3 (or a long random community) and allow "
             "SNMP only from the NMS.",
             "Device > Settings > SNMP: disable, or set SNMPv3 users; allow UDP 161 only from the NMS address object.")
    if "logPrefs_alertEmailAddr" in c.flat and not c.flat["logPrefs_alertEmailAddr"].strip():
        _add(r, "SW-LOG-002", "No alert e-mail address set", "low", "Logging", "logPrefs_alertEmailAddr is empty",
             "Critical alerts (attacks, VPN failures, licence expiry) reach nobody unless a SIEM rule covers them.",
             "Device > Log > Automation: set the Alert e-mail address and a mail server.")
    syslog = [v for k, v in c.keys_like(r"syslog.*(server|host|addr|ip)").items() if v.strip() not in ("", "0.0.0.0", "0")]
    if not syslog:
        _add(r, "SW-LOG-001", "Remote syslog server not found in the export (verify)", "info", "Logging",
             "no populated syslog server keys", "Confirm a syslog/SIEM server is configured.",
             "Device > Log > Syslog: add the SIEM server (Syslog format: Enhanced Syslog).")


def _sw_features(c: SonicCfg) -> Dict[str, bool]:
    mgmt_wan = any(f["zone"] in c.wan_zones and (_truthy(f["https"]) or _truthy(f["ssh"])) for f in c.ifaces) or any(
        ru["enabled"] and ru["action"] == "allow" and ru["sz"] in c.wan_zones and SW_MGMT_SVC.search(ru["svc"]) for ru in c.rules)
    return {"ssl_vpn": c.flat.get("SslvpnsDnsServer1", "0.0.0.0") not in ("0.0.0.0", ""),
            "web_ui": True, "admin_on_wan": mgmt_wan, "ssh": any(_truthy(f["ssh"]) for f in c.ifaces),
            "snmp": any(_truthy(f["snmp"]) for f in c.ifaces), "ike_ipsec": bool(c.keys_like(r"^ipsecSaName_|^ipsec.*Name_0$")),
            "radius": any(v.strip() and v.strip() != "0.0.0.0" for v in c.keys_like(r"^radiusSrvrHost_\d+$").values())}


register(Platform(
    id="sonicwall", label="SonicWall SonicOS", kinds="firewall",
    detect=lambda t: sw_decode(t) is not None,
    parse=lambda t: SonicCfg(t),
    hostname=lambda c: c.flat.get("firewallName", "") or c.flat.get("serialNumber", "unknown"),
    version=lambda c: c.version,
    role=lambda c: "firewall",
    features=_sw_features,
    cpe=lambda v: ("sonicwall", "sonicos"),
    version_hint="Confirm the exact firmware from Device > Settings > Firmware and Settings, e.g. 7.3.4-7015.",
    comment="-", ext="txt",
    custom=[sw_management, sw_admin, sw_policies, sw_services, sw_vpn, sw_unverified],
))


# --------------------------------------------------------------------------- #
# Realtek RTL8671-SDK home routers / ONTs (config.xml with <Config_Information_File_8671>)
# Many ISP-branded ADSL/VDSL/GPON routers use this format: a flat list of
# <Value Name="MIB_NAME" Value="..."/> plus repeated <chain chainName="TABLE"> blocks.
# Parsed with regexes, not an XML parser: these exports often contain unescaped characters.
# --------------------------------------------------------------------------- #
RTK_ROOT = re.compile(r"<Config_Information_File(?:_\w+)?\s*>")
RTK_VAL = re.compile(r"<Value\s+Name=\"([^\"]*)\"\s+Value=\"(.*?)\"\s*/>", re.S)
RTK_TOKEN = re.compile(r"<chain\s+chainName=\"([^\"]*)\"\s*>|</chain\s*>|<Value\s+Name=\"([^\"]*)\"\s+Value=\"(.*?)\"\s*/>", re.S)
RTK_WEAK = {"", "admin", "password", "1234", "12345", "123456", "12345678", "root", "user", "guest", "support",
            "default", "superuser", "admin123", "password1", "realtek", "toor"}
RTK_ENC = {"0": ("Open (no encryption)", "critical"), "1": ("WEP", "critical"), "2": ("WPA (TKIP) only", "high"),
           "6": ("WPA/WPA2 mixed mode", "low")}
RTK_RISKY_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 135: "RPC", 139: "NetBIOS", 445: "SMB", 1433: "MSSQL",
                   3306: "MySQL", 3389: "RDP", 5900: "VNC", 8080: "HTTP admin"}
RTK_UI = "In the router's web interface (menu names vary by ISP firmware)"


class RtkCfg:
    def __init__(self, text: str):
        self.flat: Dict[str, str] = {}
        self.tables: Dict[str, List[Dict[str, str]]] = {}
        cur = None
        for m in RTK_TOKEN.finditer(text):
            if m.group(1) is not None:
                cur = {}
                self.tables.setdefault(m.group(1), []).append(cur)
            elif m.group(0).startswith("</chain"):
                cur = None
            else:
                k, v = m.group(2), _rtk_unescape(m.group(3))
                (cur if cur is not None else self.flat)[k] = v
        if not self.flat and not self.tables:
            raise ValueError("no <Value Name=... Value=...> entries found")

    def get(self, *names, default=""):
        for n in names:
            if n in self.flat:
                return self.flat[n].strip()
        return default

    def like(self, pattern) -> Dict[str, str]:
        rx = re.compile(pattern, re.I)
        return {k: v for k, v in self.flat.items() if rx.search(k)}

    @property
    def version(self) -> str:
        for k, v in self.like(r"^(SW|FW|FIRMWARE|SOFTWARE|SYS)_?VER(SION)?$|^RTK_DEVINFO_SWVER$|^OMCI_SW_VER2$|"
                              r"^CWMP_SOFTWARE_VER").items():
            if v.strip():
                return v.strip()
        return ""

    def devinfo(self) -> Dict[str, str]:
        """Manufacturer and model, when the backup records them (TR-069 device info and similar keys)."""
        out = {}
        for key, rx in (("manufacturer", r"(^|_)MANUFACTURER(_?NAME)?$"),
                        ("model", r"(^|_)(MODEL_?NAME|MODEL|PRODUCT_?CLASS)$")):
            for v in self.like(rx).values():
                v = v.strip()
                if 1 < len(v) <= 40 and re.search(r"[A-Za-z0-9]", v):
                    out[key] = v
                    break
        return out

    def wifi(self) -> List[Tuple[str, Dict[str, str]]]:
        """(radio label, entry) for every Wi-Fi network table: MBSSIB_TBL, WLAN_MBSSIB_TBL, WLAN1_MBSSIB_TBL ..."""
        out = []
        for name, rows in self.tables.items():
            m = re.fullmatch(r"(?:WLAN(\d*)_)?MBSSIB_TBL", name)
            if m:
                out += [(f"radio {m.group(1) or '0'}", row) for row in rows]
        return out


def _rtk_unescape(v: str) -> str:
    return (v.replace("&quot;", '"').replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">")
            .replace("&amp;", "&"))


def _int(v, default=-1) -> int:
    try:
        return int(str(v).strip(), 0)
    except (TypeError, ValueError):
        return default


def _rtk_on(v: str) -> bool:
    return _int(v, 0) != 0 or _truthy(v)


def rtk_accounts(c: RtkCfg, r):
    """RTK-AUTH-001..002  Web/console accounts with default or trivial passwords"""
    accounts = []
    for row in c.tables.get("ACCOUNT_TBL", []):
        accounts.append((row.get("userName", ""), row.get("userPassword", "")))
    for u, p in (("USER_NAME", "USER_PASSWORD"), ("SUSER_NAME", "SUSER_PASSWORD")):
        if u in c.flat or p in c.flat:
            accounts.append((c.flat.get(u, ""), c.flat.get(p, "")))
    seen = set()
    for user, pw in accounts:
        if not user or (user, pw) in seen:
            continue
        seen.add((user, pw))
        if pw.strip().lower() in RTK_WEAK or pw.strip().lower() == user.strip().lower():
            _add(r, "RTK-AUTH-001", f"Account '{user}' has a default or trivial password", "critical", "Authentication",
                 f"account {user}: password is empty, equal to the username, or a well-known default (value not shown)",
                 "Set a unique password of 12+ characters. If this is a hidden ISP support account you cannot change, "
                 "ask the ISP to change it and make sure remote access to the router is off.",
                 f"{RTK_UI}: Management (or Maintenance) > User Account / Password: set a new password for '{user}'.")
        elif len(pw) < 10:
            _add(r, "RTK-AUTH-002", f"Account '{user}' has a short password ({len(pw)} characters)", "medium",
                 "Authentication", f"account {user}: password length {len(pw)}",
                 "Use 12 or more characters.", f"{RTK_UI}: Management > User Account / Password: set a longer password for '{user}'.")


def rtk_access(c: RtkCfg, r):
    """RTK-MGMT-001..003  Management services (ACC_TBL: telnet, ftp, tftp, ssh, web, snmp)"""
    rows = c.tables.get("ACC_TBL") or []
    if not rows:
        return
    acc = rows[0]
    for cid, svc, label, sev in (("RTK-MGMT-001", "telnet", "Telnet", "high"), ("RTK-MGMT-002", "tftp", "TFTP", "high"),
                                 ("RTK-MGMT-004", "ftp", "FTP", "medium")):
        v = _int(acc.get(svc, "0"), 0)
        if v:
            _add(r, cid, f"{label} management service enabled", sev, "Management plane",
                 f"ACC_TBL {svc} = {v}" + ("  (WAN flag set: may be reachable from the Internet)" if v & 2 else ""),
                 f"{label} sends credentials in clear text. Turn it off for both LAN and WAN.",
                 f"{RTK_UI}: Security (or Management) > Remote Access / Access Control: untick {label} for LAN and WAN.")
    wan = [lbl for svc, lbl in (("web", "HTTP"), ("https", "HTTPS"), ("ssh", "SSH"), ("snmp", "SNMP"))
           if _int(acc.get(svc, "0"), 0) & 2]
    if wan:
        _add(r, "RTK-MGMT-003", f"Router management may be reachable from the Internet ({', '.join(wan)})", "high",
             "Management plane", "ACC_TBL WAN flag set for: " + ", ".join(wan) +
             "  (flags: 1 = LAN, 2 = WAN; verify on the Remote Access page or with an external port scan)",
             "Allow management from the LAN only. If the ISP needs access it uses TR-069, not the web UI.",
             f"{RTK_UI}: Security > Remote Access / Access Control: untick WAN for {', '.join(wan)}.")


def rtk_wifi(c: RtkCfg, r):
    """RTK-WLAN-001..003  Wi-Fi encryption, passphrase length, WPS"""
    rows = [x for _, x in c.wifi() if x.get("wlanDisabled", "0").strip() in ("0", "")]
    if not rows:
        for pre in ("WLAN_", "WLAN1_"):
            if c.get(pre + "ENCRYPT") and c.get(pre + "DISABLED", default="0") in ("0", ""):
                rows.append({"ssid": c.get(pre + "SSID", "SSID" if pre == "WLAN_" else "", default="SSID"),
                             "encrypt": c.get(pre + "ENCRYPT"), "wpaPSK": c.get(pre + "WPA_PSK")})
    for i, row in enumerate(rows):
        name = row.get("ssid") or f"network {i + 1}"
        enc = row.get("encrypt", "").strip()
        if enc in RTK_ENC:
            what, sev = RTK_ENC[enc]
            _add(r, "RTK-WLAN-001", f"Wi-Fi '{name}' uses {what}", sev, "Wireless",
                 f"MBSSIB_TBL ssid '{name}': encrypt = {enc}",
                 "Use WPA2-PSK (AES) or WPA3; mixed mode keeps TKIP alive for old clients.",
                 f"{RTK_UI}: WLAN > Security: select '{name}', Encryption WPA2 (AES) or WPA3/WPA2, save and reconnect clients.")
        psk = row.get("wpaPSK", "")
        if enc not in ("0", "1") and psk and len(psk) < 12:
            digits = psk.isdigit()
            _add(r, "RTK-WLAN-002", f"Wi-Fi '{name}' passphrase is short ({len(psk)} characters"
                 + (", digits only)" if digits else ")"), "high" if digits else "medium", "Wireless",
                 f"ssid '{name}': passphrase length {len(psk)}" + (", numbers only" if digits else "") + " (value not shown)",
                 "Captured WPA2 handshakes can be cracked offline; use 12+ random characters or a long passphrase.",
                 f"{RTK_UI}: WLAN > Security: set a passphrase of 12+ characters for '{name}'.")
    wps = c.like(r"^(WLAN\d?_)?WSC_DISABLE$")
    on = [f"'{x.get('ssid', '?')}'" for _, x in c.wifi() if x.get("wlanDisabled", "1").strip() == "0"
          and x.get("wsc_disabled", "1").strip() == "0"]
    if (wps and any(v.strip() == "0" for v in wps.values())) or on:
        pins = [v for v in c.like(r"^(WLAN\d?_)?WSC_PIN$").values() if v.strip()]
        default_pin = any(p.strip() in ("12345670", "00000000", "12345678") for p in pins)
        _add(r, "RTK-WLAN-003", "WPS is enabled" + (" with a well-known default PIN" if default_pin else ""),
             "high" if default_pin else "medium", "Wireless",
             (f"WPS on for {', '.join(on)}; " if on else "") + ", ".join(f"{k} = {v}" for k, v in wps.items())
             + ("; WSC_PIN is a published default (value not shown)" if default_pin else ""),
             "WPS PIN mode can be brute-forced (a default PIN needs no guessing) and the push button lets anyone "
             "nearby join. Turn WPS off.", f"{RTK_UI}: WLAN > WPS: disable WPS on every radio.")


def rtk_exposure(c: RtkCfg, r):
    """RTK-NAT-001..003  UPnP, DMZ host, port forwards"""
    upnp = c.like(r"^UPNP(_DAEMON|_ENABLE|_ENABLED)?$")
    if any(_rtk_on(v) for v in upnp.values()):
        _add(r, "RTK-NAT-001", "UPnP is enabled", "medium", "Exposure", ", ".join(f"{k} = {v}" for k, v in upnp.items()),
             "Any device or malware on the LAN can open inbound ports without asking. Turn UPnP off unless a game "
             "console or similar really needs it.", f"{RTK_UI}: Advanced (or Services) > UPnP: disable.")
    if _rtk_on(c.get("DMZ_ENABLE", "DMZ_ENABLED")) and c.get("DMZ_IP", "DMZ_HOST") not in ("", "0.0.0.0"):
        host = c.get("DMZ_IP", "DMZ_HOST")
        _add(r, "RTK-NAT-002", f"DMZ host {host} receives all unsolicited Internet traffic", "high", "Exposure",
             f"DMZ_ENABLE = 1, DMZ host {host}", "Disable the DMZ and forward only the specific ports that host needs.",
             f"{RTK_UI}: Firewall (or NAT) > DMZ: disable.")
    if c.get("PORT_FW_ENABLE", default="1") in ("0",):
        return
    fwd = [x for x in c.tables.get("PORT_FW_TBL", []) if x.get("enable", "1").strip() not in ("0",)]
    risky, other = [], []
    for x in fwd:
        lo = _int(x.get("externalportStart") or x.get("PortStart"), 0)
        hi = _int(x.get("externalportEnd") or x.get("PortEnd"), lo) or lo
        desc = f"{lo}{'-' + str(hi) if hi != lo else ''} -> {x.get('IP', '?')}"
        hits = [n for p, n in RTK_RISKY_PORTS.items() if lo and lo <= p <= hi]
        (risky if hits else other).append(desc + (f" ({'/'.join(hits)})" if hits else ""))
    cols = {"columns": ["External ports", "Forwarded to", "Exposes"]}
    split = lambda d: [d.split(" -> ")[0], d.split(" -> ")[1].split(" (")[0], d.split(" (")[1].rstrip(")") if " (" in d else "-"]  # noqa: E731
    if risky:
        _add(r, "RTK-NAT-003", f"Port forwarding exposes admin/file-sharing services ({len(risky)} rule(s))", "high",
             "Exposure", f"{len(risky)} forwarding rule(s) listed below", "Remove these forwards; reach such services through a VPN instead.",
             f"{RTK_UI}: NAT (or Firewall) > Port Forwarding / Virtual Server: delete the rules listed.",
             table={**cols, "rows": [split(x) for x in risky]})
    if other:
        _add(r, "RTK-NAT-004", f"{len(other)} port-forwarding rule(s) active", "low", "Exposure",
             f"{len(other)} forwarding rule(s) listed below",
             "Keep only forwards you still use; each one exposes a LAN device to the Internet.",
             f"{RTK_UI}: NAT > Port Forwarding / Virtual Server: remove unused rules.",
             table={**cols, "rows": [split(x) for x in other]})


def rtk_services(c: RtkCfg, r):
    """RTK-SNMP-001, RTK-CWMP-001, RTK-FW-001, RTK-LOG-001, RTK-SYS-001"""
    comm = {k: v for k, v in c.like(r"^SNMP.*COMM").items() if v.strip().lower() in ("public", "private")}
    snmp_on = any(_rtk_on(v) for v in c.like(r"^SNMPD?_(ENABLE|ENABLED|DAEMON)$").values()) or \
        any(_int(x.get("snmp", "0"), 0) for x in c.tables.get("ACC_TBL", []))
    if comm and snmp_on:
        _add(r, "RTK-SNMP-001", "SNMP uses a well-known community string", "high", "SNMP", ", ".join(f"{k} = {v}" for k, v in comm.items()),
             "Disable SNMP on a home router, or set a long random community and allow it from the LAN only.",
             f"{RTK_UI}: Management > SNMP: disable, or change the read/write communities.")
    acs = c.get("CWMP_ACS_URL")
    if acs.lower().startswith("http://") and _rtk_on(c.get("CWMP_FLAG", "CWMP_ENABLE", default="1")):
        _add(r, "RTK-CWMP-001", "ISP remote management (TR-069) uses plain HTTP", "medium", "Management plane",
             f"CWMP_ACS_URL = {acs}",
             "TR-069 over HTTP can be intercepted or spoofed on the ISP path. Ask the ISP whether an HTTPS ACS is "
             "available; you usually cannot change this yourself.",
             "Contact the ISP: request TR-069 over HTTPS (or confirm it is restricted to their management network).")
    cu, cp = c.get("CWMP_CONREQ_USERNAME"), c.get("CWMP_CONREQ_PASSWORD")
    if cp and (cp.lower() == cu.lower() or cp.lower() in RTK_WEAK | {"tr-069", "tr069", "cwmp", "acs"}):
        _add(r, "RTK-CWMP-002", "TR-069 connection-request login is a default (username = password)", "medium",
             "Management plane", f"CWMP_CONREQ_USERNAME/PASSWORD set to a default pair (values not shown); "
             f"port {c.get('CWMP_CONREQ_PORT', default='7547')}",
             "Anyone who can reach the router's TR-069 port can make it contact the ACS. Ask the ISP to set a unique "
             "connection-request password, and check from outside that port 7547 is closed or filtered.",
             "Contact the ISP: request a unique TR-069 connection-request password; verify with an external port scan.")
    dos = c.like(r"^DOS_ENABLED?$")
    if dos and all(_int(v, 0) == 0 for v in dos.values()):
        _add(r, "RTK-FW-001", "Firewall DoS protection is off", "low", "Firewall", ", ".join(f"{k} = {v}" for k, v in dos.items()),
             "Turn on SYN-flood and port-scan protection.", f"{RTK_UI}: Firewall > DoS (or Attack Protection): enable.")
    logs = [v for v in c.like(r"SYSLOG.*(SERVER|IP|ADDR|HOST)").values() if v.strip() not in ("", "0.0.0.0", "0")]
    if not logs:
        _add(r, "RTK-LOG-001", "No remote syslog server", "info", "Logging", "no remote syslog address set",
             "Optional at home: send logs to a syslog server or SIEM to keep a record of sign-ins and attacks.",
             f"{RTK_UI}: Management > System Log: enable remote logging to your log server.")
    secret_rows = sum(1 for t in ("ATM_VC_TBL", "ACCOUNT_TBL") for x in c.tables.get(t, [])
                      if (x.get("pppPasswd") or x.get("userPassword") or "").strip()) + \
        sum(1 for _, x in c.wifi() if x.get("wpaPSK", "").strip()) + \
        sum(1 for k in ("USER_PASSWORD", "SUSER_PASSWORD", "CWMP_ACS_PASSWORD") if c.get(k))
    if secret_rows:
        _add(r, "RTK-SYS-001", "This backup holds Wi-Fi, ISP and admin passwords in plain text", "info", "Tool",
             f"{secret_rows} entries with stored passwords (values not shown)",
             "Keep the file private; never post it online or send it to support. Delete copies you no longer need.", "")
    _add(r, "RTK-SYS-002", "Firmware comes from the ISP; vulnerabilities aren't tracked in NVD", "info", "Firmware",
         "Realtek RTL8671-based ISP firmware",
         "Ask the ISP for the latest firmware and its security notes, and replace the router if it no longer gets updates.", "")


def _rtk_features(c: RtkCfg) -> Dict[str, bool]:
    acc = (c.tables.get("ACC_TBL") or [{}])[0]
    return {"web_ui": True, "admin_on_wan": any(_int(acc.get(s, "0"), 0) & 2 for s in ("web", "https", "ssh", "telnet")),
            "upnp": any(_rtk_on(v) for v in c.like(r"^UPNP(_DAEMON|_ENABLE|_ENABLED)?$").values()),
            "wps": any(v.strip() == "0" for v in c.like(r"^(WLAN\d?_)?WSC_DISABLE$").values()),
            "tr069": bool(c.get("CWMP_ACS_URL")),
            "telnet": bool(_int(acc.get("telnet", "0"), 0)), "snmp": bool(_int(acc.get("snmp", "0"), 0))}


register(Platform(
    id="realtek_router", label="Realtek-based home router / ONT", kinds="home router, ONT",
    detect=lambda t: bool(RTK_ROOT.search(t[:4096])),
    parse=lambda t: RtkCfg(t),
    hostname=lambda c: c.get("SNMP_SYS_NAME", "DEVICE_NAME", "HOST_NAME", default="home-router") or "home-router",
    version=lambda c: c.version,
    role=lambda c: "router",
    features=_rtk_features,
    cpe=lambda v: None,
    version_hint=("ISP-customised firmware (e.g. E2022-ACT4.4R) built on the Realtek SDK. NVD doesn't track ISP firmware; "
                  "add the router's manufacturer and model under More information needed to list its known CVEs."),
    devinfo=lambda c: c.devinfo(),
    comment="-", ext="txt",
    custom=[rtk_accounts, rtk_access, rtk_wifi, rtk_exposure, rtk_services],
))



# --------------------------------------------------------------------------- #
# Aruba Instant On 1930 / 1960 switches (local-management CLI export)
# Header: config-file-header / <serial> / vInstantOn_1930_<release> / SKU Description "..."
# --------------------------------------------------------------------------- #
IO_HEAD = re.compile(r"\A\s*config-file-header\s*\n.*?\n\s*vInstantOn_\d+_", re.S)


def _der_dates(pem_body: str) -> List[str]:
    """notBefore/notAfter of a PEM certificate as YYYY-MM-DD (UTCTime/GeneralizedTime scan, no ASN.1 library)."""
    import base64 as b64
    try:
        der = b64.b64decode(re.sub(r"\s+", "", pem_body))
    except ValueError:
        return []
    out = []
    for m in re.finditer(rb"\x17\x0d(\d{12})Z|\x18\x0f(\d{14})Z", der):
        if m.group(1):
            y = int(m.group(1)[:2]); y += 2000 if y < 50 else 1900
            out.append(f"{y:04d}-{m.group(1)[2:4].decode()}-{m.group(1)[4:6].decode()}")
        else:
            g = m.group(2).decode()
            out.append(f"{g[:4]}-{g[4:6]}-{g[6:8]}")
        if len(out) == 2:
            break
    return out


def smb_checks(c: LineCfg, r, fam: dict):
    """Shared checks for the 'config-file-header' CLI family (Cisco Small Business / Business, Aruba Instant On)."""
    import datetime as _dt
    P, ui, cli = fam["prefix"], fam["ui"], fam["cli"]
    users = [(m.group(1), m.group(2)) for _, _, m in c.iter(r"username (\S+) password \S+ \S+ privilege (\d+)")]
    if not c.has(r"(radius|tacacs)-server host"):
        _add(r, f"{P}-AUTH-001", "No central authentication for switch administrators", "low", "Authentication",
             "Local accounts only (listed below)" if users else "no RADIUS/TACACS+ server configured",
             "Give each administrator a named account (or RADIUS/TACACS+) so changes can be traced to a person.",
             ("radius-server host <RADIUS-IP> key <KEY>\naaa authentication login default radius local" if cli else
              f"{ui}: Management > Users: add named administrator accounts; remove the shared one."),
             table={"columns": ["Account", "Privilege"], "rows": [[u, p] for u, p in users]})
    if not c.has(r"(sntp|ntp) server") and not c.has(r"clock source (sntp|ntp)"):
        _add(r, f"{P}-LOG-002", "No time server: log timestamps drift", "medium", "Logging",
             "No SNTP server is configured" + (" ('no clock source sntp')" if c.has(r"no clock source sntp") else ""),
             "Without NTP the switch clock drifts and its syslog events can't be correlated in the SIEM.",
             "clock source sntp\nsntp unicast client enable\nsntp server <NTP-IP>" if cli else
             f"{ui}: System > Time: enable SNTP and add the internal NTP server.")
    if not c.has(r"logging host"):
        _add(r, f"{P}-LOG-001", "No remote syslog server", "medium", "Logging", "no 'logging host' line",
             "Send logs to the SIEM.", "logging host <SYSLOG-IP>" if cli else f"{ui}: Logging: add the syslog server.")
    for n, l, m in c.iter(r"snmp-server community (\S+)"):
        comm = m.group(1).strip('"').lower()
        if re.fullmatch(DEFAULTS, comm):
            _add(r, f"{P}-SNMP-001", f"SNMP community is a well-known default ('{comm}')", "high", "SNMP",
                 f"snmp-server community {comm}", "Remove it, or use SNMPv3 limited to the NMS.",
                 f"no snmp-server community {comm}" if cli else f"{ui}: SNMP: delete the community; configure SNMPv3.", n)
    vlans = {m.group(1) for _, _, m in c.iter(r"interface vlan (\d+)")}
    for n, l, m in c.iter(r"ip address (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)"):
        prev = [x for x in c.lines if x[0] < n and x[1].startswith("interface vlan")]
        mgmt = prev[-1][1].split()[-1] if prev else "?"
        if mgmt == "1" and len(vlans) > 1:
            _add(r, f"{P}-MGMT-001", "Switch management sits on the default VLAN 1 with user traffic", "low", "Management plane",
                 f"interface vlan 1 ip address {m.group(1)}/{m.group(2)}; user VLANs {', '.join(sorted(vlans - {'1'}))} also exist",
                 "Put the management address on a dedicated management VLAN that only admin hosts can reach.",
                 f"{ui}: create a management VLAN, move the switch IP to it, restrict access to it on the firewall.", n)
        break
    # port mirroring: one finding, one row per source
    dests = {m.group(1): m.group(2) for _, _, m in c.iter(r"monitor session (\d+) destination interface (\S+)")}
    mirror = [[m.group(1), f"{m.group(2)} {m.group(3)}", (m.group(4) or "both").strip(), dests.get(m.group(1), "?")]
              for _, _, m in c.iter(r"monitor session (\d+) source (vlan|interface) (\S+)\s*(rx|tx|both)?")]
    if mirror:
        _add(r, f"{P}-MON-001", f"Port mirroring copies traffic from {len(mirror)} source(s) to "
             f"{', '.join(sorted(set(dests.values())) or ['?'])}", "info", "Monitoring",
             f"{len(dests) or 1} mirroring session(s), sources listed below",
             "Everything on these sources is visible on the destination port. Confirm only the IDS/NDR sensor is "
             "connected there and the port is physically secured.", "",
             table={"columns": ["Session", "Source", "Direction", "Destination"], "rows": mirror})
    expired, today = [], _dt.date.today().isoformat()
    for blk in re.finditer(r"crypto certificate (\d+) import.*?-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", c.text, re.S):
        d = _der_dates(blk.group(2))
        if len(d) == 2 and d[1] < today:
            expired.append([blk.group(1), d[0], d[1]])
    if expired:
        _add(r, f"{P}-MGMT-002", "Web management HTTPS certificate has expired", "low", "Management plane",
             f"{len(expired)} expired certificate(s) listed below",
             "Browsers then show warnings that admins learn to click through. Generate a new certificate (ideally from "
             "the internal CA) for the management address.",
             f"{ui}: Security > Certificates: generate or import a new certificate and make it active.",
             table={"columns": ["Certificate", "Valid from", "Expired on"], "rows": expired})
    keys = len(re.findall(r"BEGIN (?:SSH2|RSA) PRIVATE KEY", c.text))
    if keys:
        _add(r, f"{P}-SYS-001", f"This export contains {keys} private keys (SSH and HTTPS)", "info", "Tool",
             f"{keys} private key blocks (not shown)",
             "Anyone holding the file can impersonate the switch's SSH and web interfaces. Keep it as private as the "
             "admin password; regenerate the keys if the file has been shared.", "")
    dns = [m.group(1) for _, _, m in c.iter(r"ip name-server\s+(.+)")]
    if dns and any(re.search(r"\b(8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|4\.2\.2\.\d|9\.9\.9\.9)\b", d) for d in dns):
        _add(r, f"{P}-DNS-001", "Switch uses public DNS resolvers", "info", "Services", f"ip name-server {dns[0]}",
             "Internal DNS keeps lookups logged and filtered; public resolvers bypass that.", "")
    if not cli:
        return
    if c.has(r"snmp-server server") and not c.has(r"snmp-server (community|user) "):
        _add(r, f"{P}-SNMP-002", "SNMP agent enabled but no community or SNMPv3 user is configured", "low", "SNMP",
             "snmp-server server", "Turn the agent off if nothing polls the switch; otherwise configure SNMPv3.",
             "no snmp-server server")
    # ---- full CLI (Cisco Small Business / Business): settings the web UI hides
    if c.has(r"ip telnet server"):
        _add(r, f"{P}-MGMT-003", "Telnet management enabled", "high", "Management plane", "ip telnet server",
             "Telnet sends credentials in clear text. Use SSH.", "no ip telnet server")
    if not c.has(r"no ip http server"):
        _add(r, f"{P}-MGMT-004", "Web management over cleartext HTTP is enabled (factory default)", "medium",
             "Management plane", "no 'no ip http server' line, so the HTTP web UI is on",
             "Admin passwords cross the network unencrypted. Use HTTPS only.",
             "ip http secure-server\nno ip http server")
    if c.has(r"no passwords complexity enable"):
        _add(r, f"{P}-AUTH-002", "Password complexity rules are disabled", "medium", "Authentication",
             "no passwords complexity enable", "Re-enable complexity rules for local passwords.", "passwords complexity enable")
    if c.has(r"ip ssh password-auth") and c.has(r"ip ssh server"):
        pass                                     # normal: SSH with passwords; key-only is a hardening option
    sshkeys = []
    for m in re.finditer(r"user-key (\S+) (\S+)\n(.*?)\n\s*exit", c.text, re.S):
        tail = re.findall(r"key-string row .*?\s([^\s]+@[^\s]+)\s*$", m.group(3), re.M)
        sshkeys.append([m.group(1), m.group(2).upper(), tail[-1] if tail else "-"])
    if sshkeys:
        _add(r, f"{P}-AUTH-003", f"{len(sshkeys)} SSH public key(s) can log in without a password", "info",
             "Authentication", "Keys listed below (key comment shows where each key was generated)",
             "Check each key belongs to a current administrator's own machine; remove keys of people who left or keys "
             "shared between people.", "crypto key pubkey-chain ssh\n no user-key <USER> rsa",
             table={"columns": ["Switch account", "Key type", "Key comment (owner)"], "rows": sshkeys})
    if c.has(r"bonjour interface range"):
        _add(r, f"{P}-SVC-001", "Bonjour (mDNS) advertises the switch on the network", "low", "Services",
             c.first(r"(bonjour interface range .+)") or "bonjour enabled",
             "mDNS announces the switch and its web UI to every host on that VLAN. Disable it unless a tool needs it.",
             "no bonjour service enable")
    empty = [m.group(1) for m in re.finditer(r"^ip access-list (?:extended )?(\S+)\s*\n\s*exit\s*$", c.text, re.M)]
    if empty:
        _add(r, f"{P}-ACL-001", f"Empty access list{'s' if len(empty) > 1 else ''}: {', '.join(empty)}", "info",
             "Access control", f"{len(empty)} ACL(s) defined with no entries",
             "An empty ACL suggests an unfinished change; check whether it was meant to block something.", "")
    if not c.has(r"ip dhcp snooping"):
        _add(r, f"{P}-L2-001", "DHCP snooping not enabled", "low", "Layer 2", "no 'ip dhcp snooping' line",
             "On access switches, DHCP snooping stops rogue DHCP servers from redirecting users.",
             "ip dhcp snooping\nip dhcp snooping vlan <USER-VLANS>\ninterface <UPLINK>\n ip dhcp snooping trusted")
    if not c.has(r"banner (login|motd|exec)"):
        _add(r, f"{P}-AUTH-004", "No login banner", "low", "Governance", "no 'banner login' / 'banner motd'",
             "Add an authorised-use banner.", "banner login ^\nAuthorised access only. Activity is logged.\n^")


def io_checks(c: LineCfg, r):
    """IO-*  Aruba Instant On 1930/1960"""
    smb_checks(c, r, {"prefix": "IO", "ui": "Instant On web UI", "cli": False})


def csb_checks(c: LineCfg, r):
    """CSB-*  Cisco Small Business / Cisco Business switches"""
    smb_checks(c, r, {"prefix": "CSB", "ui": "Switch web UI", "cli": True})


CSB_HEAD = re.compile(r"\A\s*config-file-header\s*\n.*?\n\s*v\d+\.\d+\.\d+", re.S)


IO_SKU = re.compile(r'^\s*!?\s*(?:SKU|System) Description\s+"(Aruba Instant On|HPE (?:Aruba )?(?:Networking )?Instant On|'
                    r'Instant On)\s+(1[89]\d0\b.*?)(?:\s+Switch)?(?:\s+(J[A-Z]\d{3}[A-Z]))?(?:,[^"]*)?"', re.M)
IO_LEGACY = re.compile(r'^!System Software Version\s+"InstantOn_(\d{4})_(\d+(?:\.\d+)+)"', re.M)


def io_version(c) -> str:
    """Release as HPE writes it: header 'vInstantOn_1930_2.8.0.0 (17)' is release 2.8.0.17 (2.x numbering);
    3.x releases are named with three parts (3.3.2), so the build number is not appended there."""
    m = re.search(r"vInstantOn_\d+_(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?(?:\s*\((\d+)\))?", c.text[:2000])
    if not m:
        m2 = IO_LEGACY.search(c.text[:3000])
        return m2.group(2) if m2 else ""
    a, b, d, e, build = m.groups()
    if int(a) >= 3:
        return f"{a}.{b}.{d}" + (f".{e}" if e and e != "0" else "")
    if (e in (None, "0")) and build:
        return f"{a}.{b}.{d}.{build}"
    return ".".join(x for x in (a, b, d, e) if x is not None)


def io_devinfo(c) -> Dict[str, str]:
    """Model, part number and series from the SKU Description line (2.x+) or System Description (1.x)."""
    out = {}
    m = IO_SKU.search(c.text[:4000])
    if m:
        out = {"manufacturer": m.group(1), "model": m.group(2).strip(), "sku": m.group(3) or ""}
    s = re.search(r"vInstantOn_(\d{4})_|InstantOn_(\d{4})_", c.text[:3000])
    if s:
        out["series"] = s.group(1) or s.group(2)
    elif out.get("model"):
        out["series"] = out["model"].split()[0]
    return {k: v for k, v in out.items() if v}


def io_all_checks(c: LineCfg, r):
    """IO-*  2.x/3.x exports get the full check set; 1.x exports a coverage note."""
    if IO_HEAD.search(c.text[:2000]):
        io_checks(c, r)
    else:
        io_legacy_checks(c, r)


def io_legacy_checks(c: LineCfg, r):
    """Instant On 1.x exports use a different command syntax: only identify the device and firmware."""
    if IO_LEGACY.search(c.text[:3000]) and not IO_HEAD.search(c.text[:2000]):
        _add(r, "IO-SYS-010", "Instant On 1.x configuration export: configuration checks not run", "info", "Coverage",
             f"Firmware {r.version or 'unknown'} (1.x export format)",
             "This export comes from 1.x firmware, which uses a different command syntax from the 2.x/3.x files the "
             "IO-* checks read. The firmware vulnerability check still runs. Upgrade the switch (1.x is several "
             "major releases old) and export the configuration again for the full check set.")


register(Platform(
    id="aruba_instant_on", label="Aruba Instant On 1930/1960", kinds="switch",
    detect=lambda t: bool(IO_HEAD.search(t[:2000]) or IO_LEGACY.search(t[:3000])),
    parse=lambda t: LineCfg(t),
    hostname=lambda c: (c.first(r'hostname "?([^"\s]+)"?') or "instant-on"),
    version=io_version,
    role=lambda c: "switch",
    features=lambda c: {"web_ui": True, "snmp": c.has(r"snmp-server community"), "ssh": True},
    cpe=lambda v: None,                         # per model: see moreinfo.cpe_candidates (from the SKU line)
    version_hint="Release is read from the header ('vInstantOn_1930_2.8.0.0 (17)' is release 2.8.0.17). "
                 "Vulnerabilities are matched in NVD for the exact model on the SKU Description line, and against "
                 "HPE Instant On security advisories for the switch series.",
    comment="!", ext="txt",
    devinfo=io_devinfo,
    custom=[io_all_checks],
))


register(Platform(
    id="cisco_sb", label="Cisco Business / Small Business switch", kinds="switch",
    detect=lambda t: bool(CSB_HEAD.search(t[:2000])) and not IO_HEAD.search(t[:2000]),
    parse=lambda t: LineCfg(t),
    hostname=lambda c: c.first(r"hostname (\S+)") or "switch",
    version=lambda c: c.first(r"v(\d+\.\d+\.\d+(?:\.\d+)?)\b"),
    role=lambda c: "switch",
    features=lambda c: {"web_ui": not c.has(r"no ip http server") or c.has(r"ip http secure-server"),
                        "telnet": c.has(r"ip telnet server"), "ssh": c.has(r"ip ssh server"),
                        "snmp": c.has(r"snmp-server (server|community)")},
    cpe=lambda v: None,
    version_hint="Series 250/350/550 (Sx or CBS). NVD names these per model, e.g. cisco:sg350-28_firmware or "
                 "cisco:cbs350-24t-4g_firmware. Add the model under More information needed to check vulnerabilities.",
    comment="!", ext="txt", prologue="configure", epilogue="end\ncopy running-config startup-config",
    custom=[csb_checks],
))

# --------------------------------------------------------------------------- #
# HPE / H3C Comware 5 and 7 (FlexNetwork 5130/5140/5510/5940, H3C S-series)
# --------------------------------------------------------------------------- #
COMWARE = re.compile(r"^\s*version \d+\.\d+(?:\.\d+)?,\s*(?:Release|ESS|Feature|Alpha|Beta)\b", re.M)


def cw_checks(c: LineCfg, r):
    """CW-AUTH-002  VTY lines without authentication"""
    for n, l, m in c.iter(r"(line|user-interface) vty (\d+ \d+)"):
        block = []
        for nn, ll in c.lines:
            if nn <= n:
                continue
            if ll.startswith(("line ", "user-interface ", "#")):
                break
            block.append(ll)
        if any(x.startswith("authentication-mode none") for x in block):
            _add(r, "CW-AUTH-002", f"Remote CLI (vty {m.group(2)}) needs no login", "critical", "Authentication",
                 f"{l}: authentication-mode none", "Require scheme (AAA) authentication on every vty line.",
                 f"{m.group(1)} vty {m.group(2)}\n authentication-mode scheme", n)


register(Platform(
    id="hpe_comware", label="HPE / H3C Comware", kinds="switch, router",
    detect=lambda t: bool(COMWARE.search(t[:4000])),
    parse=lambda t: LineCfg(t),
    hostname=lambda c: c.first(r"sysname (\S+)"),
    version=lambda c: c.first(r"version (\d+\.\d+(?:\.\d+)?, (?:Release|ESS|Feature) \S+)"),
    role=lambda c: "switch",
    features=lambda c: {"telnet": c.has(r"telnet server enable"), "web_ui": c.has(r"ip https? enable"),
                        "ssh": c.has(r"ssh server enable"), "snmp": c.has(r"snmp-agent")},
    cpe=lambda v: None,
    version_hint="Comware release, e.g. 7.1.070 Release 3506P11. Check HPE/H3C security bulletins for the model.",
    comment="#", prologue="system-view", epilogue="return\nsave force",
    rules=[
        Rule("CW-MGMT-001", "high", "Management plane", "Telnet server enabled", "present", r"telnet server enable",
             "Telnet sends credentials in clear text. Use SSH.", "undo telnet server enable\nssh server enable"),
        Rule("CW-MGMT-002", "medium", "Management plane", "Web management over cleartext HTTP enabled", "present",
             r"ip http enable", "Use HTTPS only, or turn the web UI off.", "undo ip http enable\nip https enable"),
        Rule("CW-SNMP-001", "critical", "SNMP", "SNMP community is a well-known default ('{1}')", "present",
             r"snmp-agent community (read|write) (?:simple |cipher )?" + DEFAULTS + r"\b",
             "Remove it; use SNMPv3 limited to the NMS.", "undo snmp-agent community {1}"),
        Rule("CW-SNMP-002", "high", "SNMP", "SNMP write community configured", "present",
             r"snmp-agent community write ", "SNMP write access lets anyone with the string change the device.",
             "undo snmp-agent community <WRITE-COMMUNITY>"),
        Rule("CW-AUTH-001", "high", "Authentication", "Local user password stored in clear text", "present",
             r"password simple ", "Store passwords hashed.", "local-user <USER>\n password hash <NEW-PASSWORD>"),
        Rule("CW-LOG-001", "medium", "Logging", "No remote syslog server", "absent", r"info-center loghost ",
             "Send logs to the SIEM.", "info-center enable\ninfo-center loghost <SYSLOG-IP>", ev="no 'info-center loghost'"),
        Rule("CW-LOG-002", "medium", "Logging", "No NTP server", "absent", r"ntp-service (unicast-server|enable)",
             "Synchronise time.", "clock protocol ntp\nntp-service enable\nntp-service unicast-server <NTP-IP>", ev="no ntp-service"),
        Rule("CW-AUTH-003", "low", "Authentication", "No central AAA (RADIUS/HWTACACS)", "absent",
             r"(radius|hwtacacs) scheme ", "Authenticate admins centrally with local fallback.",
             "radius scheme ADMIN\n primary authentication <RADIUS-IP>\n key authentication simple <KEY>", ev="no radius/hwtacacs scheme"),
        Rule("CW-AUTH-004", "low", "Governance", "No login banner", "absent", r"header (motd|login|legal)",
             "Add an authorised-use banner.", "header motd %Authorised access only. Activity is logged.%", ev="no 'header motd'"),
    ],
    custom=[cw_checks],
))

# --------------------------------------------------------------------------- #
# Ruckus / Brocade ICX (FastIron)
# --------------------------------------------------------------------------- #
register(Platform(
    id="ruckus_icx", label="Ruckus ICX (FastIron)", kinds="switch",
    detect=lambda t: bool(re.search(r"^ver \d{2}\.\d+\.\d+\w*\s*$", t[:3000], re.M)
                          and re.search(r"^(stack unit|module \d|hostname|vlan \d)", t, re.M)),
    parse=lambda t: LineCfg(t),
    hostname=lambda c: c.first(r"hostname (\S+)"),
    version=lambda c: c.first(r"ver (\d{2}\.\d+\.\d+\w*)"),
    role=lambda c: "switch",
    features=lambda c: {"telnet": c.has(r"telnet server"), "web_ui": c.has(r"web-management"),
                        "snmp": c.has(r"snmp-server community"), "ssh": True},
    cpe=lambda v: None,
    version_hint="FastIron release, e.g. 08.0.95. Check Ruckus security bulletins for the model.",
    comment="!", prologue="configure terminal", epilogue="end\nwrite memory",
    rules=[
        Rule("ICX-MGMT-001", "high", "Management plane", "Telnet server enabled", "present", r"telnet server",
             "Telnet sends credentials in clear text. Use SSH.", "no telnet server"),
        Rule("ICX-MGMT-002", "medium", "Management plane", "Web management over cleartext HTTP enabled", "present",
             r"web-management http\b", "Use HTTPS only.", "no web-management http\nweb-management https"),
        Rule("ICX-SNMP-001", "critical", "SNMP", "SNMP community is a well-known default ('{0}')", "present",
             r"snmp-server community (?:\d )?" + DEFAULTS + r"\b", "Remove it; use SNMPv3 limited to the NMS.",
             "no snmp-server community {0}"),
        Rule("ICX-LOG-001", "medium", "Logging", "No remote syslog server", "absent", r"logging host ",
             "Send logs to the SIEM.", "logging host <SYSLOG-IP>", ev="no 'logging host'"),
        Rule("ICX-LOG-002", "medium", "Logging", "No NTP server", "absent", r"(server \d|sntp server )",
             "Synchronise time.", "ntp\n server <NTP-IP>", ev="no ntp/sntp server"),
        Rule("ICX-AUTH-001", "low", "Authentication", "No central AAA (RADIUS/TACACS+)", "absent",
             r"(radius|tacacs)-server host ", "Authenticate admins centrally with local fallback.",
             "radius-server host <RADIUS-IP> auth-port 1812 acct-port 1813 default key <KEY>\naaa authentication login default radius local",
             ev="no radius/tacacs host"),
        Rule("ICX-AUTH-002", "medium", "Authentication", "No enable (super-user) password", "absent",
             r"enable super-user-password ", "Protect privileged mode.", "enable super-user-password <STRONG-PASSWORD>",
             ev="no 'enable super-user-password'"),
        Rule("ICX-AUTH-003", "low", "Governance", "No login banner", "absent", r"banner (motd|exec|incoming)",
             "Add an authorised-use banner.", "banner motd ^\nAuthorised access only. Activity is logged.\n^", ev="no banner"),
    ],
))

# --------------------------------------------------------------------------- #
# Dell EMC SmartFabric OS10 and Networking OS9 (FTOS)
# --------------------------------------------------------------------------- #
for _did, _label, _rx in (("dell_os10", "Dell EMC SmartFabric OS10", r"^! Version 10\.\d"),
                          ("dell_os9", "Dell EMC Networking OS9", r"^! Version 9\.\d")):
    register(Platform(
        id=_did, label=_label, kinds="switch",
        detect=(lambda rx: lambda t: bool(re.search(rx, t[:3000], re.M)))(_rx),
        parse=lambda t: LineCfg(t),
        hostname=lambda c: c.first(r"hostname (\S+)"),
        version=lambda c: c.first(r"! Version (\S+)"),
        role=lambda c: "switch",
        features=lambda c: {"telnet": c.has(r"ip telnet server enable"), "snmp": c.has(r"snmp-server community"),
                            "ssh": True, "web_ui": c.has(r"ip http")},
        cpe=lambda v: None,
        version_hint="Release from 'show version'. Check Dell security advisories (DSA) for the model.",
        comment="!", prologue="configure terminal", epilogue="end\nwrite memory",
        rules=[
            Rule("DELL-MGMT-001", "high", "Management plane", "Telnet server enabled", "present", r"ip telnet server enable",
                 "Telnet sends credentials in clear text. Use SSH.", "no ip telnet server enable"),
            Rule("DELL-SNMP-001", "critical", "SNMP", "SNMP community is a well-known default ('{0}')", "present",
                 r"snmp-server community " + DEFAULTS + r"\b", "Remove it; use SNMPv3 limited to the NMS.",
                 "no snmp-server community {0}"),
            Rule("DELL-LOG-001", "medium", "Logging", "No remote syslog server", "absent", r"logging (server|host|\d+\.)",
                 "Send logs to the SIEM.", "logging server <SYSLOG-IP>", ev="no logging server"),
            Rule("DELL-LOG-002", "medium", "Logging", "No NTP server", "absent", r"ntp server ",
                 "Synchronise time.", "ntp server <NTP-IP>", ev="no 'ntp server'"),
            Rule("DELL-AUTH-001", "low", "Authentication", "No central AAA (RADIUS/TACACS+)", "absent",
                 r"(radius|tacacs)-server host ", "Authenticate admins centrally with local fallback.",
                 "radius-server host <RADIUS-IP> key <KEY>\naaa authentication login default group radius local",
                 ev="no radius/tacacs host"),
            Rule("DELL-AUTH-002", "low", "Governance", "No login banner", "absent", r"banner (login|motd|exec)",
                 "Add an authorised-use banner.", "banner login %\nAuthorised access only. Activity is logged.\n%", ev="no banner"),
        ],
    ))
