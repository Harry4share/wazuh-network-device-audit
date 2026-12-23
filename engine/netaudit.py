#!/usr/bin/env python3
"""
netaudit - security configuration auditor for network infrastructure
(routers, switches, firewalls, wireless access points / controllers).

Platforms supported:
  * Cisco IOS / IOS-XE  - routers, L2/L3 switches, autonomous APs
  * Fortinet FortiOS    - FortiGate firewalls incl. wireless controller
  * OPNsense            - config.xml (legacy and 26.x MVC firewall rules)
  * pfSense CE / Plus   - config.xml backup
  * Open vSwitch        - snapshot produced by collectors/collect-ovs.sh

Modes:
  audit (default)   Parses exported configuration files. Sends nothing to devices.
  --probe           Light network checks (management ports, SSH protocol version,
                    default SNMP communities). Only against devices you are
                    authorised to test; requires --authorized.

Python 3.8+, standard library only.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import html
import json
import os
import random
import re
import shlex
import signal
import socket
import sys
import urllib.request
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Callable, Dict, List, Optional

__version__ = "0.8.1"

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEV_WEIGHT = {"critical": 25, "high": 10, "medium": 4, "low": 1, "info": 0}
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
DEFAULT_COMMUNITIES = {
    "public", "private", "cisco", "community", "snmp", "admin", "manager",
    "secret", "test", "default", "read", "write", "monitor", "snmpd",
}


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    category: str
    evidence: str
    recommendation: str
    line: Optional[int] = None
    fix: str = ""
    table: Optional[dict] = None          # {"columns": [...], "rows": [[...], ...]}: affected items, one per row
    controls: Optional[dict] = None       # {"nist": [...], "pci": [...], "iso": [...], "cis": [...]} (compliance.py)
    accepted: Optional[dict] = None       # risk acceptance (risks.py): owner, reason, expires, expired

    def evidence_full(self) -> str:
        """Evidence plus the affected-items table flattened to text (CSV/JSONL/CLI)."""
        if not self.table or not self.table.get("rows"):
            return self.evidence
        cols = self.table.get("columns", [])
        rows = ["; ".join(f"{c}: {v}" for c, v in zip(cols, row) if str(v).strip()) for row in self.table["rows"]]
        return f"{self.evidence} | " + " || ".join(rows)


@dataclass
class DeviceReport:
    source: str
    vendor: str
    hostname: str = "unknown"
    model: str = ""
    version: str = ""
    findings: List[Finding] = field(default_factory=list)
    role: str = ""
    features: Dict[str, bool] = field(default_factory=dict)
    vulns: List[dict] = field(default_factory=list)
    cpe: str = ""
    feed_note: str = ""
    devinfo: Dict[str, str] = field(default_factory=dict)

    def add(self, check_id, title, severity, category, evidence, recommendation, line=None):
        self.findings.append(Finding(check_id, title, severity, category,
                                     evidence, recommendation, line))

    @property
    def score(self) -> int:
        """Accepted risks (valid acceptance) no longer lower the score; they stay in the report."""
        return max(0, 100 - sum(SEV_WEIGHT[f.severity] for f in self.findings
                                if not (f.accepted and not f.accepted.get("expired"))))

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 75 else "C" if s >= 60 else "D" if s >= 40 else "F"

    def counts(self) -> Dict[str, int]:
        c = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            c[f.severity] += 1
        return c

    def sort(self):
        self.findings.sort(key=lambda f: (-SEV_RANK[f.severity], f.check_id))

    def to_dict(self):
        return {
            "source": self.source, "vendor": self.vendor, "hostname": self.hostname,
            "model": self.model, "version": self.version, "score": self.score,
            "grade": self.grade, "counts": self.counts(), "role": self.role,
            "accepted": sum(1 for f in self.findings if f.accepted and not f.accepted.get("expired")),
            "features": self.features, "cpe": self.cpe, "feed_note": self.feed_note,
            "findings": [asdict(f) for f in self.findings], "vulns": self.vulns,
            **({"coverage": self.coverage} if getattr(self, "coverage", None) else {}),
            **({"checks": self.checks} if getattr(self, "checks", None) else {}),
        }


_SECRET_RE = re.compile(
    r"(\b(?:password|secret|key-string|key|community|psksecret|passwd|passphrase)\b\s+"
    r"(?:ENC\s+)?(?:\d{1,2}\s+)?)(\"[^\"]*\"|\S+)", re.I)


_WEPKEY_RE = re.compile(
    r"(\bkey\s+\d+\s+size\s+\S+\s+(?:\d\s+)?|\bwpa-psk\s+(?:ascii|hex)\s+(?:\d\s+)?|"
    r"\bauthentication-key\s+\d+\s+\S+\s+)(\S+)", re.I)


def redact(s: str) -> str:
    """Mask secrets so evidence can go into client reports safely."""
    s = _WEPKEY_RE.sub(lambda m: m.group(1) + "<redacted>", s)
    return _SECRET_RE.sub(lambda m: m.group(0) if m.group(2) in ("size", "<redacted>")
                          else m.group(1) + "<redacted>", s)


def short_list(items: List[str], n: int = 12) -> str:
    more = f" (+{len(items) - n} more)" if len(items) > n else ""
    return ", ".join(items[:n]) + more


CHECKS: Dict[str, List[Callable]] = {"cisco_ios": [], "fortios": [], "opnsense": [], "pfsense": [], "openvswitch": []}


def check(vendor: str):
    def deco(fn):
        CHECKS[vendor].append(fn)
        return fn
    return deco


# --------------------------------------------------------------------------- #
# Cisco IOS / IOS-XE parser
# --------------------------------------------------------------------------- #
@dataclass
class Block:
    text: str
    lineno: int
    children: List["Block"] = field(default_factory=list)

    def child(self, pattern: str) -> Optional["Block"]:
        for c in self.children:
            if re.match(pattern, c.text):
                return c
        return None

    def has(self, pattern: str) -> bool:
        return self.child(pattern) is not None


class IOSConfig:
    def __init__(self, text: str):
        self.blocks: List[Block] = []
        self.banners = set()
        stack = [(-1, self.blocks)]
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            raw, lineno = lines[i].rstrip(), i + 1
            i += 1
            s = raw.strip()
            if not s or s.startswith("!") or s == "end":
                continue
            m = re.match(r"banner\s+(\S+)\s+(\^C|\S)(.*)$", s)
            if m:  # skip multi-line banner bodies
                kind, delim, rest = m.groups()
                self.banners.add(kind.lower())
                if delim not in rest:
                    while i < len(lines) and delim not in lines[i]:
                        i += 1
                    i += 1
                self.blocks.append(Block(f"banner {kind}", lineno))
                stack = [(-1, self.blocks)]
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            b = Block(s, lineno)
            while stack[-1][0] >= indent:
                stack.pop()
            stack[-1][1].append(b)
            stack.append((indent, b.children))

    def top(self, pattern: str) -> List[Block]:
        return [b for b in self.blocks if re.match(pattern, b.text)]

    def has(self, pattern: str) -> bool:
        return bool(self.top(pattern))

    def value(self, pattern: str) -> str:
        for b in self.blocks:
            m = re.match(pattern, b.text)
            if m:
                return m.group(1)
        return ""

    def interfaces(self) -> List[Block]:
        return self.top(r"interface\s+")


# --------------------------------------------------------------------------- #
# Cisco IOS checks
# --------------------------------------------------------------------------- #
@check("cisco_ios")
def ios_credentials(c: IOSConfig, r: DeviceReport):
    """C-AUTH-001..006  Enable secret and local user credential storage"""
    for b in c.top(r"enable password\b"):
        r.add("C-AUTH-001", "Enable password uses reversible/plaintext storage", "high",
              "Authentication", redact(b.text),
              "Remove 'enable password'; configure 'enable algorithm-type scrypt secret <pw>' (type 9).",
              b.lineno)
    secrets = c.top(r"enable secret\b")
    for b in secrets:
        m = re.match(r"enable secret\s+(?:level\s+\d+\s+)?(\d)\s", b.text)
        t = m.group(1) if m else ""
        if t in ("4", "5"):
            r.add("C-AUTH-002", f"Enable secret uses a weak hash (type {t})",
                  "high" if t == "4" else "medium", "Authentication", redact(b.text),
                  "Re-set with 'enable algorithm-type scrypt secret' (type 9) or sha256 (type 8).",
                  b.lineno)
    if not secrets and not c.has(r"enable password\b"):
        r.add("C-AUTH-003", "No enable secret configured", "medium", "Authentication",
              "no 'enable secret' line present",
              "Configure 'enable algorithm-type scrypt secret <pw>' even when AAA is used.")
    for b in c.top(r"username\s+\S+"):
        user = b.text.split()[1]
        m = re.search(r"\b(password|secret)\s+(\d)?", b.text)
        if not m:
            continue
        kind, t = m.group(1), m.group(2) or "0"
        if kind == "password":
            r.add("C-AUTH-004", f"Local user '{user}' stored with reversible encoding (type {t})",
                  "high", "Authentication", redact(b.text),
                  f"Replace with 'username {user} algorithm-type scrypt secret <pw>'.", b.lineno)
        elif t in ("4", "5"):
            r.add("C-AUTH-005", f"Local user '{user}' uses weak hash (type {t})", "medium",
                  "Authentication", redact(b.text),
                  f"Re-set with 'username {user} algorithm-type scrypt secret <pw>'.", b.lineno)
    if not c.has(r"service password-encryption"):
        r.add("C-AUTH-006", "service password-encryption not enabled", "low", "Authentication",
              "no 'service password-encryption'",
              "Enable it to stop shoulder-surfing of type 0 secrets (type 7 is still reversible, "
              "so prefer secrets over passwords everywhere).")


@check("cisco_ios")
def ios_vty(c: IOSConfig, r: DeviceReport):
    """C-MGMT-001..007  Remote management lines (VTY / console)"""
    ssh_possible = False
    for v in c.top(r"line vty\b"):
        ti = v.child(r"transport input\b")
        protos = ti.text.split()[2:] if ti else []
        if "none" in protos:
            continue
        if ti is None:
            ssh_possible = True
            r.add("C-MGMT-002", f"{v.text}: no explicit 'transport input' (platform default may allow Telnet)",
                  "medium", "Management plane", v.text,
                  "Set 'transport input ssh' on every VTY range.", v.lineno)
        else:
            if "telnet" in protos or "all" in protos:
                r.add("C-MGMT-001", f"{v.text}: Telnet permitted (cleartext credentials)", "high",
                      "Management plane", ti.text, "Set 'transport input ssh'.", ti.lineno)
            if "ssh" in protos or "all" in protos:
                ssh_possible = True
        if v.has(r"no login\b"):
            r.add("C-MGMT-004", f"{v.text}: login without authentication", "critical",
                  "Management plane", "no login", "Remove 'no login'; use 'login authentication default' with AAA.",
                  v.lineno)
        if not v.has(r"access-class\s+\S+\s+in"):
            r.add("C-MGMT-003", f"{v.text}: not restricted to management source addresses", "high",
                  "Management plane", f"{v.text} has no 'access-class ... in'",
                  "Create an ACL of management hosts and apply 'access-class <ACL> in' to all VTY lines.",
                  v.lineno)
        et = v.child(r"exec-timeout\s+0\s+0")
        if et:
            r.add("C-MGMT-005", f"{v.text}: idle sessions never time out", "medium", "Management plane",
                  et.text, "Set 'exec-timeout 10 0' or lower.", et.lineno)
    for con in c.top(r"line con\b"):
        et = con.child(r"exec-timeout\s+0\s+0")
        if et:
            r.add("C-MGMT-006", "Console session never times out", "low", "Management plane",
                  et.text, "Set 'exec-timeout 5 0' on the console.", et.lineno)
    if ssh_possible and not c.has(r"ip ssh version 2"):
        r.add("C-MGMT-007", "SSH version 2 not enforced", "medium", "Management plane",
              "no 'ip ssh version 2'", "Add 'ip ssh version 2' (and an RSA key of 2048+ bits).")


@check("cisco_ios")
def ios_http(c: IOSConfig, r: DeviceReport):
    """C-MGMT-010..011  HTTP/HTTPS web management"""
    b = c.top(r"ip http server\b")
    if b:
        r.add("C-MGMT-010", "Cleartext HTTP web management enabled", "high", "Management plane",
              b[0].text,
              "'no ip http server'. If the web UI is not required also 'no ip http secure-server'. "
              "The IOS XE web UI was mass-exploited in 2023 (CVE-2023-20198); never expose it to "
              "untrusted networks.", b[0].lineno)
    s = c.top(r"ip http secure-server\b")
    if s and not c.has(r"ip http access-class\b"):
        r.add("C-MGMT-011", "HTTPS web management enabled without source restriction", "medium",
              "Management plane", s[0].text,
              "Disable it if unused, otherwise apply 'ip http access-class ipv4 <ACL>'.", s[0].lineno)


@check("cisco_ios")
def ios_aaa(c: IOSConfig, r: DeviceReport):
    """C-AUTH-010..013  AAA, brute-force protection, legal banner"""
    if not c.has(r"aaa new-model"):
        r.add("C-AUTH-010", "AAA not enabled (no central authentication/accounting)", "medium",
              "Authentication", "no 'aaa new-model'",
              "Enable AAA with TACACS+/RADIUS and a local break-glass fallback.")
    elif not c.has(r"aaa accounting (exec|commands)"):
        r.add("C-AUTH-011", "No AAA accounting of sessions or commands", "low", "Logging",
              "no 'aaa accounting exec/commands'",
              "Add 'aaa accounting exec' and 'aaa accounting commands 15' to a TACACS+ group.")
    if not c.has(r"login block-for\b"):
        r.add("C-AUTH-012", "No login brute-force protection", "low", "Authentication",
              "no 'login block-for'", "Add 'login block-for 120 attempts 3 within 60'.")
    if not ({"login", "motd"} & c.banners):
        r.add("C-AUTH-013", "No legal warning banner", "low", "Governance",
              "no 'banner login' / 'banner motd'",
              "Add an authorised-use banner (helps legal action after unauthorised access).")


@check("cisco_ios")
def ios_snmp(c: IOSConfig, r: DeviceReport):
    """C-SNMP-001..005  SNMP communities and versions"""
    comms = c.top(r"snmp-server community\s+\S+")
    for b in comms:
        toks = b.text.split()
        name, rest = toks[2], toks[3:]
        if "view" in rest:
            idx = rest.index("view")
            del rest[idx:idx + 2]
        rw = any(t.upper() == "RW" for t in rest)
        acl = [t for t in rest if t.upper() not in ("RO", "RW", "IPV6")]
        if name.lower() in DEFAULT_COMMUNITIES:
            r.add("C-SNMP-001", f"SNMP community is a well-known default ('{name}')", "critical",
                  "SNMP", f"snmp-server community {name} ...",
                  "Remove it. Move to SNMPv3 authPriv; if v2c is unavoidable use a long random string plus an ACL.",
                  b.lineno)
        if rw:
            r.add("C-SNMP-002", "SNMP community grants write (RW) access", "high", "SNMP", redact(b.text),
                  "Remove RW communities; SNMP write lets an attacker change device configuration.", b.lineno)
        if not acl:
            r.add("C-SNMP-003", "SNMP community not restricted by ACL", "high", "SNMP", redact(b.text),
                  "Append a standard ACL permitting only the NMS addresses.", b.lineno)
    if comms and not c.has(r"snmp-server group\s+\S+\s+v3\s+priv"):
        r.add("C-SNMP-004", "SNMPv1/v2c in use with no SNMPv3 authPriv", "medium", "SNMP",
              f"{len(comms)} v1/v2c community line(s)",
              "Migrate monitoring to SNMPv3 with 'priv' (SHA + AES).")
    for g in c.top(r"snmp-server group\s+\S+\s+v3\s+(noauth|auth)\b"):
        r.add("C-SNMP-005", "SNMPv3 group without encryption (noauth/auth)", "medium", "SNMP", g.text,
              "Use 'v3 priv' so SNMP payloads are encrypted.", g.lineno)


@check("cisco_ios")
def ios_logging(c: IOSConfig, r: DeviceReport):
    """C-LOG-001..005  Logging, timestamps, time synchronisation"""
    if not c.has(r"logging (host\s+\S+|\d+\.\d+\.\d+\.\d+)"):
        r.add("C-LOG-001", "No remote syslog destination", "medium", "Logging", "no 'logging host'",
              "Send logs to the SIEM: 'logging host <ip>', 'logging trap informational'.")
    if not c.has(r"service timestamps log datetime"):
        r.add("C-LOG-002", "Log messages lack date/time stamps", "low", "Logging",
              "no 'service timestamps log datetime'",
              "Add 'service timestamps log datetime msec localtime show-timezone'.")
    if not c.has(r"ntp server\b"):
        r.add("C-LOG-003", "No NTP server configured", "medium", "Logging", "no 'ntp server'",
              "Configure at least two NTP sources; unsynchronised clocks break incident timelines.")
    elif not c.has(r"ntp authenticate"):
        r.add("C-LOG-004", "NTP not authenticated", "low", "Logging", "no 'ntp authenticate'",
              "Configure NTP authentication keys and 'ntp trusted-key'.")
    if not c.has(r"login on-failure log"):
        r.add("C-LOG-005", "Failed logins are not logged", "low", "Logging", "no 'login on-failure log'",
              "Add 'login on-failure log' and 'login on-success log'.")


@check("cisco_ios")
def ios_services(c: IOSConfig, r: DeviceReport):
    """C-SVC-001..005  Unnecessary or legacy services"""
    for pat, cid, title, sev, rec in [
        (r"service (tcp|udp)-small-servers", "C-SVC-001", "Legacy small servers (echo/chargen/discard) enabled",
         "medium", "'no service tcp-small-servers' and 'no service udp-small-servers'."),
        (r"(ip finger|service finger)\b", "C-SVC-002", "Finger service enabled", "low", "'no ip finger'."),
        (r"(boot network|service config)\b", "C-SVC-003", "Configuration auto-load from network enabled",
         "low", "'no service config'; remove 'boot network'."),
    ]:
        for b in c.top(pat):
            r.add(cid, title, sev, "Services", b.text, rec, b.lineno)
    if not c.has(r"no cdp run"):
        r.add("C-SVC-004", "CDP enabled globally", "low", "Services", "no 'no cdp run'",
              "Disable globally, or 'no cdp enable' on Internet-facing and user-facing ports "
              "(CDP leaks model, IOS version and addressing).")
    if not c.has(r"no ip source-route"):
        r.add("C-SVC-005", "IP source routing not explicitly disabled", "low", "Services",
              "no 'no ip source-route'", "Add 'no ip source-route'.")


@check("cisco_ios")
def ios_vpn_crypto(c: IOSConfig, r: DeviceReport):
    """C-VPN-001..005  IKE / IPsec cryptography"""
    def table(rows, cols):
        r.findings[-1].table = {"columns": cols, "rows": rows}
    weak = []
    for b in c.top(r"crypto isakmp policy\s+\d+"):
        bad = [ch.text for ch in b.children
               if re.match(r"(encryption (?:des|3des)\b|hash md5\b|group (?:1|2|5)\b)", ch.text)]
        if not any(ch.text.startswith("encryption") for ch in b.children):
            bad.append("encryption (default DES on older IOS)")
        if bad:
            weak.append([b.text.split()[-1], ", ".join(bad), str(b.lineno)])
    if weak:
        r.add("C-VPN-001", f"IKEv1 policy uses weak cryptography ({len(weak)} polic{'ies' if len(weak) > 1 else 'y'})",
              "medium", "Cryptography", "; ".join(f"policy {w[0]}: {w[1]}" for w in weak),
              "Use AES-256 (or AES-GCM with IKEv2), SHA-256 or better and DH group 14 minimum (19/20 preferred); "
              "move peers to IKEv2.", int(weak[0][2]))
        table(weak, ["IKE policy", "Weak settings", "Line"])
    ts = []
    for b in c.top(r"crypto ipsec transform-set\s+\S+"):
        m = re.findall(r"\b(esp-des|esp-3des|esp-md5-hmac|esp-null|ah-md5-hmac)\b", b.text)
        if m:
            ts.append([b.text.split()[3], ", ".join(m), str(b.lineno)])
    if ts:
        r.add("C-VPN-002", f"IPsec transform set uses DES/3DES/MD5 ({len(ts)})", "medium", "Cryptography",
              "; ".join(f"{t[0]}: {t[1]}" for t in ts),
              "Use 'esp-gcm 256' (or esp-aes 256 with esp-sha256-hmac) and update the crypto maps/profiles.",
              int(ts[0][2]))
        table(ts, ["Transform set", "Weak algorithms", "Line"])
    v2 = []
    for b in c.top(r"crypto ikev2 proposal\s+\S+"):
        bad = [ch.text for ch in b.children if re.match(
            r"(encryption .*\b(?:des|3des)\b|integrity .*\b(?:md5|sha1)\b|group .*\b(?:1|2|5)\b)", ch.text)]
        if bad:
            v2.append([b.text.split()[-1], ", ".join(bad), str(b.lineno)])
    if v2:
        r.add("C-VPN-003", f"IKEv2 proposal allows weak algorithms ({len(v2)})", "medium", "Cryptography",
              "; ".join(f"{t[0]}: {t[1]}" for t in v2),
              "Allow only AES-GCM/AES-CBC-256, SHA-256+ and DH 19/20/21 (14 minimum).", int(v2[0][2]))
        table(v2, ["IKEv2 proposal", "Weak settings", "Line"])
    for b in c.top(r"crypto isakmp key\s+.*address\s+0\.0\.0\.0(\s+0\.0\.0\.0)?\s*$"):
        r.add("C-VPN-004", "Wildcard pre-shared key: any peer address can use it", "medium", "Cryptography",
              redact(b.text), "Bind each pre-shared key to its peer's address (or use certificates / a keyring per peer).",
              b.lineno)
    if c.has(r"crypto isakmp policy") and not c.has(r"crypto isakmp aggressive-mode disable"):
        r.add("C-VPN-005", "IKEv1 aggressive mode not disabled", "low", "Cryptography",
              "no 'crypto isakmp aggressive-mode disable'",
              "Add 'crypto isakmp aggressive-mode disable' (aggressive mode exposes a crackable PSK hash).")


@check("cisco_ios")
def ios_routing(c: IOSConfig, r: DeviceReport):
    """C-RTG-001..005  Routing protocol authentication and safety limits"""
    ifs = c.interfaces()
    for b in c.top(r"router ospf\s+\d+"):
        area_auth = any(re.match(r"area \S+ authentication", ch.text) for ch in b.children)
        if_auth = any(i.has(r"ip ospf (authentication|message-digest-key)") for i in ifs)
        if not area_auth and not if_auth:
            r.add("C-RTG-001", f"OSPF without authentication ({b.text})", "medium", "Control plane", b.text,
                  "Authenticate OSPF neighbours: 'ip ospf authentication key-chain <KC>' with HMAC-SHA (IOS-XE) or "
                  "'area <A> authentication message-digest' plus 'ip ospf message-digest-key'. Use "
                  "'passive-interface default' and enable only links that need adjacencies.", b.lineno)
        elif any(re.match(r"area \S+ authentication\s*$", ch.text) for ch in b.children):
            r.add("C-RTG-002", f"OSPF uses clear-text authentication ({b.text})", "low", "Control plane", b.text,
                  "Switch to message-digest or key-chain HMAC-SHA authentication.", b.lineno)
    for b in c.top(r"router eigrp\s+\S+"):
        def walk(blk):
            for ch in blk.children:
                yield ch.text
                yield from walk(ch)
        auth = (any(i.has(r"ip authentication mode eigrp") for i in ifs) or
                any(t.startswith("authentication mode") for t in walk(b)))
        if not auth:
            r.add("C-RTG-003", f"EIGRP without authentication ({b.text})", "medium", "Control plane", b.text,
                  "Configure HMAC-SHA-256 (named mode: 'af-interface default' > 'authentication mode hmac-sha-256') "
                  "or MD5 key chains on every EIGRP interface.", b.lineno)
    for b in c.top(r"router bgp\s+\d+"):
        local_as = b.text.split()[2]
        peers: Dict[str, Dict[str, str]] = {}
        groups_pw = set()
        for ch in b.children + [g for af in b.children for g in af.children]:
            m = re.match(r"neighbor\s+(\S+)\s+(remote-as|password|peer-group|maximum-prefix|ao|ttl-security)\b\s*(\S*)",
                         ch.text)
            if not m:
                continue
            n, kw, val = m.groups()
            peers.setdefault(n, {})[kw] = val
        for n, kv in peers.items():
            if "password" in kv or "ao" in kv:
                groups_pw.add(n)
        rows_pw, rows_mp = [], []
        for n, kv in peers.items():
            if "remote-as" not in kv:
                continue
            grp = kv.get("peer-group", "")
            protected = n in groups_pw or (grp and grp in groups_pw)
            ebgp = kv["remote-as"] != local_as
            if not protected:
                rows_pw.append([n, kv["remote-as"], "eBGP" if ebgp else "iBGP"])
            if ebgp and "maximum-prefix" not in kv and not (grp and "maximum-prefix" in peers.get(grp, {})):
                rows_mp.append([n, kv["remote-as"]])
        if rows_pw:
            r.add("C-RTG-004", f"BGP sessions without authentication ({len(rows_pw)} neighbour"
                  f"{'s' if len(rows_pw) > 1 else ''})", "medium", "Control plane",
                  ", ".join(x[0] for x in rows_pw),
                  "Protect each session with TCP-AO or 'neighbor <ip> password' (TCP MD5), and use 'ttl-security hops 1' "
                  "for directly connected eBGP peers.", b.lineno)
            r.findings[-1].table = {"columns": ["Neighbour", "Remote AS", "Type"], "rows": rows_pw}
        if rows_mp:
            r.add("C-RTG-005", f"eBGP neighbours without a maximum-prefix limit ({len(rows_mp)})", "low", "Control plane",
                  ", ".join(x[0] for x in rows_mp),
                  "Set 'neighbor <ip> maximum-prefix <limit> <threshold> restart <min>' so a leak or hijack from a peer "
                  "can't flood the routing table.", b.lineno)
            r.findings[-1].table = {"columns": ["Neighbour", "Remote AS"], "rows": rows_mp}


@check("cisco_ios")
def ios_hardening_extra(c: IOSConfig, r: DeviceReport):
    """C-SVC-006..007, C-MGMT-012, C-LOG-006, C-L2-010  CIS-style hardening items"""
    if not c.has(r"no service pad"):
        r.add("C-SVC-006", "PAD service not disabled", "low", "Services", "no 'no service pad'", "Add 'no service pad'.")
    if not c.has(r"no ip bootp server") and not c.has(r"ip dhcp bootp ignore"):
        r.add("C-SVC-007", "BOOTP server not disabled", "low", "Services", "no 'no ip bootp server'",
              "Add 'no ip bootp server'.")
    if c.has(r"line vty") and not c.has(r"service tcp-keepalives-in"):
        r.add("C-MGMT-012", "Orphaned management sessions are not cleaned up", "low", "Management plane",
              "no 'service tcp-keepalives-in'",
              "Add 'service tcp-keepalives-in' (and '-out') so dead VTY sessions are released.")
    if not c.has(r"archive") or not any(b.has(r"log config") for b in c.top(r"archive")):
        r.add("C-LOG-006", "Configuration changes are not logged", "low", "Logging", "no 'archive' > 'log config'",
              "archive\n log config\n  logging enable\n  notify syslog contenttype plaintext\n  hidekeys")
    for b in c.top(r"vtp mode (server|client)"):
        if not c.has(r"vtp password"):
            r.add("C-L2-010", f"VTP {b.text.split()[-1]} mode without a VTP password", "low", "Layer 2", b.text,
                  "Use 'vtp mode transparent' (or off), or VTPv3 with a hidden password, so a rogue switch can't "
                  "overwrite the VLAN database.", b.lineno)


@check("cisco_ios")
def ios_l3_interfaces(c: IOSConfig, r: DeviceReport):
    """C-INT-001..003  Layer-3 interface hardening"""
    ifs = [i for i in c.interfaces()
           if i.has(r"ip address\s+\d") and not i.has(r"shutdown$")
           and not re.match(r"interface\s+(Loopback|Null)", i.text, re.I)]
    for cid, need, title in [
        ("C-INT-001", r"no ip redirects", "ICMP redirects enabled on L3 interfaces"),
        ("C-INT-002", r"no ip unreachables", "ICMP unreachables enabled on L3 interfaces"),
        ("C-INT-003", r"no ip proxy-arp", "Proxy ARP enabled on L3 interfaces"),
    ]:
        missing = [i.text.split(None, 1)[1] for i in ifs if not i.has(need)]
        if missing:
            r.add(cid, title, "low", "Data plane", f"{len(missing)} interface(s): {short_list(missing)}",
                  f"Add '{need}' to each routed interface.")


PHYS_RE = (r"interface\s+(GigabitEthernet|FastEthernet|TenGigabitEthernet|TwoGigabitEthernet|"
           r"FiveGigabitEthernet|TwentyFiveGigE|FortyGigabitEthernet|HundredGigE|Ethernet|Port-channel)")


@check("cisco_ios")
def ios_l2(c: IOSConfig, r: DeviceReport):
    """C-L2-001..009  Switch port and Layer-2 protections"""
    if not any(ch.text.startswith("switchport") for i in c.interfaces() for ch in i.children):
        return
    access, trunk, dynamic = [], [], []
    for i in c.interfaces():
        if not re.match(PHYS_RE, i.text, re.I):
            continue
        if i.has(r"no switchport") or i.has(r"shutdown$") or i.has(r"vrf forwarding Mgmt"):
            continue
        mb = i.child(r"switchport mode\s+")
        mode = mb.text.split()[2] if mb else "default"
        name = i.text.split(None, 1)[1]
        (access if mode == "access" else trunk if mode == "trunk" else dynamic).append((name, i))

    if dynamic:
        r.add("C-L2-001", "Enabled ports negotiate trunking via DTP (dynamic/default mode)", "high",
              "Layer 2", f"{len(dynamic)} port(s): {short_list([n for n, _ in dynamic])}",
              "Set every port to 'switchport mode access' or 'trunk' + 'switchport nonegotiate'. Shut unused "
              "ports and park them in an unused VLAN (prevents switch-spoofing VLAN hopping).")
    t_neg = [n for n, i in trunk if not i.has(r"switchport nonegotiate")]
    if t_neg:
        r.add("C-L2-002", "Trunks still send DTP", "medium", "Layer 2", short_list(t_neg),
              "Add 'switchport nonegotiate' to trunk ports.")
    t_nat = [n for n, i in trunk if not (i.child(r"switchport trunk native vlan\s+(\d+)")
                                         and i.child(r"switchport trunk native vlan\s+(\d+)").text.split()[-1] != "1")]
    if t_nat:
        r.add("C-L2-003", "Trunks use VLAN 1 as native VLAN", "medium", "Layer 2", short_list(t_nat),
              "Set 'switchport trunk native vlan <unused-vlan>' and tag the native VLAN "
              "(prevents double-tagging VLAN hopping).")
    t_all = [n for n, i in trunk if not i.has(r"switchport trunk allowed vlan")]
    if t_all:
        r.add("C-L2-004", "Trunks carry all VLANs", "low", "Layer 2", short_list(t_all),
              "Prune with 'switchport trunk allowed vlan <list>'.")
    a_v1 = []
    for n, i in access:
        av = i.child(r"switchport access vlan\s+\d+")
        if not av or av.text.split()[-1] == "1":
            a_v1.append(n)
    if a_v1:
        r.add("C-L2-005", "Access ports in default VLAN 1", "medium", "Layer 2", short_list(a_v1),
              "Assign user VLANs explicitly; keep VLAN 1 unused.")
    nac = [n for n, i in access if not any(
        re.match(r"(switchport port-security|authentication port-control|dot1x pae|access-session)", ch.text)
        for ch in i.children)]
    if nac:
        r.add("C-L2-006", "Access ports without port-security or 802.1X", "medium", "Layer 2",
              f"{len(nac)} port(s): {short_list(nac)}",
              "Deploy 802.1X/MAB (preferred) or 'switchport port-security' with a sticky MAC limit.")
    if not c.has(r"spanning-tree portfast (edge )?bpduguard default"):
        pf = [n for n, i in access + trunk + dynamic
              if i.has(r"spanning-tree portfast(?! disable)") and not i.has(r"spanning-tree bpduguard enable")]
        if pf:
            r.add("C-L2-007", "PortFast ports without BPDU Guard", "medium", "Layer 2", short_list(pf),
                  "Enable 'spanning-tree portfast bpduguard default' globally.")
    if access and not (c.has(r"ip dhcp snooping$") and c.has(r"ip dhcp snooping vlan")):
        r.add("C-L2-008", "DHCP snooping not enabled", "medium", "Layer 2", "no 'ip dhcp snooping vlan'",
              "Enable DHCP snooping on user VLANs and trust only uplinks (blocks rogue DHCP servers).")
    if access and not c.has(r"ip arp inspection vlan"):
        r.add("C-L2-009", "Dynamic ARP Inspection not enabled", "low", "Layer 2", "no 'ip arp inspection vlan'",
              "Enable DAI on user VLANs once DHCP snooping is in place (blocks ARP spoofing).")


@check("cisco_ios")
def ios_wireless(c: IOSConfig, r: DeviceReport):
    """C-WLAN-001..003  Autonomous access point SSID security"""
    for s in c.top(r"dot11 ssid\s+"):
        name = s.text.split(None, 2)[2]
        if not s.has(r"authentication key-management") and not s.has(r"authentication network-eap"):
            r.add("C-WLAN-001", f"SSID '{name}' has no WPA2/WPA3 key management (open or WEP)", "high",
                  "Wireless", s.text, "Use WPA2/WPA3-Enterprise (802.1X) or at least WPA2/WPA3-Personal with AES.",
                  s.lineno)
    for i in c.top(r"interface Dot11Radio"):
        for ch in i.children:
            if re.match(r"encryption (?:vlan \d+ )?(key|mode wep)", ch.text):
                r.add("C-WLAN-002", "WEP encryption configured", "critical", "Wireless", redact(ch.text),
                      "Remove WEP; it is crackable in minutes.", ch.lineno)
            m = re.match(r"encryption (?:vlan \d+ )?mode ciphers (.+)", ch.text)
            if m and "aes" not in m.group(1).lower():
                r.add("C-WLAN-003", "TKIP-only wireless cipher", "medium", "Wireless", ch.text,
                      "Use 'encryption mode ciphers aes-ccm'.", ch.lineno)


# --------------------------------------------------------------------------- #
# FortiOS parser
# --------------------------------------------------------------------------- #
class FNode:
    def __init__(self, kind: str, name: str, lineno: int):
        self.kind, self.name, self.lineno = kind, name, lineno
        self.settings: Dict[str, List[str]] = {}
        self.edits: List["FNode"] = []
        self.configs: Dict[str, List["FNode"]] = {}

    def get(self, key: str) -> List[str]:
        return self.settings.get(key, [])

    def get1(self, key: str, default: str = "") -> str:
        v = self.settings.get(key)
        return v[0] if v else default

    def find_all(self, name: str) -> List["FNode"]:
        out = []
        for cname, nodes in self.configs.items():
            for n in nodes:
                if cname == name:
                    out.append(n)
                out.extend(n.find_all(name))
        for e in self.edits:
            out.extend(e.find_all(name))
        return out


def _unbalanced(s: str) -> bool:
    return len(re.findall(r'(?<!\\)"', s)) % 2 == 1


def _tokens(s: str) -> List[str]:
    try:
        return shlex.split(s, posix=True)
    except ValueError:
        return s.split()


class FortiConfig:
    def __init__(self, text: str):
        self.model = self.version = self.build = ""
        m = re.search(r"#config-version=([^:\s]+)", text)
        if m:
            parts = m.group(1).split("-")
            self.model = parts[0] if parts else ""
            self.version = parts[1] if len(parts) > 1 else ""
            self.build = parts[3] if len(parts) > 3 else ""
        self.root = FNode("config", "root", 0)
        stack = [self.root]
        lines = text.splitlines()
        i = 0
        while i < len(lines):
            lineno, s = i + 1, lines[i].strip()
            i += 1
            if not s or s.startswith("#"):
                continue
            if s.startswith(("set ", "append ")) and _unbalanced(s):
                while i < len(lines):  # multi-line quoted values (certificates etc.)
                    s += "\n" + lines[i]
                    i += 1
                    if not _unbalanced(s):
                        break
            top = stack[-1]
            if s.startswith("config "):
                n = FNode("config", s[7:].strip(), lineno)
                top.configs.setdefault(n.name, []).append(n)
                stack.append(n)
            elif s.startswith("edit "):
                t = _tokens(s[5:])
                n = FNode("edit", t[0] if t else s[5:], lineno)
                top.edits.append(n)
                stack.append(n)
            elif s.startswith(("set ", "append ")):
                t = _tokens(s)
                if len(t) >= 2:
                    if t[0] == "append":
                        top.settings.setdefault(t[1], []).extend(t[2:])
                    else:
                        top.settings[t[1]] = t[2:]
            elif s == "next":
                if len(stack) > 1 and stack[-1].kind == "edit":
                    stack.pop()
            elif s == "end":
                while len(stack) > 1 and stack[-1].kind == "edit":
                    stack.pop()
                if len(stack) > 1:
                    stack.pop()

    def first(self, name: str) -> Optional[FNode]:
        n = self.root.find_all(name)
        return n[0] if n else None

    @property
    def hostname(self) -> str:
        g = self.first("system global")
        return g.get1("hostname", "unknown") if g else "unknown"

    def wan_interfaces(self) -> set:
        wans = set()
        for ic in self.root.find_all("system interface"):
            for e in ic.edits:
                if e.get1("role") == "wan" or e.name.lower().startswith("wan"):
                    wans.add(e.name)
        return wans


# --------------------------------------------------------------------------- #
# FortiOS checks
# --------------------------------------------------------------------------- #
@check("fortios")
def fos_admin_access(f: FortiConfig, r: DeviceReport):
    """F-MGMT-001..006  Administrative access enabled on interfaces"""
    wans = f.wan_interfaces()
    for ic in f.root.find_all("system interface"):
        for e in ic.edits:
            access = [a.lower() for a in e.get("allowaccess")]
            if not access:
                continue
            wan = e.name in wans
            zone = "Internet-facing (WAN)" if wan else "internal"
            ev = f'interface "{e.name}" ({zone}): allowaccess {" ".join(access)}'
            if "telnet" in access:
                r.add("F-MGMT-001", f"Telnet administration on {zone} interface '{e.name}'",
                      "critical" if wan else "high", "Management plane", ev,
                      "Remove telnet from allowaccess; use SSH/HTTPS from a management network only.", e.lineno)
            if "http" in access:
                r.add("F-MGMT-002", f"Cleartext HTTP administration on {zone} interface '{e.name}'",
                      "high" if wan else "medium", "Management plane", ev,
                      "Remove http from allowaccess.", e.lineno)
            if wan and {"https", "ssh"} & set(access):
                r.add("F-MGMT-003", f"Admin GUI/SSH reachable on Internet-facing interface '{e.name}'", "high",
                      "Management plane", ev,
                      "Remove https/ssh from WAN allowaccess. Manage via a dedicated management interface or VPN, "
                      "restrict admins with trusted hosts, and add a local-in policy. FortiOS management "
                      "interfaces have repeatedly been exploited before authentication (several CISA KEV entries).",
                      e.lineno)
            if wan and "snmp" in access:
                r.add("F-MGMT-004", f"SNMP reachable on Internet-facing interface '{e.name}'", "high",
                      "Management plane", ev, "Remove snmp from WAN allowaccess.", e.lineno)
            if wan and "fgfm" in access:
                r.add("F-MGMT-005", f"FortiManager (FGFM) access on WAN interface '{e.name}'", "medium",
                      "Management plane", ev,
                      "Remove fgfm unless the device is centrally managed over the Internet; restrict with local-in policy.",
                      e.lineno)
            if wan and "ping" in access:
                r.add("F-MGMT-006", f"ICMP ping answered on WAN interface '{e.name}'", "low",
                      "Management plane", ev, "Remove ping from WAN allowaccess unless operationally needed.",
                      e.lineno)


@check("fortios")
def fos_admins(f: FortiConfig, r: DeviceReport):
    """F-AUTH-001..007  Administrator accounts, MFA, password policy, crypto"""
    for ac in f.root.find_all("system admin"):
        for e in ac.edits:
            trusted = [k for k, v in e.settings.items()
                       if re.match(r"(ip6)?trusthost\d+", k) and v and v[0] not in ("0.0.0.0", "::/0")]
            if not trusted:
                r.add("F-AUTH-001", f"Administrator '{e.name}' can log in from any source address", "high",
                      "Authentication", f'admin "{e.name}" has no trusthost entries',
                      "Set trusthost1..10 to the management subnets for every administrator.", e.lineno)
            if e.name == "admin":
                r.add("F-AUTH-002", "Default 'admin' account name in use", "low", "Authentication",
                      'admin "admin"', "Create named admin accounts and disable or rename the default one.", e.lineno)
            if e.get1("two-factor", "disable") == "disable" and e.get1("remote-auth") != "enable":
                r.add("F-AUTH-003", f"No MFA for administrator '{e.name}'", "medium", "Authentication",
                      f'admin "{e.name}": two-factor disabled',
                      "Enable FortiToken/e-mail two-factor, or enforce MFA through RADIUS/SAML remote auth.", e.lineno)
    pp = f.first("system password-policy")
    if not pp or pp.get1("status") != "enable":
        r.add("F-AUTH-004", "Administrator password policy not enforced", "medium", "Authentication",
              "config system password-policy: status not enabled",
              "Enable it with minimum length 12+, complexity, and expiry per client policy.")
    g = f.first("system global")
    if g:
        to = g.get1("admintimeout")
        if to.isdigit() and int(to) > 15:
            r.add("F-AUTH-005", f"Admin idle timeout is {to} minutes", "low", "Management plane",
                  f"set admintimeout {to}", "Set 'admintimeout' to 10-15 minutes.", g.lineno)
        if g.get1("strong-crypto") == "disable":
            r.add("F-AUTH-006", "Strong cryptography disabled for management/VPN", "high", "Cryptography",
                  "set strong-crypto disable", "'set strong-crypto enable' (disables weak ciphers and TLS versions).",
                  g.lineno)
        weak = [v for v in g.get("admin-https-ssl-versions") if v in ("tlsv1-0", "tlsv1-1")]
        if weak:
            r.add("F-AUTH-007", "Admin GUI allows TLS 1.0/1.1", "medium", "Cryptography",
                  "admin-https-ssl-versions " + " ".join(g.get("admin-https-ssl-versions")),
                  "Allow only tlsv1-2 and tlsv1-3.", g.lineno)


@check("fortios")
def fos_snmp(f: FortiConfig, r: DeviceReport):
    """F-SNMP-001..004  SNMP communities and users"""
    v2 = 0
    for sc in f.root.find_all("system snmp community"):
        for e in sc.edits:
            if e.get1("status", "enable") == "disable":
                continue
            v2 += 1
            name = e.get1("name")
            if name.lower() in DEFAULT_COMMUNITIES:
                r.add("F-SNMP-001", f"SNMP community is a well-known default ('{name}')", "critical", "SNMP",
                      f'community {e.name}: name "{name}"',
                      "Delete it. Use SNMPv3 authPriv; if v2c is unavoidable use a long random string.", e.lineno)
            hosts = [h for hc in e.configs.get("hosts", []) for h in hc.edits]
            if not hosts or any(h.get1("ip") in ("", "0.0.0.0") for h in hosts):
                r.add("F-SNMP-002", f"SNMP community {e.name} accepts queries from any host", "high", "SNMP",
                      f"community {e.name}: hosts unrestricted",
                      "Restrict community hosts to the NMS addresses.", e.lineno)
    if v2:
        r.add("F-SNMP-003", "SNMPv1/v2c communities in use (cleartext)", "medium", "SNMP",
              f"{v2} enabled community(ies)", "Migrate to SNMPv3 users with auth-priv.")
    for su in f.root.find_all("system snmp user"):
        for e in su.edits:
            if e.get1("security-level", "no-auth-no-priv") != "auth-priv":
                r.add("F-SNMP-004", f"SNMPv3 user '{e.name}' without encryption", "medium", "SNMP",
                      f"security-level {e.get1('security-level', 'no-auth-no-priv')}",
                      "Set 'security-level auth-priv' with SHA256+ and AES.", e.lineno)


@check("fortios")
def fos_logging(f: FortiConfig, r: DeviceReport):
    """F-LOG-001..002  Remote logging and time synchronisation"""
    names = ["log syslogd setting", "log syslogd2 setting", "log syslogd3 setting", "log syslogd4 setting",
             "log fortianalyzer setting", "log fortianalyzer2 setting", "log fortianalyzer3 setting",
             "log fortianalyzer-cloud setting", "log fortiguard setting"]
    if not any(n.get1("status") == "enable" for name in names for n in f.root.find_all(name)):
        r.add("F-LOG-001", "No remote log destination enabled", "medium", "Logging",
              "no syslogd / FortiAnalyzer / FortiGuard logging with status enable",
              "Forward traffic and event logs to the SIEM (syslog) or FortiAnalyzer.")
    ntp = f.first("system ntp")
    if ntp and ntp.get1("ntpsync") == "disable":
        r.add("F-LOG-002", "NTP synchronisation disabled", "low", "Logging", "set ntpsync disable",
              "Enable ntpsync so log timestamps can be correlated.", ntp.lineno)


@check("fortios")
def fos_policies(f: FortiConfig, r: DeviceReport):
    """F-POL-001..008  Firewall rule base: permissiveness, logging, shadowing, IPS"""
    wans = f.wan_interfaces()
    for pc in f.root.find_all("firewall policy"):
        catchalls = []
        for e in pc.edits:
            label = f"policy {e.name}" + (f' "{e.get1("name")}"' if e.get1("name") else "")
            src_i, dst_i = set(e.get("srcintf")), set(e.get("dstintf"))
            srcaddr = {x.lower() for x in e.get("srcaddr")}
            dstaddr = {x.lower() for x in e.get("dstaddr")}
            svc = {x.upper() for x in e.get("service")}
            action = e.get1("action", "deny")
            ev = (f"{label}: {','.join(sorted(src_i))} -> {','.join(sorted(dst_i))} "
                  f"src={','.join(e.get('srcaddr'))} dst={','.join(e.get('dstaddr'))} "
                  f"service={','.join(e.get('service'))} action={action}")
            if e.get1("status", "enable") == "disable":
                r.add("F-POL-005", f"Disabled policy {e.name} (rule-base clutter)", "info", "Firewall policy",
                      ev, "Delete disabled rules after confirming with the owner.", e.lineno)
                continue
            for cs, cd, cid in catchalls:
                if ("any" in cs or src_i <= cs) and ("any" in cd or dst_i <= cd):
                    r.add("F-POL-006", f"{label} is shadowed by catch-all policy {cid} and never matches",
                          "medium", "Firewall policy", ev,
                          f"Reorder or remove; policy {cid} above it already matches all of this traffic.", e.lineno)
                    break
            any_src, any_dst, any_svc = "all" in srcaddr, "all" in dstaddr, "ALL" in svc
            inbound = bool(src_i & wans) or "any" in src_i
            outbound = bool(dst_i & wans) and not inbound
            if action == "accept":
                if inbound and any_src and any_svc:
                    r.add("F-POL-001", f"{label}: Internet-sourced traffic allowed on ALL services", "critical",
                          "Firewall policy", ev,
                          "Limit to the exact published services (e.g. HTTPS) and, where possible, source ranges.",
                          e.lineno)
                elif any_src and any_dst and any_svc and outbound:
                    r.add("F-POL-002", f"{label}: unrestricted outbound (no egress filtering)", "medium",
                          "Firewall policy", ev,
                          "Restrict outbound services (web, DNS to approved resolvers, etc.) and apply web-filter, "
                          "application control and IPS profiles; egress filtering limits C2 and exfiltration.",
                          e.lineno)
                elif any_src and any_dst and any_svc:
                    r.add("F-POL-003", f"{label}: any-to-any accept on ALL services", "high", "Firewall policy",
                          ev, "Replace with specific source, destination and service objects.", e.lineno)
                elif any_svc:
                    r.add("F-POL-004", f"{label}: accepts ALL services", "medium", "Firewall policy", ev,
                          "Replace 'ALL' with the required service objects.", e.lineno)
                if e.get1("logtraffic", "utm") == "disable":
                    r.add("F-POL-007", f"{label}: traffic logging disabled", "medium", "Logging", ev,
                          "'set logtraffic all' (or utm at minimum) on accept policies.", e.lineno)
                if inbound and not e.get1("ips-sensor"):
                    r.add("F-POL-008", f"{label}: inbound traffic accepted without IPS inspection", "medium",
                          "Firewall policy", ev, "Attach an IPS sensor to every inbound accept policy.", e.lineno)
            if any_src and any_dst and any_svc and e.get1("schedule", "always") == "always":
                catchalls.append((src_i, dst_i, e.name))


@check("fortios")
def fos_vpn(f: FortiConfig, r: DeviceReport):
    """F-VPN-001..008  IPsec proposals and SSL-VPN exposure"""
    for kind in ("vpn ipsec phase1-interface", "vpn ipsec phase1",
                 "vpn ipsec phase2-interface", "vpn ipsec phase2"):
        p1 = "phase1" in kind
        for n in f.root.find_all(kind):
            for e in n.edits:
                props = [p.lower() for p in e.get("proposal")]
                broken = [p for p in props if p.startswith(("des-", "3des-")) or p.endswith("-md5")]
                sha1 = [p for p in props if p.endswith("-sha1") and p not in broken]
                if broken:
                    r.add("F-VPN-001", f"IPsec {'phase1' if p1 else 'phase2'} '{e.name}' allows DES/3DES/MD5",
                          "high", "Cryptography", "proposal " + " ".join(props),
                          "Use aes256gcm or aes256-sha256 (or stronger).", e.lineno)
                if sha1:
                    r.add("F-VPN-002", f"IPsec {'phase1' if p1 else 'phase2'} '{e.name}' allows SHA-1",
                          "medium", "Cryptography", "proposal " + " ".join(props),
                          "Remove SHA-1 proposals.", e.lineno)
                weak_dh = [g for g in e.get("dhgrp") if g in ("1", "2", "5")]
                if weak_dh:
                    r.add("F-VPN-003", f"IPsec '{e.name}' allows weak DH groups {','.join(weak_dh)}", "medium",
                          "Cryptography", "dhgrp " + " ".join(e.get("dhgrp")),
                          "Use DH group 14 minimum; prefer 19/20/21.", e.lineno)
                if p1 and e.get1("mode") == "aggressive" and e.get1("authmethod", "psk") == "psk":
                    r.add("F-VPN-004", f"IPsec '{e.name}' uses IKEv1 aggressive mode with PSK", "medium",
                          "Cryptography", "mode aggressive / authmethod psk",
                          "Use IKEv2 (or main mode); aggressive mode exposes a PSK hash to offline cracking.",
                          e.lineno)
                if p1 and e.get1("ike-version", "1") == "1":
                    r.add("F-VPN-005", f"IPsec '{e.name}' uses IKEv1", "low", "Cryptography",
                          "ike-version 1 (default)", "Migrate tunnels to IKEv2 where peers support it.", e.lineno)
    for n in f.root.find_all("vpn ssl settings"):
        src = n.get("source-interface")
        if src:
            r.add("F-VPN-006", f"SSL-VPN portal exposed on {', '.join(src)}", "high", "Remote access",
                  "vpn ssl settings: source-interface " + " ".join(src),
                  "FortiOS SSL-VPN has had repeated pre-auth RCEs (e.g. CVE-2018-13379, CVE-2022-42475, "
                  "CVE-2023-27997, CVE-2024-21762). Keep firmware current, require MFA, restrict "
                  "source-address/geography, or migrate users to IPsec dial-up VPN.", n.lineno)
            if n.get1("servercert") == "Fortinet_Factory":
                r.add("F-VPN-007", "SSL-VPN uses the factory self-signed certificate", "medium", "Cryptography",
                      "servercert Fortinet_Factory",
                      "Install a CA-signed certificate (users trained to click through warnings can be phished).",
                      n.lineno)
            if n.get1("ssl-min-proto-ver") in ("tls1-0", "tls1-1"):
                r.add("F-VPN-008", "SSL-VPN allows TLS 1.0/1.1", "medium", "Cryptography",
                      "ssl-min-proto-ver " + n.get1("ssl-min-proto-ver"), "Set ssl-min-proto-ver tls1-2.",
                      n.lineno)


@check("fortios")
def fos_wireless(f: FortiConfig, r: DeviceReport):
    """F-WLAN-001..004  Wireless controller SSIDs (VAPs)"""
    for n in f.root.find_all("wireless-controller vap"):
        for e in n.edits:
            sec = e.get1("security", "wpa2-only-personal")
            ssid = e.get1("ssid", e.name)
            if sec in ("open", "captive-portal"):
                r.add("F-WLAN-001", f"SSID '{ssid}' is unencrypted ({sec})", "high", "Wireless",
                      f"vap {e.name}: security {sec}",
                      "Use WPA2/WPA3; for guest networks use OWE (enhanced open) and isolate clients from internal VLANs.",
                      e.lineno)
            elif sec.startswith("wep"):
                r.add("F-WLAN-002", f"SSID '{ssid}' uses WEP", "critical", "Wireless", f"security {sec}",
                      "Remove WEP immediately.", e.lineno)
            elif sec in ("wpa-personal", "wpa-only-personal", "wpa-enterprise", "wpa-only-enterprise"):
                r.add("F-WLAN-003", f"SSID '{ssid}' permits legacy WPA (v1)", "medium", "Wireless",
                      f"security {sec}", "Use wpa2-only-* or wpa3-*.", e.lineno)
            if e.get1("encrypt", "AES").upper() in ("TKIP", "TKIP-AES"):
                r.add("F-WLAN-004", f"SSID '{ssid}' allows TKIP", "medium", "Wireless",
                      "encrypt " + e.get1("encrypt"), "Set 'encrypt AES'.", e.lineno)


# --------------------------------------------------------------------------- #
# OPNsense (config.xml)
# --------------------------------------------------------------------------- #
class OPNsenseConfig:
    MGMT_PORTS = {"22", "80", "443", "8443", "8080"}

    def __init__(self, text: str):
        m = re.search(r"<!--\s*netaudit:\s*opnsense-version=([^>]*?)\s*-->", text)
        self.version = ""
        if m:
            vm = re.search(r"\d+\.\d+(?:\.\d+)?(?:_\d+)?", m.group(1))
            self.version = vm.group(0) if vm else m.group(1).strip()
        self.root = ET.fromstring(text.encode("utf-8"))
        self.flavor = self.root.tag.lower()          # "opnsense" or "pfsense"
        self.ifaces = {}
        for el in self.root.findall("./interfaces/*"):
            self.ifaces[el.tag] = (el.findtext("descr") or el.tag).strip()
        self.wans = {k for k, d in self.ifaces.items() if k == "wan" or "WAN" in d.upper()}
        gui_port = (self.t("./system/webgui/port") or "").strip()
        if gui_port:
            self.MGMT_PORTS = self.MGMT_PORTS | {gui_port}
        self.rules = self._rules()

    def t(self, path: str) -> str:
        return (self.root.findtext(path) or "").strip()

    def on(self, path: str) -> bool:
        el = self.root.find(path)
        if el is None:
            return False
        return (el.text or "").strip() != "0"

    @property
    def hostname(self) -> str:
        h, d = self.t("./system/hostname"), self.t("./system/domain")
        return f"{h}.{d}" if h and d else (h or "unknown")

    def _rules(self) -> List[dict]:
        out = []

        def addr(node):
            if node is None:
                return "any", False
            neg = _flag(node.find("not"))
            if node.find("any") is not None:
                return "any", neg
            return (node.findtext("address") or node.findtext("network") or "any").strip(), neg

        for i, r in enumerate(self.root.findall("./filter/rule"), 1):
            src, sn = addr(r.find("source"))
            dst, dn = addr(r.find("destination"))
            out.append(dict(
                kind="legacy", id=r.get("uuid") or f"#{i}", seq=i,
                descr=(r.findtext("descr") or "").strip(), action=(r.findtext("type") or "pass").strip(),
                interface=[x for x in (r.findtext("interface") or "").split(",") if x],
                protocol=(r.findtext("protocol") or "any").strip() or "any",
                src=src, src_not=sn, dst=dst, dst_not=dn,
                dport=(r.findtext("destination/port") or "").strip(),
                log=_flag(r.find("log")), disabled=_flag(r.find("disabled")),
                floating=(r.findtext("floating") or "").strip() == "yes"))
        for i, r in enumerate(self.root.findall("./OPNsense/Firewall/Filter/rules/rule"), 1):
            seq = (r.findtext("sequence") or "").strip()
            out.append(dict(
                kind="mvc", id=r.get("uuid") or f"mvc#{i}", seq=int(seq) if seq.isdigit() else 100000 + i,
                descr=(r.findtext("description") or "").strip(), action=(r.findtext("action") or "pass").strip(),
                interface=[x for x in (r.findtext("interface") or "").split(",") if x],
                protocol=(r.findtext("protocol") or "any").strip() or "any",
                src=(r.findtext("source_net") or "any").strip() or "any",
                src_not=(r.findtext("source_not") or "0").strip() == "1",
                dst=(r.findtext("destination_net") or "any").strip() or "any",
                dst_not=(r.findtext("destination_not") or "0").strip() == "1",
                dport=(r.findtext("destination_port") or "").strip(),
                log=(r.findtext("log") or "0").strip() == "1",
                disabled=(r.findtext("enabled") or "1").strip() != "1",
                floating=len([x for x in (r.findtext("interface") or "").split(",") if x]) != 1))
        return out


def _flag(el) -> bool:
    if el is None:
        return False
    return (el.text or "").strip() != "0"


def _opn_rule_label(r: dict) -> str:
    d = f' "{r["descr"]}"' if r["descr"] else ""
    pos = f'#{r["seq"]}' if r["kind"] == "legacy" else f'seq {r["seq"]}'
    return f'{"rule" if r["kind"] == "legacy" else "MVC rule"} {pos}{d}'


def _opn_rule_ev(c: "OPNsenseConfig", r: dict) -> str:
    ifs = ",".join(c.ifaces.get(i, i) for i in r["interface"]) or "floating"
    neg = lambda n: "!" if n else ""  # noqa: E731
    return (f'{r["action"]} on {ifs}: {r["protocol"]} {neg(r["src_not"])}{r["src"]} -> '
            f'{neg(r["dst_not"])}{r["dst"]}{":" + r["dport"] if r["dport"] else ""}'
            f'{" [floating]" if r["floating"] else ""}')


@check("opnsense")
def opn_webgui(c: OPNsenseConfig, r: DeviceReport):
    """OPN-MGMT-001..006  Web GUI protocol, binding, protections, session timeout"""
    pf = c.flavor == "pfsense"
    adm = "System > Advanced > Admin Access" if pf else "System > Settings > Administration"
    proto = c.t("./system/webgui/protocol") or "https"
    if proto == "http":
        r.add("OPN-MGMT-001", "Web GUI served over cleartext HTTP", "high", "Management plane",
              "system/webgui/protocol = http", f"{adm}: Protocol = HTTPS, with a trusted certificate.")
    if not pf and not c.t("./system/webgui/interfaces"):
        r.add("OPN-MGMT-002", "Web GUI listens on all interfaces", "low", "Management plane",
              "system/webgui/interfaces is empty (All)",
              f"{adm} > Listen interfaces: select only the management/LAN interface.")
    if c.on("./system/webgui/nodnsrebindcheck"):
        r.add("OPN-MGMT-003", "DNS rebinding protection disabled for the GUI", "medium", "Management plane",
              "system/webgui/nodnsrebindcheck set", f"Untick 'Disable DNS Rebinding Checks' in {adm}.")
    if c.on("./system/webgui/nohttpreferercheck"):
        r.add("OPN-MGMT-004", "HTTP_REFERER enforcement disabled for the GUI", "medium", "Management plane",
              "system/webgui/nohttpreferercheck set",
              f"Untick 'Disable HTTP_REFERER enforcement check' in {adm}.")
    to = c.t("./system/webgui/session_timeout")
    if not to or (to.isdigit() and (int(to) > 30 or int(to) == 0)):
        where = "System > User Manager > Settings" if pf else adm
        r.add("OPN-MGMT-005", f"GUI session timeout is {to or 'default (240)'} minutes", "low", "Management plane",
              f"system/webgui/session_timeout = {to or 'unset'}", f"Set Session Timeout to 15-30 minutes in {where}.")
    if not c.on("./system/disableconsolemenu"):
        r.add("OPN-MGMT-006", "Console menu is not password protected", "low", "Management plane",
              "system/disableconsolemenu not set", f"Tick 'Password protect the console menu' in {adm}.")
    if pf and c.on("./system/webgui/noantilockout"):
        r.add("OPN-MGMT-007", "Anti-lockout rule disabled", "info", "Management plane",
              "system/webgui/noantilockout set",
              "Fine if explicit LAN rules allow management; confirm a rule permits GUI access from the admin subnet.")


@check("opnsense")
def opn_ssh(c: OPNsenseConfig, r: DeviceReport):
    """OPN-SSH-001..003  Secure Shell service"""
    if c.t("./system/ssh/enabled") not in ("enabled", "1"):
        return
    if c.on("./system/ssh/permitrootlogin"):
        r.add("OPN-SSH-001", "SSH permits direct root login", "medium", "Management plane",
              "system/ssh/permitrootlogin set",
              "Untick 'Permit root user login'; log in as a named admin in the 'admins' group and use sudo.")
    if c.on("./system/ssh/passwordauth"):
        r.add("OPN-SSH-002", "SSH password authentication enabled", "medium", "Authentication",
              "system/ssh/passwordauth set",
              "Untick 'Permit password login' and use SSH keys (System > Access > Users > Authorized keys).")
    if not c.t("./system/ssh/interfaces"):
        r.add("OPN-SSH-003", "SSH listens on all interfaces", "low", "Management plane",
              "system/ssh/interfaces empty (All)", "Bind SSH to the management/LAN interface only.")


@check("opnsense")
def opn_auth(c: OPNsenseConfig, r: DeviceReport):
    """OPN-AUTH-001..002  GUI authentication source / MFA, local users"""
    servers = {(s.findtext("name") or "").strip(): (s.findtext("type") or "").strip()
               for s in c.root.findall("./system/authserver")}
    modes = [m for m in c.t("./system/webgui/authmode").split(",") if m]
    strong = [m for m in modes if servers.get(m) in ("totp", "radius", "ldap", "ldap-totp")]
    if not strong:
        r.add("OPN-AUTH-001", "GUI login uses the local database only (no MFA)", "medium", "Authentication",
              f"system/webgui/authmode = {','.join(modes) or 'Local Database'}",
              "Create a 'Local + Timebased One Time Password' server (System > Access > Servers), enrol each "
              "admin's OTP seed, then set it as the Authentication Server in System > Settings > Administration.")
    admins = [u.findtext("name") for u in c.root.findall("./system/user")
              if (u.findtext("name") or "") != "root" and not _flag(u.find("disabled"))]
    if not admins:
        r.add("OPN-AUTH-002", "Only the shared root account is used for administration", "low", "Authentication",
              "no other enabled local users", "Create named admin accounts so actions are attributable in the audit log.")


@check("opnsense")
def opn_snmp(c: OPNsenseConfig, r: DeviceReport):
    """OPN-SNMP-001..002  SNMP (os-net-snmp plugin)"""
    gen = c.root.find("./OPNsense/netsnmp/general")
    if gen is None or (gen.findtext("enabled") or "0").strip() != "1":
        return
    comm = (gen.findtext("community") or "").strip()
    if comm.lower() in DEFAULT_COMMUNITIES:
        r.add("OPN-SNMP-001", f"SNMP community is a well-known default ('{comm}')", "critical", "SNMP",
              f"netsnmp community = {comm}",
              "Services > Net-SNMP: change the community to a long random value or move to SNMPv3 users.")
    r.add("OPN-SNMP-002", "SNMPv2c service enabled (cleartext community)", "medium", "SNMP",
          "netsnmp general enabled",
          "Prefer SNMPv3 users with authentication and privacy; restrict UDP/161 with a firewall rule.")


@check("opnsense")
def opn_logging(c: OPNsenseConfig, r: DeviceReport):
    """OPN-LOG-001..003  Remote syslog and time synchronisation"""
    dests = [d for d in c.root.findall("./OPNsense/Syslog/destinations/destination")
             if (d.findtext("enabled") or "0").strip() == "1"]
    if not dests:
        r.add("OPN-LOG-001", "No remote syslog destination enabled", "medium", "Logging",
              "OPNsense/Syslog/destinations: none enabled",
              "System > Settings > Logging > Remote: add your SIEM/syslog collector.")
    for d in dests:
        tr = (d.findtext("transport") or "udp4").strip()
        if not tr.startswith("tls"):
            r.add("OPN-LOG-002", f"Syslog to {d.findtext('hostname') or '?'} sent in cleartext ({tr})", "low",
                  "Logging", f"transport {tr}", "Use TLS transport where the receiver supports it.")
    if not c.t("./system/timeservers"):
        r.add("OPN-LOG-003", "No NTP time servers configured", "medium", "Logging", "system/timeservers empty",
              "Configure NTP servers under Services > Network Time > General.")


@check("opnsense")
def opn_wan(c: OPNsenseConfig, r: DeviceReport):
    """OPN-NET-001..002  WAN anti-spoofing (private / bogon networks)"""
    for w in sorted(c.wans):
        el = c.root.find(f"./interfaces/{w}")
        if el is None:
            continue
        if not _flag(el.find("blockpriv")):
            r.add("OPN-NET-001", f"Private networks not blocked on {c.ifaces.get(w, w)}", "low", "Data plane",
                  f"interfaces/{w}/blockpriv not set",
                  "Interfaces > WAN: tick 'Block private networks' (skip only in labs where the WAN is RFC1918).")
        if not _flag(el.find("blockbogons")):
            r.add("OPN-NET-002", f"Bogon networks not blocked on {c.ifaces.get(w, w)}", "low", "Data plane",
                  f"interfaces/{w}/blockbogons not set", "Interfaces > WAN: tick 'Block bogon networks'.")


@check("opnsense")
def opn_ids(c: OPNsenseConfig, r: DeviceReport):
    """OPN-IDS-001  Intrusion detection / prevention"""
    g = c.root.find("./OPNsense/IDS/general")
    if g is None or (g.findtext("enabled") or "0").strip() != "1":
        r.add("OPN-IDS-001", "Suricata IDS/IPS not enabled", "low", "Detection", "OPNsense/IDS/general/enabled != 1",
              "Services > Intrusion Detection: enable on WAN with ET Open rulesets; use IPS mode once tuned.")
    elif (g.findtext("ips") or "0").strip() != "1":
        r.add("OPN-IDS-002", "Suricata running in detect-only mode", "info", "Detection", "ips = 0",
              "Consider IPS mode once alerts are tuned.")


@check("opnsense")
def opn_rules(c: OPNsenseConfig, r: DeviceReport):
    """OPN-POL-001..007  Firewall rules: WAN exposure, any-any, logging, shadowing"""
    catch: Dict[str, str] = {}
    for rule in sorted(c.rules, key=lambda x: (0 if x["floating"] else 1, x["kind"] != "legacy", x["seq"])):
        label, ev = _opn_rule_label(rule), _opn_rule_ev(c, rule)
        if rule["disabled"]:
            r.add("OPN-POL-005", f"Disabled {label} (rule-base clutter)", "info", "Firewall policy", ev,
                  "Delete disabled rules after confirming with the owner.")
            continue
        ifs = set(rule["interface"])
        for i in ifs:
            if i in catch:
                r.add("OPN-POL-006", f"{label} is shadowed by earlier catch-all {catch[i]} and never matches", "medium",
                      "Firewall policy", ev, "Reorder or delete; the earlier any/any rule already decides this traffic.")
                break
        if rule["action"] != "pass":
            if rule["src"] == "any" and rule["dst"] == "any" and rule["protocol"] == "any" and not rule["dport"]:
                for i in ifs:
                    catch.setdefault(i, _opn_rule_label(rule).split(' "')[0])
            continue
        any_src = rule["src"] == "any" and not rule["src_not"]
        any_dst = rule["dst"] == "any" and not rule["dst_not"]
        any_svc = rule["protocol"] == "any" and not rule["dport"]
        on_wan = bool(ifs & c.wans) or rule["floating"]
        to_fw = rule["dst"] in ("(self)", "wanip", "This Firewall") or rule["dst"].endswith("ip")
        ports = set(re.split(r"[-:,]", rule["dport"])) if rule["dport"] else set()
        if on_wan and any_src and any_dst and any_svc:
            r.add("OPN-POL-001", f"{label}: WAN allows any source to any destination on all protocols", "critical",
                  "Firewall policy", ev, "Delete it. WAN rules should allow only specific published services.")
        elif on_wan and any_svc and any_src:
            r.add("OPN-POL-002", f"{label}: WAN allows all protocols/ports from anywhere to {rule['dst']}", "high",
                  "Firewall policy", ev, "Limit to the exact service port(s) and, where possible, source ranges.")
        if on_wan and any_src and (to_fw or any_dst) and (not ports or ports & c.MGMT_PORTS):
            r.add("OPN-POL-003", f"{label}: firewall management reachable from the Internet", "high",
                  "Management plane", ev,
                  "Remove WAN access to the GUI/SSH; manage via LAN, a management VLAN or VPN (WireGuard/IPsec).")
        if on_wan and not rule["log"]:
            r.add("OPN-POL-004", f"{label}: WAN pass rule without logging", "low", "Logging", ev,
                  "Tick 'Log packets that are handled by this rule'.")
        if not on_wan and any_dst and any_svc:
            r.add("OPN-POL-007", f"{label}: unrestricted outbound/lateral ({rule['src']} to any, all protocols)", "medium",
                  "Firewall policy", ev,
                  "Replace the default 'LAN to any' with rules for required services (DNS to the firewall, "
                  "HTTP/HTTPS, NTP); limits malware C2 and exfiltration. Block inter-VLAN traffic by default.")
            if any_src:
                for i in ifs:
                    catch.setdefault(i, _opn_rule_label(rule).split(' "')[0])


WEAK_CRYPTO_RE = re.compile(r"\b(3?des|blowfish|bf-cbc|md5|sha1|modp768|modp1024|modp1536)\b", re.I)


@check("opnsense")
def opn_vpn(c: OPNsenseConfig, r: DeviceReport):
    """OPN-VPN-001..002  IPsec / OpenVPN cryptography"""
    seen = set()
    subtrees = (c.root.findall("./ipsec") + c.root.findall("./OPNsense/Swanctl") +
                c.root.findall("./openvpn") + c.root.findall("./OPNsense/OpenVPN"))
    tags = {"proposals", "crypto", "data-ciphers", "data_ciphers", "data-ciphers-fallback", "digest", "cipher",
            "hash-algorithm", "encryption-algorithm-option", "auth"}
    for st in subtrees:
        for parent in st.iter():
            for ch in parent:
                txt = (ch.text or "").strip()
                if not txt:
                    continue
                if ch.tag in tags or (ch.tag == "name" and parent.tag == "encryption-algorithm"):
                    for m in WEAK_CRYPTO_RE.findall(txt):
                        key = (st.tag, ch.tag, m.lower())
                        if key not in seen:
                            seen.add(key)
                            r.add("OPN-VPN-001", f"Weak VPN algorithm '{m}' in {st.tag} ({ch.tag})", "medium",
                                  "Cryptography", f"{ch.tag} = {txt[:80]}",
                                  "Use AES-GCM or AES-256 with SHA-256+, and DH/ECP groups 14, 19, 20 or 21.")
                if ch.tag == "dhgroup":
                    weak = [g for g in re.split(r"[,\s]+", txt) if g in ("1", "2", "5")]
                    if weak:
                        r.add("OPN-VPN-002", f"Weak IPsec DH group(s) {','.join(weak)}", "medium", "Cryptography",
                              f"dhgroup = {txt}", "Use DH group 14 minimum; prefer 19/20/21.")


# --------------------------------------------------------------------------- #
# pfSense-specific checks (shared XML layout with OPNsense for rules/interfaces/VPN)
# --------------------------------------------------------------------------- #
@check("pfsense")
def pf_webgui(c: OPNsenseConfig, r: DeviceReport):
    """PF-MGMT-001..007  Web GUI protocol, protections, session timeout, console"""
    opn_webgui(c, r)


@check("pfsense")
def pf_ssh(c: OPNsenseConfig, r: DeviceReport):
    """PF-SSH-001..002  Secure Shell"""
    if c.t("./system/ssh/enable") != "enabled":
        return
    keyonly = c.t("./system/ssh/sshdkeyonly")
    if keyonly not in ("enabled", "both"):
        r.add("PF-SSH-001", "SSH accepts password logins", "medium", "Authentication",
              f"system/ssh/sshdkeyonly = {keyonly or 'unset (password)'}",
              "System > Advanced > Admin Access > Secure Shell: SSHd Key Only = Public Key Only "
              "(add keys to users first).")
    port = c.t("./system/ssh/port") or "22"
    wan_ssh = [x for x in c.rules if not x["disabled"] and x["action"] == "pass" and set(x["interface"]) & c.wans
               and (not x["dport"] or port in re.split(r"[-:,]", x["dport"]))
               and x["dst"] in ("(self)", "wanip", "any")]
    if wan_ssh:
        r.add("PF-SSH-002", "SSH reachable from WAN by firewall rule", "high", "Management plane",
              _opn_rule_ev(c, wan_ssh[0]), "Remove WAN access to SSH; administer over VPN or from LAN.")


@check("pfsense")
def pf_auth(c: OPNsenseConfig, r: DeviceReport):
    """PF-AUTH-001..003  Authentication source, default admin account"""
    servers = {(s.findtext("name") or "").strip(): (s.findtext("type") or "").strip()
               for s in c.root.findall("./system/authserver")}
    mode = c.t("./system/webgui/authmode")
    if not mode or mode == "Local Database" or servers.get(mode) not in ("radius", "ldap"):
        r.add("PF-AUTH-001", "GUI login uses the local database only (no MFA)", "medium", "Authentication",
              f"system/webgui/authmode = {mode or 'Local Database'}",
              "pfSense has no built-in GUI MFA: authenticate admins via RADIUS (with an MFA provider) or LDAP + MFA.")
    users = c.root.findall("./system/user")
    for u in users:
        if (u.findtext("name") or "") == "admin" and not _flag(u.find("disabled")):
            r.add("PF-AUTH-002", "Default 'admin' account is enabled", "low", "Authentication",
                  "user 'admin' enabled",
                  "Create named admins in the 'admins' group, then disable the 'admin' account.")
    named = [u for u in users if (u.findtext("name") or "") not in ("admin", "") and not _flag(u.find("disabled"))]
    if not named:
        r.add("PF-AUTH-003", "Only the shared admin account is used", "low", "Authentication",
              "no other enabled local users", "One named account per administrator so the audit log is attributable.")


@check("pfsense")
def pf_snmp(c: OPNsenseConfig, r: DeviceReport):
    """PF-SNMP-001..003  SNMP daemon"""
    sn = c.root.find("./snmpd")
    if sn is None:
        return
    enabled = sn.find("enable") is not None and (sn.findtext("enable") or "").strip() != "0"
    comm = (sn.findtext("rocommunity") or "").strip()
    if enabled and comm.lower() in DEFAULT_COMMUNITIES:
        r.add("PF-SNMP-001", f"SNMP community is a well-known default ('{comm}')", "critical", "SNMP",
              f"snmpd rocommunity = {comm}", "Services > SNMP: set a long random community, or disable SNMP.")
    elif enabled:
        r.add("PF-SNMP-002", "SNMPv2c service enabled (cleartext community)", "medium", "SNMP",
              "snmpd enabled", "Restrict UDP/161 to the NMS with a firewall rule; pfSense SNMP is v2c only.")
    elif comm.lower() in DEFAULT_COMMUNITIES:
        r.add("PF-SNMP-003", f"Default community '{comm}' stored (service disabled)", "info", "SNMP",
              f"snmpd rocommunity = {comm}", "Change it before ever enabling SNMP.")


@check("pfsense")
def pf_logging(c: OPNsenseConfig, r: DeviceReport):
    """PF-LOG-001..002  Remote syslog and NTP"""
    sl = c.root.find("./syslog")
    remote = sl is not None and sl.find("enable") is not None and any(
        (sl.findtext(k) or "").strip() for k in ("remoteserver", "remoteserver2", "remoteserver3"))
    if not remote:
        r.add("PF-LOG-001", "No remote syslog server", "medium", "Logging", "syslog remote logging not enabled",
              "Status > System Logs > Settings > Remote Logging Options: enable and add the SIEM/syslog collector.")
    if not c.t("./system/timeservers"):
        r.add("PF-LOG-002", "No NTP time servers configured", "medium", "Logging", "system/timeservers empty",
              "System > General Setup > Time server(s): add two or more.")


@check("pfsense")
def pf_wan(c: OPNsenseConfig, r: DeviceReport):
    """PF-NET-001..002  WAN anti-spoofing (private / bogon networks)"""
    opn_wan(c, r)


@check("pfsense")
def pf_ids(c: OPNsenseConfig, r: DeviceReport):
    """PF-IDS-001  IDS/IPS package (Suricata / Snort)"""
    pk = c.root.find("./installedpackages")
    has = pk is not None and (pk.find("suricata") is not None or pk.find("snortglobal") is not None
                              or pk.find("snort") is not None)
    if not has:
        r.add("PF-IDS-001", "No IDS/IPS package (Suricata or Snort) configured", "low", "Detection",
              "installedpackages has no suricata/snort",
              "System > Package Manager: install Suricata, enable it on WAN with ET Open rules (IPS mode once tuned).")


@check("pfsense")
def pf_rules(c: OPNsenseConfig, r: DeviceReport):
    """PF-POL-001..007  Firewall rules: WAN exposure, any-any, logging, shadowing"""
    opn_rules(c, r)


@check("pfsense")
def pf_vpn(c: OPNsenseConfig, r: DeviceReport):
    """PF-VPN-001..002  IPsec / OpenVPN cryptography"""
    opn_vpn(c, r)


# --------------------------------------------------------------------------- #
# Open vSwitch (snapshot from collectors/collect-ovs.sh)
# --------------------------------------------------------------------------- #
def _ovs_val(v: str) -> str:
    v = v.strip()
    return v[1:-1] if len(v) >= 2 and v[0] == v[-1] == '"' else v


def _ovs_set(v: str) -> List[str]:
    v = v.strip()
    if v in ("", "[]"):
        return []
    if v.startswith("["):
        return [_ovs_val(x) for x in v[1:-1].split(",") if x.strip()]
    return [_ovs_val(v)]


def _ovs_map(v: str) -> Dict[str, str]:
    v = v.strip()
    if not v.startswith("{") or v == "{}":
        return {}
    return {k: _ovs_val(val) for k, val in re.findall(r'([\w:.-]+)=("[^"]*"|[^,}]*)', v[1:-1])}


class OVSSnapshot:
    def __init__(self, text: str):
        self.host = ""
        self.sections: Dict[str, List[str]] = {}
        cur = None
        for line in text.splitlines():
            if line.startswith("# host:"):
                self.host = line.split(":", 1)[1].strip()
            if line.startswith("### "):
                cur = line[4:].strip()
                self.sections[cur] = []
                continue
            if cur is not None:
                self.sections[cur].append(line)
        vm = re.search(r"\d+\.\d+\.\d+", self.sec("ovs-vsctl --version"))
        self.version = vm.group(0) if vm else ""
        self.bridges = self.records("ovs-vsctl list bridge")
        self.ports = self.records("ovs-vsctl list port")
        self.ifaces = self.records("ovs-vsctl list interface")
        self.controllers = self.records("ovs-vsctl list controller")
        self.managers = self.records("ovs-vsctl list manager")
        self.ssl = self.records("ovs-vsctl list ssl")
        self.mirrors = self.records("ovs-vsctl list mirror")
        self.remotes = [l.strip() for l in self.sections.get("ovs-appctl ovsdb-server/list-remotes", []) if l.strip()]
        self.flows = {k.split()[-1]: "\n".join(v) for k, v in self.sections.items() if k.startswith("ovs-ofctl dump-flows")}
        self.port_by_uuid = {p.get("_uuid", ""): p for p in self.ports}
        self.iface_type = {_ovs_val(i.get("name", "")): _ovs_val(i.get("type", "")) for i in self.ifaces}

    def sec(self, name: str) -> str:
        return "\n".join(self.sections.get(name, []))

    def records(self, name: str) -> List[Dict[str, str]]:
        out, cur = [], {}
        for line in self.sections.get(name, []):
            if not line.strip():
                if cur:
                    out.append(cur)
                    cur = {}
                continue
            m = re.match(r"^([\w-]+)\s*:\s?(.*)$", line)
            if m:
                cur[m.group(1)] = m.group(2).strip()
        if cur:
            out.append(cur)
        return out


def _passive_exposed(target: str) -> bool:
    """ptcp:6640 or ptcp:6640:0.0.0.0 -> exposed; ptcp:6640:127.0.0.1 -> local only."""
    parts = target.split(":", 2)
    return len(parts) < 3 or parts[2] in ("", "0.0.0.0", "[::]", "::")


@check("openvswitch")
def ovs_management(c: OVSSnapshot, r: DeviceReport):
    """O-MGMT-001..003  OVSDB management remotes and listening sockets"""
    targets = {_ovs_val(m.get("target", "")) for m in c.managers} | set(c.remotes)
    flagged = False
    for t in sorted(x for x in targets if x):
        if t.startswith("ptcp:"):
            if _passive_exposed(t):
                flagged = True
                r.add("O-MGMT-001", f"OVSDB accepts unauthenticated TCP connections ({t})", "critical",
                      "Management plane", f"remote {t}",
                      "Anyone who reaches this port can rewrite bridges, ports and flows. Remove it "
                      "('ovs-vsctl del-manager') or use pssl: with certificates, bound to a management IP.")
            else:
                r.add("O-MGMT-003", f"OVSDB TCP listener bound to loopback ({t})", "info", "Management plane",
                      f"remote {t}", "Acceptable for local tooling; prefer punix: sockets.")
        elif t.startswith("tcp:"):
            r.add("O-MGMT-002", f"OVSDB manager connection is cleartext ({t})", "high", "Management plane",
                  f"manager {t}", "Use ssl:<ip>:6640 with mutual certificates.")
    if not flagged:
        for line in c.sections.get("listening sockets", []):
            if re.search(r"(0\.0\.0\.0|\*|\[::\]):(6640|6653|6633)\b", line):
                r.add("O-MGMT-001", "OVSDB/OpenFlow port listening on all addresses", "high", "Management plane",
                      line.strip()[:120], "Bind to loopback or a management IP, and require SSL.")


@check("openvswitch")
def ovs_controllers(c: OVSSnapshot, r: DeviceReport):
    """O-OF-001..004  OpenFlow controllers, fail mode, SSL bootstrap"""
    ctl_by_uuid = {x.get("_uuid", ""): _ovs_val(x.get("target", "")) for x in c.controllers}
    for b in c.bridges:
        name = _ovs_val(b.get("name", "?"))
        ctls = [ctl_by_uuid.get(u, u) for u in _ovs_set(b.get("controller", ""))]
        for t in ctls:
            if t.startswith("ptcp:") and _passive_exposed(t):
                r.add("O-OF-001", f"Bridge {name} accepts OpenFlow from anyone ({t})", "critical", "Control plane",
                      f"controller {t}", "Remove the passive listener or bind it to loopback; use ssl: controllers.")
            elif t.startswith("tcp:"):
                r.add("O-OF-002", f"Bridge {name} talks OpenFlow in cleartext ({t})", "high", "Control plane",
                      f"controller {t}", "Use ssl:<controller>:6653 with certificates (ovs-vsctl set-ssl ...).")
        fm = _ovs_val(b.get("fail_mode", "")).strip("[]")
        if ctls and fm in ("", "standalone"):
            r.add("O-OF-003", f"Bridge {name} fails open (standalone) if the controller is lost", "medium",
                  "Control plane", f"fail_mode = {fm or 'unset (standalone)'}",
                  f"'ovs-vsctl set-fail-mode {name} secure' so policy is not bypassed during controller outages.")
    for s in c.ssl:
        if _ovs_val(s.get("bootstrap_ca_cert", "false")) == "true":
            r.add("O-OF-004", "SSL CA bootstrap (trust-on-first-use) enabled", "medium", "Cryptography",
                  "SSL bootstrap_ca_cert = true", "Pre-install the CA certificate and disable bootstrap.")


@check("openvswitch")
def ovs_l2(c: OVSSnapshot, r: DeviceReport):
    """O-L2-001..004  VLAN assignment, anti-spoofing flows, loop protection, mirrors"""
    skip_types = {"internal", "patch", "vxlan", "geneve", "gre", "stt", "lisp", "erspan", "ip6erspan", "bareudp"}
    bridge_names = {_ovs_val(b.get("name", "")) for b in c.bridges}
    trunk_all = []
    for p in c.ports:
        name = _ovs_val(p.get("name", ""))
        if name in bridge_names or c.iface_type.get(name, "") in skip_types:
            continue
        tag, trunks = _ovs_set(p.get("tag", "")), _ovs_set(p.get("trunks", ""))
        mode = _ovs_val(p.get("vlan_mode", "")).strip("[]")
        if not tag and not trunks and mode in ("", "trunk"):
            trunk_all.append(name)
    if trunk_all:
        r.add("O-L2-001", "Ports carry every VLAN (no tag and no trunk list)", "medium", "Layer 2",
              f"{len(trunk_all)} port(s): {short_list(trunk_all)}",
              "Access/VM ports: 'ovs-vsctl set port <p> tag=<vlan>'. Uplinks: 'ovs-vsctl set port <p> "
              "trunks=<list>'. Otherwise any host can send tagged frames into any VLAN.")
    for br, flows in c.flows.items():
        lines = [l for l in flows.splitlines() if "actions=" in l]
        if lines and all(re.search(r"actions=NORMAL\s*$", l) for l in lines) and len(lines) <= 2:
            r.add("O-L2-002", f"Bridge {br} has no ACL or anti-spoofing flows (plain learning switch)", "medium",
                  "Layer 2", f"{len(lines)} flow(s), all actions=NORMAL",
                  "Add per-port flows that only allow each VM/host's own MAC/IP (and ARP for its IP), drop the rest; "
                  "see the guide's anti-spoofing example.")
    for b in c.bridges:
        name = _ovs_val(b.get("name", ""))
        phys = [c.port_by_uuid[u] for u in _ovs_set(b.get("ports", "")) if u in c.port_by_uuid]
        phys = [_ovs_val(p.get("name", "")) for p in phys
                if c.iface_type.get(_ovs_val(p.get("name", "")), "") in ("", "system")
                and _ovs_val(p.get("name", "")) != name]
        stp = _ovs_val(b.get("stp_enable", "false")) == "true" or _ovs_val(b.get("rstp_enable", "false")) == "true"
        if len(phys) >= 2 and not stp:
            r.add("O-L2-003", f"Bridge {name}: {len(phys)} physical ports and no STP/RSTP", "low", "Layer 2",
                  short_list(phys), f"'ovs-vsctl set bridge {name} rstp_enable=true' if any loop is possible.")
    for m in c.mirrors:
        out_uuid = _ovs_val(m.get("output_port", "")).strip("[]")
        out = _ovs_val(c.port_by_uuid.get(out_uuid, {}).get("name", out_uuid or "?"))
        r.add("O-L2-004", f"Port mirror '{_ovs_val(m.get('name', '?'))}' copies traffic to {out}", "medium",
              "Layer 2", f"select_all={m.get('select_all', '?')} output_port={out}",
              "Confirm the mirror is authorised and documented; a rogue mirror is a silent wiretap.")


@check("openvswitch")
def ovs_visibility(c: OVSSnapshot, r: DeviceReport):
    """O-VIS-001  Flow telemetry (NetFlow / sFlow / IPFIX)"""
    if c.bridges and not any(_ovs_set(b.get(k, "")) for b in c.bridges for k in ("netflow", "sflow", "ipfix")):
        r.add("O-VIS-001", "No flow telemetry exported from any bridge", "low", "Logging",
              "netflow/sflow/ipfix empty on all bridges",
              "Export sFlow or IPFIX to a collector (e.g. ntopng or the netmon sensor) for east-west visibility.")


# --------------------------------------------------------------------------- #
# Device role and in-use features (used to judge CVE relevance)
# --------------------------------------------------------------------------- #
def detect_role_features(vendor: str, cfg) -> tuple:
    f: Dict[str, bool] = {}
    if vendor == "cisco_ios":
        switch = any(ch.text.startswith("switchport") for i in cfg.interfaces() for ch in i.children)
        ap = cfg.has(r"dot11 ssid\s+")
        role = "access point" if ap else "switch" if switch else "router"
        f["web_ui"] = cfg.has(r"ip http (secure-)?server\b")
        f["snmp"] = cfg.has(r"snmp-server (community|group|user)\b")
        f["ssh"] = cfg.has(r"ip ssh\b") or any(v.has(r"transport input.*(ssh|all)") for v in cfg.top(r"line vty"))
        f["telnet"] = any(v.has(r"transport input.*(telnet|all)") for v in cfg.top(r"line vty"))
        f["smart_install"] = switch and not cfg.has(r"no vstack")
        f["ike_ipsec"] = cfg.has(r"crypto (isakmp|ikev2)\b")
        f["nat"] = cfg.has(r"ip nat\b")
        f["dhcp_server"] = cfg.has(r"ip dhcp pool\b")
        f["wireless"] = ap
        return role, f
    if vendor == "fortios":
        ssl = any(n.get("source-interface") for n in cfg.root.find_all("vpn ssl settings"))
        wans = cfg.wan_interfaces()
        mgmt_wan = fgfm = False
        for ic in cfg.root.find_all("system interface"):
            for e in ic.edits:
                acc = [a.lower() for a in e.get("allowaccess")]
                if e.name in wans and {"https", "http", "ssh"} & set(acc):
                    mgmt_wan = True
                if "fgfm" in acc:
                    fgfm = True
        f.update(ssl_vpn=ssl, admin_on_wan=mgmt_wan, fgfm=fgfm,
                 ike_ipsec=bool(cfg.root.find_all("vpn ipsec phase1-interface") or cfg.root.find_all("vpn ipsec phase1")),
                 snmp=bool(cfg.root.find_all("system snmp community") or cfg.root.find_all("system snmp user")),
                 wireless=bool(cfg.root.find_all("wireless-controller vap")))
        return "firewall", f
    if vendor == "opnsense":
        f.update(web_ui=True,
                 ssh=cfg.t("./system/ssh/enabled") in ("enabled", "1"),
                 openvpn=cfg.root.find("./openvpn") is not None or cfg.root.find("./OPNsense/OpenVPN/Instances/Instance") is not None,
                 ike_ipsec=cfg.root.find("./ipsec/phase1") is not None or cfg.root.find("./OPNsense/Swanctl/Connections/Connection") is not None,
                 captive_portal=cfg.root.find("./OPNsense/captiveportal/zones/zone") is not None,
                 snmp=(cfg.root.findtext("./OPNsense/netsnmp/general/enabled") or "0").strip() == "1",
                 ids=(cfg.root.findtext("./OPNsense/IDS/general/enabled") or "0").strip() == "1")
        return "firewall", f
    if vendor == "pfsense":
        f.update(web_ui=True,
                 ssh=cfg.t("./system/ssh/enable") == "enabled",
                 openvpn=cfg.root.find("./openvpn/openvpn-server") is not None or cfg.root.find("./openvpn/openvpn-client") is not None,
                 ike_ipsec=cfg.root.find("./ipsec/phase1") is not None,
                 captive_portal=cfg.root.find("./captiveportal/*") is not None,
                 snmp=cfg.root.find("./snmpd/enable") is not None)
        return "firewall", f
    if vendor == "openvswitch":
        f.update(ovsdb_remote=any(t.startswith(("ptcp:", "tcp:", "ssl:", "pssl:"))
                                  for t in cfg.remotes + [_ovs_val(m.get("target", "")) for m in cfg.managers]),
                 openflow_controller=bool(cfg.controllers),
                 tunnels=any(t in ("vxlan", "geneve", "gre", "stt") for t in cfg.iface_type.values()))
        return "virtual switch", f
    return "", f


# --------------------------------------------------------------------------- #
# Firmware / KEV enrichment
# --------------------------------------------------------------------------- #
KEV_MATCH = {
    "opnsense": ("opnsense", re.compile(r"OPNsense", re.I)),
    "cisco_ios": ("cisco", re.compile(r"\bIOS\b(?!\s*XR)", re.I)),
    "fortios": ("fortinet", re.compile(r"FortiOS|FortiGate", re.I)),
}


def load_kev(path: Optional[str], fetch: bool) -> Optional[list]:
    try:
        if fetch:
            with urllib.request.urlopen(KEV_URL, timeout=30) as resp:
                data = json.load(resp)
        elif path:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        else:
            return None
        return data.get("vulnerabilities", [])
    except Exception as exc:  # noqa: BLE001
        print(f"[!] could not load KEV catalogue: {exc}", file=sys.stderr)
        return None


def enrich_version(r: DeviceReport, kev: Optional[list]):
    if r.version:
        note = " (major train only - run 'show version' for the exact release)" if r.vendor == "cisco_ios" else ""
        r.add("X-SYS-001", f"Software version {r.version}{note}", "info", "Firmware",
              f"{r.model + ' ' if r.model else ''}{r.version}",
              "Confirm it is a vendor-supported release with current security patches (check vendor PSIRT advisories).")
    if kev and r.vendor in KEV_MATCH:
        vendor, prod_re = KEV_MATCH[r.vendor]
        hits = [v for v in kev if v.get("vendorProject", "").lower() == vendor and prod_re.search(v.get("product", ""))]
        if hits:
            hits.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
            ransom = sum(1 for v in hits if v.get("knownRansomwareCampaignUse", "").lower() == "known")
            listing = "; ".join(f"{v['cveID']} ({v.get('dateAdded', '')})" for v in hits[:10])
            r.add("X-SYS-002",
                  f"{len(hits)} CISA KEV entries for this platform; verify version {r.version or '?'} is not affected",
                  "info", "Firmware",
                  f"Most recent: {listing}" + (f". {ransom} linked to ransomware campaigns." if ransom else ""),
                  "KEV does not list affected versions: check each CVE's vendor advisory against the running release "
                  "and prioritise patching these over CVSS-only findings.")


# --------------------------------------------------------------------------- #
# Live probe (authorised use only)
# --------------------------------------------------------------------------- #
MGMT_PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 80: "HTTP", 443: "HTTPS", 830: "NETCONF",
              4433: "HTTPS-alt (SonicWall SSL-VPN)", 4443: "HTTPS-alt", 6633: "OpenFlow (legacy)", 6640: "OVSDB", 6653: "OpenFlow",
              8080: "HTTP-alt", 8443: "HTTPS-alt", 10443: "HTTPS-alt (SSL-VPN)"}
SYSDESCR_OID = bytes([0x2B, 6, 1, 2, 1, 1, 1, 0])


def _ber_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag: int, val: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(val)) + val


def snmp_get_sysdescr(host: str, community: str, version: int, timeout: float) -> Optional[str]:
    reqid = random.randint(1, 0x7FFFFFFF).to_bytes(4, "big")
    vb = _tlv(0x30, _tlv(0x30, _tlv(0x06, SYSDESCR_OID) + b"\x05\x00"))
    pdu = _tlv(0xA0, _tlv(0x02, reqid) + b"\x02\x01\x00\x02\x01\x00" + vb)
    pkt = _tlv(0x30, _tlv(0x02, bytes([version])) + _tlv(0x04, community.encode()) + pdu)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(pkt, (host, 161))
            data, _ = s.recvfrom(4096)
        except OSError:
            return None
    if reqid not in data:
        return None
    i = data.find(SYSDESCR_OID)
    if i >= 0:
        j = i + len(SYSDESCR_OID)
        if j + 1 < len(data) and data[j] == 0x04:
            ln = data[j + 1]
            return data[j + 2:j + 2 + ln].decode(errors="replace")[:160]
    return "(response received)"


def probe_host(host: str, timeout: float, communities: List[str]) -> DeviceReport:
    r = DeviceReport(source=f"probe:{host}", vendor="network-probe", hostname=host)
    found = {}
    for port, label in MGMT_PORTS.items():
        try:
            with socket.create_connection((host, port), timeout=timeout) as s:
                banner = ""
                if port in (21, 22, 830):
                    s.settimeout(timeout)
                    try:
                        banner = s.recv(256).decode(errors="replace").strip()
                    except OSError:
                        pass
                found[port] = banner
        except OSError:
            continue
    for port, banner in found.items():
        ev = f"tcp/{port} ({MGMT_PORTS[port]}) open" + (f" - banner: {banner[:80]}" if banner else "")
        if port == 23:
            r.add("P-NET-001", "Telnet reachable", "high", "Exposure", ev, "Disable Telnet; use SSHv2 only.")
        elif port == 21:
            r.add("P-NET-002", "FTP reachable", "medium", "Exposure", ev, "Disable FTP; use SCP/SFTP.")
        elif port in (80, 8080):
            r.add("P-NET-003", f"Cleartext HTTP service on tcp/{port}", "medium", "Exposure", ev,
                  "If this is device management, disable it or restrict to the management network.")
        elif port in (443, 4433, 4443, 8443, 10443):
            r.add("P-NET-004", f"HTTPS service on tcp/{port}", "low", "Exposure", ev,
                  "Confirm whether this is an admin GUI or SSL-VPN portal and that exposure from this vantage "
                  "point is intended. Test TLS with testssl.sh.")
        elif port in (6640, 6633, 6653):
            r.add("P-NET-007", f"{MGMT_PORTS[port]} port reachable (tcp/{port})", "high", "Exposure", ev,
                  "SDN management/control ports must not be reachable from user networks; bind to loopback or a "
                  "management IP and require SSL.")
        elif port in (22, 830):
            if banner.startswith("SSH-1."):
                r.add("P-NET-005", "SSH protocol version 1 supported", "high", "Cryptography", ev,
                      "Enforce SSHv2 only ('ip ssh version 2').")
            else:
                r.add("P-NET-006", f"SSH reachable on tcp/{port}", "info", "Exposure", ev,
                      "Confirm reachability is limited to management networks; audit ciphers with ssh-audit.")
    for comm in communities:
        for ver, vname in ((1, "v2c"), (0, "v1")):
            resp = snmp_get_sysdescr(host, comm, ver, timeout)
            if resp:
                r.add("P-SNMP-001", f"SNMP{vname} answers to default community '{comm}'", "critical", "SNMP",
                      f"udp/161 sysDescr: {resp}", "Remove default communities; move to SNMPv3 authPriv.")
                break
    if not r.findings:
        r.add("P-NET-000", "No common management services reachable from this vantage point", "info",
              "Exposure", f"checked tcp/{','.join(map(str, MGMT_PORTS))} and udp/161", "-")
    return r


# --------------------------------------------------------------------------- #
# Driver
# --------------------------------------------------------------------------- #
def detect_vendor(text: str) -> Optional[str]:
    if text.lstrip().startswith("# netaudit-ovs-snapshot"):
        return "openvswitch"
    if re.search(r"<opnsense>", text[:4096]):
        return "opnsense"
    if re.search(r"<pfsense[\s>]", text[:4096]):
        return "pfsense"
    if re.search(r"^#config-version=F", text, re.M) or re.search(r"^config system global\s*$", text, re.M):
        return "fortios"
    try:
        import platforms
        pid = platforms.detect(text)
        if pid:
            return pid
    except ImportError:
        pass
    head = "\n".join(text.splitlines()[:40])
    if re.search(r"Aruba|AOS-CX|ProCurve|OfficeConnect|Instant ?On|Comware|^!System Description|^\s*sysname\s", head, re.I | re.M):
        return None                                  # another vendor's switch: say so instead of guessing Cisco
    hits = sum(bool(re.search(p, text, re.M)) for p in
               (r"^hostname\s+\S+", r"^interface\s+\S+", r"^line (vty|con)\b", r"^version \d", r"^ip route\s"))
    cisco_only = re.search(r"^line (vty|con)\b|^version \d+\.\d+\s*$|^boot-(start|end)-marker|^service (timestamps|password-encryption)",
                           text, re.M)
    return "cisco_ios" if hits >= 2 and cisco_only else None


def completeness_warning(vendor: str, text: str) -> str:
    """Return a reason if the export looks cut off (e.g. a paged terminal capture), else ''."""
    t = text.rstrip()
    last = t.splitlines()[-1].strip() if t else ""
    if vendor in ("cisco_ios", "cisco_asa", "arista_eos") and last != "end" and not last.startswith(":"):
        return "the export does not finish with 'end'"
    if vendor == "fortios" and last != "end":
        return "the backup does not finish with 'end'"
    if vendor == "junos" and not re.search(r"^set ", text, re.M) and text.count("{") != text.count("}"):
        return f"braces are unbalanced ({text.count('{')} opening, {text.count('}')} closing)"
    if vendor == "huawei_vrp" and last != "return":
        return "the export does not finish with 'return'"
    if "--More--" in text or "-- More --" in text:
        return "it contains terminal paging prompts (--More--)"
    return ""


def audit_text(text: str, source: str, vendor: Optional[str], kev: Optional[list]) -> Optional[DeviceReport]:
    vendor = vendor or detect_vendor(text)
    r = _audit_text(text, source, vendor, kev)
    if r is not None:
        why = completeness_warning(vendor or "", text)
        if why:
            r.add("X-SYS-004", "Configuration export may be incomplete", "medium", "Tool",
                  f"Possible truncation: {why}.",
                  "Re-export the full configuration (disable paging, e.g. 'terminal length 0' or "
                  "'| no-more') and audit again. Settings reported as missing may exist in the lost part.")
            r.sort()
        try:
            import rulebase  # shadowed / redundant rules, unused and duplicate objects
            rulebase.run(text, r.vendor, r)
            r.sort()
        except ImportError:
            pass
        try:
            import compliance  # framework controls (NIST / PCI DSS / ISO 27001 / CIS) per finding
            compliance.annotate(r)
        except ImportError:
            pass
    return r


def _audit_text(text: str, source: str, vendor: Optional[str], kev: Optional[list]) -> Optional[DeviceReport]:
    try:
        import platforms
    except ImportError:
        platforms = None
    if platforms and vendor in platforms.REGISTRY:
        try:
            r = platforms.audit(vendor, text, source)
        except (ET.ParseError, ValueError) as exc:
            print(f"[!] {source}: cannot parse as {vendor} ({exc})", file=sys.stderr)
            return None
        enrich_version(r, kev)
        r.sort()
        return r
    if vendor == "cisco_ios":
        cfg = IOSConfig(text)
        r = DeviceReport(source, vendor, cfg.value(r"hostname\s+(\S+)") or "unknown",
                         version=cfg.value(r"version\s+(\S+)"))
    elif vendor == "fortios":
        cfg = FortiConfig(text)
        r = DeviceReport(source, vendor, cfg.hostname, cfg.model, cfg.version)
    elif vendor == "opnsense":
        try:
            cfg = OPNsenseConfig(text)
        except ET.ParseError as exc:
            print(f"[!] {source}: invalid XML ({exc})", file=sys.stderr)
            return None
        r = DeviceReport(source, vendor, cfg.hostname, "OPNsense", cfg.version)
        if not cfg.version:
            r.add("X-SYS-003", "Firmware version not captured", "info", "Firmware",
                  "no netaudit version comment in config.xml",
                  "Collect with collectors/collect-opnsense.sh (or set OPN_VERSION) so the version is reported.")
    elif vendor == "pfsense":
        try:
            cfg = OPNsenseConfig(text)
        except ET.ParseError as exc:
            print(f"[!] {source}: invalid XML ({exc})", file=sys.stderr)
            return None
        r = DeviceReport(source, vendor, cfg.hostname, "pfSense", cfg.version)
        if not cfg.version:
            r.add("X-SYS-003", "Firmware version not in the backup", "info", "Firmware",
                  "pfSense backups record the config schema, not the release",
                  "Enter the release from Status > Dashboard (e.g. 2.7.2 CE or 24.11 Plus) to check vulnerabilities.")
    elif vendor == "openvswitch":
        cfg = OVSSnapshot(text)
        r = DeviceReport(source, vendor, cfg.host or "unknown", "Open vSwitch", cfg.version)
    else:
        return None
    try:
        r.role, r.features = detect_role_features(vendor, cfg)
    except Exception:  # noqa: BLE001
        pass
    for fn in CHECKS[vendor]:
        try:
            fn(cfg, r)
        except Exception as exc:  # noqa: BLE001 - one broken check must not stop the audit
            r.add("X-ERR", f"Check {fn.__name__} failed", "info", "Tool", repr(exc),
                  "Report this config pattern so the parser can be fixed.")
    if vendor == "pfsense":
        for f in r.findings:
            if f.check_id.startswith("OPN-"):
                f.check_id = "PF-" + f.check_id[4:]
    enrich_version(r, kev)
    try:
        import fixes  # optional companion module: suggested corrected configuration
        fixes.apply_fixes(r)
    except ImportError:
        pass
    r.sort()
    return r


def collect_files(paths: List[str]) -> List[str]:
    out = []
    for p in paths:
        if os.path.isdir(p):
            for root, _, files in os.walk(p):
                out.extend(os.path.join(root, f) for f in sorted(files) if not f.startswith("."))
        elif os.path.isfile(p):
            out.append(p)
        else:
            print(f"[!] not found: {p}", file=sys.stderr)
    return out


def print_summary(reports: List[DeviceReport], verbose: bool):
    print(f"\nnetaudit {__version__} - {len(reports)} device(s)\n")
    hdr = f"{'DEVICE':<26}{'PLATFORM':<17}{'VERSION':<14}{'SCORE':>6} {'GR':<3}{'CRIT':>5}{'HIGH':>5}{'MED':>5}{'LOW':>5}"
    print(hdr)
    print("-" * len(hdr))
    for r in reports:
        c = r.counts()
        print(f"{r.hostname[:25]:<26}{r.vendor[:16]:<17}{(r.version or '-')[:13]:<14}{r.score:>6} {r.grade:<3}"
              f"{c['critical']:>5}{c['high']:>5}{c['medium']:>5}{c['low']:>5}")
    for r in reports:
        shown = [f for f in r.findings if verbose or SEV_RANK[f.severity] >= SEV_RANK["high"]]
        if not shown:
            continue
        print(f"\n== {r.hostname} ({r.source})")
        for f in shown:
            loc = f" [line {f.line}]" if f.line else ""
            print(f"  {f.severity.upper():<8} {f.check_id:<11} {f.title}{loc}")
    if not verbose:
        print("\n(critical/high shown; use -v for all findings, or write --pdf / --html / --json / --csv)")


def write_jsonl(reports: List[DeviceReport], path: str, generated: str):
    """One finding per line (JSON Lines)."""
    with open(path, "a", encoding="utf-8") as fh:
        for r in reports:
            for f in r.findings:
                fh.write(json.dumps({"netaudit": {
                    "timestamp": generated, "device": r.hostname, "source": r.source, "platform": r.vendor,
                    "version": r.version, "score": r.score, **asdict(f)}}) + "\n")


def write_csv(reports: List[DeviceReport], path: str):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["device", "platform", "source", "severity", "check_id", "category", "title",
                    "evidence", "recommendation", "line", "status", "owner", "controls"])
        for r in reports:
            for f in r.findings:
                ctl = "; ".join(f"{k.upper()} {', '.join(v)}" for k, v in (f.controls or {}).items())
                w.writerow([r.hostname, r.vendor, r.source, f.severity, f.check_id, f.category, f.title,
                            f.evidence_full(), f.recommendation, f.line or "", "open", "", ctl])


HTML_CSS = """
:root{--bg:#f6f7f9;--surface:#fff;--text:#1b1d22;--muted:#5d626d;--border:#e1e3e8;--code:#f1f2f5;
--critical:#b42318;--high:#c4320a;--medium:#9a6700;--low:#175cd3;--info:#5d626d;--accent:#2e5bba}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#111317;--surface:#1a1d22;--text:#e7e9ee;
--muted:#a1a6b2;--border:#2b2f37;--code:#23262d;--critical:#f97066;--high:#fd853a;--medium:#fdb022;
--low:#84adff;--info:#a1a6b2;--accent:#84adff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1180px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 12px}.muted{color:var(--muted)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin:20px 0}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px 16px}
.card b{display:block;font-size:26px}.card span{font-size:13px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.sev{display:inline-block;font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.03em;
padding:2px 8px;border-radius:999px;border:1px solid currentColor;white-space:nowrap}
.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}.info{color:var(--info)}
.wrap{overflow-x:auto;background:var(--surface);border:1px solid var(--border);border-radius:10px}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:9px 12px;border-bottom:1px solid var(--border);vertical-align:top}
th{font-size:12px;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);font-weight:600}
tr:last-child td{border-bottom:0}code{font:12.5px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
background:var(--code);padding:2px 6px;border-radius:5px;word-break:break-word}
details{background:var(--surface);border:1px solid var(--border);border-radius:10px;margin:12px 0}
summary{cursor:pointer;padding:14px 16px;display:flex;flex-wrap:wrap;gap:10px 18px;align-items:center}
summary h3{margin:0;font-size:17px}.grade{font-weight:700;font-size:18px;color:var(--accent)}
details .wrap{border:0;border-top:1px solid var(--border);border-radius:0 0 10px 10px}
.rec{color:var(--muted);font-size:13.5px;margin-top:4px}
.std{color:var(--muted);font-size:12px;margin-top:4px}
.cov.issues{color:var(--high)}.cov.clean{color:#2e7d32}.cov.limited{color:var(--medium)}.cov.not_covered{color:var(--muted)}
h4{margin:14px 0 6px}
tr.items>td{padding-top:0;border-top:0}
td>code{white-space:nowrap}
table.items{width:100%;border-collapse:collapse;font-size:12.5px;margin:2px 0 6px}
table.items th{background:var(--soft,#f1f3f5);text-align:left;font-weight:600;color:var(--muted);padding:5px 8px}
table.items td{padding:5px 8px;border-top:1px solid rgba(127,127,127,.2);vertical-align:top}
table.items tr:nth-child(even) td{background:rgba(127,127,127,.05)}
table.items td.off{color:#c2410c;font-weight:600}
.tag{display:inline-block;font-size:11px;font-weight:600;padding:1px 6px;border-radius:4px;background:#6b7280;color:#fff;margin-left:6px}
details.fix{border:0;margin:6px 0 0;background:transparent}details.fix summary{padding:0;font-size:13px;color:var(--accent)}
pre{font:12.5px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--code);padding:10px;border-radius:6px;overflow-x:auto;white-space:pre}
h4{margin:16px 16px 8px}.muted{margin:0 16px 10px}a{color:var(--accent)}
"""


def _accent_ink(hex_color: str) -> str:
    r, g, b = (int(hex_color[i:i + 2], 16) / 255 for i in (1, 3, 5))
    lum = 0.2126 * r + 0.7152 * g + 0.0722 * b
    return "#ffffff" if lum < 0.55 else "#111111"


def render_html(reports: List[DeviceReport], generated: str, brand: Optional[dict] = None) -> str:
    brand = brand or {}
    accent = brand.get("accent") if re.fullmatch(r"#[0-9a-fA-F]{6}", brand.get("accent") or "") else ""
    accent_dark = brand.get("accent_dark") if re.fullmatch(r"#[0-9a-fA-F]{6}", brand.get("accent_dark") or "") else ""
    product = brand.get("product_name") or "netaudit"
    title = brand.get("report_title") or "Network infrastructure security review"
    logo = brand.get("logo_data_uri") or ""
    if not re.match(r"^data:image/(svg\+xml|png|jpeg|webp|gif|x-icon);base64,[A-Za-z0-9+/=]+$", logo):
        logo = ""
    brand_css = ""
    if accent:
        brand_css += f":root{{--accent:{accent}}}"
    if accent_dark or accent:
        brand_css += f"@media (prefers-color-scheme:dark){{:root{{--accent:{accent_dark or accent}}}}}"
    brand_css += (".brandbar{display:flex;align-items:center;gap:14px;margin-bottom:6px}"
                  ".brandbar img{max-height:44px;max-width:180px}"
                  ".footer{margin-top:40px;padding-top:14px;border-top:1px solid var(--border);color:var(--muted);font-size:13px}")
    e = html.escape
    totals = {s: 0 for s in SEVERITIES}
    recurring: Dict[str, dict] = defaultdict(lambda: {"devices": set(), "title": "", "sev": "info"})
    for r in reports:
        for s, n in r.counts().items():
            totals[s] += n
        for f in r.findings:
            if f.severity == "info":
                continue
            rec = recurring[f.check_id]
            rec["devices"].add(r.hostname)
            rec["title"] = rec["title"] or f.title
            if SEV_RANK[f.severity] > SEV_RANK[rec["sev"]]:
                rec["sev"] = f.severity
    top = sorted(recurring.items(), key=lambda kv: (-SEV_RANK[kv[1]["sev"]], -len(kv[1]["devices"])))[:12]
    avg = round(sum(r.score for r in reports) / len(reports)) if reports else 0
    out = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'>"
           f"<meta name='viewport' content='width=device-width,initial-scale=1'>"
           f"<title>{e(title)}</title><style>{HTML_CSS}{brand_css}</style></head><body><main>",
           "<div class='brandbar'>" + (f"<img src='{logo}' alt='{e(brand.get('company') or product)}'>" if logo else "")
           + f"<h1>{e(title)}</h1></div>",
           f"<div class='muted'>Generated {e(generated)} by {e(product)} {__version__}"
           + (f" for {e(brand['company'])}" if brand.get("company") else "") + f" - {len(reports)} device(s)</div>",
           "<div class='cards'>",
           f"<div class='card'><b>{avg}</b><span>Avg score</span></div>"]
    for s in SEVERITIES[:4]:
        out.append(f"<div class='card'><b class='{s}'>{totals[s]}</b><span>{s}</span></div>")
    out.append("</div>")
    if top:
        out.append("<h2>Highest-priority issues across the estate</h2><div class='wrap'><table>"
                   "<tr><th>Severity</th><th>Check</th><th>Issue</th><th>Devices</th></tr>")
        for cid, d in top:
            out.append(f"<tr><td><span class='sev {d['sev']}'>{d['sev']}</span></td><td><code>{e(cid)}</code></td>"
                       f"<td>{e(d['title'])}</td><td>{len(d['devices'])}</td></tr>")
        out.append("</table></div>")
    out.append("<h2>Devices</h2>")
    for r in sorted(reports, key=lambda x: x.score):
        c = r.counts()
        out.append(f"<details{' open' if len(reports) <= 3 else ''}><summary><h3>{e(r.hostname)}</h3>"
                   f"<span class='muted'>{e(r.vendor)} {e(r.model)} {e(r.version)}</span>"
                   f"<span class='grade'>{r.score}/100 ({r.grade})</span>"
                   + "".join(f"<span class='sev {s}'>{c[s]} {s}</span>" for s in SEVERITIES[:4] if c[s])
                   + f"<span class='muted'>{e(r.source)}</span></summary>")
        cov = getattr(r, "coverage", None) or []
        if cov:
            word = {"issues": "Issues found", "clean": "No issues", "limited": "Not fully assessed",
                    "not_covered": "Not assessed"}
            out.append("<h4>Assessment coverage</h4><div class='wrap'><table><tr><th>Area</th><th>Result</th>"
                       "<th>Detail</th></tr>" + "".join(
                           f"<tr><td>{e(cv['label'])}</td><td class='cov {e(cv['status'])}'>"
                           f"{e(word.get(cv['status'], cv['status']))}</td><td>{e(cv['detail'])}</td></tr>"
                           for cv in cov) + "</table></div>")
        chk = getattr(r, "checks", None) or []
        if chk:
            out.append(f"<details><summary>Checks performed ({len(chk)}, "
                       f"{sum(1 for x in chk if x['result'] == 'issue')} with issues)</summary><div class='wrap'><table>"
                       "<tr><th>Check</th><th>What it looks for</th><th>Result</th></tr>" + "".join(
                           f"<tr><td><code>{e(x['id'])}</code></td><td>{e(x['title'])}</td><td class='cov "
                           f"{'issues' if x['result'] == 'issue' else 'clean'}'>"
                           f"{'Issue' if x['result'] == 'issue' else 'No issue'}</td></tr>" for x in chk)
                       + "</table></div></details>")
        out.append("<div class='wrap'><table>"
                   "<tr><th>Severity</th><th>Check</th><th>Finding and recommendation</th><th>Evidence</th></tr>")
        for f in r.findings:
            loc = f" <span class='muted'>(line {f.line})</span>" if f.line else ""
            fx = (f"<details class='fix'><summary>Suggested configuration</summary><pre>{e(f.fix)}</pre></details>"
                  if getattr(f, "fix", "") else "")
            tag = ("<span class='tag'>rule disabled</span>" if "(rule disabled)" in f.title else
                   "<span class='tag'>not in effect</span>" if "(rules not in effect)" in f.title else "")
            acc = getattr(f, "accepted", None)
            if acc:
                tag += (f" <span class='tag'>{'acceptance expired' if acc.get('expired') else 'accepted risk'}"
                        f"</span><div class='std'>Accepted by {e(acc.get('owner', ''))} until {e(acc.get('expires', ''))}:"
                        f" {e(acc.get('reason', ''))}</div>")
            std = ("<div class='std'>" + " &middot; ".join(
                f"{ {'nist': 'NIST', 'pci': 'PCI DSS', 'iso': 'ISO 27001', 'cis': 'CIS'}[k]} {e(', '.join(v))}"
                for k, v in f.controls.items()) + "</div>") if getattr(f, "controls", None) else ""
            out.append(f"<tr><td><span class='sev {f.severity}'>{f.severity}</span></td>"
                       f"<td><code>{e(f.check_id)}</code></td><td>{e(f.title)}{tag}<div class='rec'>{e(f.recommendation)}</div>{std}{fx}</td>"
                       f"<td>{e(f.evidence)}{loc}</td></tr>")
            t = getattr(f, "table", None)
            if t and t.get("rows"):
                cols = t.get("columns", [])
                head = "".join(f"<th>{e(c)}</th>" for c in cols)
                body = "".join("<tr>" + "".join(
                    f"<td class='{'off' if c == 'Status' and str(v) == 'Disabled' else ''}'>{e(str(v))}</td>"
                    for c, v in zip(cols, row)) + "</tr>" for row in t["rows"])
                out.append(f"<tr class='items'><td></td><td colspan='3'><table class='items'><tr>{head}</tr>{body}"
                           f"</table></td></tr>")
        out.append("</table></div>")
        vulns = getattr(r, "vulns", []) or []
        note = getattr(r, "feed_note", "")
        if vulns or note:
            out.append(f"<h4>Firmware vulnerabilities ({len(vulns)})</h4>")
            if note:
                out.append(f"<p class='muted'>{e(note)}</p>")
        if vulns:
            out.append("<div class='wrap'><table><tr><th>Priority</th><th>CVE</th><th>CVSS</th><th>Exploited</th>"
                       "<th>EPSS</th><th>Fixed in</th><th>Remediation</th></tr>")
            for v in vulns:
                ep = f"{v['epss'] * 100:.1f}%" if v.get("epss") is not None else "-"
                kev = "CISA KEV" + (" (ransomware)" if v.get("ransomware") else "") if v.get("kev") else "-"
                out.append(f"<tr><td>{e(v['priority'])}</td><td><a href='{e(v['nvd'])}'>{e(v['id'])}</a></td>"
                           f"<td>{e(str(v.get('score') or '-'))}</td><td>{e(kev)}</td><td>{ep}</td>"
                           f"<td>{e(v.get('fixed_in') or ('> ' + v['last_affected'] if v.get('last_affected') else 'see advisory'))}</td>"
                           f"<td>{e(v['remediation'])}<div class='rec'>{e(v.get('relevance_note') or '')}</div></td></tr>")
            out.append("</table></div>")
        out.append("</details>")
    if brand.get("report_footer"):
        out.append(f"<div class='footer'>{e(brand['report_footer'])}</div>")
    out.append("</main></body></html>")
    return "\n".join(out)


def _cli_compare(a) -> int:
    import fleet
    texts, dicts = [], []
    for path in a.compare:
        with open(path, "rb") as fh:
            data = fh.read()
        try:
            import platforms
            text = platforms.unwrap_bytes(data, path) or data.decode("utf-8", "replace")
        except ImportError:
            text = data.decode("utf-8", "replace")
        rep_ = audit_text(text, path, None, None)
        if rep_ is None:
            print(f"[!] platform not recognised: {path}", file=sys.stderr)
            return 1
        try:
            import fixes
            fixes.apply_fixes(rep_)
        except ImportError:
            pass
        texts.append(text)
        dicts.append(rep_.to_dict())
    res = fleet.compare(dicts[0], dicts[1], texts[0], texts[1])
    print(f"{res['after']['hostname']}: {len(res['fixed'])} fixed, {len(res['new'])} new, "
          f"{len(res['severity_changed'])} severity changed, {len(res['unchanged'])} unchanged; "
          f"score {res['before']['score']} -> {res['after']['score']}; config +{res['lines_added']}/-{res['lines_removed']}")
    for label, items in (("NEW", res["new"]), ("FIXED", res["fixed"])):
        for f in items:
            print(f"  {label:5} {f['severity']:8} {f['check_id']:12} {f['title']}")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(res, fh, indent=2)
    if a.pdf:
        import pdfreport
        gen = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
        with open(a.pdf, "wb") as fh:
            fh.write(pdfreport.render_change_pdf(res, gen, {}, __version__, customer=getattr(a, "customer", "") or ""))
    return 0


def main(argv=None) -> int:
    if hasattr(signal, "SIGPIPE"):  # exit quietly when piped into head/grep (POSIX only)
        signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    ap = argparse.ArgumentParser(
        description="Security configuration auditor for routers, switches, firewalls and APs.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="examples:\n"
               "  netaudit.py configs/ --html report.html --pdf report.pdf --csv findings.csv\n"
               "  netaudit.py fw.conf --fetch-kev --json fw.json\n"
               "  netaudit.py --probe 10.0.0.1,10.0.0.2 --authorized")
    ap.add_argument("paths", nargs="*", help="config files or directories")
    ap.add_argument("--vendor", help="force platform id instead of auto-detect (see --list-checks)")
    ap.add_argument("--json", help="write full JSON report")
    ap.add_argument("--jsonl", help="append one JSON finding per line")
    ap.add_argument("--csv", help="write findings CSV (remediation tracker)")
    ap.add_argument("--html", help="write HTML report")
    ap.add_argument("--pdf", help="write PDF report")
    ap.add_argument("--xlsx", help="write Excel workbook (findings, checks, vulnerabilities, coverage)")
    ap.add_argument("--accepted", metavar="FILE",
                    help="accepted risks file (the workbench's netaudit-accepted.json) to label findings with")
    ap.add_argument("--compare", nargs=2, metavar=("BEFORE", "AFTER"),
                    help="compare two exports of one device: findings fixed / introduced and the config diff "
                         "(secrets hidden); use with --pdf / --json to save the change report")
    ap.add_argument("--customer", default="", help="customer name for the PDF cover ('Prepared for')")
    ap.add_argument("--brand-config", metavar="FILE", help="apply branding from the workbench settings file to the HTML/PDF report")
    ap.add_argument("--kev", help="path to CISA KEV JSON catalogue")
    ap.add_argument("--fetch-kev", action="store_true", help="download the CISA KEV catalogue")
    ap.add_argument("--probe", help="comma-separated hosts or @file for live checks")
    ap.add_argument("--authorized", action="store_true",
                    help="confirm you have written authorisation to probe the targets")
    ap.add_argument("--communities", default="public,private", help="SNMP communities to test in --probe")
    ap.add_argument("--timeout", type=float, default=2.0)
    ap.add_argument("--min-severity", choices=SEVERITIES, default="info", help="drop findings below this")
    ap.add_argument("--fail-on", choices=SEVERITIES[:4], help="exit code 2 if any finding at/above this")
    ap.add_argument("--list-checks", action="store_true")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args(argv)

    if a.list_checks:
        for vendor, fns in CHECKS.items():
            for fn in fns:
                print(f"[{vendor}] {(fn.__doc__ or fn.__name__).strip().splitlines()[0]}")
        try:
            import platforms
            for pid, p in platforms.REGISTRY.items():
                for ru in p.rules:
                    print(f"[{pid}] {ru.id:<13} {ru.sev:<8} {ru.title}")
                for fn in p.custom:
                    print(f"[{pid}] {(fn.__doc__ or fn.__name__).strip().splitlines()[0]}")
        except ImportError:
            pass
        return 0
    if a.compare:
        return _cli_compare(a)
    if not a.paths and not a.probe:
        ap.print_help()
        return 1

    generated = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    kev = load_kev(a.kev, a.fetch_kev)
    reports: List[DeviceReport] = []
    texts: List[str] = []
    for path in collect_files(a.paths):
        try:
            with open(path, "rb") as fh:
                data = fh.read()
            text = None
            if data[:2] == b"PK":
                try:
                    import platforms
                    text = platforms.unwrap_bytes(data, path)
                except ImportError:
                    pass
            if text is None:
                text = data.decode("utf-8", errors="replace")
        except OSError as exc:
            print(f"[!] {path}: {exc}", file=sys.stderr)
            continue
        rep = audit_text(text, path, a.vendor, kev)
        if rep is None:
            print(f"[-] skipped (platform not recognised): {path}", file=sys.stderr)
            continue
        reports.append(rep)
        texts.append(text)

    if a.probe:
        if not a.authorized:
            print("[!] --probe sends traffic to the targets. Re-run with --authorized once you have written "
                  "permission (rules of engagement) for every host.", file=sys.stderr)
            return 1
        if a.probe.startswith("@"):
            with open(a.probe[1:], encoding="utf-8") as fh:
                hosts = [h.strip() for h in fh if h.strip() and not h.startswith("#")]
        else:
            hosts = [h.strip() for h in a.probe.split(",") if h.strip()]
        comms = [c for c in a.communities.split(",") if c]
        for h in hosts:
            print(f"[*] probing {h} ...", file=sys.stderr)
            rep = probe_host(h, a.timeout, comms)
            rep.sort()
            reports.append(rep)

    try:
        import fleet  # cross-device checks: credential reuse, inconsistent NTP/syslog
        for i, extra in fleet.fleet_findings([(r.hostname, t) for r, t in zip(reports, texts)]).items():
            reports[i].findings += extra
            reports[i].sort()
    except ImportError:
        pass
    floor = SEV_RANK[a.min_severity]
    for r in reports:
        r.findings = [f for f in r.findings if SEV_RANK[f.severity] >= floor]

    if not reports:
        print("[!] nothing audited", file=sys.stderr)
        return 1
    try:
        import coverage
        import moreinfo
        import catalog
        if a.accepted:
            import risks
            entries = risks.Store(a.accepted).list()
            for r in reports:
                risks.apply(entries, r)
        for r in reports:
            r.coverage = coverage.assess(r, r.vendor, moreinfo.needs(r.vendor, r, dict(r.devinfo)), r.feed_note, False)
            r.checks = catalog.results(r)
    except ImportError:
        pass
    print_summary(reports, a.verbose)
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump({"tool": f"netaudit {__version__}", "generated": generated,
                       "devices": [r.to_dict() for r in reports]}, fh, indent=2)
    if a.jsonl:
        write_jsonl(reports, a.jsonl, generated)
    if a.csv:
        write_csv(reports, a.csv)
    brand = None
    if (a.html or a.pdf) and a.brand_config:
        import webconfig
        try:
            bcfg, bbase = webconfig.load(a.brand_config)
            brand = webconfig.Brand(bcfg["branding"], bbase).for_report()
        except webconfig.ConfigError as exc:
            print(f"[!] branding: {exc}", file=sys.stderr)
    if a.html:
        with open(a.html, "w", encoding="utf-8") as fh:
            fh.write(render_html(reports, generated, brand))
    if a.pdf:
        import pdfreport
        with open(a.pdf, "wb") as fh:
            fh.write(pdfreport.render_pdf(reports, generated, brand, __version__, customer=a.customer))
    if a.xlsx:
        import xlsx
        with open(a.xlsx, "wb") as fh:
            fh.write(xlsx.audit_workbook(reports))
    for out in (a.json, a.jsonl, a.csv, a.html, a.pdf, a.xlsx):
        if out:
            print(f"[+] wrote {out}")
    if a.fail_on and any(SEV_RANK[f.severity] >= SEV_RANK[a.fail_on] for r in reports for f in r.findings):
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
