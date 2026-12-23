"""
compliance - map each finding to the controls of common frameworks.

Mapping is by topic (what the finding is about), the way auditors cross-reference configuration
findings: it says which control a finding is evidence against, not that the device passes or fails a
certification. Frameworks:

    NIST SP 800-53 Rev. 5, PCI DSS v4.0.1, ISO/IEC 27001:2022 Annex A, CIS Controls v8.1

    controls(finding)            -> {"nist": [...], "pci": [...], "iso": [...], "cis": [...]}
    annotate(report)             -> sets finding.controls on every open finding
    summary(reports, framework)  -> [(control, title, [finding refs ...]), ...]
"""
import re
from typing import Dict, List

FRAMEWORKS = [
    ("nist", "NIST SP 800-53 Rev. 5"),
    ("pci", "PCI DSS v4.0.1"),
    ("iso", "ISO/IEC 27001:2022 Annex A"),
    ("cis", "CIS Controls v8.1"),
]

# control id -> short title (shown in the compliance summary)
TITLES = {
    # NIST SP 800-53 Rev. 5
    "AC-4": "Information flow enforcement", "AC-7": "Unsuccessful logon attempts", "AC-8": "System use notification",
    "AC-12": "Session termination", "AC-17": "Remote access", "AC-2": "Account management",
    "AC-6": "Least privilege", "AU-2": "Event logging", "AU-8": "Time stamps", "AU-9": "Protection of audit information",
    "AU-12": "Audit record generation", "CM-2": "Baseline configuration", "CM-6": "Configuration settings",
    "CM-7": "Least functionality", "IA-2": "Identification and authentication", "IA-5": "Authenticator management",
    "RA-5": "Vulnerability monitoring and scanning", "SC-5": "Denial-of-service protection",
    "SC-7": "Boundary protection", "SC-8": "Transmission confidentiality and integrity",
    "SC-12": "Cryptographic key establishment and management", "SC-13": "Cryptographic protection",
    "SC-23": "Session authenticity", "SI-2": "Flaw remediation", "SI-3": "Malicious code protection",
    "SI-4": "System monitoring",
    # PCI DSS v4.0.1
    "8.2.2": "Shared or generic accounts used only when necessary",
    "1.2.5": "Allowed services, protocols and ports are identified and approved",
    "1.2.7": "NSC configurations reviewed at least every six months",
    "1.3.1": "Inbound traffic to the CDE is restricted", "1.4.2": "Inbound traffic from untrusted networks is restricted",
    "2.2.2": "Vendor default accounts are managed", "2.2.4": "Only necessary services are enabled",
    "2.2.5": "Insecure services are justified and secured", "2.2.7": "Non-console administrative access is encrypted",
    "2.3.1": "Wireless vendor defaults are changed", "4.2.1": "Strong cryptography over open, public networks",
    "4.2.1.2": "Wireless networks use strong cryptography", "6.3.3": "Security patches are installed",
    "8.2.8": "Idle sessions require re-authentication", "8.3.2": "Authentication factors are unreadable",
    "8.3.4": "Lockout after invalid authentication attempts", "8.3.6": "Password length and complexity",
    "8.4.2": "MFA for non-console access into the CDE", "10.2.1": "Audit logs are enabled",
    "10.3.3": "Audit logs are backed up to a central log server", "10.6.1": "System clocks are synchronized",
    "11.5.1": "Intrusion detection/prevention",
    # ISO/IEC 27001:2022 Annex A
    "A.5.17": "Authentication information", "A.8.2": "Privileged access rights", "A.8.5": "Secure authentication",
    "A.8.7": "Protection against malware", "A.8.8": "Management of technical vulnerabilities",
    "A.8.9": "Configuration management", "A.8.15": "Logging", "A.8.16": "Monitoring activities",
    "A.8.17": "Clock synchronization", "A.8.20": "Networks security", "A.8.21": "Security of network services",
    "A.8.22": "Segregation of networks", "A.8.24": "Use of cryptography",
    # CIS Controls v8.1
    "3.10": "Encrypt sensitive data in transit", "4.2": "Secure configuration process for network infrastructure",
    "4.3": "Automatic session locking", "4.7": "Manage default accounts", "4.8": "Disable unnecessary services",
    "5.2": "Use unique passwords", "5.4": "Restrict administrator privileges to dedicated accounts", "6.5": "Require MFA for administrative access", "8.2": "Collect audit logs",
    "8.4": "Standardize time synchronization", "8.9": "Centralize audit logs", "12.1": "Network infrastructure is up to date",
    "12.2": "Secure network architecture", "12.3": "Securely manage network infrastructure",
    "12.5": "Centralize network AAA", "12.6": "Secure network management and communication protocols",
    "12.7": "Remote devices use a VPN and enterprise AAA", "13.3": "Network intrusion detection",
    "13.4": "Traffic filtering between network segments", "13.8": "Network intrusion prevention",
    "13.9": "Port-level access control",
}

# (topic, regex on "title | check id", regex on category or None, controls)
TOPICS = [
    ("default credentials", r"default (?:account|admin|user|password|credential|communit|pin|psk|login)|"
     r"'admin' account|named 'admin'|default '[\w-]+' (?:user|account)|default or trivial|well-known|'public'|'private'|"
     r"wps.*pin|blank password|no password|empty password",
     None,
     {"nist": ["IA-5", "CM-6"], "pci": ["2.2.2"], "iso": ["A.5.17"], "cis": ["4.7"]}),
    ("cleartext management", r"telnet|cleartext|http\b|(?<![s])t?ftp\b|ssh version|ssh ?v1|tls 1\.[01]|sslv|"
     r"transport input", r"management|remote access|authentication|services|control plane",
     {"nist": ["AC-17", "SC-8"], "pci": ["2.2.7"], "iso": ["A.8.5", "A.8.24"], "cis": ["3.10", "12.6"]}),
    ("management exposure", r"not restricted|without (?:source )?restriction|any source|from the internet|on wan|"
     r"wan zone|reachable from|exposed|access-class|trusted ?host|management (?:on|from)|admin.*(?:wan|internet)",
     r"management|exposure|remote access|access control|authentication", {"nist": ["AC-17", "SC-7"], "pci": ["1.4.2"],
                                                           "iso": ["A.8.20", "A.8.2"], "cis": ["12.3", "13.4"]}),
    ("credential storage", r"type ?[057]\b|reversible|md5 hash|weak hash|password-encryption|enable secret|"
     r"enable password|password policy|complexity|short (?:psk|password)|stored with", r"authentication",
     {"nist": ["IA-5"], "pci": ["8.3.2", "8.3.6"], "iso": ["A.5.17", "A.8.5"], "cis": ["5.2"]}),
    ("central authentication and MFA", r"\baaa\b|tacacs|radius|central auth|otp|two-factor|2fa|mfa|ssh key",
     r"authentication", {"nist": ["IA-2", "AC-2"], "pci": ["8.4.2"], "iso": ["A.8.5"], "cis": ["6.5", "12.5"]}),
    ("privileged and shared accounts", r"root login|direct root|shared (?:root|admin)|only the shared", None,
     {"nist": ["AC-6", "IA-2"], "pci": ["8.2.2"], "iso": ["A.8.2"], "cis": ["5.4"]}),
    ("brute-force protection", r"brute|lockout|login block|failed login attempts|retry limit", r"authentication",
     {"nist": ["AC-7"], "pci": ["8.3.4"], "iso": ["A.8.5"], "cis": []}),
    ("session timeout", r"times? ?out|timeout|idle|inactivity", None,
     {"nist": ["AC-12"], "pci": ["8.2.8"], "iso": ["A.8.5"], "cis": ["4.3"]}),
    ("login banner", r"banner", None, {"nist": ["AC-8"], "pci": [], "iso": [], "cis": []}),
    ("audit logging", r"syslog|log(?:ging)? (?:server|destination)|remote log|accounting|not logged|log messages|"
     r"alert e-?mail|logging", r"logging|monitoring|authentication|firewall",
     {"nist": ["AU-2", "AU-9", "AU-12"], "pci": ["10.2.1", "10.3.3"], "iso": ["A.8.15"], "cis": ["8.2", "8.9"]}),
    ("time synchronisation", r"\bntp\b|time server|time ?stamps|clock|time ?zone|time sync", None,
     {"nist": ["AU-8"], "pci": ["10.6.1"], "iso": ["A.8.17"], "cis": ["8.4"]}),
    ("SNMP", r"snmp", r"snmp|management",
     {"nist": ["CM-7", "SC-8"], "pci": ["2.2.5"], "iso": ["A.8.21"], "cis": ["12.6"]}),
    ("unnecessary services", r"small servers|finger|cdp|lldp|bonjour|mdns|upnp|source.?rout|proxy.?arp|redirect|"
     r"unreachable|auto-?load|service config|pad\b|bootp|tr-?069|cwmp|neighbou?r discovery|not needed|legacy|"
     r"bash shell|socks|resolver answers",
     r"services|data plane|management|exposure", {"nist": ["CM-7"], "pci": ["2.2.4", "2.2.5"], "iso": ["A.8.9"],
                                                  "cis": ["4.8"]}),
    ("VPN and key cryptography", r"ipsec|ike|isakmp|transform|\bdh\b|diffie|des\b|3des|md5|sha-?1|psk|pre-shared|"
     r"aggressive|certificate|ssl-?vpn|cipher|crypto", r"cryptography|remote access|vpn",
     {"nist": ["SC-8", "SC-12", "SC-13"], "pci": ["4.2.1"], "iso": ["A.8.24"], "cis": ["3.10"]}),
    ("wireless security", r"wep|tkip|wpa|wireless|wi-?fi|ssid|wps|psk", r"wireless",
     {"nist": ["SC-8", "SC-13"], "pci": ["2.3.1", "4.2.1.2"], "iso": ["A.8.24", "A.8.20"], "cis": ["12.6"]}),
    ("firewall rule base", r"rule|policy|any.?any|permit (?:ip )?any|shadow|catch-all|allow(?:s|ed)? all|"
     r"permissive|\bacl\b|zone|dmz|port.?forward|bogon|private networks|anti-?spoof|ruleset",
     r"firewall|exposure|access control|data plane",
     {"nist": ["SC-7", "AC-4"], "pci": ["1.2.5", "1.3.1"], "iso": ["A.8.20", "A.8.22"], "cis": ["13.4"]}),
    ("rule base hygiene", r"rule disabled|disabled rule|unused|no comment|undocumented|review|dead|never matches|"
     r"duplicate|redundant|shadow",
     r"firewall|governance", {"nist": ["CM-2", "CM-6"], "pci": ["1.2.7"], "iso": ["A.8.9"], "cis": ["4.2"]}),
    ("switch port security", r"dhcp snooping|arp inspection|bpdu|dtp|trunk|native vlan|vlan 1|port-?security|"
     r"802\.1x|dot1x|storm|vtp|mirror", r"layer 2|management|monitoring",
     {"nist": ["SC-7", "CM-6"], "pci": [], "iso": ["A.8.20", "A.8.22"], "cis": ["12.2", "13.9"]}),
    ("routing protocol security", r"ospf|eigrp|bgp|rip\b|routing protocol|maximum-prefix|urpf|unicast rpf",
     r"control plane|data plane|routing", {"nist": ["SC-7", "SC-23"], "pci": [], "iso": ["A.8.20"], "cis": ["12.2"]}),
    ("denial-of-service protection", r"control.?plane|copp|rate.?limit|dos\b|flood", None,
     {"nist": ["SC-5"], "pci": [], "iso": ["A.8.20"], "cis": []}),
    ("threat prevention", r"\bips\b|intrusion|botnet|anti-?virus|malware|geo-?ip|threat|content filter|web filter",
     r"detection|firewall", {"nist": ["SI-3", "SI-4"], "pci": ["11.5.1"], "iso": ["A.8.7", "A.8.16"],
                             "cis": ["13.3", "13.8"]}),
    ("firmware and patching", r"firmware|software version|end of (?:life|support)|outdated|upgrade|patch", r"firmware",
     {"nist": ["SI-2", "RA-5"], "pci": ["6.3.3"], "iso": ["A.8.8"], "cis": ["12.1"]}),
]
CATEGORY_DEFAULT = {   # used when no topic matches
    "Management plane": "management exposure", "Remote access": "management exposure",
    "Access control": "management exposure", "Exposure": "management exposure", "Authentication": "credential storage",
    "Logging": "audit logging", "Monitoring": "audit logging", "SNMP": "SNMP", "Cryptography": "VPN and key cryptography",
    "Firewall policy": "firewall rule base", "Firewall": "firewall rule base", "Layer 2": "switch port security",
    "Wireless": "wireless security", "Services": "unnecessary services", "Data plane": "unnecessary services",
    "Control plane": "denial-of-service protection", "Detection": "threat prevention", "Governance": "rule base hygiene",
    "Firmware": "firmware and patching",
}
_COMPILED = [(name, re.compile(t, re.I), re.compile(c, re.I) if c else None, ctl) for name, t, c, ctl in TOPICS]
_BY_NAME = {name: ctl for name, _, _, ctl in TOPICS}
NOT_MAPPED = {"Tool"}


def controls(f) -> Dict[str, List[str]]:
    """Controls a finding is evidence against, per framework (empty dict for tool/info notes)."""
    if f.category in NOT_MAPPED or f.severity == "info":
        return {}
    text = f"{f.title} | {f.check_id}"
    hits = [ctl for name, rx, cat, ctl in _COMPILED if rx.search(text) and (cat is None or cat.search(f.category))]
    if not hits and f.category in CATEGORY_DEFAULT:
        hits = [_BY_NAME[CATEGORY_DEFAULT[f.category]]]
    out: Dict[str, List[str]] = {}
    for ctl in hits[:3]:
        for fw, ids in ctl.items():
            for i in ids:
                out.setdefault(fw, [])
                if i not in out[fw]:
                    out[fw].append(i)
    return {fw: ids for fw, ids in out.items() if ids}


def annotate(report) -> None:
    for f in report.findings:
        f.controls = controls(f) or None


def label(fw: str) -> str:
    return dict(FRAMEWORKS)[fw]


def short(fw: str, ids: List[str]) -> str:
    prefix = {"nist": "NIST", "pci": "PCI DSS", "iso": "ISO 27001", "cis": "CIS"}[fw]
    return f"{prefix} {', '.join(ids)}"


def _key(cid: str):
    return [int(p) if p.isdigit() else p for p in re.split(r"[.\-]", cid.replace("A.", ""))]


def summary(findings_with_refs, fw: str):
    """[(control id, title, [refs])] for one framework, from (ref, finding) pairs."""
    acc: Dict[str, List[str]] = {}
    for ref, f in findings_with_refs:
        for cid in (getattr(f, "controls", None) or {}).get(fw, []):
            acc.setdefault(cid, []).append(ref)
    return [(cid, TITLES.get(cid, ""), refs) for cid, refs in sorted(acc.items(), key=lambda kv: _key(kv[0]))]
