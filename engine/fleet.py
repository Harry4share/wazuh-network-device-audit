"""
fleet - checks across devices, and before/after comparison of two exports of one device.

Fleet checks (need two or more devices in one analysis):
  FLEET-CRED-001  the same password / secret / pre-shared key appears on several devices
  FLEET-SNMP-001  the same SNMP community appears on several devices
  FLEET-NTP-001   devices use different NTP servers           (observation)
  FLEET-LOG-001   devices send logs to different syslog servers (observation)
  FLEET-AAA-001   devices authenticate administrators against different AAA servers (observation)
  FLEET-DNS-001   devices resolve names through different DNS servers (observation)

Secrets are compared as salted fingerprints inside this process and are never returned, logged or
written to a report: findings name the devices and the setting, not the value.

    secrets(text)                     -> [(kind, setting, line, fingerprint)]
    fleet_findings(devices)           -> {index: [Finding, ...]}   devices = [(hostname, text)]
    compare(before_report, after_report, before_text, after_text) -> dict
    redact_any(line)                  -> line with every recognised secret value hidden
"""
import difflib
import hashlib
import os
import re
from typing import Dict, List, Tuple

import netaudit

_SALT = os.urandom(16)        # per process: fingerprints can't be compared across runs or reversed offline
SECRET_NAME = r"(?:pass(?:word|wd|phrase)?|secret|community|psk(?:secret|key)?|pre-?shared-?key|presharedkey|" \
              r"shared-?key|key-string|authkey|privkey|auth-pwd|priv-pwd)"
# key=value (SonicWall exports, flat files) and XML forms
_KV = re.compile(r"(?i)(?:^|[&\s?;])([\w.\-]*%s[\w.\-]*)=([^&\s]{1,256})" % SECRET_NAME)
_XML_TAG = re.compile(r"(?i)<([\w:\-]*%s[\w:\-]*)>([^<]{1,256})</\1>" % SECRET_NAME)
_XML_ATTR = re.compile(r"(?i)Name=\"([\w\-]*%s[\w\-]*)\"\s+Value=\"([^\"]{1,256})\"" % SECRET_NAME)
_FG_SET = re.compile(r"(?i)^\s*set\s+(password|passwd|psksecret|passphrase|auth-pwd|priv-pwd|secret)\s+(?:ENC\s+)?"
                     r"(\"[^\"]*\"|\S+)")
# words between a keyword and its value ("password encrypted <hash>", "community read cipher <x>")
FORMAT_WORDS = {"sha512", "sha256", "sha-256", "sha-512", "md5", "ciphertext", "plaintext", "encrypted", "cipher",
                "simple", "irreversible-cipher", "hash", "create", "read", "write", "ro", "rw", "enc", "level",
                "privilege", "0", "5", "6", "7", "8", "9", "unencrypted", "encrypted-password"}
# a keyword followed by one of these is a setting, not a credential
NOT_SECRET = {"complexity", "strength-check", "size", "-----begin", "policy", "history", "chain", "generate",
              "config-key", "encryption", "recovery", "min-length", "minimum-length", "aging", "lifetime",
              "exchange", "length", "attempts", "prompt", "required", "type"}
_IGNORE = {"", "*", "**", "***", "********", "none", "null", "0", "1", "true", "false", "enable", "disable",
           "enabled", "disabled", "<redacted>", "<hidden>", "md5", "sha", "sha1", "sha256", "aes", "des", "ro", "rw"}


def _kind(setting: str) -> str:
    s = setting.lower()
    if "community" in s:
        return "SNMP community"
    if any(k in s for k in ("psk", "shared", "key")):
        return "key or pre-shared key"
    return "password or secret"


def _fp(kind: str, value: str) -> str:
    return hashlib.sha256(_SALT + kind.encode() + b"\0" + value.encode("utf-8", "replace")).hexdigest()[:16]


def _clean(v: str) -> str:
    v = v.strip().rstrip(";").strip('"').strip("'")
    if re.fullmatch(r"\*+", v):
        return ""
    return "" if v.lower() in _IGNORE or v.lower() in NOT_SECRET or re.fullmatch(r"\d{1,3}", v) else v


def normalize(text: str) -> str:
    """One setting per line: decodes SonicWall exports (base64 'key=value&...')."""
    try:
        import platforms
        import urllib.parse as up
        dec = platforms.sw_decode(text)
        if dec and dec is not text.strip():
            return "\n".join(f"{k}={up.unquote(v)}" for k, _, v in (p.partition("=") for p in re.split(r"[&\n]", dec)) if k)
    except Exception:  # noqa: BLE001
        pass
    return text


def secrets(text: str) -> List[Tuple[str, str, int, str]]:
    out = []
    for n, line in enumerate(normalize(text).splitlines(), 1):
        found = []
        for m in netaudit._SECRET_RE.finditer(line):
            kw = m.group(0).split()[0]
            toks = line[m.start():].split()[1:]
            while toks and toks[0].lower().strip('"') in FORMAT_WORDS:
                toks.pop(0)
            if toks and toks[0].lower().strip('"') not in NOT_SECRET:
                found.append((kw, toks[0]))
        for rx in (_KV, _XML_TAG, _XML_ATTR, _FG_SET):
            found += [(m.group(1), m.group(2)) for m in rx.finditer(line)]
        seen = set()
        for setting, value in found:
            v = _clean(value)
            if not v or (setting, v) in seen:
                continue
            seen.add((setting, v))
            k = _kind(setting)
            out.append((k, setting, n, _fp(k, v)))
    return out


def redact_any(line: str) -> str:
    line = netaudit.redact(line)
    line = _KV.sub(lambda m: m.group(0).replace(m.group(2), "<hidden>"), line)
    line = _XML_TAG.sub(lambda m: f"<{m.group(1)}><hidden></{m.group(1)}>", line)
    line = _XML_ATTR.sub(lambda m: f'Name="{m.group(1)}" Value="<hidden>"', line)
    return _FG_SET.sub(lambda m: m.group(0).replace(m.group(2), "<hidden>"), line)


# --------------------------------------------------------------------------- #
# servers each device points at (NTP, syslog)
# --------------------------------------------------------------------------- #
_HOST = r"([A-Za-z0-9][\w.\-:]*[A-Za-z0-9])"
NTP_RX = [re.compile(p, re.I | re.M) for p in (
    r"^\s*ntp server\s+(?:vrf \S+\s+)?(?:ip\s+)?" + _HOST,                  # Cisco IOS/NX-OS/Arista/Comware-ish
    r"^\s*sntp (?:server|unicast-server)\s+(?:ipv4\s+)?" + _HOST,            # Cisco SB, HPE
    r"^\s*ntp-service unicast-server\s+" + _HOST,                            # Huawei / Comware
    r"set system ntp server\s+" + _HOST,                                     # Junos / VyOS (set form)
    r"<timeservers>([^<]+)</timeservers>",                                   # OPNsense / pfSense
)]
LOG_RX = [re.compile(p, re.I | re.M) for p in (
    r"^\s*logging (?:host\s+)?(?:\S+\s+)?(\d{1,3}(?:\.\d{1,3}){3})\b",       # Cisco IOS / ASA
    r"^\s*logging server\s+" + _HOST,                                        # NX-OS, AOS-CX
    r"^\s*info-center loghost\s+" + _HOST,                                   # Huawei / Comware
    r"set system syslog host\s+" + _HOST,                                    # Junos
    r"<remoteserver>([^<]+)</remoteserver>",                                 # OPNsense / pfSense
)]


AAA_RX = [re.compile(p, re.I | re.M) for p in (
    r"^\s*(?:tacacs|radius)-server host\s+" + _HOST,                      # IOS (legacy), NX-OS, EOS, ProCurve
    r"^\s*address ipv4\s+(\d{1,3}(?:\.\d{1,3}){3})",                        # IOS-XE 'tacacs server' / 'radius server'
    r"^\s*aaa-server \S+ (?:\(\S+\) )?host\s+" + _HOST,                     # ASA
    r"set system (?:tacplus|radius)-server\s+" + _HOST,                     # Junos
    r"^\s*(?:hwtacacs|radius)-server (?:authentication|shared-key)?\s*" + r"(\d{1,3}(?:\.\d{1,3}){3})",  # Huawei
)]
DNS_RX = [re.compile(p, re.I | re.M) for p in (
    r"^\s*ip name-server\s+(?:vrf \S+\s+)?([\d.:a-f ]+)$",                   # IOS (several on one line)
    r"^\s*(?:ip )?name-server\s+(?:vrf \S+\s+)?" + _HOST,                   # EOS, NX-OS
    r"^\s*dns(?:-client)? server\s+(?:ipv4\s+)?" + _HOST,                    # Comware, Huawei, Cisco SB
    r"set system name-server\s+" + _HOST,                                   # Junos
    r"<dnsserver>([^<]+)</dnsserver>",                                       # OPNsense / pfSense
)]


def servers(text: str, rxs) -> List[str]:
    found = []
    for rx in rxs:
        for m in rx.finditer(text):
            for v in re.split(r"[\s,]+", m.group(1)):
                v = v.strip().lower()
                if v and v not in found and not v.startswith(("source", "vrf", "trap", "buffered", "console",
                                                              "monitor", "on", "facility", "level")):
                    found.append(v)
    return sorted(found)


def fleet_findings(devices: List[Tuple[str, str]]) -> Dict[int, List]:
    """devices: [(hostname, config text)]. Returns findings to add to each device, by index."""
    out: Dict[int, List] = {i: [] for i in range(len(devices))}
    ident = [h.strip().lower() for h, _ in devices]   # two exports of one device are versions, not a fleet
    if len(set(ident)) < 2:
        return out
    groups: Dict[Tuple[str, str], List[Tuple[int, str, int]]] = {}
    for i, (_, text) in enumerate(devices):
        for kind, setting, line, fp in secrets(text):
            groups.setdefault((kind, fp), []).append((i, setting, line))
    shared = [(kind, hits) for (kind, _), hits in groups.items() if len({ident[i] for i, _, _ in hits}) > 1]
    per_dev: Dict[int, Dict[str, List[List[str]]]] = {}
    for num, (kind, hits) in enumerate(shared, 1):
        devs = sorted({i for i, _, _ in hits})
        for i, setting, line in hits:
            others = ", ".join(dict.fromkeys(devices[j][0] for j in devs if ident[j] != ident[i]))
            bucket = "snmp" if kind == "SNMP community" else "cred"
            per_dev.setdefault(i, {}).setdefault(bucket, []).append(
                [f"#{num}", kind, f"{setting} (line {line})", others])
    for i, buckets in per_dev.items():
        for bucket, rows in buckets.items():
            n = len({r[0] for r in rows})
            snmp = bucket == "snmp"
            others = sorted({o for r in rows for o in r[3].split(", ") if o})
            title = (f"SNMP communit{'ies' if n > 1 else 'y'} shared with {len(others)} other device"
                     f"{'s' if len(others) > 1 else ''}" if snmp else
                     f"{n} credential{'s' if n > 1 else ''} reused on other devices ({len(others)} device"
                     f"{'s' if len(others) > 1 else ''})")
            rec = ("Use a different SNMP credential per device or site, or move to SNMPv3 users with per-device keys."
                   if snmp else
                   "Give every device its own credentials (or central AAA with per-user accounts) and rotate the reused "
                   "ones on every device listed: one leaked or cracked value currently opens all of them.")
            ev = (f"Identical values found on {', '.join(others)}. Values are not shown; devices were compared by "
                  "fingerprint. Rows with the same # are the same value.")
            f = netaudit.Finding("FLEET-SNMP-001" if snmp else "FLEET-CRED-001", title, "high",
                                 "SNMP" if snmp else "Authentication", ev, rec)
            f.table = {"columns": ["#", "Type", "Setting", "Also on"], "rows": rows}
            out[i].append(f)
    for cid, label, rxs, cat in (("FLEET-NTP-001", "NTP servers", NTP_RX, "Logging"),
                                 ("FLEET-LOG-001", "syslog servers", LOG_RX, "Logging"),
                                 ("FLEET-AAA-001", "AAA (TACACS+/RADIUS) servers", AAA_RX, "Authentication"),
                                 ("FLEET-DNS-001", "DNS servers", DNS_RX, "Services")):
        first = {}
        for i, idn in enumerate(ident):
            first.setdefault(idn, i)
        per = [(i, servers(devices[i][1], rxs)) for i in first.values()]
        per = [(i, s) for i, s in per if s]
        if len({tuple(s) for _, s in per}) > 1:
            rows = [[devices[i][0], ", ".join(s)] for i, s in per]
            for i, _ in per:
                f = netaudit.Finding(cid, f"Devices use different {label}", "info", cat,
                                     f"{len({tuple(s) for _, s in per})} different sets of {label} across "
                                     f"{len(per)} devices.",
                                     f"Confirm the difference is intended (e.g. per site). Inconsistent {label} make "
                                     "log correlation and incident timelines unreliable.")
                f.table = {"columns": ["Device", label[0].upper() + label[1:]], "rows": rows}
                out[i].append(f)
    try:
        import compliance
        for fs in out.values():
            for f in fs:
                f.controls = compliance.controls(f) or None
    except ImportError:
        pass
    return out


# --------------------------------------------------------------------------- #
# before / after comparison
# --------------------------------------------------------------------------- #
def _key(f: dict) -> Tuple[str, str]:
    return f["check_id"], re.sub(r"\s+", " ", f["title"]).strip().lower()


def _lines(text: str) -> List[str]:
    lines = normalize(text).splitlines()
    if len(lines) < 5:                                    # one-line exports (SonicWall key=value&...)
        lines = re.split(r"&|(?<=>)(?=<)", text)
    return [redact_any(x.rstrip()) for x in lines]


def compare(before: dict, after: dict, before_text: str, after_text: str) -> dict:
    """before/after: analyze() results for two exports of the same device."""
    b = {_key(f): f for f in before["findings"] if f["severity"] != "info"}
    a = {_key(f): f for f in after["findings"] if f["severity"] != "info"}
    pick = lambda f: {k: f[k] for k in ("check_id", "title", "severity", "category")}  # noqa: E731
    fixed = [pick(f) for k, f in b.items() if k not in a]
    new = [pick(f) for k, f in a.items() if k not in b]
    changed = [{**pick(a[k]), "before": b[k]["severity"]} for k in a if k in b and a[k]["severity"] != b[k]["severity"]]
    still = [pick(f) for k, f in a.items() if k in b and f["severity"] == b[k]["severity"]]
    rank = {s: i for i, s in enumerate(["critical", "high", "medium", "low", "info"])}
    for lst in (fixed, new, changed, still):
        lst.sort(key=lambda f: (rank.get(f["severity"], 9), f["title"]))
    bv, av = {v["id"] for v in before.get("vulns", [])}, {v["id"] for v in after.get("vulns", [])}
    diff = list(difflib.unified_diff(_lines(before_text), _lines(after_text), "before", "after", n=1, lineterm=""))
    return {
        "before": {k: before.get(k) for k in ("hostname", "version", "score", "grade", "counts", "source")},
        "after": {k: after.get(k) for k in ("hostname", "version", "score", "grade", "counts", "source")},
        "same_device": (before.get("hostname"), before.get("vendor")) == (after.get("hostname"), after.get("vendor")),
        "fixed": fixed, "new": new, "severity_changed": changed, "unchanged": still,
        "cves_fixed": sorted(bv - av), "cves_new": sorted(av - bv),
        "config_diff": diff[:600], "config_diff_truncated": len(diff) > 600,
        "lines_added": sum(1 for x in diff if x.startswith("+") and not x.startswith("+++")),
        "lines_removed": sum(1 for x in diff if x.startswith("-") and not x.startswith("---")),
    }
