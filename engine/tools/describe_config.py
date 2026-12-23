#!/usr/bin/env python3
"""Describe an unrecognised configuration file WITHOUT revealing any values.

    python3 tools/describe_config.py config.xml > structure.txt

Prints the file type, encoding hints and, for XML, the element names only (no text, no attribute
values). Safe to share so support for a new device can be added. Router configs hold Wi-Fi and ISP
passwords: share this output, never the file itself."""
import os
import re
import signal
import sys
from collections import Counter

if hasattr(signal, "SIGPIPE"):
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import netaudit_web  # noqa: E402

data = open(sys.argv[1], "rb").read()
info = netaudit_web.sniff(data)
print(f"# file: {os.path.basename(sys.argv[1])}  size: {len(data)} bytes")
print(f"# kind: {info['kind']}")
if info.get("detail"):
    print(f"# detail: {info['detail']}")
if info["kind"] == "xml":
    text = data.decode("utf-8", errors="replace")
    tags = re.findall(r"<([A-Za-z_][\w.:-]*)[\s/>]", text)
    attrs = sorted(set(re.findall(r"\s([A-Za-z_][\w.:-]*)=\"", text)))
    counts = Counter(tags)
    print(f"# root element: <{info['root']}>   distinct elements: {len(counts)}   attribute names: {len(attrs)}")
    print("# element names (count) - values omitted")
    for tag, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:300]:
        print(f"{tag} ({n})")
    if attrs:
        print("# attribute names - values omitted")
        print(", ".join(attrs[:200]))
    # Flat "<Value Name=... Value=.../>" formats (e.g. Realtek-based routers): the key NAMES are safe to share.
    # Values are shown only as a class; small numbers (flags such as 0/1/2) are shown for non-secret keys.
    pairs = re.findall(r"<Value\s+Name=\"([^\"]*)\"\s+Value=\"(.*?)\"\s*/>", text, re.S)
    if pairs:
        secret = re.compile(r"pass|psk|key|pin|secret|comm|user|name|ssid|mac|ip|addr|serial|url|host|domain|dns|"
                            r"gw|gateway|mask|server|mail|phone|id$|account", re.I)
        print(f"# Name/Value keys: {len(pairs)} (values replaced by a class; flags shown only for non-sensitive keys)")
        chain = None
        for m in re.finditer(r"<chain\s+chainName=\"([^\"]*)\"|</chain|<Value\s+Name=\"([^\"]*)\"\s+Value=\"(.*?)\"\s*/>", text, re.S):
            if m.group(1) is not None:
                chain = m.group(1)
                continue
            if m.group(0).startswith("</chain"):
                chain = None
                continue
            k, v = m.group(2), m.group(3).strip()
            if not v:
                cls = "empty"
            elif re.fullmatch(r"-?\d{1,3}", v) and not secret.search(k):
                cls = f"= {v}"
            elif re.fullmatch(r"-?\d+", v):
                cls = "number"
            else:
                cls = "text" if secret.search(k) else f"text({len(v)})"
            print(f"{chain + ' / ' if chain else ''}{k}: {cls}")

if info["kind"] != "xml":
    text = data.decode("utf-8", errors="replace")
    import platforms  # noqa: E402
    SECRET = re.compile(r"pass|psk|key|pin|secret|comm|user|name|ssid|mac|ip|addr|serial|url|host|domain|dns|"
                        r"gw|gateway|mask|server|mail|phone|id$|account|cert|hash|token|license|lic", re.I)
    dec = platforms.sw_decode(text) if hasattr(platforms, "sw_decode") else None
    if dec:
        # SonicWall export: key names plus on/off flags; free text, addresses and secrets are hidden.
        print("# SonicWall export decoded: settings that decide what is in effect (values classed, secrets hidden)")
        wanted = re.compile(r"^(policy(Enabled|Action|SrcZone|DstZone|DstSvc)|iface_\w*mgmt|interface_Zone|"
                            r"snmp|http|https|ssh|admin|otp|.*Mgmt|.*mgmt|sslvpn|isIDP|zoneObj)", re.I)
        for pair in re.split(r"[&\n]", dec):
            k, _, v = pair.partition("=")
            if not k or not wanted.search(k):
                continue
            from urllib.parse import unquote
            v = unquote(v).strip()
            if not v:
                cls = "empty"
            elif re.fullmatch(r"-?\d{1,3}|on|off|true|false|yes|no", v, re.I) or \
                    (k.startswith(("policySrcZone", "policyDstZone", "interface_Zone", "policyDstSvc")) and len(v) < 40):
                cls = f"= {v}"
            else:
                cls = "text" if SECRET.search(k) else f"text({len(v)})"
            print(f"{k}: {cls}")
    else:
        # Line-based configs: header comment lines (model and release) and the command keywords only.
        lines = text.splitlines()
        header = [ln for ln in lines[:15] if ln.startswith(("!", ";", "#")) and not re.search(r"pass|secret|key", ln, re.I)]
        print("# header lines")
        for ln in header:
            print(re.sub(r"\b\d{1,3}(\.\d{1,3}){3}\b", "<ip>", ln)[:160])
        kw = Counter(" ".join(ln.split()[:1]) for ln in lines if ln.strip() and not ln.lstrip().startswith(("!", "#", ";")))
        print("# command keywords (count) - arguments omitted")
        for k, n in sorted(kw.items(), key=lambda kv: (-kv[1], kv[0]))[:120]:
            print(f"{k} ({n})")
