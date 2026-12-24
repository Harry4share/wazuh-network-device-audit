"""
report.py - PDF, Excel and HTML reports of an OT asset discovery analysis.
Uses the bundled engine's PDF and Excel writers (standard library only).
"""
import html
import os
import sys
import time
from collections import Counter, defaultdict
from typing import List

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# net-inspector keeps its modules next to this package; the Wazuh add-on keeps them in engine/
for _p in (os.path.join(HERE, "engine"), HERE):
    if os.path.isfile(os.path.join(_p, "vulnfeed.py")) and _p not in sys.path:
        sys.path.insert(0, _p)

import pdfreport as P  # noqa: E402
import xlsx  # noqa: E402

SEV = ["critical", "high", "medium", "low", "info"]
KIND_LABEL = {"ot": "OT", "it": "IT", "network": "Network", "external": "External", "unknown": "Unknown"}
CHANGE_KINDS = ("program_download", "program_upload", "program_modify", "mode_change", "firmware", "restart",
                "config", "time", "security", "force_io", "dos", "file_write", "file_delete", "block_reporting")


def _t(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(ts)) if ts else "-"


def _dur(s) -> str:
    s = int(s or 0)
    if s < 120:
        return f"{s} s"
    if s < 7200:
        return f"{s // 60} min"
    if s < 172800:
        return f"{s / 3600:.1f} h"
    return f"{s / 86400:.1f} days"


def _name(a) -> str:
    return a.get("name") or a.get("hostname") or ""


def _addr(a) -> str:
    return a.get("ip") or a.get("mac") or a["key"]


def _label(res, key) -> str:
    a = next((x for x in res["assets"] if x["key"] == key), None)
    if not a:
        return key
    n = _name(a)
    return f"{_addr(a)}{' (' + n + ')' if n else ''}"


def _techs(f) -> str:
    return ", ".join(t["id"] for t in f.get("techniques", [])) or "-"


def _changes(res) -> List[dict]:
    out = [a for a in res["activities"] if a["kind"] in CHANGE_KINDS and not a["quiet"]]
    return sorted(out, key=lambda a: a["first"] or 0)


# --------------------------------------------------------------------------- #
# PDF
# --------------------------------------------------------------------------- #
def pdf(res: dict, customer: str = "", brand: dict = None) -> bytes:
    brand = brand or {}
    accent = "#0e6ba8"
    d = P.Doc(accent)
    s = res["summary"]
    generated = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())
    # cover
    d.y = P.PAGE_H * 0.62
    d.rect(P.MARGIN, d.y + 14, 46, 4, fill=accent)
    for ln in P.wrap("OT asset discovery report", "F2", 26, P.CONTENT_W):
        d.y -= 32
        d.text(P.MARGIN, d.y, ln, "F2", 26, P.INK)
    d.gap(10)
    d.para("Passive analysis of industrial network traffic", size=13, col=P.MUTED)
    d.gap(26)
    facts = [("Prepared for", customer or "-"), ("Capture period", f"{_t(s['start'])} to {_t(s['end'])} UTC "
                                                                  f"({_dur(s['duration_s'])})"),
             ("Captures", ", ".join(f["name"] for f in s["files"])[:200]), ("Analysis", res["id"]),
             ("Generated", generated), ("Classification", "Confidential")]
    for k, v in facts:
        for i, ln in enumerate(P.wrap(v, "F2", 10.5, P.CONTENT_W - 130)):
            d.need(16)
            d.y -= 16
            if i == 0:
                d.text(P.MARGIN, d.y, k, "F1", 9.5, P.MUTED)
            d.text(P.MARGIN + 130, d.y, ln, "F2", 10.5, P.INK)
    d.new_page()

    # executive summary
    d.heading("Summary")
    fs = res["findings"]
    real = [f for f in fs if f["severity"] != "info"]
    counts = Counter(f["severity"] for f in real)
    d.para(f"{s['assets']} devices were seen in {s['packets']:,} packets ({_dur(s['duration_s'])} of traffic), "
           f"{s['ot_assets']} of them operational technology. The analysis found {len(real)} security findings "
           f"({', '.join(f'{counts[k]} {k}' for k in SEV[:4] if counts[k]) or 'none'}) and "
           f"{s['vulnerabilities']} firmware vulnerabilities"
           + (f", {s['kev']} of them known to be exploited (CISA KEV)" if s["kev"] else "") + ".")
    d.gap(6)
    rows = [[sev, str(counts[sev])] for sev in SEV[:4]]
    d.table([("Severity", 0.3), ("Findings", 0.7)], rows, pills=0)
    d.gap(8)
    top = [f for f in real if f["severity"] in ("critical", "high")][:10]
    if top:
        d.para("Most important", "F2", 11)
        d.table([("", 0.13), ("Finding", 0.62), ("ATT&CK for ICS", 0.25)],
                [[f["severity"], f["title"], _techs(f)] for f in top], pills=0)
    d.gap(8)
    d.para("Devices by role", "F2", 11)
    d.table([("Role", 0.6), ("Devices", 0.4)], [[r, str(n)] for r, n in sorted(s["by_role"].items(), key=lambda x: -x[1])])
    if s["ot_protocols"]:
        d.gap(8)
        d.para("Industrial protocols seen", "F2", 11)
        d.table([("Protocol", 0.6), ("Conversations", 0.4)], [[p, str(n)] for p, n in s["ot_protocols"].items()])
    notes = []
    if s["short_capture"]:
        notes.append("The capture covers less than an hour. Devices that communicate rarely (engineering sessions, "
                     "backups, maintenance) may be missing; capture for at least 24 hours, ideally a full week.")
    if not s["zones_defined"]:
        notes.append("No zones are defined, so Purdue levels are estimated from device roles. Define zones in the "
                     "admin tab for exact segmentation findings.")
    if s.get("dropped"):
        notes.append(f"Some limits were reached during analysis: {s['dropped']}.")
    if notes:
        d.gap(8)
        d.para("Limits of this analysis", "F2", 11)
        for n in notes:
            d.para("- " + n, size=9)

    # inventory
    d.new_page()
    d.heading("Asset inventory")
    rows = []
    for a in res["assets"]:
        if a["kind"] == "external":
            continue
        rows.append([_addr(a), _name(a) or "-", a.get("vendor", "-"), a.get("model") or a.get("order_number") or "-",
                     a.get("firmware", "-"), a["role"], (a.get("zone") or "-") + (f" / L{a['level']}" if a.get("level")
                                                                                   else "")])
    d.table([("Address", 0.14), ("Name", 0.13), ("Vendor", 0.15), ("Model", 0.17), ("Firmware", 0.1),
             ("Role", 0.17), ("Zone / level", 0.14)], rows, size=7.5, zebra=True)
    ext = [a for a in res["assets"] if a["kind"] == "external"]
    if ext:
        d.gap(6)
        d.para(f"{len(ext)} external (internet) addresses are listed in the Excel export.", size=9, col=P.MUTED)

    # findings
    d.new_page()
    d.heading("Findings")
    for n, f in enumerate([f for f in fs if f["severity"] != "info"], 1):
        _finding(d, f, n, accent)
    obs = [f for f in fs if f["severity"] == "info"]
    if obs:
        d.heading("Observations and authorized activity", 13)
        for n, f in enumerate(obs, 1):
            _finding(d, f, n, accent, prefix="O")

    # changes timeline
    ch = _changes(res)
    if ch:
        d.new_page()
        d.heading("Changes made to devices during the capture")
        d.table([("First seen (UTC)", 0.17), ("From", 0.19), ("To", 0.19), ("What", 0.45)],
                [[_t(a["first"]), _label(res, a["client"]), _label(res, a["server"]),
                  f"{a['protocol']}: " + "; ".join(f"{x['detail']} x{x['count']}" for x in a["details"][:3])]
                 for a in ch[:200]], size=7.5)

    # vulnerabilities
    vl = res["vulnerabilities"]
    d.new_page()
    d.heading("Firmware vulnerabilities")
    if vl:
        vl = sorted(vl, key=lambda v: (not v.get("kev"), -(v.get("score") or 0)))
        d.table([("Device", 0.17), ("CVE", 0.15), ("CVSS", 0.07), ("KEV", 0.06), ("EPSS", 0.08), ("Priority", 0.11),
                 ("Fixed in", 0.12), ("Match", 0.24)],
                [[_label(res, v["asset"]), v["id"], str(v.get("score") or "-"), "yes" if v.get("kev") else "-",
                  f"{(v.get('epss') or 0) * 100:.1f}%" if v.get("epss") is not None else "-", v.get("priority", "-"),
                  v.get("fixed_in") or "-", f"{v.get('confidence')}: {v.get('cpe', '')}"] for v in vl[:300]], size=7.2,
                links=[[None, v.get("nvd"), None, None, None, None, None, None] for v in vl[:300]])
    else:
        d.para("No firmware vulnerabilities were matched. Devices need a vendor, model and firmware version "
               "(from protocol identification) to be checked; see the notes below.", size=9.5)
    for n in res.get("vulnerability_notes", [])[:30]:
        d.para(f"- {_label(res, n['asset'])}: {n['note']}", size=8.5, col=P.MUTED)

    # communications
    d.new_page()
    d.heading("Industrial communications")
    ot_edges = [e for e in res["edges"] if e["ot"]][:400]
    if ot_edges:
        d.table([("Client", 0.27), ("Server", 0.27), ("Protocol", 0.24), ("Packets", 0.11), ("Bytes", 0.11)],
                [[_label(res, e["src"]), _label(res, e["dst"]) if e["dst"] not in ("broadcast", "multicast") else e["dst"],
                  e["protocol"], f"{e['packets']:,}", f"{e['bytes']:,}"] for e in ot_edges], size=7.5, zebra=True)
    else:
        d.para("No industrial protocol conversations were identified.")
    if res.get("zones"):
        zm = defaultdict(Counter)
        for e in res["edges"]:
            zm[(e["src_zone"] or "(no zone)", e["dst_zone"] or "(no zone)")][e["protocol"]] += e["packets"]
        d.gap(10)
        d.para("Traffic between zones", "F2", 11)
        d.table([("From zone", 0.25), ("To zone", 0.25), ("Protocols (packets)", 0.5)],
                [[a, b, ", ".join(f"{p} ({n:,})" for p, n in c.most_common(6))]
                 for (a, b), c in sorted(zm.items()) if a != b][:150], size=7.5)

    # methodology
    d.new_page()
    d.heading("Method")
    for p in (
        "The analysis is passive: it reads packet captures and never sends traffic to any device.",
        "Devices are identified from what they say about themselves in industrial and network protocols (for "
        "example S7 system status lists, EtherNet/IP ListIdentity, Modbus device identification, BACnet properties, "
        "PROFINET DCP, IEC 61850 MMS Identify, LLDP, CDP, SNMP, DHCP and NTLM), with the MAC address maker as a fallback. "
        "Each attribute in the Excel export lists its source and a confidence from 1 (guess) to 5 (self-reported).",
        "Roles (controller, HMI, engineering workstation and so on) are inferred from behaviour and identity; Purdue "
        "levels come from administrator-defined zones or, when none match, are estimated from the role.",
        "Findings map to MITRE ATT&CK for ICS (" + res.get("attack_source", {}).get("generated", "") + " data). "
        "Firmware is matched against NIST NVD, with CISA Known Exploited Vulnerabilities and FIRST EPSS for priority.",
        "Credentials seen in clear text are reported by protocol and user name only; no password, key or community "
        "value is stored or shown.",
    ):
        d.para(p, size=9.5)
        d.gap(4)
    return d.build("OT asset discovery", customer or "OT asset discovery report",
                   "Confidential - generated by the Wazuh network device audit add-on", None)


def _finding(d, f, n, accent, prefix="F"):
    d.need(70)
    d.gap(6)
    w = d.pill(P.MARGIN, d.y - 10, f["severity"], P.SEV_COLOR.get(f["severity"], P.MUTED))
    d.text(P.MARGIN + w + 8, d.y - 10, f"{prefix}-{n:02d}  {f['check_id']}", "F2", 8, P.MUTED)
    d.y -= 14
    d.para(f["title"], "F2", 10.5)
    if f.get("authorized"):
        d.para(f"Authorized: {f['authorized']}", size=8.5, col=P.MUTED)
    meta = [f"Seen {f['count']} time(s)"]
    if f.get("first"):
        meta.append(f"{_t(f['first'])} to {_t(f['last'])} UTC")
    if f.get("techniques"):
        meta.append("ATT&CK for ICS: " + ", ".join(f"{t['id']} {t['name']}" for t in f["techniques"]))
    d.para(" | ".join(meta), size=8, col=P.MUTED)
    d.para(f["why"], size=9)
    if f["evidence"]:
        d.code("\n".join(f["evidence"][:12]))
    d.para("What to do: " + f["recommendation"], size=9, col="#14532d")
    d.line(P.MARGIN, d.y - 4, P.MARGIN + P.CONTENT_W, d.y - 4)
    d.gap(6)


# --------------------------------------------------------------------------- #
# Excel
# --------------------------------------------------------------------------- #
def excel(res: dict) -> bytes:
    s = res["summary"]
    summary = [["Analysis", res["id"]], ["Captures", ", ".join(f["name"] for f in s["files"])],
               ["Capture start (UTC)", _t(s["start"])], ["Capture end (UTC)", _t(s["end"])],
               ["Packets", s["packets"]], ["Devices", s["assets"]], ["OT devices", s["ot_assets"]],
               ["Findings", s["finding_total"]], ["Vulnerabilities", s["vulnerabilities"]], ["Known exploited", s["kev"]]]
    summary += [[f"Findings: {k}", v] for k, v in s["findings"].items()]
    assets = []
    for a in res["assets"]:
        idn = a["identity"]
        assets.append([a["key"], a.get("ip", ""), a.get("mac", ""), a.get("mac_vendor", ""), _name(a),
                       a.get("vendor", ""), a.get("model", ""), a.get("order_number", ""), a.get("firmware", ""),
                       a.get("serial", ""), a.get("os", ""), a["role"], KIND_LABEL.get(a["kind"], a["kind"]),
                       a.get("zone", ""), a.get("level", ""), a.get("level_source", ""),
                       ", ".join(x["protocol"] for x in a["serves"]), ", ".join(a["uses"]),
                       ", ".join(str(v) for v in a.get("vlans", [])), a.get("risk", ""), a.get("finding_count", 0),
                       a.get("vulnerability_count", 0), _t(a.get("first_seen")), _t(a.get("last_seen")),
                       "; ".join(f"{k}={v['value']} ({', '.join(v['sources'])}; {v['confidence']}/5)"
                                 for k, v in idn.items())])
    findings = [[f["check_id"], f["severity"], f["title"], ", ".join(_label(res, k) for k in f["assets"][:20]),
                 f.get("protocol", ""), f["count"], _t(f.get("first")), _t(f.get("last")), _techs(f),
                 f.get("authorized", ""), f["why"], f["recommendation"], " | ".join(f["evidence"])] for f in res["findings"]]
    vl = [[_label(res, v["asset"]), v["id"], v.get("score"), v.get("severity"), "yes" if v.get("kev") else "",
           v.get("epss"), v.get("priority"), v.get("firmware"), v.get("fixed_in") or "", v.get("confidence"),
           v.get("cpe"), ", ".join(v.get("ics_advisories") or []), ", ".join(v.get("advisories") or []), v.get("summary")]
          for v in res["vulnerabilities"]]
    comms = [[_label(res, e["src"]), _label(res, e["dst"]), e["protocol"], e["transport"], e["port"], e["packets"],
              e["bytes"], e["src_zone"], e["dst_zone"], e["src_level"], e["dst_level"], _t(e["first"]), _t(e["last"])]
             for e in res["edges"]]
    acts = [[_label(res, a["client"]), _label(res, a["server"]), a["protocol"], a["kind"], a["count"], _t(a["first"]),
             _t(a["last"]), "; ".join(f"{x['detail']} x{x['count']}" for x in a["details"])] for a in res["activities"]]
    return xlsx.workbook([
        ("Summary", ["Item", "Value"], summary, [28, 80]),
        ("Assets", ["Key", "IP", "MAC", "MAC vendor", "Name", "Vendor", "Model", "Order number", "Firmware", "Serial",
                    "OS", "Role", "Kind", "Zone", "Purdue level", "Level source", "Serves", "Uses", "VLANs", "Risk",
                    "Findings", "CVEs", "First seen (UTC)", "Last seen (UTC)", "Identity evidence"], assets,
         [16, 15, 18, 22, 18, 22, 22, 20, 12, 18, 22, 22, 9, 14, 8, 10, 30, 30, 8, 9, 8, 6, 19, 19, 80]),
        ("Findings", ["Check", "Severity", "Title", "Devices", "Protocol", "Count", "First (UTC)", "Last (UTC)",
                      "ATT&CK for ICS", "Authorized", "Why it matters", "What to do", "Evidence"], findings,
         [12, 9, 50, 40, 16, 7, 19, 19, 18, 16, 60, 60, 90]),
        ("Vulnerabilities", ["Device", "CVE", "CVSS", "Severity", "KEV", "EPSS", "Priority", "Firmware", "Fixed in",
                             "Match", "NVD product", "CISA ICS advisory", "Vendor advisory", "Summary"], vl,
         [24, 16, 6, 9, 5, 7, 10, 12, 12, 13, 40, 40, 40, 80]),
        ("Communications", ["Client", "Server", "Protocol", "Transport", "Port", "Packets", "Bytes", "Client zone",
                            "Server zone", "Client level", "Server level", "First (UTC)", "Last (UTC)"], comms,
         [24, 24, 22, 9, 7, 9, 11, 14, 14, 8, 8, 19, 19]),
        ("Activity", ["From", "To", "Protocol", "Kind", "Count", "First (UTC)", "Last (UTC)", "Details"], acts,
         [24, 24, 14, 16, 8, 19, 19, 100]),
    ])


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #
CSS = """body{font:14px/1.5 -apple-system,Segoe UI,Roboto,sans-serif;color:#16202a;max-width:1200px;margin:24px auto;
padding:0 20px}h1{font-size:26px}h2{margin-top:32px;border-bottom:2px solid #0e6ba8;padding-bottom:4px}
table{border-collapse:collapse;width:100%;font-size:12.5px;margin:8px 0}th,td{text-align:left;padding:5px 7px;
border-bottom:1px solid #d5dbe1;vertical-align:top}th{background:#f3f5f7;color:#5b6672}.sev{color:#fff;
border-radius:3px;padding:1px 6px;font-size:11px;font-weight:600;text-transform:uppercase}.critical{background:#b4232c}
.high{background:#c2410c}.medium{background:#a16207}.low{background:#2f6f9f}.info{background:#6b7280}
.f{border:1px solid #d5dbe1;border-radius:6px;padding:10px 14px;margin:10px 0}pre{background:#f1f3f5;padding:8px;
white-space:pre-wrap;font-size:12px}.muted{color:#5b6672}"""


def page(res: dict, customer: str = "") -> str:
    e = html.escape
    s = res["summary"]
    out = [f"<!DOCTYPE html><html><head><meta charset='utf-8'><title>OT asset discovery {e(res['id'])}</title>"
           f"<style>{CSS}</style></head><body><h1>OT asset discovery report</h1>",
           f"<p class='muted'>{e(customer)} &middot; capture {_t(s['start'])} to {_t(s['end'])} UTC "
           f"({_dur(s['duration_s'])}) &middot; {s['packets']:,} packets &middot; analysis {e(res['id'])}</p>",
           f"<p>{s['assets']} devices ({s['ot_assets']} OT), {s['finding_total']} findings, "
           f"{s['vulnerabilities']} firmware vulnerabilities ({s['kev']} known exploited).</p>",
           "<h2>Findings</h2>"]
    for f in res["findings"]:
        techs = ", ".join(f"<a href='{e(t['url'])}'>{e(t['id'])}</a> {e(t['name'])}" for t in f["techniques"])
        out.append(f"<div class='f'><span class='sev {f['severity']}'>{f['severity']}</span> <b>{e(f['title'])}</b> "
                   f"<span class='muted'>{e(f['check_id'])} &middot; seen {f['count']}x"
                   f"{' &middot; authorized: ' + e(f['authorized']) if f.get('authorized') else ''}</span>"
                   f"<p>{e(f['why'])}</p><pre>{e(chr(10).join(f['evidence']))}</pre>"
                   f"<p><b>What to do:</b> {e(f['recommendation'])}</p>"
                   f"{'<p class=muted>ATT&amp;CK for ICS: ' + techs + '</p>' if techs else ''}</div>")
    out.append("<h2>Asset inventory</h2><table><tr><th>Address</th><th>MAC</th><th>Name</th><th>Vendor</th><th>Model</th>"
               "<th>Firmware</th><th>Role</th><th>Zone / level</th><th>Protocols</th></tr>")
    for a in res["assets"]:
        out.append(f"<tr><td>{e(_addr(a))}</td><td>{e(a.get('mac', ''))}</td><td>{e(_name(a))}</td>"
                   f"<td>{e(a.get('vendor', ''))}</td><td>{e(a.get('model') or a.get('order_number') or '')}</td>"
                   f"<td>{e(a.get('firmware', ''))}</td><td>{e(a['role'])}</td>"
                   f"<td>{e(a.get('zone', ''))}{' / L' + e(a['level']) if a.get('level') else ''}</td>"
                   f"<td>{e(', '.join(x['protocol'] for x in a['serves']))}</td></tr>")
    out.append("</table><h2>Firmware vulnerabilities</h2><table><tr><th>Device</th><th>CVE</th><th>CVSS</th><th>KEV</th>"
               "<th>Priority</th><th>Fixed in</th><th>Match</th></tr>")
    for v in res["vulnerabilities"]:
        out.append(f"<tr><td>{e(_label(res, v['asset']))}</td><td><a href='{e(v.get('nvd', ''))}'>{e(v['id'])}</a></td>"
                   f"<td>{v.get('score') or ''}</td><td>{'yes' if v.get('kev') else ''}</td><td>{e(v.get('priority', ''))}</td>"
                   f"<td>{e(v.get('fixed_in') or '')}</td><td>{e(v.get('confidence', ''))}</td></tr>")
    out.append("</table><h2>Industrial communications</h2><table><tr><th>Client</th><th>Server</th><th>Protocol</th>"
               "<th>Packets</th></tr>")
    for ed in [x for x in res["edges"] if x["ot"]][:1000]:
        out.append(f"<tr><td>{e(_label(res, ed['src']))}</td><td>{e(_label(res, ed['dst']))}</td>"
                   f"<td>{e(ed['protocol'])}</td><td>{ed['packets']:,}</td></tr>")
    out.append("</table><p class='muted'>Passive analysis; no traffic was sent to any device. Credentials are "
               "reported by protocol and user name only.</p></body></html>")
    return "".join(out)
