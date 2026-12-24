"""
vendoradv.py - vendor security advisories for products NVD doesn't (yet) match by CPE.

NVD only returns a CVE for a product once its analysts have added CPE configurations. Many recent CVEs
sit in "Awaiting Analysis" or "Deferred" for months, and some vendors (HPE Instant On is one) publish
affected releases only in their own bulletins and in the CVE record the vendor filed as CNA. This
module fills that gap:

  * built-in advisories    - transcribed from the vendor bulletins (ADVISORIES below), with the exact
                             affected range and fixed release
  * local advisories       - vendor_advisories.json in the feed cache folder, same format, so an
                             administrator can add a bulletin before a tool update ships it
  * CVE records (online)   - CVEs NVD finds by keyword for the product family but has not analysed:
                             the affected versions are read from the vendor's CVE record (cve.org)

    match(store, platform, version, devinfo) -> [vuln dicts in vulnfeed's shape]

A release older than the oldest release a bulletin assessed is reported as "not assessed" rather than
unaffected: vendors state that branches past end of support are neither tested nor patched.
"""
from __future__ import annotations

import json
import os
import re
import time
from typing import Dict, List, Optional

CVE_RECORD_URL = "https://cveawg.mitre.org/api/cve/{}"

# Each advisory: which platform and device series it covers, the affected ranges as the vendor states
# them ("from" inclusive, "to" inclusive or "below" exclusive), and the first fixed release.
ADVISORIES: List[dict] = [
    {
        "id": "HPESBNW05038",
        "vendor": "HPE Networking",
        "platform": "aruba_instant_on",
        "series": ["1830", "1930", "1960"],
        "title": "Unauthenticated remote disclosure of cryptographic secrets",
        "cves": ["CVE-2026-44877"],
        "published": "2026-07-07",
        "score": 6.5, "severity": "MEDIUM",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "affected": [{"from": "3.0.0", "to": "3.3.3"}],
        "fixed": "3.3.4",
        "fixed_note": "3.3.4 or later for switches managed through the local web interface; 3.4.0 or later for "
                      "cloud-managed switches (the affected component is off by default when cloud-managed).",
        "summary": "An unauthenticated remote disclosure vulnerability in HPE Networking Instant On 1830, 1930 and "
                   "1960 switches could let a remote attacker read cryptographic secrets from the switch.",
        "features": ["web_ui"],
        "urls": ["https://support.hpe.com/hpesc/public/docDisplay?docId=hpesbnw05038en_us&docLocale=en_US",
                 "https://csaf.arubanetworking.hpe.com/2026/hpe_aruba_networking_-_hpesbnw05038.txt"],
    },
]

# product families whose recent CVEs NVD often leaves unanalysed: keyword search + which CVEs belong here
FAMILIES = {
    "aruba_instant_on": {
        "keyword": "Instant On",
        "belongs": re.compile(r"instant on[^.]{0,60}\b(1830|1930|1960)\b|instant on[^.]{0,40}switch", re.I),
        "series": lambda d: re.findall(r"\b(1830|1930|1960)\b", d),
        "not_for": re.compile(r"instant on access points?(?![^.]{0,80}switch)", re.I),
    },
}


def _vt(v: str) -> list:
    return [int(x) if x.isdigit() else x for x in re.findall(r"\d+|[a-z]+", (v or "").lower())]


def vcmp(a: str, b: str) -> int:
    """Compare dotted releases; missing trailing parts count as 0 (3.3.3 == 3.3.3.0)."""
    ta, tb = _vt(a), _vt(b)
    n = max(len(ta), len(tb))
    ta += [0] * (n - len(ta))
    tb += [0] * (n - len(tb))
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if isinstance(x, int) and isinstance(y, int):
            return -1 if x < y else 1
        return -1 if str(x) < str(y) else 1
    return 0


def _key(v: str):
    import functools
    return functools.cmp_to_key(vcmp)(v)


def series_of(devinfo: Dict[str, str], version_header: str = "") -> str:
    m = re.search(r"\b(1830|1930|1960)\b", " ".join([devinfo.get("series", ""), devinfo.get("model", ""),
                                                      version_header]))
    return m.group(1) if m else ""


def status(adv: dict, version: str) -> Optional[str]:
    """'affected', 'unassessed' (older than anything the bulletin assessed) or None (not affected)."""
    if not version or not re.search(r"\d", version):
        return None
    lowest = None
    for rng in adv.get("affected", []):
        lo, hi, below = rng.get("from"), rng.get("to"), rng.get("below")
        if lo and (lowest is None or vcmp(lo, lowest) < 0):
            lowest = lo
        if lo and vcmp(version, lo) < 0:
            continue
        if hi and vcmp(version, hi) > 0:
            continue
        if below and vcmp(version, below) >= 0:
            continue
        return "affected"
    if lowest and vcmp(version, lowest) < 0 and not adv.get("fixed_all_below"):
        return "unassessed"
    return None


def load(store=None) -> List[dict]:
    """Built-in advisories, plus the local file and cached CVE-record advisories when a feed store is given."""
    out = [dict(a, source="vendor bulletin") for a in ADVISORIES]
    if store is not None:
        for name, src in (("vendor_advisories.json", "local advisory file"),):
            try:
                with open(os.path.join(store.dir, name), encoding="utf-8") as fh:
                    data = json.load(fh)
                for a in (data.get("advisories", data) if isinstance(data, dict) else data):
                    if isinstance(a, dict) and a.get("id") and a.get("platform") and a.get("affected"):
                        out.append(dict(a, source=src))
            except (OSError, ValueError):
                pass
    return out


# --------------------------------------------------------------------------- #
# CVE records: affected versions straight from the vendor (CNA) when NVD hasn't analysed the CVE
# --------------------------------------------------------------------------- #
def cna_affected(record: dict, platform: str) -> dict:
    """Affected ranges and series from a CVE JSON 5 record (containers.cna.affected)."""
    cna = (record.get("containers") or {}).get("cna") or {}
    ranges, series = [], set()
    fam = FAMILIES.get(platform, {})
    for a in cna.get("affected") or []:
        for p in a.get("platforms") or []:
            series.update(re.findall(r"\b(1830|1930|1960)\b", str(p)))
        for v in a.get("versions") or []:
            if v.get("status") != "affected":
                continue
            lo = v.get("version") if v.get("version") not in (None, "", "0", "*", "n/a") else None
            if v.get("lessThanOrEqual"):
                ranges.append({"from": lo, "to": v["lessThanOrEqual"]})
            elif v.get("lessThan"):
                ranges.append({"from": lo, "below": v["lessThan"]})
            elif lo:
                ranges.append({"from": lo, "to": lo})
    desc = next((d.get("value", "") for d in cna.get("descriptions") or [] if d.get("lang", "").startswith("en")), "")
    if not series and fam.get("series"):
        series.update(fam["series"](desc))
    score = vector = sev = None
    for m in cna.get("metrics") or []:
        for key in ("cvssV4_0", "cvssV3_1", "cvssV3_0"):
            if m.get(key):
                score, vector, sev = m[key].get("baseScore"), m[key].get("vectorString"), m[key].get("baseSeverity")
                break
        if score is not None:
            break
    refs = [r.get("url") for r in cna.get("references") or [] if r.get("url")]
    return {"affected": [{k: v for k, v in r.items() if v} for r in ranges], "series": sorted(series),
            "summary": desc[:400], "score": score, "vector": vector, "severity": (sev or "").upper(), "urls": refs[:3]}


def refresh_cve_records(store, platform: str, nvd_cves: List[dict]) -> List[dict]:
    """For CVEs of the product family that NVD hasn't given CPE configurations, read the vendor's CVE record."""
    fam = FAMILIES.get(platform)
    if not fam:
        return []
    known = {c for a in ADVISORIES for c in a["cves"]}
    cache_name = f"cna_{platform}.json"
    cache = store._load(cache_name) or {"records": {}}
    out = []
    for c in nvd_cves:
        desc = c.get("description") or ""
        if c["id"] in known or c.get("configurations") or not fam["belongs"].search(desc):
            continue
        if fam.get("not_for") and fam["not_for"].search(desc) and not re.search(r"switch", desc, re.I):
            continue
        rec = cache["records"].get(c["id"])
        if rec is None and not store.offline:
            try:
                rec = cna_affected(store._get(CVE_RECORD_URL.format(c["id"]), timeout=30), platform)
                cache["records"][c["id"]] = rec
            except Exception:  # noqa: BLE001  (record service down: try again next refresh)
                rec = None
        if not rec or not rec.get("affected"):
            continue
        out.append({"id": c["id"], "vendor": "CVE record", "platform": platform, "series": rec["series"],
                    "title": desc[:120], "cves": [c["id"]], "published": c.get("published", ""),
                    "score": c.get("score") if c.get("score") is not None else rec["score"],
                    "severity": c.get("severity") or rec["severity"], "vector": c.get("vector") or rec["vector"],
                    "affected": rec["affected"], "fixed": "", "summary": desc[:400] or rec["summary"],
                    "urls": (c.get("advisories") or []) + rec["urls"], "source": "vendor CVE record"})
    cache["fetched"] = time.time()
    try:
        store._save(cache_name, cache)
    except OSError:
        pass
    return out


def family_cves(store, platform: str) -> List[dict]:
    """NVD CVEs mentioning the product family by keyword (includes CVEs NVD hasn't analysed)."""
    fam = FAMILIES.get(platform)
    if not fam or not hasattr(store, "nvd_keyword"):
        return []
    try:
        return store.nvd_keyword(fam["keyword"])
    except Exception:  # noqa: BLE001
        return []


# --------------------------------------------------------------------------- #
# Correlation
# --------------------------------------------------------------------------- #
def match(store, platform: str, version: str, devinfo: Dict[str, str], features: Dict[str, bool] = None,
          version_header: str = "", online: bool = True) -> List[dict]:
    """Advisory hits for this device, in the same shape as vulnfeed.correlate() results (before priority)."""
    advs = [a for a in load(store) if a.get("platform") == platform]
    if online and store is not None and platform in FAMILIES:
        advs += refresh_cve_records(store, platform, family_cves(store, platform))
    ser = series_of(devinfo or {}, version_header)
    out, seen = [], set()
    for a in advs:
        if a.get("series") and ser and ser not in a["series"]:
            continue
        st = status(a, version)
        if not st:
            continue
        rng = "; ".join(" to ".join(x for x in (r.get("from"), r.get("to")) if x) if r.get("to")
                        else f"{r.get('from') + ' to ' if r.get('from') else ''}below {r['below']}"
                        for r in a["affected"])
        tos = [r["to"] for r in a["affected"] if r.get("to")]
        belows = [r["below"] for r in a["affected"] if r.get("below")]
        fixed = a.get("fixed") or (max(belows, key=_key) if belows and not tos else "")
        last = None if fixed else (max(tos, key=_key) if tos else None)
        for cve in a["cves"]:
            if cve in seen:
                continue
            seen.add(cve)
            rel, rel_note = None, ""
            for feat in a.get("features") or []:
                if features and feat in features:
                    rel = "in_use" if features[feat] else "not_detected"
                    rel_note = {"web_ui": "Web management"}.get(feat, feat) + \
                        (" is enabled in this config" if features[feat] else " not detected in this config")
            out.append({
                "id": cve, "score": a.get("score"), "severity": (a.get("severity") or "UNKNOWN").upper(),
                "vector": a.get("vector"), "published": a.get("published", ""),
                "summary": a.get("summary") or a.get("title", ""),
                "fixed_in": fixed or None, "fixed_note": a.get("fixed_note", ""),
                "last_affected": last, "affected_range": rng,
                "match": "advisory" if st == "affected" else "unassessed", "platform_dep": False,
                "kev": False, "kev_added": None, "kev_action": None, "ransomware": False,
                "advisories": a.get("urls", []), "nvd": f"https://nvd.nist.gov/vuln/detail/{cve}",
                "relevance": rel, "relevance_note": rel_note,
                "source": f"{a.get('vendor', 'Vendor')} {a['id']}" if a.get("source") != "vendor CVE record"
                else "Vendor CVE record (NVD analysis pending)",
            })
    return out
