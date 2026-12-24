"""
vulnfeed.py - correlate a device's firmware version with public vulnerability feeds.

Sources
  * NVD CVE API 2.0   - every CVE for the product (virtualMatchString), version ranges
                        evaluated locally so the exact fixed version per branch is known
  * CISA KEV          - is the CVE known to be exploited in the wild (and ransomware use)
  * FIRST EPSS        - probability of exploitation in the next 30 days

Everything is cached under ~/.netaudit/feeds (24 h by default). Use --offline to work
from the cache only (air-gapped client sites: warm the cache on a connected machine
with `netaudit_web.py --warm-feeds` and copy the folder).
"""
from __future__ import annotations

import functools
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
UA = "netaudit-vulnfeed/0.3"

# platform -> (CPE vendor, CPE product); Cisco is chosen by version (16+ = IOS XE)
PRODUCTS = {
    "fortios": ("fortinet", "fortios"),
    "opnsense": ("opnsense", "opnsense"),
    "openvswitch": ("openvswitch", "openvswitch"),
}

# words in a CVE description -> feature key detected in the config
FEATURE_HINTS = [
    (re.compile(r"ssl[- ]?vpn|sslvpnd|globalprotect|webvpn|anyconnect|clientless", re.I), "ssl_vpn", "SSL-VPN / remote-access portal"),
    (re.compile(r"\bfgfm|fortimanager", re.I), "fgfm", "FGFM management"),
    (re.compile(r"administrative interface|management interface|admin(istrative)? (web )?(ui|gui|interface)|web[- ]?ui|web-based management|http server|webgui|webconfigurator|j-web|nx-?api|eapi|webfig", re.I), "web_ui", "web management"),
    (re.compile(r"administrative interface|management interface|admin(istrative)? (web )?(ui|gui|interface)", re.I), "admin_on_wan", "admin interface on WAN"),
    (re.compile(r"\bsnmp\b", re.I), "snmp", "SNMP"),
    (re.compile(r"\bradius\b", re.I), "radius", "RADIUS authentication"),
    (re.compile(r"winbox", re.I), "winbox", "Winbox"),
    (re.compile(r"\bssh\b", re.I), "ssh", "SSH"),
    (re.compile(r"telnet", re.I), "telnet", "Telnet"),
    (re.compile(r"smart install", re.I), "smart_install", "Smart Install"),
    (re.compile(r"\bike(v[12])?\b|ipsec", re.I), "ike_ipsec", "IKE/IPsec"),
    (re.compile(r"openvpn", re.I), "openvpn", "OpenVPN"),
    (re.compile(r"captive portal", re.I), "captive_portal", "captive portal"),
    (re.compile(r"\bovsdb\b", re.I), "ovsdb_remote", "OVSDB remote"),
    (re.compile(r"openflow", re.I), "openflow_controller", "OpenFlow controller"),
    (re.compile(r"vxlan|geneve|\bgre\b", re.I), "tunnels", "tunnels"),
]


def product_for(platform: str, version: str) -> Optional[Tuple[str, str]]:
    if platform == "cisco_ios":
        m = re.match(r"(\d+)", version or "")
        return ("cisco", "ios_xe") if m and int(m.group(1)) >= 16 else ("cisco", "ios")
    if platform == "pfsense":   # CE is 2.x; Plus uses YY.MM releases
        m = re.match(r"(\d+)", version or "")
        return ("netgate", "pfsense_plus") if m and int(m.group(1)) >= 21 else ("netgate", "pfsense")
    if platform in PRODUCTS:
        return PRODUCTS[platform]
    try:
        import platforms
        if platform in platforms.REGISTRY:
            return platforms.REGISTRY[platform].cpe(version)
    except ImportError:
        pass
    return None


# --------------------------------------------------------------------------- #
# Version handling
# --------------------------------------------------------------------------- #
def _unescape(v: str) -> str:
    return re.sub(r"\\(.)", r"\1", v)


def vtokens(v: str) -> list:
    return [int(t) if t.isdigit() else t for t in re.findall(r"\d+|[a-z]+", _unescape(v).lower())]


def vcmp(a: str, b: str) -> int:
    ta, tb = vtokens(a), vtokens(b)
    n = max(len(ta), len(tb))
    ta += [0] * (n - len(ta))
    tb += [0] * (n - len(tb))
    for x, y in zip(ta, tb):
        if x == y:
            continue
        if type(x) is type(y):
            return -1 if x < y else 1
        return -1 if isinstance(x, int) else 1   # "17.9.4a" > "17.9.4"
    return 0


def vnorm(v: str) -> str:
    return ".".join(str(t) for t in vtokens(v))


def cpe_fields(criteria: str) -> List[str]:
    return re.split(r"(?<!\\):", criteria)


def _branch(v: str, depth: int) -> tuple:
    return tuple(t for t in vtokens(v) if isinstance(t, int))[:depth]


def _other_branch(version: str, end: str, ends: List[str]) -> bool:
    """True when <end> belongs to another release line and the CVE lists a separate range for <version>'s line.

    NVD often records one range per line with only an upper bound, e.g. SonicOS 'up to 7.3.4-7013' (Gen7) and
    'up to 8.2.2-8015' (Gen8). 7.3.4-7015 is below the Gen8 bound but is fixed on its own line."""
    if len(ends) < 2:
        return False
    depth = 1 if len({_branch(e, 1) for e in ends}) > 1 else 2
    mine = _branch(version, depth)
    return _branch(end, depth) != mine and any(_branch(e, depth) == mine for e in ends)


def match_cve(cve: dict, vendor: str, product: str, version: str) -> List[dict]:
    """Return the applicability hits of one NVD CVE record for vendor:product@version."""
    hits = []
    ends = []
    for conf in cve.get("configurations", []) or []:
        for node in conf.get("nodes", []) or []:
            for m in node.get("cpeMatch", []) or []:
                f = cpe_fields(m.get("criteria", ""))
                if m.get("vulnerable") and len(f) > 4 and f[3] == vendor and f[4] == product:
                    e = m.get("versionEndExcluding") or m.get("versionEndIncluding")
                    if e:
                        ends.append(e)
    for conf in cve.get("configurations", []) or []:
        nodes = conf.get("nodes", []) or []
        platform_dep = len(nodes) > 1 or conf.get("operator") == "AND"
        for node in nodes:
            if node.get("negate"):
                continue
            for m in node.get("cpeMatch", []) or []:
                if not m.get("vulnerable"):
                    continue
                f = cpe_fields(m.get("criteria", ""))
                if len(f) < 6 or f[3] != vendor or f[4] != product:
                    continue
                cv, upd = f[5], (f[6] if len(f) > 6 else "*")
                bounds = {k: m.get(k) for k in ("versionStartIncluding", "versionStartExcluding",
                                                "versionEndIncluding", "versionEndExcluding")}
                if cv not in ("*", "-"):
                    if vnorm(cv) == vnorm(version) or (upd not in ("*", "-") and vnorm(cv + upd) == vnorm(version)):
                        hits.append({"kind": "exact", "fixed_in": None, "platform_dep": platform_dep})
                    continue
                if not any(bounds.values()):
                    hits.append({"kind": "all", "fixed_in": None, "platform_dep": platform_dep})
                    continue
                if bounds["versionStartIncluding"] and vcmp(version, bounds["versionStartIncluding"]) < 0:
                    continue
                if bounds["versionStartExcluding"] and vcmp(version, bounds["versionStartExcluding"]) <= 0:
                    continue
                if bounds["versionEndIncluding"] and vcmp(version, bounds["versionEndIncluding"]) > 0:
                    continue
                if bounds["versionEndExcluding"] and vcmp(version, bounds["versionEndExcluding"]) >= 0:
                    continue
                end = bounds["versionEndExcluding"] or bounds["versionEndIncluding"]
                if end and not (bounds["versionStartIncluding"] or bounds["versionStartExcluding"]) \
                        and _other_branch(version, end, ends):
                    continue
                hits.append({"kind": "range", "fixed_in": bounds["versionEndExcluding"],
                             "last_affected": bounds["versionEndIncluding"], "platform_dep": platform_dep})
    return hits


# --------------------------------------------------------------------------- #
# Feed store
# --------------------------------------------------------------------------- #
class FeedError(Exception):
    pass


class FeedStore:
    def __init__(self, cache_dir: Optional[str] = None, offline: bool = False,
                 nvd_api_key: Optional[str] = None, ttl_hours: float = 24.0):
        self.dir = cache_dir or os.path.join(os.path.expanduser("~"), ".netaudit", "feeds")
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        self.offline = offline
        self.key = nvd_api_key or os.environ.get("NVD_API_KEY")
        self.ttl = ttl_hours * 3600
        self.lock = threading.Lock()
        self._last_nvd = 0.0

    # -- plumbing ---------------------------------------------------------- #
    def _path(self, name: str) -> str:
        return os.path.join(self.dir, re.sub(r"[^\w.-]", "_", name))

    def _load(self, name: str) -> Optional[dict]:
        try:
            with open(self._path(name), encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return None

    def _save(self, name: str, data: dict) -> None:
        tmp = self._path(name) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, self._path(name))

    def _fresh(self, data: Optional[dict]) -> bool:
        return bool(data) and time.time() - data.get("fetched", 0) < self.ttl

    def _get(self, url: str, headers: Optional[dict] = None, timeout: int = 60) -> dict:
        req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as exc:
            raise FeedError(f"{urllib.parse.urlsplit(url).netloc} returned HTTP {exc.code}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise FeedError(f"cannot reach {urllib.parse.urlsplit(url).netloc}: {exc}") from exc

    # -- CISA KEV ---------------------------------------------------------- #
    def kev(self, refresh: bool = False) -> Dict[str, dict]:
        data = self._load("kev.json")
        if (refresh or not self._fresh(data)) and not self.offline:
            try:
                raw = self._get(KEV_URL)
                data = {"fetched": time.time(), "catalogVersion": raw.get("catalogVersion"),
                        "items": {v["cveID"]: v for v in raw.get("vulnerabilities", [])}}
                self._save("kev.json", data)
            except FeedError:
                if not data:
                    raise
        return (data or {}).get("items", {})

    # -- NVD --------------------------------------------------------------- #
    def nvd_product(self, vendor: str, product: str, refresh: bool = False) -> List[dict]:
        name = f"nvd_{vendor}_{product}.json"
        data = self._load(name)
        if (refresh or not self._fresh(data)) and not self.offline:
            try:
                data = {"fetched": time.time(), "vendor": vendor, "product": product,
                        "cves": self._fetch_nvd(vendor, product)}
                self._save(name, data)
            except FeedError:
                if not data:
                    raise
        if not data:
            raise FeedError(f"no cached NVD data for {vendor}:{product} (offline mode)")
        return data["cves"]

    def nvd_keyword(self, keyword: str, refresh: bool = False) -> List[dict]:
        """CVEs whose description contains the keyword phrase, analysed by NVD or not (vendoradv uses this)."""
        name = f"nvd_kw_{keyword.lower().replace(' ', '_')}.json"
        data = self._load(name)
        if (refresh or not self._fresh(data)) and not self.offline:
            try:
                out, start, total = [], 0, None
                while total is None or start < total:
                    with self.lock:
                        wait = self._last_nvd + (0.7 if self.key else 6.5) - time.time()
                        if wait > 0:
                            time.sleep(wait)
                        q = urllib.parse.urlencode({"keywordSearch": keyword, "resultsPerPage": 2000,
                                                    "startIndex": start})
                        raw = self._get(f"{NVD_URL}?{q}&keywordExactMatch&noRejected", {"apiKey": self.key} if self.key else {},
                                        timeout=120)
                        self._last_nvd = time.time()
                    total = int(raw.get("totalResults", 0))
                    out += [self._slim(v["cve"]) for v in raw.get("vulnerabilities", [])]
                    start += int(raw.get("resultsPerPage") or 2000)
                data = {"fetched": time.time(), "keyword": keyword, "cves": out}
                self._save(name, data)
            except FeedError:
                if not data:
                    raise
        if not data:
            raise FeedError(f"no cached NVD keyword data for '{keyword}' (offline mode)")
        return data["cves"]

    def _fetch_nvd(self, vendor: str, product: str) -> List[dict]:
        """All CVEs whose applicability mentions vendor:product (paged, rate-limited)."""
        delay = 0.7 if self.key else 6.5      # NVD public rate limits
        headers = {"apiKey": self.key} if self.key else {}
        last_err: Optional[FeedError] = None
        for part in ("*", "o", "a", "h"):     # CPE part wildcard first, then explicit parts
            out: List[dict] = []
            start, total = 0, None
            try:
                while total is None or start < total:
                    with self.lock:
                        wait = self._last_nvd + delay - time.time()
                        if wait > 0:
                            time.sleep(wait)
                        q = urllib.parse.urlencode({"virtualMatchString": f"cpe:2.3:{part}:{vendor}:{product}",
                                                    "resultsPerPage": 2000, "startIndex": start})
                        raw = self._get(f"{NVD_URL}?{q}&noRejected", headers, timeout=120)
                        self._last_nvd = time.time()
                    total = int(raw.get("totalResults", 0))
                    out += [self._slim(v["cve"]) for v in raw.get("vulnerabilities", [])]
                    start += int(raw.get("resultsPerPage") or 2000)
            except FeedError as exc:
                last_err = exc
                continue
            if out:
                return out
        if last_err:
            raise last_err
        return []

    @staticmethod
    def _slim(cve: dict) -> dict:
        desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
        score = sev = vector = None
        metrics = cve.get("metrics", {}) or {}
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                pri = next((m for m in metrics[key] if m.get("type") == "Primary"), metrics[key][0])
                d = pri.get("cvssData", {})
                score, vector = d.get("baseScore"), d.get("vectorString")
                sev = d.get("baseSeverity") or pri.get("baseSeverity")
                break
        refs = cve.get("references", []) or []
        adv = [r["url"] for r in refs if "Vendor Advisory" in (r.get("tags") or [])]
        patch = [r["url"] for r in refs if "Patch" in (r.get("tags") or [])]
        return {"id": cve.get("id"), "published": (cve.get("published") or "")[:10], "description": desc,
                "score": score, "severity": (sev or "").upper(), "vector": vector,
                "configurations": cve.get("configurations", []), "advisories": adv[:4] or patch[:2] or
                [r["url"] for r in refs[:2]], "cisaExploitAdd": cve.get("cisaExploitAdd"),
                "cisaRequiredAction": cve.get("cisaRequiredAction"),
                "status": cve.get("vulnStatus")}

    # -- EPSS -------------------------------------------------------------- #
    def epss(self, cve_ids: List[str]) -> Dict[str, dict]:
        cache = self._load("epss.json") or {"items": {}}
        items = cache["items"]
        day = time.strftime("%Y-%m-%d")
        need = [c for c in cve_ids if items.get(c, {}).get("day") != day]
        if need and not self.offline:
            for i in range(0, len(need), 50):
                q = urllib.parse.urlencode({"cve": ",".join(need[i:i + 50])})
                try:
                    raw = self._get(f"{EPSS_URL}?{q}", timeout=30)
                except FeedError:
                    break
                for row in raw.get("data", []):
                    items[row["cve"]] = {"epss": float(row.get("epss", 0)),
                                         "percentile": float(row.get("percentile", 0)), "day": day}
            cache["fetched"] = time.time()
            self._save("epss.json", cache)
        return {c: items[c] for c in cve_ids if c in items}

    # -- status ------------------------------------------------------------ #
    def status(self) -> dict:
        out = {"offline": self.offline, "nvd_api_key": bool(self.key), "cache_dir": self.dir, "feeds": []}
        for fn in sorted(os.listdir(self.dir)):
            if not fn.endswith(".json"):
                continue
            d = self._load(fn) or {}
            if not isinstance(d, dict):
                d = {"advisories": d}
            label = {"kev.json": "CISA KEV", "epss.json": "FIRST EPSS",
                     "vendor_advisories.json": "Local vendor advisories"}.get(
                fn, f"NVD keyword '{d['keyword']}'" if d.get("keyword") else
                f"CVE records ({fn[4:-5]})" if fn.startswith("cna_") else
                f"NVD {d.get('vendor', '?')}:{d.get('product', '?')}")
            size = len(d.get("items", {}) or d.get("cves", []) or d.get("records", {}) or d.get("advisories", [])
                       or [])
            out["feeds"].append({"name": label, "file": fn, "entries": size,
                                 "updated": time.strftime("%Y-%m-%d %H:%M", time.localtime(d.get("fetched", 0)))
                                 if d.get("fetched") else "never"})
        return out


# --------------------------------------------------------------------------- #
# Correlation
# --------------------------------------------------------------------------- #
def model_hits(cve: dict, vendor: str, product: str) -> List[dict]:
    """Every vulnerable entry for vendor:product, without comparing versions (firmware numbering differs)."""
    hits = []
    for conf in cve.get("configurations", []) or []:
        nodes = conf.get("nodes", []) or []
        platform_dep = len(nodes) > 1 or conf.get("operator") == "AND"
        for node in nodes:
            if node.get("negate"):
                continue
            for m in node.get("cpeMatch", []) or []:
                f = cpe_fields(m.get("criteria", ""))
                if m.get("vulnerable") and len(f) > 5 and f[3] == vendor and f[4] == product:
                    cv = f[5] if f[5] not in ("*", "-") else ""
                    hits.append({"kind": "model", "fixed_in": m.get("versionEndExcluding"),
                                 "last_affected": m.get("versionEndIncluding") or cv or None,
                                 "platform_dep": platform_dep})
    return hits


def correlate(store: FeedStore, platform: str, version: str, features: Dict[str, bool],
              cpe_override: str = "", any_version: bool = False, devinfo: Optional[Dict[str, str]] = None,
              advisories: bool = True) -> Tuple[List[dict], str, str]:
    """Return (vulns, cpe_used, note): NVD matches merged with vendor advisories (vendoradv) for this platform.

    any_version: list every CVE for the product (versions can't be compared)."""
    try:
        found, cpe, note = _correlate_nvd(store, platform, version, features, cpe_override, any_version)
        nvd_error = None
    except FeedError as exc:
        found, cpe, note, nvd_error = [], "", "", exc
    adv = []
    if advisories and not any_version:
        try:
            import vendoradv
            adv = vendoradv.match(store, platform, version, devinfo or {}, features)  # offline: cache only
        except ImportError:
            adv = []
    if nvd_error is not None and not adv:
        raise nvd_error
    if not adv:
        return found, cpe, note
    by_id = {v["id"]: v for v in found}
    added = []
    for a in adv:
        v = by_id.get(a["id"])
        if v:                                   # NVD has it too: keep NVD's record, add the vendor's facts
            v["source"] = f"NVD + {a['source']}"
            v["fixed_in"] = v["fixed_in"] or a["fixed_in"]
            v["fixed_note"] = a.get("fixed_note", "")
            v["advisories"] = list(dict.fromkeys((a["advisories"] or []) + (v["advisories"] or [])))[:5]
            continue
        added.append(a)
    if added:
        try:
            kev = store.kev()
        except FeedError:
            kev = {}
        ep = store.epss([a["id"] for a in added]) if nvd_error is None else {}
        for a in added:
            k = kev.get(a["id"])
            if k:
                a.update(kev=True, kev_added=k.get("dateAdded"), kev_action=k.get("requiredAction"),
                         ransomware=k.get("knownRansomwareCampaignUse", "").lower() == "known")
            e = ep.get(a["id"], {})
            a["epss"], a["epss_pct"] = e.get("epss"), e.get("percentile")
            a["priority"] = _priority(a)
            a["remediation"] = _remediation(a, platform)
        found += added
    rank = {"Patch now": 0, "High": 1, "Planned": 2, "Low": 3}
    found.sort(key=lambda v: (rank[v["priority"]], v["match"] == "unassessed", v["relevance"] != "in_use",
                              -(v["epss"] or 0), -(v["score"] or 0)))
    srcs = sorted({a["source"] for a in adv})
    extra = f"Includes vendor advisories NVD doesn't match by CPE ({', '.join(srcs)})."
    if nvd_error is not None:
        extra = f"NVD unavailable ({nvd_error}); showing vendor advisories only."
    if any(a["match"] == "unassessed" for a in added):
        extra += (" Release " + version + " is older than every release the vendor assessed in those advisories: "
                  "it is not confirmed affected or unaffected, and vendors don't patch branches past end of support.")
    if note.startswith("NVD returned no CVEs at all") or note.startswith("No CPE mapping"):
        note = ""
    return found, cpe, (note + " " + extra).strip()


def _correlate_nvd(store: FeedStore, platform: str, version: str, features: Dict[str, bool],
                   cpe_override: str = "", any_version: bool = False) -> Tuple[List[dict], str, str]:
    if cpe_override:
        f = cpe_fields(cpe_override if cpe_override.startswith("cpe:") else f"cpe:2.3:*:{cpe_override}")
        vendor, product = (f[3], f[4]) if len(f) > 4 else (None, None)
        if f[5:6] and f[5] not in ("*", "", "-") and not version:
            version = _unescape(f[5])
    else:
        vp = product_for(platform, version)
        vendor, product = vp if vp else (None, None)
    if not vendor:
        if platform == "realtek_router":
            return [], "", ("NVD doesn't list ISP-customised router firmware, so CVEs can't be matched automatically. "
                            "Ask the ISP for the latest firmware; if you know the OEM model, enter its vendor:product.")
        return [], "", "No CPE mapping for this platform; enter vendor:product to check vulnerabilities."
    cpe = f"cpe:2.3:*:{vendor}:{product}:{'*' if any_version else version or '*'}"
    if not any_version and (not version or not re.search(r"\d", version)):
        return [], cpe, "Firmware version unknown; enter the exact running version to check vulnerabilities."
    note = ""
    if platform == "cisco_ios" and not re.search(r"\(|\d+\.\d+\.\d+", version):
        note = ("Only the major train is known from the config; Cisco CVEs list exact releases. "
                "Enter the full version from 'show version' (e.g. 15.2(7)E8 or 17.9.4a).")
    cves = store.nvd_product(vendor, product)
    if not cves:
        return [], cpe, (f"NVD returned no CVEs at all for {vendor}:{product}. The NVD product name may differ: look it up "
                         "at https://nvd.nist.gov/products/cpe/search and enter vendor:product for this device.")
    try:
        kev = store.kev()
    except FeedError:
        kev, note = {}, (note + " CISA KEV unavailable.").strip()
    found = []
    for c in cves:
        hits = model_hits(c, vendor, product) if any_version else match_cve(c, vendor, product, version)
        if not hits:
            continue
        fixed = [h["fixed_in"] for h in hits if h.get("fixed_in")]
        last = [h["last_affected"] for h in hits if h.get("last_affected")]
        k = kev.get(c["id"])
        rel, rel_label = None, ""
        for rx, feat, label in FEATURE_HINTS:
            if feat in features and rx.search(c["description"] or ""):
                if features[feat]:
                    rel, rel_label = "in_use", f"{label} is enabled in this config"
                    break
                if rel is None:
                    rel, rel_label = "not_detected", f"{label} not detected in this config"
        found.append({
            "id": c["id"], "score": c["score"], "severity": c["severity"] or "UNKNOWN", "vector": c["vector"],
            "published": c["published"], "summary": (c["description"] or "")[:400],
            "fixed_in": max(fixed, key=functools.cmp_to_key(vcmp)) if fixed else None,
            "last_affected": max(last, key=functools.cmp_to_key(vcmp)) if last else None,
            "match": hits[0]["kind"], "platform_dep": any(h["platform_dep"] for h in hits),
            "kev": bool(k or c.get("cisaExploitAdd")),
            "kev_added": (k or {}).get("dateAdded") or c.get("cisaExploitAdd"),
            "kev_action": (k or {}).get("requiredAction") or c.get("cisaRequiredAction"),
            "ransomware": (k or {}).get("knownRansomwareCampaignUse", "").lower() == "known",
            "advisories": c["advisories"], "nvd": f"https://nvd.nist.gov/vuln/detail/{c['id']}",
            "relevance": rel, "relevance_note": rel_label, "source": "NVD",
        })
    ep = store.epss([v["id"] for v in found]) if found else {}
    for v in found:
        e = ep.get(v["id"], {})
        v["epss"], v["epss_pct"] = e.get("epss"), e.get("percentile")
        v["priority"] = _priority(v)
        v["remediation"] = _remediation(v, platform)
    rank = {"Patch now": 0, "High": 1, "Planned": 2, "Low": 3}
    found.sort(key=lambda v: (rank[v["priority"]], v["relevance"] != "in_use", -(v["epss"] or 0), -(v["score"] or 0)))
    return found, cpe, note


def _priority(v: dict) -> str:
    s, e = v["score"] or 0, v["epss"] or 0
    if v["kev"]:
        return "Patch now"
    if v["match"] in ("all", "model", "unassessed"):  # possible match: versions unknown, not comparable, not assessed
        return "Planned" if s >= 4 else "Low"
    if v["relevance"] == "not_detected":            # the affected feature isn't configured
        return "High" if s >= 9 else "Planned" if s >= 4 else "Low"
    if (s >= 9 and e >= 0.1) or (s >= 7 and v["relevance"] == "in_use" and e >= 0.1):
        return "Patch now"
    if s >= 7:
        return "High"
    if s >= 4:
        return "Planned"
    return "Low"


def _remediation(v: dict, platform: str) -> str:
    parts = []
    if v["match"] == "model":                       # ISP firmware: OEM version numbers can't be compared
        fix = v["fixed_in"] and f" The manufacturer fixed it in firmware {v['fixed_in']}." or \
            v.get("last_affected") and f" NVD lists firmware up to {v['last_affected']} as affected." or ""
        parts.append("Listed for this model. The ISP firmware's version can't be compared with the manufacturer's, so "
                     f"confirm with the ISP that the installed firmware includes the fix.{fix}")
    elif v["match"] in ("unassessed", "advisory"):
        target = v.get("fixed_note") or (f"{v['fixed_in']} or later" if v.get("fixed_in") else
                                         f"a release later than {v['last_affected']}" if v.get("last_affected") else
                                         "the fixed release named in the advisory")
        if v["match"] == "unassessed":
            parts.append(f"Not assessed for this release: the vendor lists {v.get('affected_range') or 'later releases'} "
                         "as affected and does not test or patch branches past end of support. Treat it as affected "
                         f"and upgrade to {target}.")
        else:
            parts.append(f"The vendor lists {v.get('affected_range') or 'this release'} as affected. Upgrade to {target}.")
    elif v["fixed_in"]:
        parts.append(f"Upgrade to {v['fixed_in']} or later in this release branch."
                     + (f" Vendor: {v['fixed_note']}" if v.get("fixed_note") else ""))
    elif v.get("last_affected"):
        parts.append(f"Upgrade to a release later than {v['last_affected']} (last affected version); check the advisory for the exact fixed build.")
    elif v["match"] == "exact":
        parts.append("This exact release is listed as affected; upgrade to the fixed release named in the vendor advisory.")
    elif v["match"] == "all":
        parts.append("Possible match only: NVD lists this product without affected versions (often an old or "
                     "protocol-wide issue). Check the vendor advisory to see whether this release is affected.")
    else:
        parts.append("No fixed version is recorded in NVD; follow the vendor advisory (fix or workaround).")
    if v["kev"] and v.get("kev_action"):
        parts.append(f"CISA required action: {v['kev_action']}")
    if v["relevance"] == "not_detected":
        parts.append(f"{v['relevance_note'][0].upper()}{v['relevance_note'][1:]}, which lowers the risk.")
    if v["relevance"] == "in_use":
        parts.append(f"Until patched, reduce exposure: {v['relevance_note'].replace(' is enabled in this config', '')} "
                     "should be disabled or restricted to trusted sources.")
    if v["platform_dep"]:
        parts.append("Applies only to specific hardware/models; confirm in the advisory.")
    return " ".join(parts)
