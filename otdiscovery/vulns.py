"""
vulns.py - match identified OT firmware against NVD, CISA KEV, FIRST EPSS and CISA ICS advisories.

Industrial products are named differently in NVD from how they name themselves on the wire, so the
NVD product is found by searching the CPE dictionary for the vendor and model the device reported
(cached), or taken from the administrator's per-device override (vendor:product). Version comparison
and prioritisation reuse the bundled netaudit engine (vulnfeed.correlate).
"""
import json
import os
import re
import sys
import time
import urllib.parse
from typing import Dict, List, Optional, Tuple

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# net-inspector keeps its modules next to this package; the Wazuh add-on keeps them in engine/
for _p in (os.path.join(HERE, "engine"), HERE):
    if os.path.isfile(os.path.join(_p, "vulnfeed.py")) and _p not in sys.path:
        sys.path.insert(0, _p)

import vulnfeed  # noqa: E402

CPE_URL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
ICSA = re.compile(r"https?://(?:www\.)?(?:cisa\.gov/news-events/ics-advisories|us-cert\.cisa\.gov/ics/advisories)/[\w-]+",
                  re.I)
VENDOR_CPE = {"siemens": "siemens", "rockwell": "rockwellautomation", "allen-bradley": "rockwellautomation",
              "schneider": "schneider-electric", "omron": "omron", "mitsubishi": "mitsubishielectric",
              "beckhoff": "beckhoff", "abb": "abb", "hitachi energy": "hitachienergy", "ge": "ge",
              "general electric": "ge", "honeywell": "honeywell", "emerson": "emerson", "yokogawa": "yokogawa",
              "phoenix contact": "phoenixcontact", "wago": "wago", "moxa": "moxa", "schweitzer": "selinc",
              "tridium": "tridium", "johnson controls": "johnsoncontrols", "hirschmann": "belden", "belden": "belden",
              "b&r": "br-automation", "codesys": "codesys", "3s-smart": "codesys", "bosch": "bosch",
              "advantech": "advantech", "red lion": "redlion", "delta": "deltaww", "fuji": "fujielectric",
              "eaton": "eaton", "danfoss": "danfoss", "pilz": "pilz", "sick": "sick", "festo": "festo",
              "ruggedcom": "siemens", "acuity": "acuitybrands", "automated logic": "carrier", "carrier": "carrier",
              "distech": "distech-controls", "trane": "trane", "inductive automation": "inductiveautomation"}
STOP = {"inc", "ltd", "co", "corp", "corporation", "gmbh", "ag", "llc", "the", "and", "automation", "electric",
        "systems", "industrial", "allen", "bradley"}


class OTFeedStore(vulnfeed.FeedStore):
    """FeedStore that also keeps CISA ICS advisory links from NVD references."""

    @staticmethod
    def _slim(cve: dict) -> dict:
        out = vulnfeed.FeedStore._slim(cve)
        out["icsa"] = sorted({m.group(0) for r in cve.get("references", []) or [] for m in [ICSA.search(r.get("url", ""))]
                              if m})[:3]
        return out

    def cpe_search(self, words: str) -> List[dict]:
        name = "cpe_" + re.sub(r"[^\w]+", "_", words.lower())[:80] + ".json"
        data = self._load(name)
        if (not data or time.time() - data.get("fetched", 0) > 7 * 86400) and not self.offline:
            delay = 0.7 if self.key else 6.5
            headers = {"apiKey": self.key} if self.key else {}
            with self.lock:
                wait = self._last_nvd + delay - time.time()
                if wait > 0:
                    time.sleep(wait)
                q = urllib.parse.urlencode({"keywordSearch": words, "resultsPerPage": 500})
                try:
                    raw = self._get(f"{CPE_URL}?{q}", headers, timeout=90)
                finally:
                    self._last_nvd = time.time()
            prods = [p["cpe"] for p in raw.get("products", []) if not p.get("cpe", {}).get("deprecated")]
            data = {"fetched": time.time(), "words": words,
                    "products": [{"name": p["cpeName"], "title": next((t["title"] for t in p.get("titles", [])
                                                                       if t.get("lang") == "en"), "")} for p in prods]}
            self._save(name, data)
        if not data:
            raise vulnfeed.FeedError(f"no cached NVD CPE search for '{words}' (offline mode)")
        return data["products"]


def norm_version(v: str) -> str:
    v = (v or "").strip()
    m = re.search(r"(\d+(?:\.\d+)+)", v.replace(" ", ""))
    return m.group(1) if m else re.sub(r"^[Vv]\s*", "", v)


def tokens(s: str) -> List[str]:
    return [t for t in re.split(r"[^a-z0-9]+", (s or "").lower()) if t and t not in STOP]


def cpe_vendor(vendor: str) -> Optional[str]:
    low = (vendor or "").lower()
    for k, v in VENDOR_CPE.items():
        if re.search(rf"\b{re.escape(k)}\b", low):
            return v
    return None


def candidates(store: OTFeedStore, asset: dict) -> Tuple[List[Tuple[str, str]], str]:
    """NVD (vendor, product) pairs that best match what the device reported, and how they were found."""
    vend = cpe_vendor(asset.get("vendor", ""))
    model = asset.get("module_type") or asset.get("model") or ""
    ident = asset.get("identity", {})
    model = (ident.get("module_type") or {}).get("value") or model
    order = asset.get("order_number") or ""
    if not vend or not (model or order):
        return [], ""
    words = f"{vend.replace('-', ' ')} {' '.join(tokens(model)[:4])}".strip()
    prods = store.cpe_search(words)
    if not prods and order:
        words = f"{vend} {order.split(' ')[0]}"
        prods = store.cpe_search(words)
    want = set(tokens(model)) | set(tokens(order))
    scored: Dict[Tuple[str, str], float] = {}
    for p in prods:
        f = vulnfeed.cpe_fields(p["name"])
        if len(f) < 5 or f[3] != vend:
            continue
        prod = f[4]
        have = set(tokens(prod)) | set(tokens(p.get("title", "")))
        score = len(want & have) + (0.5 if f[2] == "o" or prod.endswith("_firmware") else 0)
        if score > scored.get((f[3], prod), 0):
            scored[(f[3], prod)] = score
    best = sorted(scored.items(), key=lambda kv: -kv[1])
    if not best or best[0][1] < 1:
        return [], words
    top = best[0][1]
    return [vp for vp, sc in best if sc >= top - 0.01][:3], words


def assess(store: OTFeedStore, assets: List[dict], progress=None) -> Tuple[List[dict], List[dict]]:
    """Returns (vulnerabilities, notes). Each vulnerability carries the asset key."""
    vulns, notes = [], []
    todo = [a for a in assets if a["kind"] in ("ot", "network") or a.get("cpe")]
    for n, a in enumerate(todo):
        if progress:
            progress(n, len(todo))
        fw = a.get("firmware") or ""
        if a.get("cpe"):
            pairs, how = [tuple(vulnfeed.cpe_fields("cpe:2.3:*:" + a["cpe"])[3:5])], "administrator-set NVD product"
        else:
            if not fw:
                continue
            try:
                pairs, how = candidates(store, a)
            except vulnfeed.FeedError as exc:
                notes.append({"asset": a["key"], "note": f"NVD product search unavailable: {exc}"})
                continue
            if not pairs:
                if a.get("vendor") and (a.get("model") or a.get("order_number")):
                    notes.append({"asset": a["key"], "note": "No NVD product matched "
                                  f"'{a.get('vendor')} {a.get('model') or a.get('order_number')}'. Set the NVD "
                                  "vendor:product for this device in the admin tab to check it."})
                continue
            how = f"NVD product found by searching '{how}'"
        ver = norm_version(fw)
        seen = set()
        for vendor, product in pairs:
            try:
                found, cpe, note = vulnfeed.correlate(store, "ot", ver, {}, cpe_override=f"{vendor}:{product}",
                                                      any_version=not ver)
            except vulnfeed.FeedError as exc:
                notes.append({"asset": a["key"], "note": str(exc)})
                continue
            icsa = {c["id"]: c.get("icsa", []) for c in store.nvd_product(vendor, product)} if found else {}
            for v in found:
                if v["id"] in seen:
                    continue
                seen.add(v["id"])
                v.update({"asset": a["key"], "asset_ip": a.get("ip", ""), "cpe": cpe, "match_basis": how,
                          "firmware": fw, "ics_advisories": icsa.get(v["id"], []),
                          "confidence": "exact version" if v["match"] in ("exact", "range") else "possible"})
                vulns.append(v)
            if note:
                notes.append({"asset": a["key"], "note": note})
    return vulns, notes


def store_for(cache_dir: str, offline: bool = False, key: Optional[str] = None) -> OTFeedStore:
    os.makedirs(cache_dir, mode=0o700, exist_ok=True)
    return OTFeedStore(cache_dir, offline=offline, nvd_api_key=key)


def dumps(v) -> str:
    return json.dumps(v)
