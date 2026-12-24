"""
coverage - what netaudit could and could not assess for a device (its self-check).

A report that lists only problems can't tell "no issue" from "not looked at". For every assessment
area this module says one of:

    issues        checks ran and found problems
    clean         checks ran and found nothing
    limited       checks ran, but something they need was missing (model, version, feeds ...)
    not_covered   netaudit has no checks in this area for this platform
    not_applicable

    assess(report, platform_id, needs, feed_note, check_vulns) -> [ {area, label, status, detail, count} ]
"""
import inspect
import re
from functools import lru_cache
from typing import Dict, List, Set

AREAS = [  # key, label, finding categories that belong to it
    ("auth", "Authentication and accounts", {"Authentication"}),
    ("mgmt", "Management access", {"Management plane", "Remote access", "Access control", "Control plane"}),
    ("logging", "Logging and time", {"Logging", "Monitoring"}),
    ("snmp", "SNMP", {"SNMP"}),
    ("crypto", "Cryptography and VPN", {"Cryptography"}),
    ("policy", "Firewall policy and exposure", {"Firewall policy", "Firewall", "Exposure", "Data plane"}),
    ("threat", "Threat prevention (IPS, filtering)", {"Detection"}),
    ("l2", "Switching (Layer 2)", {"Layer 2"}),
    ("wireless", "Wireless", {"Wireless"}),
    ("services", "Unnecessary services", {"Services"}),
    ("governance", "Rule base hygiene", {"Governance"}),
]
LABEL = {k: lbl for k, lbl, _ in AREAS}
CAT_TO_AREA = {c: k for k, _, cats in AREAS for c in cats}
EXPECTED = {   # areas an analyst expects to see assessed, per device role
    "firewall": {"auth", "mgmt", "logging", "snmp", "crypto", "policy", "threat", "services"},
    "router": {"auth", "mgmt", "logging", "snmp", "crypto", "policy", "services"},
    "home router": {"auth", "mgmt", "policy", "wireless", "services"},
    "switch": {"auth", "mgmt", "logging", "snmp", "l2", "services"},
    "virtual switch": {"mgmt", "logging", "l2"},
    "wireless controller": {"auth", "mgmt", "logging", "snmp", "wireless"},
    "access point": {"auth", "mgmt", "logging", "snmp", "wireless"},
}
# checks filed under another category that still cover an area (e.g. IPS on inbound policies)
EXTRA_AREAS = {"fortios": {"threat", "governance"}, "panos": {"threat", "governance"},
               "realtek_router": {"services"}, "opnsense": {"governance"}, "pfsense": {"governance"},
               "sonicwall": {"governance"}, "cisco_asa": {"governance"}, "cisco_ios": {"governance"}}
_CAT_RX = re.compile(r"""["'](%s)["']""" % "|".join(re.escape(c) for c in CAT_TO_AREA))


@lru_cache(maxsize=None)
def platform_areas(pid: str) -> frozenset:
    """Areas netaudit has checks for on this platform (read from the check definitions)."""
    import netaudit
    fns, cats = [], set()
    try:
        import platforms
        p = platforms.REGISTRY.get(pid)
    except ImportError:
        p = None
    if p is not None:
        cats |= {r.cat for r in p.rules}
        fns += list(p.custom)
    else:
        fns += list(netaudit.CHECKS.get(pid) or (netaudit.CHECKS.get("opnsense") if pid == "pfsense" else []) or [])
    seen = set()
    while fns:                                  # follow shared helpers, e.g. io_all_checks -> io_checks -> smb_checks
        fn = fns.pop()
        if fn in seen:
            continue
        seen.add(fn)
        try:
            src = inspect.getsource(fn)
        except (OSError, TypeError):
            continue
        cats |= set(_CAT_RX.findall(src))
        for helper in re.findall(r"\b([a-z_]+_checks)\(", src):
            fn2 = getattr(platforms, helper, None) if p is not None else getattr(netaudit, helper, None)
            if fn2 and fn2 not in seen:
                fns.append(fn2)
    return frozenset({CAT_TO_AREA[c] for c in cats if c in CAT_TO_AREA} | EXTRA_AREAS.get(pid, set()))


def _vendor_platforms() -> Set[str]:
    try:
        import vendoradv
        return {a["platform"] for a in vendoradv.ADVISORIES} | set(vendoradv.FAMILIES)
    except ImportError:
        return set()


def _role(report, pid: str) -> str:
    if pid == "realtek_router":
        return "home router"
    return report.role or ""


def assess(report, pid: str, needs: List[dict], feed_note: str, check_vulns: bool) -> List[Dict]:
    role = _role(report, pid)
    covered = platform_areas(pid)
    open_by_area: Dict[str, int] = {}
    for f in report.findings:
        a = CAT_TO_AREA.get(f.category)
        if a and f.severity != "info":
            open_by_area[a] = open_by_area.get(a, 0) + 1
    errors = [f for f in report.findings if f.check_id == "X-ERR"]
    truncated = any(f.check_id == "X-SYS-004" for f in report.findings)
    expected: Set[str] = EXPECTED.get(role, set(covered))
    out = []
    for key, label, _ in AREAS:
        n = open_by_area.get(key, 0)
        if n:
            out.append({"area": key, "label": label, "status": "issues", "count": n,
                        "detail": f"{n} finding{'s' if n != 1 else ''}"})
        elif key in covered:
            if key in expected or key in open_by_area:
                out.append({"area": key, "label": label, "status": "clean", "count": 0,
                            "detail": "Checked: no issues found"})
        elif key in expected:
            out.append({"area": key, "label": label, "status": "not_covered", "count": 0,
                        "detail": "No automated checks for this platform yet: review manually"})
    # firmware / vulnerabilities
    note = feed_note or ""
    if not check_vulns:
        fw = ("limited", "Vulnerability check was switched off for this run")
    elif needs and any(n.get("needed_for") == "Firmware vulnerability check" for n in needs) and not report.vulns:
        fw = ("limited", "Not checked: " + ", ".join(n["label"].lower() for n in needs) + " needed")
    elif re.search(r"unavailable|not checked|unknown|no CPE|no CVEs at all|no product entry|can't be matched", note, re.I):
        fw = ("limited", note.split(". ")[0].rstrip(".") + ".")
    elif report.vulns:
        fw = ("issues", f"{len(report.vulns)} known CVE{'s' if len(report.vulns) != 1 else ''}"
              + (" (possible matches, versions not comparable)" if any(v.get("match") == "model" for v in report.vulns)
                 else " (release older than the vendor assessed: not confirmed)"
                 if all(v.get("match") == "unassessed" for v in report.vulns) else ""))
    else:
        fw = ("clean", "No known CVEs for this firmware in NVD" +
              (" or the vendor's advisories" if pid in _vendor_platforms() else ""))
    out.append({"area": "firmware", "label": "Firmware vulnerabilities", "status": fw[0],
                "count": len(report.vulns), "detail": fw[1]})
    if truncated:
        out.append({"area": "input", "label": "Configuration completeness", "status": "limited", "count": 0,
                    "detail": "The export looks truncated: missing settings may be in the lost part"})
    if errors:
        out.append({"area": "input", "label": "Check errors", "status": "limited", "count": len(errors),
                    "detail": f"{len(errors)} check(s) could not run on this file's format"})
    return out


def summary_line(items: List[Dict]) -> str:
    lim = [i for i in items if i["status"] in ("limited", "not_covered")]
    if not lim:
        return "All expected areas were assessed."
    return f"{len(lim)} area{'s' if len(lim) != 1 else ''} not fully assessed: " + ", ".join(i["label"] for i in lim) + "."
