"""
catalog - every check netaudit runs per platform, and its result for one device.

Built from the check code itself (no separate list to fall out of date): each r.add("ID", "title", ...)
and _add(r, "ID", "title", ...) call, and each declarative Rule, becomes a catalogue entry. Titles
that contain runtime values (f-strings) keep their fixed words, with '…' where a value goes.

    catalog(platform_id) -> [ {id, title, severity, category} ]       one entry per check ID
    results(report)      -> [ {id, title, category, result, findings} ]
                            result: "issue" (a finding was raised) or "no_issue"

"No issue found" means the check ran and raised nothing. Some checks only apply when a feature is
configured (e.g. IKE policies), so for them it can also mean "not applicable".
"""
import ast
import inspect
import re
import textwrap
from functools import lru_cache
from typing import Dict, List

PREFIX = {"cisco_sb": "CSB", "aruba_instant_on": "IO"}     # shared helpers that build IDs as f"{P}-..."


def _const(node, prefix: str = "") -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        out = []
        for v in node.values:
            if isinstance(v, ast.Constant):
                out.append(str(v.value))
            elif isinstance(v, ast.FormattedValue) and isinstance(v.value, ast.Name) and v.value.id == "P" and prefix:
                out.append(prefix)
            else:
                out.append("\0")
        return "".join(out)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        return _const(node.left, prefix) + _const(node.right, prefix)
    return ""


def _tidy(title: str) -> str:
    title = re.sub(r"\{\w*\}", "\0", title)                     # str.format placeholders in Rule titles
    t = re.sub(r"\s*\(\s*\0[^)]*\)", "", title)            # "(… policies)" counters
    t = re.sub(r"\0+", "…", t)
    t = re.sub(r"\(\s*'?…'?\s*\)", "", t)                      # "('…')"
    t = re.sub(r"'…'", "…", t)
    t = re.sub(r"^(?:…\s*[:,]?\s*)+", "", t)                     # leading "…: " (rule/policy label)
    t = re.sub(r"\s+", " ", t).strip(" :;,")
    t = re.sub(r"…(\s*…)+", "…", t)
    if re.match(r"(is|are|has|allows|accepts|permits|uses|never)\b", t):
        t = "Rule " + t                                      # "… is shadowed by" -> "Rule is shadowed by"
    t = t[:1].upper() + t[1:] if t else t
    return t or "(check)"


_ID = re.compile(r"^[A-Z]{1,6}-[A-Z0-9]{2,8}-\d{3}$")


def _calls(fn, prefix: str = "") -> List[dict]:
    try:
        tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
    except (OSError, TypeError, SyntaxError):
        return []
    out, templates = [], []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        f, args = node.func, node.args
        if isinstance(f, ast.Attribute) and f.attr == "add" and isinstance(f.value, ast.Name) and f.value.id == "r":
            a = args
        elif isinstance(f, ast.Name) and f.id == "_add" and args:
            a = args[1:]
        else:
            continue
        if len(a) < 4:
            continue
        cid = _const(a[0], prefix)
        if isinstance(a[0], ast.Name):                    # loop variable: remember the title template
            templates.append(_const(a[1], prefix))
        if not _ID.match(cid):
            continue
        sev = a[2].value if isinstance(a[2], ast.Constant) else ""
        cat = a[3].value if isinstance(a[3], ast.Constant) else ""
        out.append({"id": cid, "title": _tidy(_const(a[1], prefix)), "severity": sev, "category": cat})
    # table-driven checks: ("C-INT-001", r"regex", "title") or (regex, "C-SVC-001", "title", ...)
    sevs = {"critical", "high", "medium", "low", "info"}
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Tuple, ast.List)):
            continue
        consts = [e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else None for e in node.elts]
        ids = [i for i, v in enumerate(consts) if v and _ID.match(v)]
        if len(ids) != 1:
            continue
        rest = [v for i, v in enumerate(consts) if v and i != ids[0]]
        words = [v for v in rest if " " in v and not re.search(r"[\\^$|]|\(\?|\[", v)]
        words.sort(key=lambda v: not v[:1].isupper())                # titles start with a capital
        caps = [v for v in rest if v[:1].isupper() and v not in sevs]
        if words:
            title = words[0]
        elif caps and templates and "\0" in templates[0]:
            title = templates[0].replace("\0", caps[0], 1)
        elif caps:
            title = caps[0]
        else:
            continue
        out.append({"id": consts[ids[0]], "title": _tidy(title),
                    "severity": next((v for v in rest if v in sevs), ""), "category": ""})
    return out


def _helpers(fn, module) -> list:
    """Module-level functions a check calls (pfSense checks reuse the OPNsense ones)."""
    try:
        tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
    except (OSError, TypeError, SyntaxError):
        return []
    names = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
    return [getattr(module, n) for n in names if callable(getattr(module, n, None))
            and getattr(getattr(module, n), "__module__", "") == module.__name__ and n.startswith(("opn_", "ios_"))]


@lru_cache(maxsize=None)
def _catalog(pid: str) -> tuple:
    import netaudit
    entries: List[dict] = []
    try:
        import platforms
        p = platforms.REGISTRY.get(pid)
    except ImportError:
        p, platforms = None, None
    if p is not None:
        for ru in p.rules:
            entries.append({"id": ru.id, "title": _tidy(ru.title), "severity": ru.sev, "category": ru.cat})
        fns = list(p.custom)
        i = 0
        while i < len(fns):                     # nested helpers too: io_all_checks -> io_checks -> smb_checks
            fn = fns[i]
            i += 1
            try:
                src = inspect.getsource(fn)
            except (OSError, TypeError):
                continue
            for helper in re.findall(r"\b([a-z_]+_checks)\(", src):
                h = getattr(platforms, helper, None)
                if h and h not in fns:
                    fns.append(h)
        for fn in fns:
            entries += _calls(fn, PREFIX.get(pid, ""))
    else:
        for fn in netaudit.CHECKS.get(pid, []):
            entries += _calls(fn)
            for h in _helpers(fn, netaudit):
                for e in _calls(h):
                    if pid == "pfsense":
                        e["id"] = e["id"].replace("OPN-", "PF-", 1)
                    entries.append(e)
    try:
        import rulebase
        if pid in rulebase.SUPPORTED:
            entries += [dict(e) for e in rulebase.CATALOG]
    except ImportError:
        pass
    seen: Dict[str, dict] = {}
    for e in entries:
        if e["id"] not in seen:
            seen[e["id"]] = e
        elif "…" in seen[e["id"]]["title"] and "…" not in e["title"]:
            seen[e["id"]] = e                                       # prefer the fixed-text variant
    return tuple(sorted(seen.values(), key=lambda e: e["id"]))


def catalog(pid: str) -> List[dict]:
    return [dict(e) for e in _catalog(pid)]


SKIP = {"X-ERR", "X-SYS-001", "X-SYS-002", "X-SYS-003", "X-SYS-004"}


def results(report) -> List[dict]:
    raised: Dict[str, List[str]] = {}
    for f in report.findings:
        raised.setdefault(f.check_id, []).append(f.title)
    out = []
    for e in catalog(report.vendor):
        if e["id"] in SKIP:
            continue
        hit = raised.get(e["id"])
        out.append({**e, "result": "issue" if hit else "no_issue", "findings": hit or []})
    known = {e["id"] for e in out}
    for cid, titles in raised.items():           # raised by checks the static scan can't see (dynamic IDs)
        if cid not in known and cid not in SKIP and not cid.startswith("X-"):
            f = next(x for x in report.findings if x.check_id == cid)
            out.append({"id": cid, "title": f.title, "severity": f.severity, "category": f.category,
                        "result": "issue", "findings": titles})
    return sorted(out, key=lambda e: (e["result"] != "issue", e["id"]))
