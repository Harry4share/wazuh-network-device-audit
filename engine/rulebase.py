"""
rulebase - firewall rule base analysis: rules that can never match, and objects nobody uses.

Every supported rule base is normalised to an ordered list of rules with five match dimensions
(source zone/interface, destination zone/interface, source, destination, service). A later rule is
"covered" when one earlier enabled rule matches everything it matches, in every dimension:

  RB-SHD-001  covered by an earlier rule with a DIFFERENT action: the later rule never takes effect
              (its intent is silently overridden)
  RB-RED-001  covered by an earlier rule with the SAME action: redundant, can be removed
  RB-OBJ-001  address / service objects defined but referenced nowhere
  RB-OBJ-002  the same address defined under several object names

The analysis is conservative, so it never reports a rule as covered unless that is certain:
  - names match exactly, "any" covers everything, and IP objects are compared by address range
    when they can be resolved (hosts, subnets, ranges, groups of those)
  - an earlier rule that also matches on users, applications, URL categories, schedules or
    negated addresses is never treated as covering anything (it is narrower than it looks)
  - rules already reported as hidden behind a catch-all are not reported twice

Supported: FortiGate, OPNsense, pfSense, PAN-OS, SonicWall, Cisco ASA and Cisco IOS ACLs.
"""
import ipaddress
import re
from typing import Dict, List, Optional, Set

ANY = None                    # a dimension that matches everything
SUPPORTED = {"fortios", "opnsense", "pfsense", "panos", "sonicwall", "cisco_asa", "cisco_ios"}
CATALOG = [
    {"id": "RB-SHD-001", "title": "Rule never takes effect: an earlier rule with a different action matches all its traffic",
     "severity": "medium", "category": "Firewall policy"},
    {"id": "RB-RED-001", "title": "Redundant rule: an earlier rule with the same action already matches all its traffic",
     "severity": "low", "category": "Governance"},
    {"id": "RB-OBJ-001", "title": "Address or service objects defined but never used", "severity": "low",
     "category": "Governance"},
    {"id": "RB-OBJ-002", "title": "The same address defined under several object names", "severity": "info",
     "category": "Governance"},
]
DIMS = ("szone", "dzone", "src", "dst", "svc")
DIM_LABEL = {"szone": "source zone", "dzone": "destination zone", "src": "source", "dst": "destination",
             "svc": "service"}


class Rule:
    def __init__(self, label: str, action: str, line: Optional[int] = None, enabled: bool = True,
                 narrower: bool = False, skip: bool = False, group: str = "", **dims):
        self.label, self.action, self.line, self.enabled = label, action, line, enabled
        self.narrower = narrower          # also matches on users/apps/schedules: never a "coverer"
        self.skip = skip                  # can't be reasoned about (negation, floating ...)
        self.group = group                # rules are only compared within one ordered list (ACL, interface)
        self.dims: Dict[str, Optional[frozenset]] = {d: dims.get(d, ANY) for d in DIMS}


def _set(values, any_words=("any", "all", "any4", "any6")) -> Optional[frozenset]:
    vals = [str(v).strip() for v in values if str(v).strip()]
    if not vals or any(v.lower() in any_words for v in vals):
        return ANY
    return frozenset(vals)


class Resolver:
    """Object name -> list of IP networks (None when it can't be resolved: FQDN, geo, dynamic ...)."""

    def __init__(self):
        self.objs: Dict[str, Optional[list]] = {}
        self.groups: Dict[str, list] = {}

    def nets(self, name: str, depth: int = 0):
        if depth > 8:
            return None
        lit = literal(name)
        if lit is not None:
            return lit
        if name in self.objs:
            return self.objs[name]
        if name in self.groups:
            out = []
            for m in self.groups[name]:
                n = self.nets(m, depth + 1)
                if n is None:
                    return None
                out += n
            return out
        return None


def literal(s: str):
    s = s.strip()
    try:
        if "-" in s and re.fullmatch(r"[\d.]+-[\d.]+", s):
            a, b = (ipaddress.ip_address(x) for x in s.split("-"))
            return list(ipaddress.summarize_address_range(a, b))
        if re.fullmatch(r"[\d.]+ [\d.]+", s):                     # "10.0.0.0 255.255.255.0"
            ip, mask = s.split()
            return [ipaddress.ip_network(f"{ip}/{mask}", strict=False)]
        if re.fullmatch(r"[\d.:a-fA-F]+(/\d+)?", s) and any(ch.isdigit() for ch in s):
            return [ipaddress.ip_network(s, strict=False)]
    except ValueError:
        return None
    return None


def _contains(outer: Optional[frozenset], inner: Optional[frozenset], res: Optional[Resolver]) -> bool:
    if outer is ANY:
        return True
    if inner is ANY:
        return False
    for v in inner:
        if v in outer:
            continue
        if res is None:
            return False
        vn = res.nets(v)
        if not vn:
            return False
        outer_nets = []
        for o in outer:
            on = res.nets(o)
            if on:
                outer_nets += on
        if not all(any(n.version == o.version and n.subnet_of(o) for o in outer_nets) for n in vn):
            return False
    return True


def covers(a: Rule, b: Rule, res: Optional[Resolver]) -> bool:
    return all(_contains(a.dims[d], b.dims[d], res if d in ("src", "dst") else None) for d in DIMS)


def analyse(rules: List[Rule], res: Optional[Resolver], r, already: Set[str]) -> None:
    shd, red = [], []
    by_group: Dict[str, List[Rule]] = {}
    for ru in rules:
        by_group.setdefault(ru.group, []).append(ru)
    for grp, lst in by_group.items():
        live = [x for x in lst if x.enabled and not x.skip]
        for j, b in enumerate(live):
            if any(b.label.lower() in t for t in already):
                continue
            for a in live[:j]:
                if a.narrower or not covers(a, b, res):
                    continue
                row = [b.label, a.label, f"{a.action} (earlier) vs {b.action}"]
                (red if a.action == b.action else shd).append((b, row))
                break
    for rows, cid, sev, cat, title, rec in (
            (shd, "RB-SHD-001", "medium", "Firewall policy",
             "rule{s} never take{v} effect: an earlier rule with a different action matches all {their} traffic",
             "Decide which behaviour is intended. Move the later rule above the earlier one, narrow the earlier "
             "rule, or delete the later rule. Until then the later rule's intent is silently overridden."),
            (red, "RB-RED-001", "low", "Governance",
             "redundant rule{s}: an earlier rule with the same action already matches all {their} traffic",
             "Remove the redundant rule (after checking its owner and any hit counters) so the rule base shows "
             "what is really allowed.")):
        if not rows:
            continue
        n = len(rows)
        t = title.format(s="s" if n > 1 else "", v="" if n > 1 else "s", their="their" if n > 1 else "its")
        r.add(cid, f"{n} {t}", sev, cat, "; ".join(f"{x[0]} (covered by {x[1]})" for _, x in rows[:6])
              + (" ..." if n > 6 else ""), rec, rows[0][0].line)
        r.findings[-1].table = {"columns": ["Rule", "Covered by", "Actions"], "rows": [x for _, x in rows]}


def _objects_findings(r, unused: List[List[str]], dups: List[List[str]]) -> None:
    if unused:
        r.add("RB-OBJ-001", f"{len(unused)} object{'s' if len(unused) > 1 else ''} defined but never used", "low",
              "Governance", ", ".join(x[0] for x in unused[:10]) + (" ..." if len(unused) > 10 else ""),
              "Delete unused objects after checking they aren't kept for a planned change: unused objects make "
              "reviews slower and can be picked up by mistake in new rules.")
        r.findings[-1].table = {"columns": ["Object", "Type"], "rows": unused}
    if dups:
        r.add("RB-OBJ-002", f"{len(dups)} address{'es are' if len(dups) > 1 else ' is'} defined under several names",
              "info", "Governance", "; ".join(f"{x[0]}: {x[1]}" for x in dups[:6]),
              "Keep one object per address and point rules at it, so a change to the address is made in one place.")
        r.findings[-1].table = {"columns": ["Address", "Object names"], "rows": dups}


def _dups(named: Dict[str, str]) -> List[List[str]]:
    by: Dict[str, List[str]] = {}
    for n, v in named.items():
        if v:
            by.setdefault(v, []).append(n)
    return [[v, ", ".join(sorted(ns))] for v, ns in sorted(by.items()) if len(ns) > 1]


# --------------------------------------------------------------------------- #
# FortiGate
# --------------------------------------------------------------------------- #
def _fortios(text: str, r):
    import netaudit
    f = netaudit.FortiConfig(text)
    res = Resolver()
    named = {}
    for pc in f.root.find_all("firewall address"):
        for e in pc.edits:
            sub, rng = e.get("subnet"), (e.get1("start-ip"), e.get1("end-ip"))
            typ = e.get1("type", "ipmask")
            if typ == "ipmask" and len(sub) >= 2:
                res.objs[e.name] = literal(f"{sub[0]} {sub[1]}")
                named[e.name] = ", ".join(str(n) for n in res.objs[e.name] or [])
            elif typ == "iprange" and all(rng):
                res.objs[e.name] = literal(f"{rng[0]}-{rng[1]}")
                named[e.name] = ", ".join(str(n) for n in res.objs[e.name] or [])
            else:
                res.objs[e.name] = None
    for pc in f.root.find_all("firewall addrgrp"):
        for e in pc.edits:
            res.groups[e.name] = e.get("member")
    rules = []
    for pc in f.root.find_all("firewall policy"):
        for e in pc.edits:
            label = f"policy {e.name}" + (f' "{e.get1("name")}"' if e.get1("name") else "")
            narrower = any(e.get(k) for k in ("users", "groups", "application", "internet-service-name",
                                               "internet-service-id", "fsso-groups")) or \
                e.get1("schedule", "always") not in ("always", "") or \
                e.get1("srcaddr-negate", "disable") == "enable" or e.get1("dstaddr-negate", "disable") == "enable"
            skip = e.get1("srcaddr-negate", "disable") == "enable" or e.get1("dstaddr-negate", "disable") == "enable" \
                or e.get1("service-negate", "disable") == "enable" or bool(e.get("internet-service-name"))
            rules.append(Rule(label, "allow" if e.get1("action", "deny") == "accept" else "deny", e.lineno,
                              e.get1("status", "enable") != "disable", narrower, skip,
                              szone=_set(e.get("srcintf")), dzone=_set(e.get("dstintf")),
                              src=_set(e.get("srcaddr")), dst=_set(e.get("dstaddr")), svc=_set(e.get("service"))))
    used = set()
    for m in re.finditer(r'"([^"]+)"', text):
        used.add(m.group(1))
    counts: Dict[str, int] = {}
    for m in re.finditer(r'"([^"]+)"', text):
        counts[m.group(1)] = counts.get(m.group(1), 0) + 1
    unused = []
    for sect, kind in (("firewall address", "address"), ("firewall addrgrp", "address group"),
                       ("firewall service custom", "service"), ("firewall service group", "service group")):
        for pc in f.root.find_all(sect):
            for e in pc.edits:
                if counts.get(e.name, 0) <= 1 and e.name.lower() not in ("all", "none", "any"):
                    unused.append([e.name, kind])
    return rules, res, unused, _dups(named)


# --------------------------------------------------------------------------- #
# OPNsense / pfSense
# --------------------------------------------------------------------------- #
def _opnsense(text: str, r):
    import netaudit
    c = netaudit.OPNsenseConfig(text)
    res = Resolver()
    named = {}
    aliases = c.root.findall("./aliases/alias") + c.root.findall("./OPNsense/Firewall/Alias/aliases/alias")
    alias_names = []
    for a in aliases:
        n = (a.findtext("name") or "").strip()
        typ = (a.findtext("type") or "").strip()
        content = re.split(r"[\s,]+", (a.findtext("content") or a.findtext("address") or "").strip())
        content = [x for x in content if x]
        if not n:
            continue
        alias_names.append((n, typ))
        if typ in ("host", "network"):
            nets = []
            for x in content:
                lit = literal(x)
                if lit is None:
                    res.groups[n] = content
                    nets = None
                    break
                nets += lit
            if nets is not None:
                res.objs[n] = nets
                named[n] = " ".join(sorted(content))
        else:
            res.objs[n] = None
    rules = []
    for ru in sorted(c.rules, key=lambda x: (0 if x["floating"] else 1, x["kind"] != "legacy", x["seq"])):
        label = netaudit._opn_rule_label(ru)
        skip = ru["src_not"] or ru["dst_not"] or ru.get("floating")
        svc = ANY if ru["protocol"] in ("any", "") else frozenset({f"{ru['protocol']}/{ru['dport'] or 'any'}"})
        if ru["protocol"] not in ("any", "") and not ru["dport"]:
            svc = frozenset({ru["protocol"]})
        for itf in ru["interface"] or ["(none)"]:
            rules.append(Rule(label, "allow" if ru["action"] == "pass" else "deny", None, not ru["disabled"],
                              False, bool(skip), group=f"{ru['kind']}:{itf}", szone=frozenset({itf}), dzone=ANY,
                              src=_set([ru["src"]]), dst=_set([ru["dst"]]), svc=svc))
    unused = []
    for n, typ in alias_names:
        hits = len(re.findall(r"(?<![\w.\-])%s(?![\w.\-])" % re.escape(n), text))
        if hits <= 1:
            unused.append([n, f"alias ({typ or 'unknown'})"])
    return rules, res, unused, _dups(named)


# --------------------------------------------------------------------------- #
# PAN-OS
# --------------------------------------------------------------------------- #
def _panos(text: str, r):
    import platforms
    c = platforms.PanCfg(text)
    res = Resolver()
    named = {}
    rules, unused = [], []
    members = lambda e, k: [m.text.strip() for m in e.findall(f"./{k}/member") if m.text]  # noqa: E731
    for v in [x for x in list(c.vsys) + [c.root.find("./shared")] if x is not None]:
        for a in v.findall("./address/entry"):
            n, ipn, rng = a.get("name"), a.findtext("ip-netmask"), a.findtext("ip-range")
            if ipn:
                res.objs[n] = literal(ipn.strip())
                named[n] = ipn.strip()
            elif rng:
                res.objs[n] = literal(rng.strip())
                named[n] = rng.strip()
            else:
                res.objs[n] = None
        for g in v.findall("./address-group/entry"):
            res.groups[g.get("name")] = members(g, "static")
    for v in c.vsys:
        vname = v.get("name", "vsys1")
        for e in v.findall("./rulebase/security/rules/entry"):
            n = e.get("name")
            narrower = any(set(members(e, k)) - {"any"} for k in ("source-user", "category", "application")) or \
                (e.findtext("negate-source") or "") == "yes" or (e.findtext("negate-destination") or "") == "yes" or \
                bool(e.findtext("schedule"))
            skip = (e.findtext("negate-source") or "") == "yes" or (e.findtext("negate-destination") or "") == "yes"
            action = (e.findtext("action") or "").strip()
            svc = set(members(e, "service")) | {f"app:{x}" for x in members(e, "application") if x != "any"}
            rules.append(Rule(f"rule '{n}'", "allow" if action == "allow" else "deny", None,
                              (e.findtext("disabled") or "").strip() != "yes", narrower, skip, group=vname,
                              szone=_set(members(e, "from")), dzone=_set(members(e, "to")),
                              src=_set(members(e, "source")), dst=_set(members(e, "destination")),
                              svc=_set(svc - {"application-default"}) if svc - {"application-default"} else ANY))
    refs: Dict[str, int] = {}
    for m in re.finditer(r"<member>([^<]+)</member>", text):
        refs[m.group(1).strip()] = refs.get(m.group(1).strip(), 0) + 1
    for v in c.vsys:
        for kind, path in (("address", "./address/entry"), ("address group", "./address-group/entry"),
                           ("service", "./service/entry"), ("service group", "./service-group/entry")):
            for a in v.findall(path):
                if not refs.get(a.get("name")):
                    unused.append([a.get("name"), kind])
    return rules, res, unused, _dups(named)


# --------------------------------------------------------------------------- #
# SonicWall
# --------------------------------------------------------------------------- #
def _sonicwall(text: str, r):
    import platforms
    c = platforms.SonicCfg(text)
    res = Resolver()
    named = {}
    g = c.flat.get
    names = []
    for k, v in c.flat.items():
        m = re.fullmatch(r"addrObjId_(\d+)", k)
        if not m:
            continue
        i = m.group(1)
        typ, ip1, ip2 = g(f"addrObjType_{i}", ""), g(f"addrObjIp1_{i}", ""), g(f"addrObjIp2_{i}", "")
        names.append((v, f"addrObjProperties_{i}"))
        nets = None
        if typ == "1" and ip1:
            nets = literal(ip1)
        elif typ == "4" and ip1 and ip2:
            nets = literal(f"{ip1} {ip2}")
        elif typ == "2" and ip1 and ip2:
            nets = literal(f"{ip1}-{ip2}")
        res.objs[v] = nets
        if nets:
            named[v] = ",".join(str(n) for n in nets)
    for k, v in c.flat.items():
        m = re.fullmatch(r"addro_atomToGrp_(\d+)", k)
        if m:
            res.groups.setdefault(g(f"addro_grpToGrp_{m.group(1)}", ""), []).append(v)
    rules = []
    for ru in c.rules:
        action = (ru["action"] or "").lower()
        rules.append(Rule(f"rule '{ru['name']}'", "allow" if action.startswith("allow") else "deny", None,
                          ru["enabled"], ru.get("geo", False), False, group="",
                          szone=_set([ru["sz"]]), dzone=_set([ru["dz"]]), src=_set([ru["src"]]),
                          dst=_set([ru["dst"]]), svc=_set([ru["svc"]])))
    vals: Dict[str, int] = {}
    for k, v in c.flat.items():
        if not k.startswith("addrObjId_"):
            vals[v] = vals.get(v, 0) + 1
    builtin = re.compile(r"(?i)^(any|all |x\d|default|wan |lan |dmz |vpn|sslvpn|multicast|firewalled|"
                         r".* (ip|subnets?|interface ip|management ip)$)")
    unused = [[n, "address"] for n, _ in names if not vals.get(n) and not builtin.search(n)]
    return rules, res, unused, _dups(named)


# --------------------------------------------------------------------------- #
# Cisco ASA / IOS access lists
# --------------------------------------------------------------------------- #
_ACE = re.compile(r"^\s*(?:access-list\s+(\S+)\s+(?:line \d+\s+)?(?:extended\s+)?|(?:\d+\s+)?)"
                  r"(permit|deny)\s+(.*)$")


def _spec(tokens: List[str], ios: bool):
    """Pop one address spec from tokens -> (value or ANY, ok)."""
    if not tokens:
        return ANY, False
    t = tokens.pop(0)
    if t in ("any", "any4", "any6"):
        return ANY, True
    if t == "host" and tokens:
        return frozenset({tokens.pop(0)}), True
    if t in ("object", "object-group") and tokens:
        return frozenset({tokens.pop(0)}), True
    if t == "interface" and tokens:
        return frozenset({f"interface {tokens.pop(0)}"}), True
    if re.fullmatch(r"[\d.]+", t) and tokens and re.fullmatch(r"[\d.]+", tokens[0]):
        mask = tokens.pop(0)
        if ios:                                                 # wildcard -> netmask
            try:
                mask = str(ipaddress.ip_address(int(ipaddress.ip_address("255.255.255.255")) - int(ipaddress.ip_address(mask))))
            except ValueError:
                return frozenset({f"{t} {mask}"}), False
        return frozenset({f"{t} {mask}"}), True
    if re.fullmatch(r"[\d.]+/\d+", t):
        return frozenset({t}), True
    if ios and re.fullmatch(r"[\d.]+", t):                       # IOS standard ACL host shorthand
        return frozenset({t}), True
    return frozenset({t}), False


def _port(tokens: List[str]):
    if tokens and tokens[0] in ("eq", "range", "lt", "gt", "neq"):
        op = tokens.pop(0)
        n = 2 if op == "range" else 1
        val = " ".join(tokens.pop(0) for _ in range(min(n, len(tokens))))
        return f"{op} {val}", op in ("eq", "range")
    if tokens and tokens[0] == "object-group" and len(tokens) > 1 and not re.fullmatch(r"[\d.]+", tokens[1]):
        return None, True
    return "", True


def _acls(text: str, vendor: str):
    ios = vendor == "cisco_ios"
    res = Resolver()
    obj = None
    rules = []
    cur_acl = None
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.rstrip()
        m = re.match(r"^object network (\S+)", line)
        if m:
            obj = m.group(1)
            res.objs[obj] = None
            continue
        if obj and line.startswith(" "):
            m2 = re.match(r"^\s+(host|subnet|range)\s+(\S+)(?:\s+(\S+))?", line)
            if m2:
                kind, a, b = m2.groups()
                res.objs[obj] = literal(a) if kind == "host" else literal(f"{a} {b}") if kind == "subnet" \
                    else literal(f"{a}-{b}")
            continue
        obj = None
        m = re.match(r"^ip access-list extended (\S+)", line)
        if m:
            cur_acl = m.group(1)
            continue
        if cur_acl and not line.startswith(" "):
            cur_acl = None
        mm = _ACE.match(line)
        if not mm:
            continue
        acl = mm.group(1) or cur_acl
        if not acl or (mm.group(1) is None and not line.startswith(" ")):
            continue
        if mm.group(1) and not re.match(r"^\s*access-list\s+\S+\s+(?:line \d+\s+)?(?:extended\s+)?(permit|deny)", line):
            continue
        if ios and mm.group(1) and acl.isdigit() and int(acl) < 100:
            continue                                            # standard numbered ACLs: source only, skip
        action, rest = mm.group(2), mm.group(3).split()
        inactive = "inactive" in rest
        narrower = any(k in rest for k in ("time-range", "established", "user", "user-group", "object-group-user",
                                           "security-group", "fqdn"))
        proto = rest.pop(0) if rest else "ip"
        if proto in ("object", "object-group") and rest:
            proto = f"{proto} {rest.pop(0)}"
        src, ok1 = _spec(rest, ios)
        sport, ok2 = _port(rest)
        dst, ok3 = _spec(rest, ios)
        dport, ok4 = _port(rest)
        ok = ok1 and ok2 and ok3 and ok4 and not sport and dport is not None
        if proto in ("ip", "any"):
            svc = ANY
        else:
            svc = frozenset({f"{proto} {dport}".strip()})
        rules.append(Rule(f"{acl} line {n}: {action} {mm.group(3)[:60]}", "allow" if action == "permit" else "deny",
                          n, not inactive, narrower or not ok, False, group=acl,
                          szone=ANY, dzone=ANY, src=src, dst=dst, svc=svc))
    return rules, res, [], []


PARSERS = {"fortios": _fortios, "opnsense": _opnsense, "pfsense": _opnsense, "panos": _panos,
           "sonicwall": _sonicwall, "cisco_asa": lambda t, r: _acls(t, "cisco_asa"),
           "cisco_ios": lambda t, r: _acls(t, "cisco_ios")}


def run(text: str, vendor: str, r) -> None:
    fn = PARSERS.get(vendor)
    if not fn:
        return
    try:
        rules, res, unused, dups = fn(text, r)
    except Exception as exc:  # noqa: BLE001 - a parser problem must not break the audit
        r.add("X-ERR", "Rule base analysis could not run on this file", "info", "Tool", f"{type(exc).__name__}: {exc}",
              "Report this with the platform and firmware version.")
        return
    already = {f.title.lower() for f in r.findings if re.search(r"-POL-006$|^PAN-POL-008$", f.check_id)}
    analyse(rules, res, r, already)
    _objects_findings(r, unused, dups)
