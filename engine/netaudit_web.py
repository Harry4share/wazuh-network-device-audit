#!/usr/bin/env python3
"""
netaudit_web - web workbench for netaudit.

Upload configuration files (firewalls, switches, routers, access points), confirm the
firmware version, and get: misconfigurations with suggested corrected configuration,
CVEs affecting that firmware (NVD + CISA KEV + EPSS), and a remediation script.

    python3 netaudit_web.py --host 0.0.0.0 --port 9443   # first network start: HTTPS + one-time setup code
    python3 netaudit_web.py                      # later starts use the settings saved in netaudit.json
    python3 netaudit_web.py --warm-feeds fortios,cisco_ios:15,opnsense,openvswitch
    python3 netaudit_web.py --warm-feeds "aruba_instant_on:1930 8G Class4 PoE 2SFP 124W"

Users and branding are managed in the browser at /admin. Without a network address it listens on
127.0.0.1:8080 with no login (single-user, local only) until the first account is added.
Uploaded configs are processed in memory only and never written to disk.
Standard library only (Python 3.8+).
"""
from __future__ import annotations

import argparse
import datetime as dt
import hmac
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import traceback
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import urlsplit

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import fixes  # noqa: E402
import netaudit  # noqa: E402
import pdfreport  # noqa: E402
import moreinfo  # noqa: E402
import coverage  # noqa: E402
import compliance  # noqa: E402
import fleet  # noqa: E402
import catalog  # noqa: E402
import risks  # noqa: E402
import vulnfeed  # noqa: E402
import vendoradv  # noqa: E402
import webconfig  # noqa: E402

try:  # OT asset discovery from packet captures (otdiscovery/)
    from otdiscovery import api as otapi  # noqa: E402
except ImportError:  # pragma: no cover - package missing from a partial copy
    otapi = None

WEB_DIR = os.path.join(HERE, "web")
MAX_BODY = 25 * 1024 * 1024
STATIC = {"/": ("index.html", "text/html; charset=utf-8"),
          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
          "/app.css": ("app.css", "text/css; charset=utf-8"),
          "/login": ("login.html", "text/html; charset=utf-8"),
          "/login.js": ("login.js", "text/javascript; charset=utf-8"),
          "/brand.js": ("brand.js", "text/javascript; charset=utf-8"),
          "/setup": ("setup.html", "text/html; charset=utf-8"),
          "/setup.js": ("setup.js", "text/javascript; charset=utf-8"),
          "/admin": ("admin.html", "text/html; charset=utf-8"),
          "/admin.js": ("admin.js", "text/javascript; charset=utf-8"),
          "/strength.js": ("strength.js", "text/javascript; charset=utf-8"),
          "/ot": ("ot.html", "text/html; charset=utf-8"),
          "/ot.js": ("ot.js", "text/javascript; charset=utf-8"),
          "/ot.css": ("ot.css", "text/css; charset=utf-8")}
FONTS = {f"/fonts/{n}": n for n in ("ibm-plex-sans-latin-400-normal.woff2", "ibm-plex-sans-latin-500-normal.woff2",
                                    "ibm-plex-sans-latin-600-normal.woff2", "ibm-plex-mono-latin-400-normal.woff2",
                                    "ibm-plex-mono-latin-500-normal.woff2")}
PUBLIC = ({"/login", "/login.js", "/brand.js", "/app.css", "/api/brand", "/api/login", "/brand/logo", "/brand/favicon",
           "/setup", "/setup.js", "/strength.js", "/api/setup"} | set(FONTS))
PLATFORMS = [
    {"id": "cisco_ios", "label": "Cisco IOS / IOS-XE", "kinds": "router, switch, access point"},
    {"id": "fortios", "label": "Fortinet FortiOS", "kinds": "firewall"},
    {"id": "opnsense", "label": "OPNsense", "kinds": "firewall"},
    {"id": "pfsense", "label": "pfSense CE / Plus", "kinds": "firewall"},
    {"id": "openvswitch", "label": "Open vSwitch", "kinds": "virtual switch"},
]
try:
    import platforms as _pl
    PLATFORMS += [{"id": p.id, "label": p.label, "kinds": p.kinds} for p in _pl.REGISTRY.values()]
    PLATFORMS.sort(key=lambda p: p["label"].lower())
except ImportError:
    _pl = None
CSP = ("default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")

STORE: vulnfeed.FeedStore = None  # set in main()
ALLOWED_HOSTS: set = set()
ANY_HOST = False
AUTH_ON = False
TLS_ON = False
USERS: dict = {}          # name -> {"hash": ..., "role": "admin"|"analyst"}
SESSIONS = webconfig.Sessions(8)
BRAND = webconfig.Brand(webconfig.DEFAULTS["branding"], webconfig.HERE)
CFG: dict = {}
CFG_PATH: str = ""
RISKS: Optional["risks.Store"] = None      # accepted risks, next to the config file
BASE: str = webconfig.HERE
CFG_LOCK = threading.Lock()
SETUP_CODE = ""           # set while no account exists on a network-facing workbench
OPEN_MODE = False         # local single-user mode (no accounts, localhost only) or --insecure-no-auth


def save_settings():
    """Persist users and branding; callers hold CFG_LOCK."""
    CFG["auth"]["users"] = USERS
    CFG["auth"]["enabled"] = bool(USERS)
    webconfig.save(CFG, CFG_PATH)


def admin_count() -> int:
    return sum(1 for r in USERS.values() if r["role"] == "admin")


def upload_text(body: dict) -> str:
    """Text of an upload; binary files (e.g. SonicWall .zip) arrive base64-encoded."""
    if body.get("content_b64"):
        import base64
        data = base64.b64decode(body["content_b64"])
        txt = _pl.unwrap_bytes(data, body.get("name", "")) if _pl else None
        return txt if txt is not None else data.decode("utf-8", errors="replace")
    return body.get("content", "")


def sniff(data: bytes) -> dict:
    """Identify an unsupported file's general format without exposing its values."""
    head = data[:4096]
    stripped = head.lstrip(b"\xef\xbb\xbf \t\r\n")
    if not data.strip():
        return {"kind": "empty", "detail": "the file is empty"}
    if b"---- BEGIN config.xml ----" in head:
        return {"kind": "encrypted", "detail": "an encrypted pfSense/OPNsense backup"}
    printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13)) / max(1, len(head))
    if printable < 0.85:
        magic = {b"PK": "a ZIP archive", b"\x1f\x8b": "gzip-compressed data", b"Salted__": "OpenSSL-encrypted data"}
        what = next((v for k, v in magic.items() if data.startswith(k)), "binary or encrypted data")
        return {"kind": "binary", "detail": what}
    if stripped.startswith(b"<"):
        m = re.search(rb"<([A-Za-z_][\w.:-]*)[\s>/]", re.sub(rb"<\?.*?\?>|<!--.*?-->|<!DOCTYPE[^>]*>", b"", stripped, flags=re.S))
        root = m.group(1).decode("ascii", "replace") if m else "?"
        return {"kind": "xml", "root": root, "detail": f"XML whose top element is <{root}>"}
    if re.fullmatch(rb"[A-Za-z0-9+/=\s]+", head) and len(head) > 200:
        return {"kind": "base64", "detail": "base64-encoded data (often an encrypted or encoded backup)"}
    return {"kind": "text", "detail": "plain text in a layout none of the supported platforms use"}


def unsupported_message(content: str) -> str:
    info = sniff(content.encode("utf-8", errors="replace"))
    lead = {
        "empty": "The file is empty.",
        "encrypted": "This is an encrypted backup. Export it again without encryption "
                     "(pfSense: Diagnostics > Backup & Restore; OPNsense: System > Configuration > Backups).",
        "binary": f"This file is {info['detail']}, not a readable configuration. Many home routers encrypt "
                  "their backups; check whether the router can export a plain-text or unencrypted config.",
        "base64": "This looks like an encoded or encrypted backup, not a readable configuration.",
    }.get(info["kind"])
    head = "\n".join(content.splitlines()[:40])
    known = [(r"Instant ?On", "an Aruba Instant On switch"), (r"OfficeConnect", "an HPE OfficeConnect switch"),
             (r"^!System Description", "a FASTPATH-based switch (e.g. Aruba Instant On 1930/1960 or HPE OfficeConnect)"),
             (r"^\s*sysname\s", "an HPE Comware / H3C device"),
             (r"ArubaOS|Aruba", "an Aruba device that isn't AOS-S or AOS-CX (e.g. a Mobility Controller or Instant AP)")]
    for rx, what in known:
        if lead is None and re.search(rx, head, re.I | re.M):
            lead = (f"This looks like {what}, which isn't supported yet. You can pick the closest platform in the "
                    "device's Edit details, or run tools/describe_config.py on it (it lists the structure without "
                    "passwords or values) so support can be added.")
    if lead is None:
        lead = (f"This file is {info['detail']}, which isn't one of the supported platforms yet. "
                "To add support, run tools/describe_config.py on it: it lists the structure without any "
                "passwords or values.")
    return lead


def inspect(name: str, content: str, platform: str = "") -> dict:
    vendor = platform or netaudit.detect_vendor(content)
    if not vendor:
        return {"name": name, "supported": False, "error": unsupported_message(content)}
    rep = netaudit.audit_text(content, name, vendor, None)
    if rep is None:
        return {"name": name, "supported": False, "error": "The file could not be parsed for that platform."}
    prod = vulnfeed.product_for(vendor, rep.version)
    hint = ""
    if vendor == "cisco_ios":
        hint = "Config shows only the major train. Enter the full release from 'show version'."
    elif _pl and vendor in _pl.REGISTRY and _pl.REGISTRY[vendor].version_hint:
        hint = _pl.REGISTRY[vendor].version_hint
    elif vendor == "pfsense" and not rep.version:
        hint = "pfSense backups don't record the release. Enter it from Status > Dashboard (e.g. 2.7.2 or 24.11)."
    elif not rep.version:
        hint = "Version not found in the file. Enter the running firmware version."
    di = rep.devinfo or {}
    model = " ".join(x for x in (di.get("manufacturer"), di.get("model")) if x) + \
        (f" ({di['sku']})" if di.get("sku") else "") if di.get("model") else rep.model
    return {"name": name, "supported": True, "platform": vendor, "hostname": rep.hostname,
            "role": rep.role, "model": model, "version": rep.version,
            "cpe": f"{prod[0]}:{prod[1]}" if prod else (moreinfo.cpe_candidates(vendor, di) or [""])[0],
            "version_hint": hint,
            "needs": moreinfo.needs(vendor, rep, dict(rep.devinfo), hint), "devinfo": rep.devinfo}


def analyze(dev: dict, check_vulns: bool, fleet_findings=None) -> dict:
    content = upload_text(dev)
    vendor = dev.get("platform") or netaudit.detect_vendor(content)
    rep = netaudit.audit_text(content, dev.get("name", "upload"), vendor, None)
    if rep is None:
        return {"name": dev.get("name"), "error": "Unsupported or unparseable configuration."}
    extra = {k: str(v).strip()[:120] for k, v in (dev.get("extra") or {}).items() if isinstance(v, str) and v.strip()}
    extra = {**rep.devinfo, **extra}            # what the config records, overridden by what the user typed
    if dev.get("output"):                       # pasted 'show version' etc.: fill what the user didn't type
        for k, v in moreinfo.extract(rep.vendor, str(dev["output"])[:200000]).items():
            extra.setdefault(k, v)
    if extra.get("version") and not dev.get("version"):
        dev["version"] = extra["version"]
    if extra.get("model"):
        model = extra["model"].upper() if rep.vendor == "cisco_sb" else extra["model"]
        rep.model = " ".join(x for x in (extra.get("manufacturer"), model) if x) + \
            (f" ({extra['sku']})" if extra.get("sku") and extra["sku"] not in model else "")
    if dev.get("version"):
        rep.version = dev["version"].strip()
        rep.findings = [f for f in rep.findings if f.check_id != "X-SYS-003"]
        for f in rep.findings:  # refresh the version info line
            if f.check_id == "X-SYS-001":
                f.title = f"Software version {rep.version}"
                f.evidence = rep.version
    fixes.apply_fixes(rep)
    rep.findings += list(fleet_findings or [])
    if RISKS is not None:
        risks.apply(RISKS.list(), rep)
    custom = dev.get("cpe", "").strip() if dev.get("cpe_custom") else ""
    missing = moreinfo.needs(rep.vendor, rep, extra)
    blocking = [n for n in missing if n["needed_for"] == "Firmware vulnerability check"]
    if check_vulns and blocking and not custom and not moreinfo.cpe_candidates(rep.vendor, extra) \
            and not (rep.vendor not in moreinfo.MODEL_FIRST and rep.version):
        rep.feed_note = ("Firmware vulnerabilities not checked: "
                         + " ".join(f"{n['label'].lower()} not recorded in the configuration file. {n['why']}" for n in blocking))
    elif check_vulns:
        try:
            cands = [custom] if custom else moreinfo.cpe_candidates(rep.vendor, extra) or [""]
            merged, cpes, notes = {}, [], []
            for cand in cands:
                vulns, cpe, note = vulnfeed.correlate(STORE, rep.vendor, rep.version, rep.features, cand,
                                                      any_version=bool(cand) and moreinfo.any_version(rep.vendor),
                                                      devinfo=extra)
                for v in vulns:
                    merged.setdefault(v["id"], v)
                if cpe:
                    cpes.append(cpe)
                if note:
                    notes.append(note)
            rank = {"Patch now": 0, "High": 1, "Planned": 2, "Low": 3}
            rep.vulns = sorted(merged.values(), key=lambda v: (rank.get(v["priority"], 9), -(v["score"] or 0)))
            rep.cpe = " + ".join(cpes)
            rep.feed_note = "" if merged and len(cands) > 1 else (notes[0] if len(notes) == len(cands) and notes else "")
            if merged and moreinfo.any_version(rep.vendor) and not custom:
                rep.feed_note = (f"Every CVE NVD lists for {rep.model}. The ISP firmware ({rep.version or 'version unknown'}) "
                                 "uses its own numbering, so it can't be compared with the manufacturer's: ask the ISP "
                                 "whether the installed firmware includes these fixes.")
            elif merged and moreinfo.any_version(rep.vendor):
                rep.feed_note = "Versions not compared: ISP firmware numbering differs from the manufacturer's."
            if not merged and len(cands) > 1 and all("no CVEs at all" in n for n in notes):
                rep.feed_note = (f"NVD has no product entry for {rep.model or extra.get('model', '').upper()} under "
                                 f"{' or '.join(cands)}. Check the model spelling, or enter the NVD product name under "
                                 "Edit details.")
        except vulnfeed.FeedError as exc:
            rep.feed_note = f"Vulnerability feeds unavailable: {exc}. Configuration results are still valid."
    else:
        rep.feed_note = "Vulnerability check skipped."
    rep.sort()
    d = rep.to_dict()
    d["name"] = dev.get("name")
    d["needs"] = missing
    d["extra"] = extra
    d["coverage"] = coverage.assess(rep, rep.vendor, missing, rep.feed_note, check_vulns)
    d["checks"] = catalog.results(rep)
    pairs = [(i, f) for i, f in enumerate(rep.findings) if f.severity != "info"]
    d["compliance"] = [{"id": fw, "name": name, "controls": [{"id": cid, "title": title, "findings": idx}
                                                            for cid, title, idx in compliance.summary(pairs, fw)]}
                       for fw, name in compliance.FRAMEWORKS]
    d["script"] = fixes.build_script(rep, netaudit.__version__, BRAND.name)
    d["script_ext"] = ({"cisco_ios": "txt", "fortios": "conf", "opnsense": "txt", "pfsense": "txt", "openvswitch": "sh"}.get(rep.vendor)
                       or (_pl.REGISTRY[rep.vendor].ext if _pl and rep.vendor in _pl.REGISTRY else "txt"))
    return d


def fleet_pass(devs: list) -> dict:
    """Cross-device findings (credential reuse, inconsistent NTP/syslog), keyed by device index."""
    items = []
    for d in devs:
        try:
            text = upload_text(d)
            rep = netaudit.audit_text(text, d.get("name", "upload"), d.get("platform") or netaudit.detect_vendor(text), None)
        except Exception:  # noqa: BLE001 - a broken file is reported by analyze(); skip it here
            rep, text = None, ""
        items.append((rep.hostname if rep and rep.hostname != "unknown" else str(d.get("name", "device")),
                      text if rep else ""))
    return fleet.fleet_findings(items)


def compare_exports(before: dict, after: dict, check_vulns: bool) -> dict:
    """Two exports of one device: findings fixed / introduced and the (secret-free) config diff."""
    b, a = analyze(before, check_vulns), analyze(after, check_vulns)
    if b.get("error") or a.get("error"):
        return {"error": b.get("error") or a.get("error")}
    return fleet.compare(b, a, upload_text(before), upload_text(after))


def _report_inputs(results: list):
    reps = []
    for d in results:
        if d.get("error"):
            continue
        r = netaudit.DeviceReport(d["source"], d["vendor"], d["hostname"], d.get("model", ""), d.get("version", ""))
        r.findings = [netaudit.Finding(**{k: f.get(k) for k in netaudit.Finding.__dataclass_fields__}) for f in d["findings"]]
        for f in r.findings:                     # keep only a well-formed affected-items table
            t = f.table
            if not (isinstance(t, dict) and isinstance(t.get("rows"), list) and isinstance(t.get("columns"), list)):
                f.table = None
                continue
            f.table = {"columns": [str(c) for c in t["columns"]][:12],
                       "rows": [[str(v) for v in row][:12] for row in t["rows"][:2000] if isinstance(row, list)]}
        r.vulns, r.feed_note, r.role = d.get("vulns", []), d.get("feed_note", ""), d.get("role", "")
        compliance.annotate(r)                  # recomputed here, never taken from the browser
        for f in r.findings:
            f.accepted = None                   # acceptances come from the server's store, not the browser
        if RISKS is not None:
            risks.apply(RISKS.list(), r)
        r.checks = catalog.results(r)
        cov = d.get("coverage") if isinstance(d.get("coverage"), list) else []
        r.coverage = [{k: str(c.get(k, ""))[:300] for k in ("area", "label", "status", "detail")}
                      for c in cov[:30] if isinstance(c, dict)]
        reps.append(r)
    return reps, dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), BRAND.for_report()


def report_html(results: list) -> str:
    return netaudit.render_html(*_report_inputs(results))


def report_pdf(results: list, customer: str = "") -> bytes:
    reps, generated, brand = _report_inputs(results)
    return pdfreport.render_pdf(reps, generated, brand, netaudit.__version__, customer=str(customer or "")[:120])


class Server(ThreadingHTTPServer):
    """Threaded server. With TLS, each connection's handshake runs in that connection's own
    thread with a timeout, so a client that connects and stalls cannot block everyone else."""
    daemon_threads = True
    ssl_ctx = None

    def finish_request(self, request, client_address):
        if self.ssl_ctx is not None:
            request.settimeout(15)
            try:
                request = self.ssl_ctx.wrap_socket(request, server_side=True)
            except ssl.SSLError as exc:
                hint = " (plain http:// sent to the HTTPS port?)" if "HTTP_REQUEST" in str(exc) else ""
                sys.stderr.write(f"[web] {client_address[0]} TLS handshake failed{hint}\n")
                request.close()
                return
            except OSError:
                request.close()
                return
        super().finish_request(request, client_address)


class Handler(BaseHTTPRequestHandler):
    server_version = "netaudit-web"
    sys_version = ""
    timeout = 60          # idle/slow clients are dropped instead of holding a thread forever

    def log_message(self, fmt, *args):  # quieter console, no request bodies
        cmd = getattr(self, "command", None)
        if not cmd:            # malformed request: log_error has already explained it
            return
        path = (getattr(self, "path", None) or "").split("?")[0]
        sys.stderr.write("[web] %s %s %s\n" % (self.client_address[0], cmd, path))

    def log_error(self, fmt, *args):
        raw = getattr(self, "raw_requestline", b"") or b""
        if raw[:1] == b"\x16":  # TLS ClientHello sent to a plain-HTTP port
            sys.stderr.write("[web] %s sent HTTPS to this HTTP port - open http:// (not https://)\n"
                             % self.client_address[0])
            return
        sys.stderr.write("[web] %s error: %s\n" % (self.client_address[0], fmt % args))

    # ---- guards ---------------------------------------------------------- #
    def _host_ok(self) -> bool:
        host_hdr = (self.headers.get("Host") or "").strip().lower()
        origin = self.headers.get("Origin")
        # Cross-site requests: the page must come from this same server (scheme-agnostic host:port match).
        if origin and urlsplit(origin).netloc.lower() != host_hdr:
            sys.stderr.write(f"[web] refused cross-origin request from {origin}\n")
            return False
        if ANY_HOST:
            return True
        host = (urlsplit("//" + host_hdr).hostname or "").lower()
        if host not in ALLOWED_HOSTS:
            sys.stderr.write(f"[web] refused Host '{host}' - add it to server.allowed_hosts (or --allow-host)\n")
            return False
        return True

    def _token(self):
        c = SimpleCookie()
        try:
            c.load(self.headers.get("Cookie") or "")
        except Exception:  # noqa: BLE001
            return None
        m = c.get(webconfig.Sessions.COOKIE)
        return m.value if m else None

    def _ident(self):
        """(username, role) of the caller, or None. Sessions of removed users stop working at once."""
        if AUTH_ON:
            name = SESSIONS.user(self._token())
            rec = USERS.get(name) if name else None
            return (name, rec["role"]) if rec else None
        if OPEN_MODE:
            return ("local", "admin")
        return None

    def _user(self):
        ident = self._ident()
        return ident[0] if ident else None

    def _is_admin(self) -> bool:
        ident = self._ident()
        return bool(ident and ident[1] == "admin")

    def ot_identity(self):
        """(user, is_admin) for the OT discovery endpoints: the workbench's own sign-in decides."""
        ident = self._ident() or ("", "")
        return ident[0] or "", ident[1] == "admin"

    def _cookie(self, value: str, max_age: int) -> str:
        return (f"{webconfig.Sessions.COOKIE}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}"
                + ("; Secure" if TLS_ON else ""))

    def _send(self, code: int, body: bytes, ctype: str, extra: dict = None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        if "Cache-Control" not in (extra or {}):
            self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Frame-Options", "DENY")
        if TLS_ON:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj):
        self._send(code, json.dumps(obj).encode(), "application/json")

    # ---- routes ---------------------------------------------------------- #
    def do_GET(self):
        if not self._host_ok():
            return self._json(403, {"error": "Host not allowed"})
        path = urlsplit(self.path).path
        if SETUP_CODE and path not in PUBLIC:
            if path.startswith("/api/"):
                return self._json(403, {"error": "First-run setup required", "setup": True})
            return self._send(303, b"", "text/plain", {"Location": "/setup"})
        if path in ("/setup", "/setup.js") and not SETUP_CODE:
            return self._send(303, b"", "text/plain", {"Location": "/"})
        if path == "/login" and SETUP_CODE:
            return self._send(303, b"", "text/plain", {"Location": "/setup"})
        if path not in PUBLIC and not self._user():
            if path.startswith("/api/"):
                return self._json(401, {"error": "Sign in required"})
            return self._send(303, b"", "text/plain", {"Location": "/login"})
        if path.startswith("/api/admin/") and not self._is_admin():
            return self._json(403, {"error": "Administrators only"})
        if path.startswith("/api/ot/"):
            if otapi is None or otapi.SVC is None:
                return self._json(503, {"error": "OT asset discovery is not available in this installation"})
            otapi.handle(self, "GET")
            return None
        if path == "/login" and self._user() and AUTH_ON:
            return self._send(303, b"", "text/plain", {"Location": "/"})
        if path == "/api/admin/users":
            me = self._user()
            return self._json(200, {"users": [{"name": n, "role": r["role"], "sessions": SESSIONS.count(n), "you": n == me}
                                              for n, r in sorted(USERS.items())],
                                    "auth": AUTH_ON, "open_mode": OPEN_MODE})
        if path == "/api/admin/branding":
            return self._json(200, {**CFG["branding"], **{k: v for k, v in BRAND.public().items() if k.startswith("has_")}})
        if path in FONTS:
            try:
                with open(os.path.join(WEB_DIR, "fonts", FONTS[path]), "rb") as fh:
                    return self._send(200, fh.read(), "font/woff2", {"Cache-Control": "public, max-age=604800"})
            except OSError:
                return self._json(404, {"error": "font missing"})
        if path in ("/brand/logo", "/brand/favicon"):
            img = BRAND.logo if path.endswith("logo") else BRAND.favicon
            if not img:
                return self._json(404, {"error": "not configured"})
            return self._send(200, img[0], img[1], {"Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'"})
        if path == "/api/brand":
            return self._json(200, {**BRAND.public(), "auth": AUTH_ON})
        if path == "/api/risks":
            if not self._user():
                return self._json(401, {"error": "Sign in required"})
            return self._json(200, {"accepted": RISKS.list() if RISKS else []})
        if path == "/api/me":
            ident = self._ident() or (None, None)
            return self._json(200, {"user": ident[0], "role": ident[1], "auth": AUTH_ON})
        if path in STATIC:
            fn, ctype = STATIC[path]
            try:
                with open(os.path.join(WEB_DIR, fn), "rb") as fh:
                    return self._send(200, fh.read(), ctype)
            except OSError:
                return self._json(500, {"error": f"missing web/{fn}"})
        if path == "/api/status":
            return self._json(200, {"version": netaudit.__version__, "platforms": PLATFORMS,
                                    "feeds": STORE.status() if STORE else None,
                                    "brand": BRAND.public(), "user": self._user(), "auth": AUTH_ON,
                                    "role": (self._ident() or (None, None))[1],
                                    "ot": bool(otapi is not None and otapi.SVC is not None)})
        return self._json(404, {"error": "not found"})

    def do_POST(self):
        if not self._host_ok():
            return self._json(403, {"error": "Host not allowed"})
        if urlsplit(self.path).path.startswith("/api/ot/"):
            return self._ot_post()
        if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
            return self._json(415, {"error": "JSON body required"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = 0
        if n <= 0 or n > MAX_BODY:
            return self._json(413, {"error": f"Body must be 1 byte to {MAX_BODY // 1048576} MB"})
        try:
            body = json.loads(self.rfile.read(n).decode("utf-8", "replace"))
        except ValueError:
            return self._json(400, {"error": "Invalid JSON"})
        path = urlsplit(self.path).path
        if path == "/api/setup":
            return self._setup(body)
        if SETUP_CODE:
            return self._json(403, {"error": "First-run setup required", "setup": True})
        if path == "/api/login":
            return self._login(body)
        if path == "/api/logout":
            SESSIONS.drop(self._token())
            return self._send(200, b'{"ok": true}', "application/json", {"Set-Cookie": self._cookie("", 0)})
        if not self._user():
            return self._json(401, {"error": "Sign in required"})
        if path == "/api/account/password":
            return self._change_own_password(body)
        if path.startswith("/api/admin/"):
            if not self._is_admin():
                return self._json(403, {"error": "Administrators only"})
            try:
                if path == "/api/admin/users":
                    return self._admin_users(body)
                if path == "/api/admin/branding":
                    return self._admin_branding(body)
            except webconfig.ConfigError as exc:
                return self._json(400, {"error": str(exc)})
            return self._json(404, {"error": "not found"})
        try:
            if path == "/api/inspect":
                return self._json(200, inspect(body.get("name", "upload"), upload_text(body),
                                               body.get("platform", "")))
            if path == "/api/analyze":
                devs = body.get("devices", [])[:100]
                extra = fleet_pass(devs)
                out = [analyze(d, bool(body.get("check_vulns", True)) and STORE is not None, extra.get(i))
                       for i, d in enumerate(devs)]
                return self._json(200, {"results": out, "feeds": STORE.status() if STORE else None})
            if path == "/api/compare.pdf":
                res = compare_exports(body.get("before") or {}, body.get("after") or {},
                                      bool(body.get("check_vulns", True)) and STORE is not None)
                if res.get("error"):
                    return self._json(400, res)
                _, generated, brand = _report_inputs([])
                pdf = pdfreport.render_change_pdf(res, generated, brand, netaudit.__version__,
                                                  customer=str(body.get("customer") or "")[:120])
                return self._send(200, pdf, "application/pdf",
                                  {"Content-Disposition": 'attachment; filename="netaudit-change-report.pdf"'})
            if path == "/api/compare":
                return self._json(200, compare_exports(body.get("before") or {}, body.get("after") or {},
                                                       bool(body.get("check_vulns", True)) and STORE is not None))
            if path == "/api/risks/accept":
                if RISKS is None:
                    return self._json(503, {"error": "Risk acceptance store unavailable"})
                try:
                    item = RISKS.add(str(body.get("hostname", "")), str(body.get("check_id", "")),
                                     str(body.get("title", "")), str(body.get("reason", "")),
                                     str(body.get("owner", "")), str(body.get("expires", "")), self._user() or "")
                except ValueError as exc:
                    return self._json(400, {"error": str(exc)})
                return self._json(200, item)
            if path == "/api/risks/revoke":
                if RISKS is None or not RISKS.remove(str(body.get("id", ""))):
                    return self._json(404, {"error": "No such acceptance"})
                return self._json(200, {"ok": True})
            if path == "/api/extract":
                return self._json(200, moreinfo.extract(str(body.get("platform", "")), str(body.get("text", ""))[:200000]))
            if path == "/api/report.xlsx":
                import xlsx
                reps, _, _ = _report_inputs(body.get("results", []))
                return self._send(200, xlsx.audit_workbook(reps),
                                  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                                  {"Content-Disposition": 'attachment; filename="netaudit-report.xlsx"'})
            if path == "/api/report.pdf":
                pdf = report_pdf(body.get("results", []), body.get("customer", ""))
                return self._send(200, pdf, "application/pdf",
                                  {"Content-Disposition": 'attachment; filename="netaudit-report.pdf"'})
            if path == "/api/report":
                html = report_html(body.get("results", []))
                return self._send(200, html.encode(), "text/html; charset=utf-8",
                                  {"Content-Disposition": 'attachment; filename="netaudit-report.html"'})
            if path == "/api/feeds/refresh":
                if STORE is None or STORE.offline:
                    return self._json(409, {"error": "Feeds are disabled or in offline mode"})
                errors = []
                try:
                    STORE.kev(refresh=True)
                except vulnfeed.FeedError as exc:
                    errors.append(str(exc))
                for fn in os.listdir(STORE.dir):  # expire product caches; refetched on next analysis
                    if fn.startswith("nvd_") and fn.endswith(".json"):
                        d = STORE._load(fn) or {}
                        d["fetched"] = 0
                        STORE._save(fn, d)
                return self._json(200, {"feeds": STORE.status(), "errors": errors})
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            return self._json(500, {"error": f"{type(exc).__name__}: {exc}"})
        return self._json(404, {"error": "not found"})

    def _ot_post(self):
        """OT discovery: capture uploads stream to disk (no JSON body limit); everything else is JSON."""
        path = urlsplit(self.path).path
        if SETUP_CODE:
            return self._json(403, {"error": "First-run setup required", "setup": True})
        if not self._user():
            return self._json(401, {"error": "Sign in required"})
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip()
        want = "application/octet-stream" if path.endswith("/files") else "application/json"
        if ctype != want:          # a cross-site form cannot send either type without a CORS preflight
            return self._json(415, {"error": f"{want} body required"})
        if otapi is None or otapi.SVC is None:
            return self._json(503, {"error": "OT asset discovery is not available in this installation"})
        try:
            otapi.handle(self, "POST")
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            return self._json(500, {"error": f"{type(exc).__name__}: {exc}"})
        return None

    def _audit(self, msg: str):
        sys.stderr.write(f"[admin] {self._user() or '-'} from {self.client_address[0]}: {msg}\n")

    def _setup(self, body: dict):
        """First-run: the one-time code from the server log proves the person controls the server."""
        global SETUP_CODE, AUTH_ON
        if not SETUP_CODE:
            return self._json(409, {"error": "Setup is already complete. Sign in instead."})
        ip = self.client_address[0]
        wait = SESSIONS.locked(ip)
        if wait:
            return self._json(429, {"error": f"Too many wrong attempts. Try again in {wait} seconds."})
        code = re.sub(r"[^A-Za-z0-9]", "", str(body.get("code", ""))).upper()[:32]
        if not hmac.compare_digest(code.encode(), SETUP_CODE.replace("-", "").encode()):
            SESSIONS.failed(ip)
            sys.stderr.write(f"[web] wrong setup code from {ip}\n")
            return self._json(401, {"error": "That setup code is not right. Copy it from the server log."})
        name, pw = str(body.get("username", "")).strip(), str(body.get("password", ""))
        why = webconfig.username_problem(name) or webconfig.password_problem(pw)
        if why:
            return self._json(400, {"error": why[0].upper() + why[1:] + "."})
        with CFG_LOCK:
            if not SETUP_CODE:
                return self._json(409, {"error": "Setup is already complete. Sign in instead."})
            USERS[name] = {"hash": webconfig.hash_password(pw), "role": "admin"}
            save_settings()
            SETUP_CODE = ""
            AUTH_ON = True
        SESSIONS.succeeded(ip)
        sys.stderr.write(f"[web] first-run setup completed from {ip}: administrator '{name}' created\n")
        token = SESSIONS.create(name)
        return self._send(200, json.dumps({"ok": True, "user": name}).encode(), "application/json",
                          {"Set-Cookie": self._cookie(token, int(SESSIONS.ttl))})

    def _admin_users(self, body: dict):
        global AUTH_ON
        action, name = body.get("action"), str(body.get("name", "")).strip()
        me = self._user()
        with CFG_LOCK:
            if action == "add":
                why = webconfig.username_problem(name)
                if why:
                    return self._json(400, {"error": f"Username: {why}."})
                if name in USERS:
                    return self._json(409, {"error": f"'{name}' already exists."})
                role = body.get("role", "analyst")
                if role not in webconfig.ROLES:
                    return self._json(400, {"error": "Choose a role."})
                why = webconfig.password_problem(str(body.get("password", "")))
                if why:
                    return self._json(400, {"error": f"Password: {why}."})
                if not USERS and OPEN_MODE and role != "admin":
                    return self._json(400, {"error": "The first account must be an administrator."})
                USERS[name] = {"hash": webconfig.hash_password(str(body["password"])), "role": role}
                save_settings()
                first = not AUTH_ON
                AUTH_ON = True
                self._audit(f"added user '{name}' ({role})")
                return self._json(200, {"ok": True, "signed_out": first})
            if name not in USERS:
                return self._json(404, {"error": f"No user '{name}'."})
            if action == "reset":
                why = webconfig.password_problem(str(body.get("password", "")))
                if why:
                    return self._json(400, {"error": f"Password: {why}."})
                USERS[name]["hash"] = webconfig.hash_password(str(body["password"]))
                save_settings()
                ended = SESSIONS.drop_user(name, keep=self._token() if name == me else None)
                self._audit(f"reset the password of '{name}' (ended {ended} session(s))")
                return self._json(200, {"ok": True})
            if action == "role":
                role = body.get("role")
                if role not in webconfig.ROLES:
                    return self._json(400, {"error": "Choose a role."})
                if USERS[name]["role"] == "admin" and role != "admin" and admin_count() <= 1:
                    return self._json(400, {"error": "There must be at least one administrator."})
                USERS[name]["role"] = role
                save_settings()
                self._audit(f"set '{name}' to {role}")
                return self._json(200, {"ok": True})
            if action == "remove":
                if name == me:
                    return self._json(400, {"error": "You can't remove your own account."})
                if USERS[name]["role"] == "admin" and admin_count() <= 1:
                    return self._json(400, {"error": "There must be at least one administrator."})
                del USERS[name]
                save_settings()
                ended = SESSIONS.drop_user(name)
                self._audit(f"removed user '{name}' (ended {ended} session(s))")
                return self._json(200, {"ok": True})
        return self._json(400, {"error": "Unknown action."})

    def _admin_branding(self, body: dict):
        global BRAND
        import base64
        fields = ("product_name", "tagline", "company", "accent", "accent_dark", "report_title", "report_footer")
        with CFG_LOCK:
            new = dict(CFG["branding"])
            for k in fields:
                if k in body:
                    new[k] = str(body[k] or "").strip()
            trial = dict(CFG)
            trial["branding"] = new
            webconfig.validate(trial)
            uploads = {}
            for kind in ("logo", "favicon"):   # check every upload before touching any file
                spec = body.get(kind)
                if isinstance(spec, dict) and spec.get("data"):
                    try:
                        uploads[kind] = base64.b64decode(spec["data"], validate=True)
                    except ValueError:
                        raise webconfig.ConfigError(f"the {kind} upload was damaged; try again")
                    try:
                        webconfig.sniff_image(uploads[kind], str(spec.get("name", "")))
                    except webconfig.ConfigError as exc:
                        raise webconfig.ConfigError(f"{kind.capitalize()}: {exc}")
            for kind in ("logo", "favicon"):
                if kind in uploads:
                    new[kind] = webconfig.store_image(BASE, kind, uploads[kind], "")
                elif body.get(kind) == "remove":
                    webconfig.remove_image(BASE, kind)
                    new[kind] = ""
            BRAND = webconfig.Brand(new, BASE)
            CFG["branding"] = new
            save_settings()
        self._audit("updated branding")
        return self._json(200, {"ok": True, "brand": BRAND.public()})

    def _change_own_password(self, body: dict):
        me = self._user()
        if not AUTH_ON or me not in USERS:
            return self._json(400, {"error": "There are no accounts yet. Create one under Users."})
        if not webconfig.verify_password(str(body.get("current", "")), USERS[me]["hash"]):
            return self._json(400, {"error": "Your current password is not right."})
        why = webconfig.password_problem(str(body.get("new", "")))
        if why:
            return self._json(400, {"error": f"New password: {why}."})
        with CFG_LOCK:
            USERS[me]["hash"] = webconfig.hash_password(str(body["new"]))
            save_settings()
        ended = SESSIONS.drop_user(me, keep=self._token())
        self._audit(f"changed own password (ended {ended} other session(s))")
        return self._json(200, {"ok": True})

    def _login(self, body: dict):
        if not AUTH_ON:
            return self._json(200, {"ok": True, "user": "local"})
        ip = self.client_address[0]
        wait = SESSIONS.locked(ip)
        if wait:
            return self._json(429, {"error": f"Too many failed sign-ins. Try again in {wait} seconds."})
        user = str(body.get("username", ""))[:64]
        if not webconfig.verify_password(str(body.get("password", ""))[:256], (USERS.get(user) or {}).get("hash")):
            SESSIONS.failed(ip)
            sys.stderr.write(f"[web] failed sign-in for '{user}' from {ip}\n")
            return self._json(401, {"error": "Wrong username or password."})
        SESSIONS.succeeded(ip)
        sys.stderr.write(f"[web] '{user}' signed in from {ip}\n")
        token = SESSIONS.create(user)
        return self._send(200, json.dumps({"ok": True, "user": user}).encode(), "application/json",
                          {"Set-Cookie": self._cookie(token, int(SESSIONS.ttl))})


def local_addresses() -> set:
    """IP addresses and names of this machine, for the Host-header allow-list."""
    found = {socket.gethostname(), socket.getfqdn()}
    try:
        found |= {i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None)}
    except OSError:
        pass
    for probe in ("10.255.255.255", "192.0.2.1"):   # UDP connect sends no packets
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
                so.connect((probe, 1))
                found.add(so.getsockname()[0])
        except OSError:
            pass
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=2).stdout
        found |= set(out.split())
    except (OSError, subprocess.SubprocessError):
        pass
    return {a.lower() for a in found if a}


def warm(spec: str):
    for item in [s for s in spec.split(",") if s]:
        plat, _, ver = item.partition(":")
        prod = vulnfeed.product_for(plat, ver or "15")
        if plat in vendoradv.FAMILIES:          # e.g. aruba_instant_on:1930 8G Class4 PoE 2SFP 124W
            fam = vendoradv.FAMILIES[plat]
            print(f"[*] NVD keyword '{fam['keyword']}' and vendor CVE records ...", flush=True)
            kw = STORE.nvd_keyword(fam["keyword"], refresh=True)
            recs = vendoradv.refresh_cve_records(STORE, plat, kw)
            print(f"    {len(kw)} CVEs mention it; {len(recs)} not yet analysed by NVD, read from CVE records")
            cand = moreinfo.cpe_candidates(plat, {"model": ver}) if ver else []
            prod = tuple(cand[0].split(":", 1)) if cand else None
            if not prod:
                continue
        if not prod:
            print(f"[!] unknown platform {plat}")
            continue
        print(f"[*] NVD {prod[0]}:{prod[1]} ...", flush=True)
        print(f"    {len(STORE.nvd_product(*prod, refresh=True))} CVEs cached")
    print(f"[*] CISA KEV: {len(STORE.kev(refresh=True))} entries")


def main(argv=None) -> int:
    global STORE, ALLOWED_HOSTS, ANY_HOST, AUTH_ON, TLS_ON, USERS, SESSIONS, BRAND, CFG, CFG_PATH, BASE, SETUP_CODE, OPEN_MODE
    global RISKS
    ap = argparse.ArgumentParser(description="netaudit web workbench")
    ap.add_argument("--config", help=f"settings file (default {webconfig.DEFAULT_PATH})")
    ap.add_argument("--init", action="store_true", help="create or update the settings file interactively")
    ap.add_argument("--add-user", metavar="NAME", help="add a user or reset a password, then exit")
    ap.add_argument("--remove-user", metavar="NAME", help="remove a user, then exit")
    ap.add_argument("--host", help="bind address (overrides server.host; 0.0.0.0 = every interface)")
    ap.add_argument("--port", type=int, help="port (overrides server.port)")
    ap.add_argument("--allow-host", action="append", default=[], metavar="NAME",
                    help="extra hostname/IP clients may use to reach the server (repeatable, comma-separated)")
    ap.add_argument("--insecure-no-auth", action="store_true",
                    help="allow listening beyond localhost without sign-in (not recommended)")
    ap.add_argument("--feed-cache", help="feed cache directory (default ~/.netaudit/feeds)")
    ap.add_argument("--offline", action="store_true", help="use cached feeds only, no internet")
    ap.add_argument("--no-feeds", action="store_true", help="configuration audit only")
    ap.add_argument("--no-ot", action="store_true", help="turn off OT asset discovery from packet captures")
    ap.add_argument("--nvd-api-key", help="NVD API key (or env NVD_API_KEY) for faster downloads")
    ap.add_argument("--warm-feeds", metavar="LIST",
                    help="download feeds and exit, e.g. fortios,cisco_ios:15,cisco_ios:17,opnsense,openvswitch")
    a = ap.parse_args(argv)

    try:
        if a.init:
            webconfig.init_wizard(a.config)
            return 0
        cfg_existed = os.path.exists(a.config or webconfig.DEFAULT_PATH)
        cfg, base = webconfig.load(a.config)
        cfg["auth"]["users"] = webconfig.normalize_users(cfg["auth"]["users"])
        if a.add_user or a.remove_user:
            users = cfg["auth"]["users"]
            if a.remove_user:
                if users.pop(a.remove_user, None) is None:
                    print(f"[!] no user '{a.remove_user}'")
                    return 1
                print(f"removed '{a.remove_user}'")
            else:
                role = users.get(a.add_user, {}).get("role", "admin")
                users[a.add_user] = {"hash": webconfig.hash_password(webconfig._ask_password(a.add_user)), "role": role}
                cfg["auth"]["enabled"] = True
                print(f"saved password for '{a.add_user}'")
            webconfig.save(cfg, a.config)
            print("Restart the workbench to apply.")
            return 0
        BRAND = webconfig.Brand(cfg["branding"], base)
    except webconfig.ConfigError as exc:
        print(f"[!] settings: {exc}", file=sys.stderr)
        return 2
    except (KeyboardInterrupt, EOFError):
        print("\ncancelled")
        return 1

    if not a.no_feeds:
        STORE = vulnfeed.FeedStore(a.feed_cache, offline=a.offline, nvd_api_key=a.nvd_api_key)
    if a.warm_feeds:
        if STORE is None or STORE.offline:
            print("[!] --warm-feeds needs online feeds")
            return 1
        warm(a.warm_feeds)
        return 0

    CFG, CFG_PATH, BASE = cfg, a.config or webconfig.DEFAULT_PATH, base
    RISKS = risks.Store(os.path.join(os.path.dirname(os.path.abspath(CFG_PATH)), "netaudit-accepted.json"))
    if otapi is not None and not a.no_ot:
        otapi.init(os.path.dirname(os.path.abspath(CFG_PATH)), a.feed_cache, a.offline,
                   a.nvd_api_key or os.environ.get("NVD_API_KEY"), a.no_feeds)
    srv_cfg = cfg["server"]
    host = a.host or srv_cfg["host"]
    port = a.port or srv_cfg["port"]
    local_only = host in ("127.0.0.1", "localhost", "::1")
    USERS = cfg["auth"]["users"]
    AUTH_ON = bool(USERS)
    OPEN_MODE = not USERS and (local_only or a.insecure_no_auth)
    if not USERS and not OPEN_MODE:
        # Network-facing with no accounts yet: first-run setup in the browser, gated by a one-time code.
        raw = "".join(secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(8))
        SETUP_CODE = f"{raw[:4]}-{raw[4:]}"
        if not cfg_existed:
            cfg["server"].update(host=host, port=port, allowed_hosts=srv_cfg.get("allowed_hosts") or ["*"])
    SESSIONS = webconfig.Sessions(srv_cfg.get("session_hours", 8))

    if not local_only and not (srv_cfg.get("tls_cert") and srv_cfg.get("tls_key")):
        try:  # network-facing without a certificate: create a self-signed one once and remember it
            cfg["server"]["tls_cert"], cfg["server"]["tls_key"] = webconfig.make_self_signed(base)
            with CFG_LOCK:
                save_settings()
            print("[*] Created a self-signed HTTPS certificate (tls/cert.pem). Replace it with your CA's certificate "
                  "to remove the browser warning.", file=sys.stderr)
        except (webconfig.ConfigError, OSError) as exc:
            print(f"[!] Could not create an HTTPS certificate ({exc}).", file=sys.stderr)
    elif SETUP_CODE and not cfg_existed:
        with CFG_LOCK:
            save_settings()

    allowed = [h.strip().lower() for h in srv_cfg.get("allowed_hosts", []) + a.allow_host
               for h in h.split(",") if h.strip()]
    ANY_HOST = "*" in allowed
    ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1", host.lower()} | set(allowed)
    wildcard = host in ("0.0.0.0", "::", "")
    if wildcard:
        ALLOWED_HOSTS |= local_addresses()
    elif not local_only:
        ALLOWED_HOSTS |= {socket.gethostname().lower(), socket.getfqdn().lower()}

    srv = Server((host, port), Handler)
    cert, key = webconfig.resolve(base, srv_cfg.get("tls_cert", "")), webconfig.resolve(base, srv_cfg.get("tls_key", ""))
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        try:
            ctx.load_cert_chain(cert, key)
        except (OSError, ssl.SSLError) as exc:
            print(f"[!] cannot load TLS certificate/key: {exc}", file=sys.stderr)
            return 2
        srv.ssl_ctx = ctx
        TLS_ON = True
    elif not local_only:
        print("[!] Serving over plain HTTP: passwords and uploaded configs cross the network unencrypted. "
              "Install openssl and restart, or set server.tls_cert/tls_key.", file=sys.stderr)
    if not local_only and OPEN_MODE:
        print("[!] Sign-in is OFF (--insecure-no-auth).", file=sys.stderr)

    mode = "disabled" if STORE is None else ("offline (cache only)" if STORE.offline else "online")
    scheme = "https" if TLS_ON else "http"
    signin = (f"on ({len(USERS)} user{'s' if len(USERS) != 1 else ''})" if AUTH_ON
              else "waiting for first-run setup" if SETUP_CODE else "off")
    print(f"{BRAND.name} workbench {netaudit.__version__} - feeds: {mode} - sign-in: {signin} - {'HTTPS' if TLS_ON else 'HTTP'}")
    if wildcard:
        urls = sorted(h for h in ALLOWED_HOSTS if h not in ("0.0.0.0", "::", "::1", "*") and ":" not in h)
        print("Open one of:  " + "  ".join(f"{scheme}://{h}:{port}/" for h in urls))
    else:
        print(f"Open:  {scheme}://{host}:{port}/")
    if SETUP_CODE:
        print("\n" + "=" * 64 + f"\n  FIRST-RUN SETUP\n  Open the address above and enter this one-time setup code:\n\n"
              f"      {SETUP_CODE}\n\n  It creates the first administrator; the code stops working afterwards.\n" + "=" * 64,
              flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
