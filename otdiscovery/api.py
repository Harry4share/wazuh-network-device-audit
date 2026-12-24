"""
api.py - the /api/ot/* endpoints, served by net-inspector's workbench (netaudit_web.py) and by the
Wazuh add-on's engine API (engine_api.py).

In net-inspector the workbench's own sign-in decides who is an administrator (handler.ot_identity).
In the add-on the dashboard plugin is the only caller (bearer token, localhost): it passes the
signed-in user in X-Netaudit-User and, after checking the user's Wazuh roles, X-Netaudit-Role: admin.
Administrator endpoints are refused for everyone else.

    GET  /api/ot/status                       version, queue, baseline and settings summary
    GET  /api/ot/jobs                         analyses, newest first
    POST /api/ot/jobs                         {"note"} -> new analysis waiting for files
    POST /api/ot/jobs/<id>/files?name=<file>  raw capture bytes (pcap, pcapng, optionally gzip)
    POST /api/ot/jobs/<id>/start
    GET  /api/ot/jobs/<id>                    status and progress
    GET  /api/ot/jobs/<id>/result             full result
    POST /api/ot/jobs/<id>/report?format=pdf|xlsx|html   {"customer"}
    POST /api/ot/jobs/<id>/cancel | /delete
    GET  /api/ot/settings          POST /api/ot/settings (admin)
    GET  /api/ot/baseline          POST /api/ot/baseline {"job","mode": replace|merge} (admin)
    POST /api/ot/baseline/clear (admin)
    GET  /api/ot/changes (admin)
"""
import json
import time
import os
import re
import shutil
from urllib.parse import parse_qs, urlsplit

from . import __version__, pcap, report, service

SVC = None
CHUNK = 1 << 20
JOB = re.compile(r"^/api/ot/jobs/([0-9a-f]{12})(?:/(files|start|result|report|cancel|delete|indexed))?$")


def init(data_dir: str, feed_dir=None, offline=False, nvd_api_key=None, no_feeds=False):
    global SVC
    SVC = service.Service(data_dir, feed_dir, offline, nvd_api_key, no_feeds)
    return SVC


def _who(h):
    if hasattr(h, "ot_identity"):          # net-inspector: its own sign-in and roles decide
        return h.ot_identity()
    ident = h._ident()
    user = ident[0] if ident else "wazuh-dashboard"
    admin = (h.headers.get("X-Netaudit-Role") or "").strip().lower() == "admin"
    return user, admin


def _body(h, limit=2 * 1024 * 1024):
    n = int(h.headers.get("Content-Length") or 0)
    if n <= 0:
        return {}
    if n > limit:
        raise service.SettingsError("request too large")
    try:
        return json.loads(h.rfile.read(n) or b"{}")
    except ValueError:
        raise service.SettingsError("request body is not JSON") from None


def handle(h, method: str) -> bool:
    """Serve an /api/ot/ request; returns False when the path is not ours."""
    url = urlsplit(h.path)
    path, q = url.path, parse_qs(url.query)
    if not path.startswith("/api/ot/"):
        return False
    if SVC is None:
        h._json(503, {"error": "OT discovery is not enabled in this engine"})
        return True
    user, admin = _who(h)
    try:
        return _route(h, method, path, q, user, admin)
    except PermissionError as exc:
        h._json(403, {"error": str(exc)})
    except service.SettingsError as exc:
        h._json(400, {"error": str(exc)})
    return True


def _route(h, method, path, q, user, admin) -> bool:
    if path == "/api/ot/status" and method == "GET":
        b = SVC.baseline()
        s = SVC.settings()
        h._json(200, {"version": __version__, "admin": admin, "queued": len(SVC.queue), "running": SVC.running,
                      "baseline": {"devices": len(b.get("assets") or {}), "paths": len(b.get("paths") or []),
                                   "updated": b.get("updated"), "by": b.get("by")} if b else None,
                      "zones": len(s["zones"]), "authorized": len(s["authorized"]), "max_pcap_mb": s["max_pcap_mb"],
                      "vulnerability_check": s["vulnerability_check"] and not SVC.no_feeds,
                      "checks": CHECKS})
        return True
    if path == "/api/ot/jobs":
        if method == "GET":
            h._json(200, {"jobs": SVC.list()})
        else:
            body = _body(h)
            h._json(200, SVC.public(SVC.create(user, body.get("note", ""))))
        return True
    m = JOB.match(path)
    if m:
        jid, action = m.group(1), m.group(2)
        j = SVC.jobs.get(jid)
        if not j:
            h._json(404, {"error": "no such analysis"})
            return True
        if action is None and method == "GET":
            h._json(200, SVC.public(j))
        elif action == "files" and method == "POST":
            _upload(h, jid, (q.get("name") or ["capture"])[0], user, admin)
        elif action == "start" and method == "POST":
            if j["user"] != user and not admin:
                raise PermissionError("only the user who created this analysis can start it")
            h._json(200, SVC.start(jid, user))
        elif action == "result" and method == "GET":
            res = SVC.result(jid)
            h._json(200, res) if res else h._json(409, {"error": f"analysis is {j['status']}"})
        elif action == "report" and method == "POST":
            res = SVC.result(jid)
            if not res:
                h._json(409, {"error": f"analysis is {j['status']}"})
                return True
            fmt = (q.get("format") or ["pdf"])[0]
            customer = str(_body(h).get("customer", ""))[:120]
            if fmt == "pdf":
                h._send(200, report.pdf(res, customer), "application/pdf",
                        {"Content-Disposition": f'attachment; filename="ot-discovery-{jid}.pdf"'})
            elif fmt == "xlsx":
                h._send(200, report.excel(res),
                        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        {"Content-Disposition": f'attachment; filename="ot-discovery-{jid}.xlsx"'})
            else:
                h._send(200, report.page(res, customer).encode(), "text/html; charset=utf-8",
                        {"Content-Disposition": f'attachment; filename="ot-discovery-{jid}.html"'})
        elif action == "indexed" and method == "POST":
            body = _body(h)
            with SVC.lock:
                if not j.get("indexed"):
                    j["indexed"] = {"indexed": int(body.get("indexed") or 0), "index_error": str(body.get("index_error") or "")[:300],
                                    "time": time.time(), "user": user}
                    SVC._save_job(j)
            h._json(200, j["indexed"])
        elif action == "cancel" and method == "POST":
            SVC.cancel(jid, user, admin)
            h._json(200, {"ok": True})
        elif action == "delete" and method == "POST":
            SVC.delete(jid, user, admin)
            h._json(200, {"ok": True})
        else:
            h._json(405, {"error": "method not allowed"})
        return True
    if path == "/api/ot/settings":
        if method == "GET":
            h._json(200, {"settings": SVC.settings(), "admin": admin, "levels": service.LEVELS,
                          "actions": service.ACTIONS, "port_protocols": service.PORT_PROTOCOLS, "checks": CHECKS})
            return True
        _admin(admin)
        h._json(200, {"settings": SVC.save_settings(_body(h).get("settings") or {}, user)})
        return True
    if path == "/api/ot/baseline":
        if method == "GET":
            b = SVC.baseline()
            h._json(200, {"baseline": {"devices": len(b.get("assets") or {}), "paths": len(b.get("paths") or []),
                                       "updated": b.get("updated"), "by": b.get("by"), "jobs": b.get("jobs", []),
                                       "assets": b.get("assets") if admin else None} if b else None})
            return True
        _admin(admin)
        body = _body(h)
        h._json(200, SVC.set_baseline(str(body.get("job", "")), "merge" if body.get("mode") == "merge" else "replace",
                                      user))
        return True
    if path == "/api/ot/baseline/clear" and method == "POST":
        _admin(admin)
        SVC.clear_baseline(user)
        h._json(200, {"ok": True})
        return True
    if path == "/api/ot/changes" and method == "GET":
        _admin(admin)
        h._json(200, {"changes": SVC.changes()})
        return True
    h._json(404, {"error": "not found"})
    return True


def _admin(admin: bool):
    if not admin:
        raise PermissionError("administrator role required")


def _upload(h, jid, name, user, admin):
    j = SVC.jobs[jid]
    if j["user"] != user and not admin:
        raise PermissionError("only the user who created this analysis can add files")
    limit = SVC.settings()["max_pcap_mb"] * 1024 * 1024
    n = int(h.headers.get("Content-Length") or 0)
    if n <= 0:
        raise service.SettingsError("empty upload")
    if n > limit:
        h._json(413, {"error": f"capture larger than the {limit // 1048576} MB limit set by the administrator"})
        return
    free = shutil.disk_usage(SVC.jobs_dir).free
    if free < n * 1.2 + 200 * 1024 * 1024:
        h._json(507, {"error": "not enough disk space on the Wazuh dashboard host for this capture"})
        return
    path = SVC.upload_path(jid, name)
    left = n
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            while left > 0:
                chunk = h.rfile.read(min(CHUNK, left))
                if not chunk:
                    break
                fh.write(chunk)
                left -= len(chunk)
    except OSError:
        os.remove(path)
        raise
    if left:
        os.remove(path)
        raise service.SettingsError("upload interrupted")
    fmt = pcap.kind(path)
    if not fmt:
        os.remove(path)
        h._json(415, {"error": f"{name} is not a pcap or pcapng capture (gzip-compressed captures are accepted too)"})
        return
    SVC.add_file(jid, name, path, n, fmt)
    h._json(200, {"name": name, "bytes": n, "format": fmt, "files": len(SVC.jobs[jid]["files"])})


CHECKS = [
    ("OT-MODE-001", "Controller operating mode changed"), ("OT-PROG-001", "Program or logic downloaded"),
    ("OT-PROG-002", "Program uploaded from a controller"), ("OT-PROG-003", "Program blocks deleted or modified"),
    ("OT-FW-001", "Firmware update"), ("OT-FW-002", "Firmware changed during the capture"), ("OT-RST-001", "Device restarted or reset"),
    ("OT-DOS-001", "Device told to stop communicating"), ("OT-BLK-001", "Event reporting disabled or cleared"),
    ("OT-FORCE-001", "I/O forced"), ("OT-CFG-001", "Configuration changed"), ("OT-TIME-001", "Clock set remotely"),
    ("OT-SEC-001", "Protection or lock changed"), ("OT-FILE-001", "File written to a device"),
    ("OT-FILE-002", "File deleted or storage formatted"),
    ("OT-CMD-001", "Commands from a host that is not an authorized master"),
    ("OT-CMD-002", "Hosts writing to OT devices (observation)"), ("OT-MASTER-001", "More than one master"),
    ("OT-DISC-001", "OT device discovery"), ("OT-DISC-002", "PROFINET DCP Identify at start-up"),
    ("OT-SCAN-001", "Port or host scan"), ("OT-SCAN-002", "Ping sweep"), ("OT-SCAN-003", "ARP sweep"),
    ("OT-ARP-001", "IP address claimed by several MACs"), ("OT-ARP-002", "One MAC answering for many IPs"),
    ("OT-AUTH-001", "Credentials in clear text"), ("OT-AUTH-002", "Service without a password"),
    ("OT-REMOTE-001", "Remote access into the control network"), ("OT-REMOTE-002", "Cloud remote-access tool"),
    ("OT-NET-001", "OT device talks to the internet"), ("OT-NET-002", "OT devices on public addresses"),
    ("OT-NET-003", "Field device looks up internet names"), ("OT-NET-004", "Traffic skips Purdue levels"),
    ("OT-NET-005", "IT services on level 0-1 devices"), ("OT-SVC-001", "SMBv1"), ("OT-SVC-002", "Outdated TLS"),
    ("OT-SVC-003", "RDP without NLA"), ("OT-SVC-004", "OPC UA without security"),
    ("OT-SVC-005", "Anonymous OPC UA session"), ("OT-SVC-006", "Telnet/FTP on OT devices"),
    ("OT-SVC-007", "DNP3 controls without Secure Authentication"), ("OT-OS-001", "End-of-life Windows"),
    ("OT-NEW-001", "New device not in baseline"), ("OT-NEW-002", "New OT communication path"),
    ("OT-NEW-003", "Firmware changed since baseline"), ("OT-NEW-004", "Model or serial changed since baseline"),
    ("OT-NEW-005", "MAC changed since baseline"), ("OT-ERR-001", "Many protocol errors"),
    ("OT-GOOSE-001", "GOOSE with simulation flag")]
