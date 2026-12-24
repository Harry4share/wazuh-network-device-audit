"""
service.py - analysis jobs, administrator settings, baseline and the administrator change log.

Everything lives under the engine's data folder (<data>/ot). Uploaded captures are written there with
mode 600, analysed by a worker thread and deleted when the analysis ends (unless an administrator
chose to keep them). Results are kept as gzip-compressed JSON for `retention_days`.
"""
import copy
import gzip
import ipaddress
import json
import os
import re
import shutil
import threading
import time
import traceback
import uuid
from typing import Dict, List, Optional

from . import __version__, model, rules, vulns

LEVELS = ("0", "1", "2", "3", "3.5", "4", "5")
ACTIONS = ("write", "program", "mode", "firmware", "restart", "config", "discovery", "all")
PORT_PROTOCOLS = ("modbus", "s7", "enip", "dnp3", "iec104", "opcua", "bacnet", "fins", "mqtt", "http", "melsec", "ads")
SEVERITIES = ("critical", "high", "medium", "low", "info")
DEFAULTS = {
    "sites": [], "zones": [], "internal_ranges": [], "authorized": [], "custom_ports": {},
    "thresholds": {"scan_hosts": 20, "scan_ports": 25, "discovery_targets": 3, "modbus_exceptions": 20},
    "disabled_checks": [], "severity_overrides": {}, "asset_overrides": {}, "vulnerability_check": True,
    "retention_days": 30, "max_pcap_mb": 1024, "keep_pcaps": False, "max_parallel_jobs": 1,
}
NAME = re.compile(r"^[\w .,()/&+'-]{1,80}$")


class SettingsError(ValueError):
    pass


def _cidr(c: str) -> str:
    try:
        return str(ipaddress.ip_network(str(c).strip(), strict=False))
    except ValueError:
        raise SettingsError(f"'{c}' is not an IP address or network (e.g. 10.10.1.0/24)") from None


def validate(s: dict) -> dict:
    """Normalise and check administrator settings; raises SettingsError with a message for the user."""
    out = copy.deepcopy(DEFAULTS)
    if not isinstance(s, dict):
        raise SettingsError("settings must be an object")
    sites = []
    for site in s.get("sites") or []:
        name = str(site.get("name", "")).strip()
        if not NAME.match(name):
            raise SettingsError(f"site name '{name}' is empty, too long or has unusual characters")
        sites.append({"name": name, "description": str(site.get("description", ""))[:300]})
    out["sites"] = sites
    zones, names = [], set()
    for z in s.get("zones") or []:
        name = str(z.get("name", "")).strip()
        if not NAME.match(name):
            raise SettingsError(f"zone name '{name}' is empty, too long or has unusual characters")
        if name in names:
            raise SettingsError(f"zone '{name}' is defined twice")
        names.add(name)
        level = str(z.get("level", "")).strip()
        if level not in LEVELS:
            raise SettingsError(f"zone '{name}': Purdue level must be one of {', '.join(LEVELS)}")
        cidrs = [_cidr(c) for c in (z.get("cidrs") or []) if str(c).strip()]
        vlans = []
        for v in z.get("vlans") or []:
            if str(v).strip():
                if not str(v).strip().isdigit() or not 1 <= int(v) <= 4094:
                    raise SettingsError(f"zone '{name}': VLAN '{v}' must be 1-4094")
                vlans.append(int(v))
        if not cidrs and not vlans:
            raise SettingsError(f"zone '{name}' needs at least one network or VLAN")
        crit = str(z.get("criticality", "") or "").lower()
        if crit and crit not in ("high", "medium", "low"):
            raise SettingsError(f"zone '{name}': criticality must be high, medium or low")
        zones.append({"name": name, "site": str(z.get("site", ""))[:80], "level": level, "cidrs": cidrs,
                      "vlans": vlans, "criticality": crit, "description": str(z.get("description", ""))[:300]})
    out["zones"] = zones
    out["internal_ranges"] = [_cidr(c) for c in s.get("internal_ranges") or [] if str(c).strip()]
    auth = []
    for a in s.get("authorized") or []:
        acts = [x for x in (a.get("actions") or []) if x in ACTIONS]
        if not acts:
            raise SettingsError(f"authorized host {a.get('cidr')}: choose at least one allowed action")
        cidr = _cidr(a.get("cidr", ""))
        if any(x["cidr"] == cidr for x in auth):
            raise SettingsError(f"authorized host {cidr} is listed twice")
        auth.append({"cidr": cidr, "label": str(a.get("label", ""))[:80], "actions": acts})
    out["authorized"] = auth
    ports = {}
    for proto, lst in (s.get("custom_ports") or {}).items():
        if proto not in PORT_PROTOCOLS:
            raise SettingsError(f"custom ports: unknown protocol '{proto}'")
        vals = []
        for p in lst or []:
            if not str(p).strip().isdigit() or not 1 <= int(p) <= 65535:
                raise SettingsError(f"custom ports for {proto}: '{p}' is not a port number")
            vals.append(int(p))
        if vals:
            ports[proto] = sorted(set(vals))
    out["custom_ports"] = ports
    th = dict(DEFAULTS["thresholds"])
    for k, v in (s.get("thresholds") or {}).items():
        if k in th:
            try:
                th[k] = max(1, min(100000, int(v)))
            except (TypeError, ValueError):
                raise SettingsError(f"threshold {k} must be a whole number") from None
    out["thresholds"] = th
    out["disabled_checks"] = sorted({str(c) for c in s.get("disabled_checks") or [] if re.match(r"^OT-[A-Z]+-\d{3}$", str(c))})
    sev = {}
    for k, v in (s.get("severity_overrides") or {}).items():
        if not re.match(r"^OT-[A-Z]+-\d{3}$", str(k)) or v not in SEVERITIES:
            raise SettingsError(f"severity override {k}: use a check ID and one of {', '.join(SEVERITIES)}")
        sev[str(k)] = v
    out["severity_overrides"] = sev
    ov = {}
    for key, o in (s.get("asset_overrides") or {}).items():
        if not isinstance(o, dict) or len(str(key)) > 80:
            continue
        clean = {k: str(o[k])[:200] for k in ("name", "role", "criticality", "owner", "notes") if o.get(k)}
        if o.get("cpe"):
            cpe = str(o["cpe"]).strip()
            if not re.match(r"^[\w.-]+:[\w.\\-]+$", cpe):
                raise SettingsError(f"{key}: NVD product must be vendor:product, e.g. siemens:simatic_s7-1500_cpu_firmware")
            clean["cpe"] = cpe
        if clean:
            ov[str(key)] = clean
    out["asset_overrides"] = ov
    out["vulnerability_check"] = bool(s.get("vulnerability_check", True))
    out["keep_pcaps"] = bool(s.get("keep_pcaps", False))
    for k, lo, hi in (("retention_days", 1, 3650), ("max_pcap_mb", 1, 20480), ("max_parallel_jobs", 1, 4)):
        try:
            out[k] = max(lo, min(hi, int(s.get(k, DEFAULTS[k]))))
        except (TypeError, ValueError):
            raise SettingsError(f"{k} must be a whole number") from None
    return out


class Service:
    def __init__(self, data_dir: str, feed_dir: Optional[str] = None, offline: bool = False,
                 nvd_api_key: Optional[str] = None, no_feeds: bool = False):
        self.dir = os.path.join(data_dir, "ot")
        self.jobs_dir = os.path.join(self.dir, "jobs")
        os.makedirs(self.jobs_dir, mode=0o700, exist_ok=True)
        self.lock = threading.RLock()
        self.feed_dir = os.path.join(feed_dir or os.path.join(data_dir, "feeds"), "ot")
        self.offline, self.key, self.no_feeds = offline, nvd_api_key, no_feeds
        self.jobs: Dict[str, dict] = {}
        self.queue: List[str] = []
        self.running = 0
        self._load_jobs()
        self._purge()

    # ---- persistence ----------------------------------------------------- #
    def _path(self, name: str) -> str:
        return os.path.join(self.dir, name)

    def _read(self, name: str, default):
        try:
            with open(self._path(name), encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return default

    def _write(self, name: str, data):
        tmp = self._path(name) + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=1)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self._path(name))

    def settings(self) -> dict:
        s = copy.deepcopy(DEFAULTS)
        s.update(self._read("settings.json", {}))
        return s

    def save_settings(self, new: dict, user: str) -> dict:
        clean = validate(new)
        with self.lock:
            old = self.settings()
            self._write("settings.json", clean)
            changed = sorted(k for k in clean if clean.get(k) != old.get(k))
            self.log(user, "settings", f"changed {', '.join(changed) or 'nothing'}")
        return clean

    def baseline(self) -> dict:
        return self._read("baseline.json", {})

    def log(self, user: str, action: str, summary: str):
        line = json.dumps({"time": time.time(), "user": user, "action": action, "summary": summary[:500]})
        with self.lock, open(self._path("changes.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        os.chmod(self._path("changes.jsonl"), 0o600)

    def changes(self, limit: int = 300) -> List[dict]:
        try:
            with open(self._path("changes.jsonl"), encoding="utf-8") as fh:
                lines = fh.readlines()[-limit:]
        except OSError:
            return []
        out = []
        for ln in reversed(lines):
            try:
                out.append(json.loads(ln))
            except ValueError:
                continue
        return out

    # ---- baseline -------------------------------------------------------- #
    def set_baseline(self, job_id: str, mode: str, user: str) -> dict:
        res = self.result(job_id)
        if not res:
            raise SettingsError("that analysis is no longer available")
        base = self.baseline() if mode == "merge" else {}
        assets = dict(base.get("assets") or {})
        for a in res["assets"]:
            if a["kind"] == "external":
                continue
            assets[a["key"]] = {k: a.get(k) for k in ("ip", "mac", "vendor", "model", "firmware", "serial", "role", "name")
                                if a.get(k)}
        paths = set(base.get("paths") or [])
        for act in res["activities"]:
            if act["protocol"] in rules.CONTROL_PROTOCOLS and act["server"] not in ("broadcast", "multicast"):
                paths.add(f"{act['client']}|{act['server']}|{act['protocol']}")
        out = {"assets": assets, "paths": sorted(paths), "updated": time.time(), "by": user,
               "jobs": sorted(set((base.get("jobs") or []) + [job_id]))[-20:]}
        with self.lock:
            self._write("baseline.json", out)
            self.log(user, "baseline", f"{'merged' if mode == 'merge' else 'set'} baseline from analysis {job_id}: "
                                       f"{len(assets)} devices, {len(paths)} OT communication paths")
        return {"devices": len(assets), "paths": len(paths), "updated": out["updated"], "by": user}

    def clear_baseline(self, user: str):
        with self.lock:
            try:
                os.remove(self._path("baseline.json"))
            except OSError:
                pass
            self.log(user, "baseline", "cleared the baseline")

    # ---- jobs ------------------------------------------------------------ #
    def _load_jobs(self):
        for jid in os.listdir(self.jobs_dir):
            meta = os.path.join(self.jobs_dir, jid, "job.json")
            try:
                with open(meta, encoding="utf-8") as fh:
                    j = json.load(fh)
            except (OSError, ValueError):
                continue
            if j.get("status") in ("queued", "running", "uploading"):
                j["status"], j["error"] = "failed", "the engine restarted during this analysis"
                self._clean_uploads(jid)
            self.jobs[jid] = j

    def _save_job(self, j: dict):
        d = os.path.join(self.jobs_dir, j["id"])
        os.makedirs(d, mode=0o700, exist_ok=True)
        tmp = os.path.join(d, "job.json.tmp")
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(j, fh)
        os.chmod(tmp, 0o600)
        os.replace(tmp, os.path.join(d, "job.json"))

    def _purge(self):
        keep = self.settings()["retention_days"] * 86400
        for jid, j in list(self.jobs.items()):
            if time.time() - j.get("created", 0) > keep and j.get("status") not in ("queued", "running"):
                self.delete(jid, "retention")

    def create(self, user: str, note: str = "") -> dict:
        jid = uuid.uuid4().hex[:12]
        j = {"id": jid, "user": user, "created": time.time(), "status": "uploading", "progress": 0.0,
             "stage": "waiting for capture files", "files": [], "note": str(note)[:200], "summary": None,
             "error": "", "version": __version__}
        with self.lock:
            self.jobs[jid] = j
            self._save_job(j)
        return j

    def upload_path(self, jid: str, name: str) -> str:
        j = self.jobs.get(jid)
        if not j or j["status"] != "uploading":
            raise SettingsError("that analysis is not waiting for files")
        if len(j["files"]) >= 50:
            raise SettingsError("at most 50 capture files per analysis")
        d = os.path.join(self.jobs_dir, jid, "uploads")
        os.makedirs(d, mode=0o700, exist_ok=True)
        return os.path.join(d, f"{len(j['files']):03d}.cap")

    def add_file(self, jid: str, name: str, path: str, size: int, fmt: str):
        with self.lock:
            j = self.jobs[jid]
            j["files"].append({"name": re.sub(r"[^\w .()-]", "_", name)[:120] or "capture", "bytes": size,
                               "format": fmt, "path": path})
            self._save_job(j)

    def start(self, jid: str, user: str) -> dict:
        with self.lock:
            j = self.jobs.get(jid)
            if not j or j["status"] != "uploading":
                raise SettingsError("that analysis cannot be started")
            if not j["files"]:
                raise SettingsError("upload at least one capture first")
            j["status"], j["stage"] = "queued", "queued"
            self._save_job(j)
            self.queue.append(jid)
        self._kick()
        return self.public(j)

    def cancel(self, jid: str, user: str, admin: bool):
        with self.lock:
            j = self.jobs.get(jid)
            if not j:
                raise SettingsError("no such analysis")
            if not admin and j["user"] != user:
                raise PermissionError("only the user who started it or an administrator can cancel this analysis")
            if j["status"] in ("uploading", "queued", "running"):
                j["cancel"] = True
                if j["status"] != "running":
                    j["status"], j["stage"] = "cancelled", "cancelled"
                    if jid in self.queue:
                        self.queue.remove(jid)
                    self._clean_uploads(jid)
                self._save_job(j)

    def delete(self, jid: str, user: str, admin: bool = True):
        with self.lock:
            j = self.jobs.get(jid)
            if not j:
                return
            if not admin and j["user"] != user:
                raise PermissionError("only the user who started it or an administrator can delete this analysis")
            if j["status"] == "running":
                j["cancel"] = True
                return
            shutil.rmtree(os.path.join(self.jobs_dir, jid), ignore_errors=True)
            self.jobs.pop(jid, None)
            if user != "retention":
                self.log(user, "delete", f"deleted analysis {jid}")

    def _kick(self):
        with self.lock:
            limit = self.settings()["max_parallel_jobs"]
            while self.queue and self.running < limit:
                jid = self.queue.pop(0)
                self.running += 1
                threading.Thread(target=self._run, args=(jid,), name=f"ot-{jid}", daemon=True).start()

    def _clean_uploads(self, jid: str):
        if not self.settings().get("keep_pcaps"):
            shutil.rmtree(os.path.join(self.jobs_dir, jid, "uploads"), ignore_errors=True)

    def _run(self, jid: str):
        j = self.jobs[jid]
        try:
            j["status"], j["started"] = "running", time.time()
            settings = self.settings()
            baseline = self.baseline()
            an = model.Analyzer(settings)
            total = sum(f["bytes"] for f in j["files"]) or 1
            done = 0

            class Cancelled(Exception):
                pass

            for f in j["files"]:
                j["stage"] = f"reading {f['name']}"
                base = done

                def prog(pos, size, base=base):
                    j["progress"] = round(0.8 * min(1.0, (base + pos) / total), 3)
                    if j.get("cancel"):
                        raise Cancelled()

                an.read_file(f["path"], f["name"], progress=prog,
                             limit=settings["max_pcap_mb"] * 1024 * 1024 * 4)
                done += f["bytes"]
                j["progress"] = round(0.8 * done / total, 3)
            j["stage"] = "building inventory"
            inv = an.finish()
            j["stage"] = "evaluating findings"
            findings = rules.evaluate(inv, an, settings, baseline)
            vl, vnotes = [], []
            if settings.get("vulnerability_check") and not self.no_feeds:
                j["stage"] = "checking firmware vulnerabilities"
                store = vulns.store_for(self.feed_dir, self.offline, self.key)

                def vprog(n, tot):
                    j["progress"] = round(0.85 + 0.14 * n / max(tot, 1), 3)
                    if j.get("cancel"):
                        raise Cancelled()
                vl, vnotes = vulns.assess(store, inv["assets"], vprog)
            res = self._result(j, an, inv, findings, vl, vnotes, settings, baseline)
            with gzip.open(os.path.join(self.jobs_dir, jid, "result.json.gz"), "wt", encoding="utf-8") as fh:
                json.dump(res, fh)
            os.chmod(os.path.join(self.jobs_dir, jid, "result.json.gz"), 0o600)
            j["summary"] = res["summary"]
            j["status"], j["stage"], j["progress"], j["finished"] = "done", "done", 1.0, time.time()
        except Exception as exc:  # noqa: BLE001
            if j.get("cancel"):
                j["status"], j["stage"] = "cancelled", "cancelled"
            else:
                j["status"], j["stage"] = "failed", "failed"
                j["error"] = str(exc)[:300] or type(exc).__name__
                traceback.print_exc()
        finally:
            if not self.settings().get("keep_pcaps"):
                for f in j["files"]:
                    f.pop("path", None)
            self._clean_uploads(jid)
            with self.lock:
                self.running -= 1
                if jid in self.jobs:
                    self._save_job(j)
            self._kick()

    def _result(self, j, an, inv, findings, vl, vnotes, settings, baseline) -> dict:
        return build_result(j, an, inv, findings, vl, vnotes, settings, baseline)

    def result(self, jid: str) -> Optional[dict]:
        try:
            with gzip.open(os.path.join(self.jobs_dir, jid, "result.json.gz"), "rt", encoding="utf-8") as fh:
                return json.load(fh)
        except (OSError, ValueError):
            return None

    @staticmethod
    def public(j: dict) -> dict:
        return {k: (v if k != "files" else [{x: f[x] for x in ("name", "bytes", "format")} for f in v])
                for k, v in j.items() if k not in ("cancel",)}

    def list(self) -> List[dict]:
        return sorted((self.public(j) for j in self.jobs.values()), key=lambda j: -j["created"])


def build_result(j, an, inv, findings, vl, vnotes, settings, baseline) -> dict:
    from collections import Counter
    assets = inv["assets"]
    by_asset_f = Counter(k for f in findings for k in f["assets"])
    worst: Dict[str, str] = {}
    for f in findings:
        for k in f["assets"]:
            cur = worst.get(k)
            if cur is None or rules.SEV.index(f["severity"]) < rules.SEV.index(cur):
                worst[k] = f["severity"]
    vcount = Counter(v["asset"] for v in vl)
    kev = Counter(v["asset"] for v in vl if v.get("kev"))
    for a in assets:
        a["finding_count"] = by_asset_f.get(a["key"], 0)
        a["risk"] = worst.get(a["key"], "none")
        a["vulnerability_count"] = vcount.get(a["key"], 0)
        a["kev_count"] = kev.get(a["key"], 0)
    ot_protocols = Counter(e["protocol"] for e in inv["edges"] if e["ot"])
    dur = (an.last_ts - an.first_ts) if an.first_ts and an.last_ts else 0
    summary = {
        "packets": an.stats["packets"], "bytes": an.stats["bytes"], "undecoded": an.stats["undecoded"],
        "start": an.first_ts, "end": an.last_ts, "duration_s": dur, "files": [
            {k: f[k] for k in ("name", "bytes", "format")} for f in j["files"]],
        "assets": len(assets), "ot_assets": sum(1 for a in assets if a["kind"] == "ot"),
        "by_role": dict(Counter(a["role"] for a in assets)), "by_kind": dict(Counter(a["kind"] for a in assets)),
        "by_vendor": dict(Counter(a.get("vendor", "unknown") for a in assets if a["kind"] == "ot").most_common(15)),
        "ot_protocols": dict(ot_protocols.most_common()),
        "findings": dict(Counter(f["severity"] for f in findings)), "finding_total": len(findings),
        "vulnerabilities": len(vl), "kev": sum(1 for v in vl if v.get("kev")),
        "unzoned": sum(1 for a in assets if not a.get("zone") and a["kind"] in ("ot", "network")),
        "zones_defined": len(settings.get("zones") or []), "baseline": bool(baseline.get("assets")),
        "errors": dict(an.errors), "dropped": {k: v for k, v in an.stats.items() if k.endswith("dropped")},
        "short_capture": dur < 3600,
    }
    return {"id": j["id"], "user": j["user"], "created": j["created"], "note": j.get("note", ""),
            "engine": f"otdiscovery {__version__}", "summary": summary, "assets": assets,
            "edges": inv["edges"][:20000], "activities": inv["activities"], "findings": findings,
            "vulnerabilities": vl, "vulnerability_notes": vnotes, "l2": inv["l2"][:2000],
            "zones": settings.get("zones") or [], "attack_source": model.ref_tables().get("_source", {})}
