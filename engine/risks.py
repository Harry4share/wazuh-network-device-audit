"""
risks - accepted risks: a finding the owner has decided to live with, for a stated reason and period.

An acceptance names the device (hostname), the check and the finding, who owns the decision, why,
and when it expires (at most one year). It is stored on the server, so it carries over to every later
audit of the same device. While it is valid the finding stays in every report, labelled as accepted,
but no longer lowers the device score. When it expires the finding counts again and is labelled
"acceptance expired".

    Store(path).list() / add(...) / remove(id)
    apply(store_entries, report, today)   -> marks report.findings with .accepted
"""
import datetime as dt
import json
import os
import re
import secrets
import threading
from typing import Dict, List, Optional

MAX_DAYS = 366


def key(hostname: str, check_id: str, title: str) -> str:
    t = re.sub(r"\d+", "N", (title or "").strip().lower())             # counts change between audits
    t = re.sub(r"\s+", " ", t)
    return f"{(hostname or '').strip().lower()}|{check_id.strip().upper()}|{t}"


class Store:
    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()

    def list(self) -> List[dict]:
        try:
            with open(self.path, encoding="utf-8") as fh:
                data = json.load(fh)
            return [x for x in data.get("accepted", []) if isinstance(x, dict) and x.get("id")]
        except (OSError, ValueError):
            return []

    def _save(self, items: List[dict]) -> None:
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump({"accepted": items}, fh, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.path)

    def add(self, hostname: str, check_id: str, title: str, reason: str, owner: str, expires: str,
            created_by: str, today: Optional[dt.date] = None) -> dict:
        today = today or dt.date.today()
        reason, owner = (reason or "").strip()[:500], (owner or "").strip()[:80]
        if not reason:
            raise ValueError("A reason is required")
        if not owner:
            raise ValueError("An owner is required")
        if not re.fullmatch(r"[A-Z0-9]{1,6}-[A-Z0-9]{2,8}-\d{3}", check_id or ""):
            raise ValueError("Unknown check")
        try:
            exp = dt.date.fromisoformat(expires)
        except (TypeError, ValueError):
            raise ValueError("Expiry must be a date (YYYY-MM-DD)") from None
        if exp <= today or (exp - today).days > MAX_DAYS:
            raise ValueError(f"Expiry must be after today and within {MAX_DAYS} days")
        item = {"id": secrets.token_hex(6), "key": key(hostname, check_id, title), "hostname": hostname[:120],
                "check_id": check_id, "title": (title or "")[:300], "reason": reason, "owner": owner,
                "expires": exp.isoformat(), "created_by": created_by[:80], "created": today.isoformat()}
        with self.lock:
            items = [x for x in self.list() if x.get("key") != item["key"]]
            items.append(item)
            self._save(items)
        return item

    def remove(self, item_id: str) -> bool:
        with self.lock:
            items = self.list()
            keep = [x for x in items if x.get("id") != item_id]
            if len(keep) == len(items):
                return False
            self._save(keep)
            return True


def apply(entries: List[dict], report, today: Optional[dt.date] = None) -> None:
    today = today or dt.date.today()
    by: Dict[str, dict] = {x["key"]: x for x in entries if x.get("key")}
    for f in report.findings:
        x = by.get(key(report.hostname, f.check_id, f.title))
        if not x:
            continue
        expired = x.get("expires", "") < today.isoformat()
        f.accepted = {"id": x["id"], "owner": x.get("owner", ""), "reason": x.get("reason", ""),
                      "expires": x.get("expires", ""), "expired": expired, "by": x.get("created_by", "")}
