#!/usr/bin/env python3
"""
engine_api.py - run the bundled netaudit engine as a localhost API for the Wazuh dashboard plugin.

The engine in engine/ is an unmodified copy of net-inspector. This wrapper adds what only the add-on
needs, without touching that copy:

  - every request must carry  Authorization: Bearer <token>  (the token file is shared with the
    plugin); anything else gets 401, so the engine's own web UI, sign-in and setup pages are never served
  - the plugin names the signed-in dashboard user in  X-Netaudit-User ; it is recorded on accepted
    risks. The caller acts with the engine's analyst role (no user or branding administration)
  - the engine only listens on 127.0.0.1
  - /api/ot/* serves OT asset discovery from packet captures (otdiscovery/); the plugin names
    administrators in X-Netaudit-Role

Usage (the systemd unit installed by scripts/install-engine.sh):
    python3 engine_api.py --api-token-file /var/lib/netaudit-engine/api.token \
        --config /var/lib/netaudit-engine/netaudit.json --port 9100 --feed-cache /var/lib/netaudit-engine/feeds
All other options are passed to the engine (netaudit_web.py --help).
"""
import argparse
import hmac
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "engine"))

import netaudit_web as nw  # noqa: E402
from otdiscovery import api as ot_api  # noqa: E402

MIN_TOKEN = 32
LOCAL = ("127.0.0.1", "localhost", "::1")


def make_handler(token: str):
    class ApiHandler(nw.Handler):
        def _bearer_ok(self) -> bool:
            auth = self.headers.get("Authorization") or ""
            return auth.startswith("Bearer ") and hmac.compare_digest(auth[7:].strip().encode(), token.encode())

        def _ident(self):
            if not self._bearer_ok():
                return None
            who = re.sub(r"[^\w.@ -]", "", self.headers.get("X-Netaudit-User") or "")[:80] or "wazuh-dashboard"
            return (who, "analyst")

        def ot_identity(self):
            # the dashboard plugin checks Wazuh roles and marks administrators; the engine's own
            # (net-inspector 0.9+) session-based rule must not apply here
            ident = self._ident() or ("wazuh-dashboard", "analyst")
            return ident[0], (self.headers.get("X-Netaudit-Role") or "").strip().lower() == "admin"

        def do_GET(self):
            if not self._bearer_ok():
                return self._json(401, {"error": "API token required"})
            if ot_api.handle(self, "GET"):
                return None
            return super().do_GET()

        def do_POST(self):
            if not self._bearer_ok():
                return self._json(401, {"error": "API token required"})
            if ot_api.handle(self, "POST"):
                return None
            return super().do_POST()

    return ApiHandler


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(add_help=False)
    ap.add_argument("--api-token-file", required=True)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--no-ot", action="store_true", help="disable OT asset discovery (/api/ot/)")
    a, rest = ap.parse_known_args(argv)
    peek = argparse.ArgumentParser(add_help=False)
    peek.add_argument("--config")
    peek.add_argument("--feed-cache")
    peek.add_argument("--offline", action="store_true")
    peek.add_argument("--no-feeds", action="store_true")
    peek.add_argument("--nvd-api-key")
    p, _ = peek.parse_known_args(rest)
    if a.host not in LOCAL:
        print("[!] the engine API only listens on 127.0.0.1 (the plugin runs on the same host)", file=sys.stderr)
        return 1
    try:
        with open(a.api_token_file, encoding="utf-8") as fh:
            token = fh.read().strip()
    except OSError as exc:
        print(f"[!] cannot read --api-token-file: {exc}", file=sys.stderr)
        return 1
    if len(token) < MIN_TOKEN:
        print(f"[!] the API token must be at least {MIN_TOKEN} characters (openssl rand -hex 32)", file=sys.stderr)
        return 1
    if not a.no_ot:
        data_dir = os.path.dirname(os.path.abspath(p.config)) if p.config else os.path.join(os.path.expanduser("~"), ".netaudit")
        ot_api.init(data_dir, p.feed_cache, p.offline, p.nvd_api_key or os.environ.get("NVD_API_KEY"), p.no_feeds)
    nw.Handler = make_handler(token)          # the engine builds its server with the module's Handler
    extra = ["--no-ot"] if getattr(nw, "otapi", None) is not None else []   # OT is served by this wrapper
    return nw.main(rest + ["--host", "127.0.0.1"] + extra)


if __name__ == "__main__":
    sys.exit(main())
