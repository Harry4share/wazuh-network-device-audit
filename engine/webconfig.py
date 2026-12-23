"""
webconfig.py - settings, accounts, sessions and branding for the netaudit web workbench.

All settings live in one JSON file (default: netaudit.json next to netaudit_web.py).
Create it interactively with:   python3 netaudit_web.py --init

{
  "server":   {"host": "0.0.0.0", "port": 9000, "allowed_hosts": ["*"],
               "tls_cert": "tls/cert.pem", "tls_key": "tls/key.pem", "session_hours": 8},
  "auth":     {"enabled": true, "users": {"admin": "pbkdf2_sha256$..."}},
  "branding": {"product_name": "net-inspector", "tagline": "", "company": "",
               "accent": "#0e6ba8", "accent_dark": "", "logo": "branding/logo.svg",
               "favicon": "", "report_title": "", "report_footer": ""}
}

The file holds password hashes: it is created with mode 600 and ignored by Git.
Standard library only.
"""
from __future__ import annotations

import base64
import copy
import getpass
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import threading
import time
from typing import Dict, Optional, Tuple  # noqa: F401

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_PATH = os.path.join(HERE, "netaudit.json")

DEFAULTS = {
    "server": {"host": "127.0.0.1", "port": 8080, "allowed_hosts": [], "tls_cert": "", "tls_key": "",
               "session_hours": 8},
    "auth": {"enabled": False, "users": {}},
    "branding": {"product_name": "netaudit", "tagline": "Network configuration review", "company": "",
                 "accent": "#0e6ba8", "accent_dark": "", "logo": "", "favicon": "",
                 "report_title": "Network infrastructure security review", "report_footer": ""},
}
HEX = re.compile(r"^#[0-9a-fA-F]{6}$")
IMAGE_TYPES = {".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg",
               ".webp": "image/webp", ".ico": "image/x-icon", ".gif": "image/gif"}
MAX_IMAGE = 512 * 1024
PBKDF2_ROUNDS = 310_000


ROLES = ("admin", "analyst")
USERNAME = re.compile(r"^[A-Za-z0-9._@-]{1,64}$")


class ConfigError(Exception):
    pass


def normalize_users(users: dict) -> Dict[str, dict]:
    """Users are {name: {"hash": ..., "role": ...}}. Older files stored just the hash: those users are admins."""
    out = {}
    for name, rec in (users or {}).items():
        if isinstance(rec, str):
            rec = {"hash": rec, "role": "admin"}
        if not isinstance(rec, dict) or not rec.get("hash"):
            raise ConfigError(f"auth.users.{name}: missing password hash")
        if rec.get("role", "admin") not in ROLES:
            raise ConfigError(f"auth.users.{name}: role must be one of {', '.join(ROLES)}")
        out[name] = {"hash": rec["hash"], "role": rec.get("role", "admin")}
    return out


def username_problem(name: str) -> str:
    if not USERNAME.match(name or ""):
        return "use 1-64 letters, digits, dots, dashes, underscores or @"
    return ""


def sniff_image(data: bytes, filename: str) -> str:
    """Return the file extension to store an uploaded logo/favicon under, or raise ConfigError."""
    if len(data) > MAX_IMAGE:
        raise ConfigError(f"the image is {len(data) // 1024} KB; keep it under {MAX_IMAGE // 1024} KB")
    sigs = [(b"\x89PNG\r\n\x1a\n", ".png"), (b"\xff\xd8\xff", ".jpg"), (b"GIF8", ".gif"), (b"\x00\x00\x01\x00", ".ico")]
    for sig, ext in sigs:
        if data.startswith(sig):
            return ext
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp"
    head = data[:2048].lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    if head.startswith(b"<svg") or (head.startswith(b"<?xml") and b"<svg" in head):
        low = data.lower()
        if re.search(rb"<script|javascript:|\son[a-z]+\s*=|<foreignobject|<iframe|<embed|<object", low):
            raise ConfigError("this SVG contains scripts or embedded content; export a plain SVG or use PNG")
        return ".svg"
    raise ConfigError("use a PNG, JPG, WebP, GIF, ICO or SVG image")


def remove_image(base_dir: str, kind: str) -> None:
    """Delete branding/<kind>.* images uploaded through the admin panel."""
    folder = os.path.join(base_dir, "branding")
    if not os.path.isdir(folder):
        return
    for old in os.listdir(folder):
        if old.startswith(kind + ".") and os.path.splitext(old)[1].lower() in IMAGE_TYPES:
            os.remove(os.path.join(folder, old))


def store_image(base_dir: str, kind: str, data: bytes, filename: str) -> str:
    """Save a branding image as branding/<kind><ext>; return the path relative to the settings file."""
    ext = sniff_image(data, filename)
    folder = os.path.join(base_dir, "branding")
    os.makedirs(folder, exist_ok=True)
    remove_image(base_dir, kind)
    rel = f"branding/{kind}{ext}"
    tmp = os.path.join(base_dir, rel + ".tmp")
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, os.path.join(base_dir, rel))
    return rel


# --------------------------------------------------------------------------- #
# Load / save
# --------------------------------------------------------------------------- #
def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load(path: Optional[str]) -> Tuple[dict, str]:
    """Return (config, base_dir). Missing file -> defaults. Relative paths resolve beside the file."""
    path = path or DEFAULT_PATH
    if not os.path.exists(path):
        return copy.deepcopy(DEFAULTS), os.path.dirname(os.path.abspath(path))
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ConfigError(f"cannot read {path}: {exc}") from exc
    cfg = _merge(DEFAULTS, raw)
    validate(cfg)
    return cfg, os.path.dirname(os.path.abspath(path))


def save(cfg: dict, path: Optional[str]) -> str:
    path = path or DEFAULT_PATH
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, path)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    return path


def validate(cfg: dict) -> None:
    b = cfg["branding"]
    for key in ("accent", "accent_dark"):
        if b.get(key) and not HEX.match(b[key]):
            raise ConfigError(f"branding.{key} must be a colour like #0e6ba8 (got {b[key]!r})")
    for key in ("product_name", "tagline", "company", "report_title", "report_footer"):
        if not isinstance(b.get(key, ""), str) or len(b.get(key, "")) > 160:
            raise ConfigError(f"branding.{key} must be text of at most 160 characters")
    if not b.get("product_name", "").strip():
        raise ConfigError("branding.product_name cannot be empty")
    port = cfg["server"].get("port")
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ConfigError("server.port must be a number from 1 to 65535")
    if not isinstance(cfg["auth"].get("users"), dict):
        raise ConfigError("auth.users must be an object of username: password-hash")
    normalize_users(cfg["auth"]["users"])


def resolve(base_dir: str, p: str) -> str:
    return p if not p or os.path.isabs(p) else os.path.join(base_dir, p)


# --------------------------------------------------------------------------- #
# Passwords
# --------------------------------------------------------------------------- #
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)
    return "pbkdf2_sha256${}${}${}".format(PBKDF2_ROUNDS, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


_DUMMY = hash_password(secrets.token_hex(8))


def verify_password(password: str, stored: Optional[str]) -> bool:
    """Constant-time check; unknown users still pay the hashing cost (no user enumeration by timing)."""
    try:
        algo, rounds, salt, digest = (stored or _DUMMY).split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), base64.b64decode(salt), int(rounds))
        ok = hmac.compare_digest(dk, base64.b64decode(digest))
        return ok and stored is not None
    except (ValueError, TypeError):
        return False


def password_problem(password: str) -> str:
    if len(password) < 12:
        return "use at least 12 characters"
    if password.lower() in ("password1234", "admin1234567", "netaudit1234"):
        return "that password is too common"
    return ""


# --------------------------------------------------------------------------- #
# Sessions and login throttling (in memory; a restart signs everyone out)
# --------------------------------------------------------------------------- #
class Sessions:
    COOKIE = "na_session"

    def __init__(self, hours: float):
        self.ttl = max(0.25, float(hours)) * 3600
        self.lock = threading.Lock()
        self.items: Dict[str, Tuple[str, float]] = {}
        self.fails: Dict[str, list] = {}

    def create(self, user: str) -> str:
        token = secrets.token_urlsafe(32)
        with self.lock:
            now = time.time()
            self.items = {k: v for k, v in self.items.items() if v[1] > now}
            self.items[token] = (user, now + self.ttl)
        return token

    def user(self, token: Optional[str]) -> Optional[str]:
        if not token:
            return None
        with self.lock:
            hit = self.items.get(token)
            if not hit or hit[1] < time.time():
                self.items.pop(token, None)
                return None
            return hit[0]

    def drop(self, token: Optional[str]) -> None:
        with self.lock:
            self.items.pop(token or "", None)

    def drop_user(self, user: str, keep: Optional[str] = None) -> int:
        """End every session of a user (password reset, removal); optionally keep the caller's own."""
        with self.lock:
            gone = [t for t, (u, _) in self.items.items() if u == user and t != keep]
            for t in gone:
                self.items.pop(t, None)
            return len(gone)

    def count(self, user: str) -> int:
        with self.lock:
            now = time.time()
            return sum(1 for u, exp in self.items.values() if u == user and exp > now)

    # 5 failures in 15 minutes locks the source address for 5 minutes
    def locked(self, ip: str) -> int:
        with self.lock:
            now = time.time()
            recent = [t for t in self.fails.get(ip, []) if now - t < 900]
            self.fails[ip] = recent
            if len(recent) >= 5:
                return max(1, int(300 - (now - recent[-1])))
            return 0

    def failed(self, ip: str) -> None:
        with self.lock:
            self.fails.setdefault(ip, []).append(time.time())

    def succeeded(self, ip: str) -> None:
        with self.lock:
            self.fails.pop(ip, None)


# --------------------------------------------------------------------------- #
# Branding
# --------------------------------------------------------------------------- #
class Brand:
    def __init__(self, b: dict, base_dir: str):
        self.b = b
        self.logo = self._image(resolve(base_dir, b.get("logo", "")), "logo")
        self.favicon = self._image(resolve(base_dir, b.get("favicon", "")), "favicon")

    @staticmethod
    def _image(path: str, label: str):
        if not path:
            return None
        ext = os.path.splitext(path)[1].lower()
        if ext not in IMAGE_TYPES:
            raise ConfigError(f"branding.{label}: use one of {', '.join(IMAGE_TYPES)} (got {path})")
        try:
            size = os.path.getsize(path)
            if size > MAX_IMAGE:
                raise ConfigError(f"branding.{label} is {size // 1024} KB; keep it under {MAX_IMAGE // 1024} KB")
            with open(path, "rb") as fh:
                return fh.read(), IMAGE_TYPES[ext]
        except OSError as exc:
            raise ConfigError(f"branding.{label}: cannot read {path} ({exc.strerror})") from exc

    @property
    def name(self) -> str:
        return self.b["product_name"]

    def public(self) -> dict:
        b = self.b
        return {"product_name": b["product_name"], "tagline": b.get("tagline", ""), "company": b.get("company", ""),
                "accent": b.get("accent") or DEFAULTS["branding"]["accent"],
                "accent_dark": b.get("accent_dark") or "", "has_logo": self.logo is not None,
                "has_favicon": self.favicon is not None, "report_footer": b.get("report_footer", "")}

    def for_report(self) -> dict:
        d = self.public()
        d["report_title"] = self.b.get("report_title") or DEFAULTS["branding"]["report_title"]
        if self.logo:
            d["logo_data_uri"] = f"data:{self.logo[1]};base64," + base64.b64encode(self.logo[0]).decode()
        return d


# --------------------------------------------------------------------------- #
# Interactive setup
# --------------------------------------------------------------------------- #
def _ask(prompt: str, default: str = "") -> str:
    v = input(f"{prompt}" + (f" [{default}]" if default else "") + ": ").strip()
    return v or default


def _ask_password(user: str) -> str:
    while True:
        p1 = getpass.getpass(f"Password for '{user}' (12+ characters): ")
        why = password_problem(p1)
        if why:
            print(f"  {why}, try again")
            continue
        if getpass.getpass("Repeat password: ") != p1:
            print("  passwords did not match, try again")
            continue
        return p1


def local_ips() -> list:
    ips = set()
    for probe in ("10.255.255.255", "192.0.2.1"):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as so:
                so.connect((probe, 1))
                ips.add(so.getsockname()[0])
        except OSError:
            pass
    try:
        ips |= set(subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=2).stdout.split())
    except (OSError, subprocess.SubprocessError):
        pass
    return sorted(i for i in ips if ":" not in i and not i.startswith("127."))


def make_self_signed(base_dir: str) -> Tuple[str, str]:
    """Create tls/cert.pem + tls/key.pem with openssl, valid for this host's name and IPs."""
    if not shutil.which("openssl"):
        raise ConfigError("openssl is not installed; install it or point tls_cert/tls_key at existing files")
    tls = os.path.join(base_dir, "tls")
    os.makedirs(tls, mode=0o700, exist_ok=True)
    cert, key = os.path.join(tls, "cert.pem"), os.path.join(tls, "key.pem")
    host = socket.gethostname()
    san = ",".join([f"DNS:{host}", "DNS:localhost", "IP:127.0.0.1"] + [f"IP:{ip}" for ip in local_ips()])
    cmd = ["openssl", "req", "-x509", "-newkey", "rsa:3072", "-nodes", "-sha256", "-days", "825",
           "-keyout", key, "-out", cert, "-subj", f"/CN={host}", "-addext", f"subjectAltName={san}"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise ConfigError("openssl failed: " + (res.stderr.strip().splitlines() or ["unknown error"])[-1])
    os.chmod(key, 0o600)
    return "tls/cert.pem", "tls/key.pem"


def init_wizard(path: Optional[str]) -> str:
    path = path or DEFAULT_PATH
    base = os.path.dirname(os.path.abspath(path))
    cfg = copy.deepcopy(DEFAULTS)
    if os.path.exists(path):
        cfg, _ = load(path)
        print(f"Updating {path}")
    print("\n-- Network access --")
    cfg["server"]["host"] = _ask("Listen on address (0.0.0.0 = every interface)", "0.0.0.0")
    cfg["server"]["port"] = int(_ask("Port", str(cfg["server"].get("port") if cfg["server"].get("port") != 8080 else 9000)))
    cfg["server"]["allowed_hosts"] = ["*"]
    if _ask("Serve over HTTPS with a self-signed certificate? (y/n)", "y").lower().startswith("y"):
        try:
            cfg["server"]["tls_cert"], cfg["server"]["tls_key"] = make_self_signed(base)
            print("  created tls/cert.pem and tls/key.pem")
        except ConfigError as exc:
            print(f"  skipped: {exc}")
    print("\n-- Administrator account --")
    user = _ask("Username", "admin")
    cfg["auth"]["enabled"] = True
    cfg["auth"]["users"][user] = {"hash": hash_password(_ask_password(user)), "role": "admin"}
    print("\n-- Branding (press Enter to keep the default) --")
    b = cfg["branding"]
    b["product_name"] = _ask("Product name", b["product_name"])
    b["company"] = _ask("Company / owner name", b["company"])
    b["tagline"] = _ask("Tagline", b["tagline"])
    while True:
        b["accent"] = _ask("Accent colour (#rrggbb)", b["accent"])
        if HEX.match(b["accent"]):
            break
        print("  use the form #0e6ba8")
    b["logo"] = _ask("Logo file (svg/png/jpg/webp, under 512 KB; blank for none)", b["logo"])
    b["report_footer"] = _ask("Report footer text", b["report_footer"])
    validate(cfg)
    Brand(b, base)  # fail now, not at start-up, if the logo path is wrong
    save(cfg, path)
    extra = "" if os.path.abspath(path) == DEFAULT_PATH else f" --config {path}"
    print(f"\nSaved {path} (mode 600). Start with:  python3 netaudit_web.py{extra}")
    return path
