#!/usr/bin/env python3
"""List the setting NAMES in a SonicWall export (.zip / .exp / decoded), never the values.
Safe to share for parser tuning:  python3 tools/sonicwall_keys.py export.zip > keys.txt"""
import os
import re
import signal
import sys

signal.signal(signal.SIGPIPE, signal.SIG_DFL)  # quiet exit when piped into head

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import platforms  # noqa: E402

data = open(sys.argv[1], "rb").read()
text = platforms.unwrap_bytes(data) if data[:2] == b"PK" else data.decode("latin-1")
cfg = platforms.SonicCfg(text or "")
if not cfg.flat:
    sys.exit("Not a SonicWall export (or it could not be decoded).")
names = sorted({re.sub(r"_\d+$", "_N", k) for k in cfg.flat})
print(f"# {len(cfg.flat)} settings, {len(names)} distinct key names (values omitted)")
print("\n".join(names))
