#!/usr/bin/env python3
"""
build_ot_refdata.py - regenerate the reference tables in otdiscovery/data/.

Sources (run on a machine that has them; the add-on itself needs neither at run time):
  * Wireshark's tshark (-G manuf, -G values): IEEE OUI registry, ODVA CIP vendor IDs and
    device types, ASHRAE BACnet vendor IDs - these are public registry assignments
  * MITRE ATT&CK for ICS (STIX bundle ics-attack/ics-attack.json from github.com/mitre/cti)

Usage:
    python3 tools/build_ot_refdata.py --attack /path/to/cti/ics-attack/ics-attack.json
"""
import argparse
import datetime
import gzip
import json
import os
import subprocess

OUT = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "otdiscovery", "data")


def tshark(*args) -> str:
    return subprocess.run(["tshark", *args], capture_output=True, text=True, check=True).stdout


def values(dump: str, field: str) -> dict:
    out = {}
    for line in dump.splitlines():
        p = line.split("\t")
        if len(p) >= 4 and p[0] == "V" and p[1] == field:
            out[str(int(p[2], 0))] = p[3].strip()
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attack", required=True, help="ics-attack.json from github.com/mitre/cti")
    a = ap.parse_args()
    os.makedirs(OUT, exist_ok=True)
    version = tshark("-v").splitlines()[0]
    dump = tshark("-G", "values")
    tables = {
        "cip_vendor": values(dump, "cip.id.vendor_id"),
        "cip_device_type": values(dump, "cip.id.device_type"),
        "bacnet_vendor": values(dump, "bacapp.vendor_identifier"),
    }
    oui = []
    for line in tshark("-G", "manuf").splitlines():
        p = [x.strip() for x in line.split("\t")]
        if len(p) >= 3 and len(p[0]) == 8:
            oui.append(f"{p[0].replace(':', '').upper()}\t{p[2] or p[1]}")
    with gzip.open(os.path.join(OUT, "oui.tsv.gz"), "wt", encoding="utf-8") as fh:
        fh.write("\n".join(sorted(oui)) + "\n")
    bundle = json.load(open(a.attack, encoding="utf-8"))
    attack = {}
    for o in bundle["objects"]:
        if o.get("type") == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated"):
            ref = next(r for r in o["external_references"] if r.get("source_name") == "mitre-attack")
            attack[ref["external_id"]] = {"name": o["name"], "url": ref.get("url", "")}
    tables["attack_ics"] = attack
    tables["_source"] = {"generated": datetime.date.today().isoformat(), "tshark": version,
                         "attack": "MITRE ATT&CK for ICS, github.com/mitre/cti ics-attack.json",
                         "oui_entries": len(oui)}
    with open(os.path.join(OUT, "tables.json"), "w", encoding="utf-8") as fh:
        json.dump(tables, fh, indent=0, sort_keys=True)
    print(f"wrote {len(oui)} OUIs, {len(tables['cip_vendor'])} CIP vendors, "
          f"{len(tables['bacnet_vendor'])} BACnet vendors, {len(attack)} ATT&CK for ICS techniques")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
