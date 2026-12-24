"""
moreinfo - device details a configuration file doesn't contain, and how to get them.

Some checks need facts that are not in an exported configuration: the hardware model (NVD files
small-business switch vulnerabilities per model), or the exact release when the config only names the
train. For each platform this module says which details are missing, why they matter, which command
shows them, and extracts them from that command's pasted output.

    needs(platform, report, extra) -> [ {key, label, why, how, commands, placeholder, value, needed_for} ]
    extract(platform, text)        -> {"model": "...", "version": "..."}   (from 'show version' etc.)
    cpe_candidates(platform, extra) -> ["vendor:product", ...] to query NVD with
"""
import re
from typing import Dict, List

# per platform: the details we may ask for, and how to read them from command output
SPEC: Dict[str, dict] = {
    "cisco_sb": {
        "commands": ["show version", "show system"],
        "fields": {
            "model": {
                "label": "Model",
                "why": "NVD records vulnerabilities for these switches per model, so the firmware can't be checked "
                       "without it.",
                "how": "Run 'show version' or 'show system' and paste the output below, or read the label on the "
                       "switch (for example SG350-28P-K9 or CBS350-24P-4G).",
                "placeholder": "SG350-28P",
                "needed_for": "Firmware vulnerability check",
            },
        },
        "parse": {
            "model": [r"\b((?:SG|SF|SX|CBS|C1200|C1300)\d{0,4}[A-Z]{0,2}-\d{1,2}[A-Z0-9-]*)\b"],
            "version": [r"(?:SW version|Version|Active-image.*?Version)\s*:?\s*(\d+\.\d+\.\d+\.\d+)"],
        },
    },
    "cisco_ios": {
        "commands": ["show version"],
        "fields": {
            "version": {
                "label": "Exact release",
                "why": "The configuration only names the software train (e.g. 15.2), but Cisco lists vulnerabilities "
                       "per exact release.",
                "how": "Run 'show version' and paste the first lines below, or type the release (e.g. 15.2(7)E8 or 17.9.4a).",
                "placeholder": "15.2(7)E8",
                "needed_for": "Firmware vulnerability check",
            },
        },
        "parse": {
            "version": [r"Cisco IOS[^\n]*Software[^\n]*?Version\s+([0-9][\w.()]+)", r"\bVersion\s+(\d+\.\d+[\w.()]*)"],
            "model": [r"cisco\s+(\S+)\s+\([^)]*\)\s+processor", r"Model [Nn]umber\s*:\s*(\S+)"],
        },
    },
    "huawei_vrp": {
        "commands": ["display version"],
        "fields": {
            "version": {
                "label": "Exact release",
                "why": "Huawei lists vulnerabilities per release (e.g. V200R019C10SPC500).",
                "how": "Run 'display version' and paste the output below.",
                "placeholder": "V200R019C10SPC500",
                "needed_for": "Firmware vulnerability check",
            },
        },
        "parse": {"version": [r"\((?:\w+\s+)?(V\d{3}R\d{3}\w*)\)", r"Version [\d.]+ \((?:\w+ )?(V\d{3}R\d{3}\w*)\)"],
                  "model": [r"(?:HUAWEI|Quidway)\s+(\S+)\s+(?:Routing Switch|Terminal|uptime)"]},
    },
    "panos": {
        "commands": ["show system info"],
        "fields": {
            "version": {
                "label": "Exact PAN-OS release",
                "why": "The exported configuration records only the major version; advisories list exact "
                       "releases (e.g. 10.2.9-h1).",
                "how": "Run 'show system info' and paste the output below, or type the release from Dashboard > General.",
                "placeholder": "10.2.9-h1",
                "needed_for": "Firmware vulnerability check",
            },
        },
        "parse": {"version": [r"sw-version:\s*(\S+)"], "model": [r"model:\s*(\S+)"]},
    },
    "checkpoint_gaia": {
        "commands": ["show version all"],
        "fields": {"version": {"label": "Gaia release", "why": "Needed to match Check Point advisories.",
                               "how": "Run 'show version all' (clish) and paste the output below.",
                               "placeholder": "R81.20", "needed_for": "Firmware vulnerability check"}},
        "parse": {"version": [r"Product version\s+Check Point Gaia\s+(R\d+(?:\.\d+)?)", r"\b(R\d{2}(?:\.\d{1,2})?)\b"]},
    },
    "cisco_wlc": {
        "commands": ["show sysinfo"],
        "fields": {"version": {"label": "Exact release", "why": "Needed to match Cisco advisories.",
                               "how": "Run 'show sysinfo' and paste the output below.",
                               "placeholder": "8.10.185.0", "needed_for": "Firmware vulnerability check"}},
        "parse": {"version": [r"Product Version\.+\s*(\S+)"]},
    },
    "pfsense": {
        "commands": [],
        "fields": {"version": {"label": "Release", "why": "pfSense backups don't record the release.",
                               "how": "Read it from Status > Dashboard (e.g. 2.7.2 or 24.11).",
                               "placeholder": "2.7.2", "needed_for": "Firmware vulnerability check"}},
        "parse": {"version": [r"(\d+\.\d+(?:\.\d+)?)-RELEASE", r"Version\s+(\d+\.\d+(?:\.\d+)?)"]},
    },
}
SPEC["realtek_router"] = {
    "commands": [],
    "fields": {
        "manufacturer": {
            "label": "Manufacturer",
            "why": "ISP firmware isn't listed in NVD, but the router's manufacturer and model are: with them, the "
                   "known vulnerabilities for this hardware can be listed.",
            "how": "Read it from the label under the router, or the router's Status > Device Information page.",
            "placeholder": "e.g. TP-Link, D-Link, Syrotech, Netlink",
            "needed_for": "Firmware vulnerability check",
        },
        "model": {
            "label": "Model",
            "why": "NVD records vulnerabilities per router model.",
            "how": "The model number on the same label or status page (not the ISP's name for the plan).",
            "placeholder": "e.g. the model printed on the label",
            "needed_for": "Firmware vulnerability check",
        },
    },
    "paste_hint": "Copy the text of the router's Status / Device Information page and paste it here.",
    "parse": {
        "manufacturer": [r"(?:Manufacturer|Vendor(?: Name)?|Brand)\s*[:=\t]\s*([^\r\n\t]{2,40})"],
        "model": [r"(?:Model(?: Name| Number| No\.?)?|Product(?: Name| Class)?|Device Model)\s*[:=\t]\s*([^\r\n\t]{2,40})"],
    },
}
SPEC["aruba_instant_on"] = {
    "commands": [],
    "fields": {
        "model": {
            "label": "Switch model",
            "why": "NVD lists Instant On vulnerabilities per switch model. The configuration normally names it on "
                   "its 'SKU Description' line, which this file doesn't have. HPE advisories for the switch series "
                   "are still checked without it.",
            "how": "Copy the model name from the Instant On app or web UI (Device > Overview), or from the label on "
                   "the switch, as HPE writes it, e.g. 1930 24G 4SFP/SFP+ or 1960 24G 2XGT 2SFP+.",
            "placeholder": "1930 24G 4SFP/SFP+",
            "needed_for": "Firmware vulnerability check",
        },
    },
    "paste_hint": "Paste the device details text from the Instant On web UI, or type the model.",
    "parse": {
        "model": [r"Instant On\s+(1[89]\d0\s+[^\r\n\"]*?)(?:\s+Switch\b|\s+J[A-Z]\d{3}[A-Z]\b|[\"\r\n]|$)",
                  r"\b(1[89]\d0\s+\d+G\b[^\r\n\"]*?)(?:\s+Switch\b|\s+J[A-Z]\d{3}[A-Z]\b|[\"\r\n]|$)"],
        "version": [r"(?:Software|Firmware)(?: version)?\s*[:=]?\s*(\d+\.\d+\.\d+(?:\.\d+)?)"],
    },
}
VENDOR_ALIASES = {"tplink": "tp-link", "tp link": "tp-link", "dlink": "d-link", "d link": "d-link",
                  "zte corporation": "zte", "huawei technologies": "huawei", "nokia solutions": "nokia",
                  "tenda technology": "tenda", "netlink ict": "netlink", "digisol systems": "digisol"}
GENERIC_VERSION = {
    "label": "Firmware version",
    "why": "The configuration doesn't record which firmware the device runs.",
    "how": "Read it from the device's status page or 'show version', or paste that output below.",
    "placeholder": "e.g. 7.2.5",
    "needed_for": "Firmware vulnerability check",
}
SB_SUFFIX = re.compile(r"(?:-(?:k9|eu|uk|na|cn|in|au|br|jp|ar|ww|e|a|k8))+$")


def _clean_model(m: str) -> str:
    return SB_SUFFIX.sub("", (m or "").strip().lower().replace(" ", ""))


def sb_family(version: str) -> str:
    """Cisco small-business switch family from the firmware train (the config never names the model)."""
    m = re.match(r"(\d+)\.(\d+)", version or "")
    if not m:
        return ""
    major, minor = int(m.group(1)), int(m.group(2))
    if major == 1:
        return "Sx200/Sx300/Sx500 series (e.g. SG300-28P, SF300-24)"
    if major == 2:
        return "Sx250/Sx350/SG350X/Sx550X series (e.g. SG350-28P, SG350X-24, SG550X-48)"
    if major == 3:
        return "Cisco Business CBS250/CBS350 series (e.g. CBS350-24P-4G)"
    if major == 4:
        return "Catalyst 1200/1300 series (e.g. C1300-24P-4G)"
    return ""


def needs(platform: str, report, extra: Dict[str, str], version_hint: str = "") -> List[dict]:
    """Details still missing for this device (empty list when nothing more is needed)."""
    spec = SPEC.get(platform, {})
    out = []
    version = (extra.get("version") or getattr(report, "version", "") or "").strip()
    for key, f in spec.get("fields", {}).items():
        value = (extra.get(key) or "").strip()
        if key == "version":
            missing = not version or (platform == "cisco_ios" and not re.search(r"\(|\d+\.\d+\.\d+", version))
            if not missing:
                continue
            value = version
        elif value:
            continue
        item = {"key": key, **f, "commands": spec.get("commands", []), "value": value,
                "paste_hint": spec.get("paste_hint", "")}
        if platform == "cisco_sb" and key == "model" and sb_family(version):
            item["how"] = f"Firmware {version} is the {sb_family(version)} software, so the model is one of those. " \
                          + item["how"]
        out.append(item)
    if not spec and not version and platform != "openvswitch":
        out.append({"key": "version", **GENERIC_VERSION, "how": version_hint or GENERIC_VERSION["how"],
                    "commands": [], "value": ""})
    return out


def extract(platform: str, text: str) -> Dict[str, str]:
    """Pull model / version out of pasted command output."""
    found: Dict[str, str] = {}
    rules = SPEC.get(platform, {}).get("parse", {})
    for key, patterns in rules.items():
        for rx in patterns:
            m = re.search(rx, text or "", re.I)
            if m:
                found[key] = m.group(1).strip()
                break
    if "model" in found and platform == "cisco_sb":
        found["model"] = found["model"].upper()
    return {k: v.strip(" .,;") for k, v in found.items()}


def _nvd_name(s: str) -> str:
    return re.sub(r"[^a-z0-9_.\-]+", "_", s.strip().lower()).strip("_")


def cpe_candidates(platform: str, extra: Dict[str, str]) -> List[str]:
    """NVD vendor:product names to query for this device (several when NVD uses more than one naming)."""
    model = _clean_model(extra.get("model", ""))
    if platform == "cisco_sb" and model:
        out = [f"cisco:{model}_firmware"]
        m = re.match(r"cbs(\d{3}.*)", model)
        if m:
            out.append(f"cisco:business_{m.group(1)}_firmware")
        return out
    if platform == "aruba_instant_on":
        name = io_product(extra.get("model", ""))
        return [f"hpe:{name}"] if name else []
    if platform == "realtek_router" and model and extra.get("manufacturer"):
        vendor = extra["manufacturer"].strip().lower()
        vendor = _nvd_name(VENDOR_ALIASES.get(vendor, vendor))
        name = _nvd_name(extra["model"])
        names = [name] + ([name.replace("-", "_")] if "-" in name else [])
        return [f"{vendor}:{n}{suffix}" for n in names for suffix in ("_firmware", "")]
    return []


def io_product(model: str) -> str:
    """NVD product name of an Instant On switch's firmware, as NVD files it under vendor 'hpe':
    '1930 24G 4SFP/SFP+' -> 'aruba_instant_on_1930_24g_4sfp\\/sfp\\+_firmware' (CPE escapes / and +)."""
    m = (model or "").strip().strip('"')
    m = re.sub(r"^(?:hpe\s+|aruba\s+)?(?:networking\s+)?(?:instant\s+on\s+)?", "", m, flags=re.I)
    m = re.sub(r"\s+switch\b.*$|\s+J[A-Z]\d{3}[A-Z]\b.*$", "", m, flags=re.I).strip()
    if not re.match(r"1[89]\d0\b", m):
        return ""
    m = re.sub(r"\s+", "_", m.lower())
    m = re.sub(r"([/+])", r"\\\1", m)
    return f"aruba_instant_on_{m}_firmware"


MODEL_FIRST = {"cisco_sb", "realtek_router"}      # NVD can only be queried once the model is known


def any_version(platform: str) -> bool:
    """True where the running version can't be compared with NVD's (ISP-built firmware)."""
    return platform == "realtek_router"
