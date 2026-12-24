"""
Command line: OT asset discovery from packet captures, without the web workbench.

    python3 -m otdiscovery capture.pcapng [more captures] --pdf report.pdf --xlsx report.xlsx
    python3 -m otdiscovery line2.pcap --settings ot-settings.json --json result.json

--settings takes the same JSON the workbench's Administration > OT discovery page saves
(zones, authorized masters, thresholds...). Prints a summary and the findings to the terminal.
"""
import argparse
import json
import os
import sys
import time

from . import __version__, model, report, rules, service, vulns

SEV = ["critical", "high", "medium", "low", "info"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python3 -m otdiscovery", description="Passive OT asset discovery from captures")
    ap.add_argument("captures", nargs="+", help="pcap or pcapng files (gzip-compressed is fine)")
    ap.add_argument("--settings", help="settings JSON (zones, authorized masters, thresholds, overrides)")
    ap.add_argument("--baseline", help="baseline JSON saved by the workbench, to report new devices and paths")
    ap.add_argument("--pdf", help="write a PDF report here")
    ap.add_argument("--xlsx", help="write an Excel workbook here")
    ap.add_argument("--html", help="write an HTML report here")
    ap.add_argument("--json", help="write the full result as JSON here")
    ap.add_argument("--customer", default="", help="customer name for the reports")
    ap.add_argument("--no-vulns", action="store_true", help="skip the firmware vulnerability check")
    ap.add_argument("--offline", action="store_true", help="use cached vulnerability feeds only")
    ap.add_argument("--feed-cache", default=os.path.join(os.path.expanduser("~"), ".netaudit", "feeds", "ot"))
    a = ap.parse_args(argv)

    try:
        settings = service.validate(json.load(open(a.settings, encoding="utf-8"))) if a.settings else service.validate({})
        baseline = json.load(open(a.baseline, encoding="utf-8")) if a.baseline else {}
    except (OSError, ValueError, service.SettingsError) as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2
    an = model.Analyzer(settings)
    t0 = time.time()
    for path in a.captures:
        try:
            an.read_file(path, os.path.basename(path))
        except (OSError, model.pcap.CaptureError) as exc:
            print(f"[!] {path}: {exc}", file=sys.stderr)
            return 2
    inv = an.finish()
    findings = rules.evaluate(inv, an, settings, baseline)
    vl, vnotes = [], []
    if not a.no_vulns:
        try:
            vl, vnotes = vulns.assess(vulns.store_for(a.feed_cache, a.offline), inv["assets"])
        except Exception as exc:  # noqa: BLE001 - feeds are optional
            vnotes = [{"asset": "", "note": f"vulnerability check skipped: {exc}"}]
    job = {"id": "cli", "user": os.environ.get("USER", "cli"), "created": time.time(), "note": "",
           "files": [{"name": os.path.basename(p), "bytes": os.path.getsize(p), "format": model.pcap.kind(p)}
                     for p in a.captures]}
    res = service.build_result(job, an, inv, findings, vl, vnotes, settings, baseline)
    s = res["summary"]
    print(f"otdiscovery {__version__}: {s['packets']:,} packets in {time.time() - t0:.1f}s, "
          f"{s['assets']} devices ({s['ot_assets']} OT), {s['finding_total']} findings, "
          f"{s['vulnerabilities']} CVEs ({s['kev']} known exploited)")
    for f in res["findings"]:
        techs = ", ".join(t["id"] for t in f["techniques"])
        print(f"  [{f['severity']:>8}] {f['check_id']:<13} {f['title']}{'  (' + techs + ')' if techs else ''}")
    outputs = ((a.pdf, lambda: report.pdf(res, a.customer)), (a.xlsx, lambda: report.excel(res)),
               (a.html, lambda: report.page(res, a.customer).encode()),
               (a.json, lambda: json.dumps(res, indent=1, default=str).encode()))
    for path, make in outputs:
        if path:
            with open(path, "wb") as fh:
                fh.write(make())
            print(f"wrote {path}")
    worst = min((SEV.index(f["severity"]) for f in res["findings"]), default=4)
    return 1 if worst <= 1 else 0


if __name__ == "__main__":
    sys.exit(main())
