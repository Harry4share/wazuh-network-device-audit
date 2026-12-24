"""
xlsx - minimal Excel (.xlsx) writer, standard library only.

    workbook([(sheet name, [column names], [[cell, ...], ...], [column widths]), ...]) -> bytes

Cells are written as inline strings or numbers (never formulas, so a value like "=cmd" from a config
file is shown as text). Each sheet gets a bold, frozen header row and an autofilter.
"""
import io
import re
import zipfile
from typing import List, Optional, Sequence, Tuple
from xml.sax.saxutils import escape

_BAD = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def _col(n: int) -> str:
    s = ""
    n += 1
    while n:
        n, r = divmod(n - 1, 26)
        s = chr(65 + r) + s
    return s


def _cell(ref: str, v, style: int = 0) -> str:
    st = f' s="{style}"' if style else ""
    if isinstance(v, bool):
        v = "yes" if v else "no"
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return f'<c r="{ref}"{st}><v>{v}</v></c>'
    text = _BAD.sub("", "" if v is None else str(v))[:32000]
    return f'<c r="{ref}" t="inlineStr"{st}><is><t xml:space="preserve">{escape(text)}</t></is></c>'


def _sheet(cols: Sequence[str], rows: Sequence[Sequence], widths: Optional[Sequence[float]]) -> str:
    out = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
           '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
           '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" '
           'state="frozen"/></sheetView></sheetViews>']
    if widths:
        out.append("<cols>" + "".join(f'<col min="{i + 1}" max="{i + 1}" width="{w}" customWidth="1"/>'
                                      for i, w in enumerate(widths)) + "</cols>")
    out.append("<sheetData>")
    out.append('<row r="1">' + "".join(_cell(f"{_col(i)}1", c, 1) for i, c in enumerate(cols)) + "</row>")
    for r, row in enumerate(rows, 2):
        out.append(f'<row r="{r}">' + "".join(_cell(f"{_col(i)}{r}", v, 2) for i, v in enumerate(row)) + "</row>")
    out.append("</sheetData>")
    if cols:
        out.append(f'<autoFilter ref="A1:{_col(len(cols) - 1)}{max(1, len(rows) + 1)}"/>')
    out.append("</worksheet>")
    return "".join(out)


STYLES = ('<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
          '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
          '<fonts count="2"><font><sz val="10"/><name val="Calibri"/></font>'
          '<font><b/><sz val="10"/><name val="Calibri"/></font></fonts>'
          '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'
          '<fill><patternFill patternType="solid"><fgColor rgb="FFE8EEF4"/><bgColor indexed="64"/></patternFill></fill></fills>'
          '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
          '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
          '<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
          '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'
          '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1">'
          '<alignment vertical="top" wrapText="1"/></xf></cellXfs>'
          '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>')


def workbook(sheets: List[Tuple[str, Sequence[str], Sequence[Sequence], Optional[Sequence[float]]]]) -> bytes:
    buf = io.BytesIO()
    names = []
    for name, *_ in sheets:
        n = re.sub(r"[\[\]:*?/\\]", " ", name)[:31] or "Sheet"
        while n in names:
            n = (n[:28] + f" {len(names)}")[:31]
        names.append(n)
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.'
                   'spreadsheetml.sheet.main+xml"/>'
                   '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.'
                   'spreadsheetml.styles+xml"/>'
                   + "".join(f'<Override PartName="/xl/worksheets/sheet{i + 1}.xml" ContentType="application/'
                             f'vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' for i in range(len(sheets)))
                   + "</Types>")
        z.writestr("_rels/.rels",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/'
                   'officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr("xl/workbook.xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                   'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
                   + "".join(f'<sheet name="{escape(n)}" sheetId="{i + 1}" r:id="rId{i + 1}"/>' for i, n in enumerate(names))
                   + "</sheets>"
                   + "<definedNames>" + "".join(
                       f'<definedName name="_xlnm._FilterDatabase" localSheetId="{i}" hidden="1">'
                       f"'{escape(n)}'!$A$1:${_col(max(0, len(sheets[i][1]) - 1))}${max(1, len(sheets[i][2]) + 1)}"
                       "</definedName>" for i, n in enumerate(names)) + "</definedNames></workbook>")
        z.writestr("xl/_rels/workbook.xml.rels",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   + "".join(f'<Relationship Id="rId{i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
                             f'relationships/worksheet" Target="worksheets/sheet{i + 1}.xml"/>' for i in range(len(sheets)))
                   + f'<Relationship Id="rId{len(sheets) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/'
                     f'2006/relationships/styles" Target="styles.xml"/></Relationships>')
        z.writestr("xl/styles.xml", STYLES)
        for i, (_, cols, rows, widths) in enumerate(sheets):
            z.writestr(f"xl/worksheets/sheet{i + 1}.xml", _sheet(cols, rows, widths))
    return buf.getvalue()


def audit_workbook(reports) -> bytes:
    """Findings, checks performed, vulnerabilities, coverage and accepted risks for a set of DeviceReports."""
    names = {"nist": "NIST", "pci": "PCI DSS", "iso": "ISO 27001", "cis": "CIS"}
    fnd, chk, vul, cov, acc = [], [], [], [], []
    for r in reports:
        for f in r.findings:
            a = f.accepted or {}
            fnd.append([r.hostname, r.vendor, f.severity, f.check_id, f.category, f.title, f.evidence_full(),
                        f.recommendation, f.line or "",
                        "; ".join(f"{names.get(k, k)} {', '.join(v)}" for k, v in (f.controls or {}).items()),
                        ("expired " if a.get("expired") else "") + (f"until {a.get('expires')} ({a.get('owner')})" if a else ""),
                        f.fix or ""])
            if a:
                acc.append([r.hostname, f.check_id, f.title, a.get("owner", ""), a.get("expires", ""),
                            "expired" if a.get("expired") else "valid", a.get("reason", "")])
        for c in getattr(r, "checks", None) or []:
            chk.append([r.hostname, c["id"], c["title"], "Issue" if c["result"] == "issue" else "No issue"])
        for v in r.vulns or []:
            vul.append([r.hostname, r.version, v.get("id", ""), v.get("score") or "", v.get("priority", ""),
                        "yes" if v.get("kev") else "", v.get("epss") or "", v.get("fixed_in") or "",
                        v.get("summary", "")[:2000], v.get("remediation", "")[:2000], v.get("source", "NVD")])
        for c in getattr(r, "coverage", None) or []:
            cov.append([r.hostname, c.get("label", ""), c.get("status", ""), c.get("detail", "")])
    sheets = [
        ("Findings", ["Device", "Platform", "Severity", "Check", "Category", "Finding", "Evidence", "Recommendation",
                      "Line", "Standards", "Accepted", "Suggested configuration"], fnd,
         [18, 14, 10, 13, 16, 50, 50, 50, 6, 30, 22, 40]),
        ("Checks performed", ["Device", "Check", "What it looks for", "Result"], chk, [18, 13, 70, 10]),
        ("Vulnerabilities", ["Device", "Firmware", "CVE", "CVSS", "Priority", "CISA KEV", "EPSS", "Fixed in",
                             "Summary", "Remediation", "Source"], vul, [18, 14, 16, 6, 11, 9, 8, 14, 60, 50, 28]),
        ("Coverage", ["Device", "Area", "Result", "Detail"], cov, [18, 30, 14, 70]),
    ]
    if acc:
        sheets.append(("Accepted risks", ["Device", "Check", "Finding", "Owner", "Expires", "Status", "Reason"], acc,
                       [18, 13, 50, 18, 11, 9, 50]))
    return workbook(sheets)
