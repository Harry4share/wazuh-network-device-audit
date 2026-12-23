"""
pdfreport - PDF version of the netaudit report, standard library only.

    import pdfreport
    data = pdfreport.render_pdf(reports, "2026-12-22 10:00 UTC", brand)   # -> bytes

Uses the PDF base-14 fonts (Helvetica, Courier), so nothing is embedded except the branding logo
(PNG or JPEG; SVG/WebP/GIF logos are left out of the PDF). Text outside Windows-1252 is transliterated.
"""
import re
import struct
import zlib
from collections import defaultdict
from typing import Dict, List, Optional, Tuple

PAGE_W, PAGE_H = 595.28, 841.89          # A4 in points
MARGIN = 46
CONTENT_W = PAGE_W - 2 * MARGIN
TOP = PAGE_H - 64                        # below the running header
BOTTOM = 56                              # above the footer

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
SEV_COLOR = {"critical": "#b4232c", "high": "#c2410c", "medium": "#a16207", "low": "#2f6f9f", "info": "#6b7280"}
INK, MUTED, RULE, SOFT, CODE_BG = "#16202a", "#5b6672", "#d5dbe1", "#f3f5f7", "#f1f3f5"

# Glyph widths (1/1000 em) for ASCII 32..126; other characters use 556.
_HELV = [278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + [
    278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722,
    778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556, 556, 500,
    556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500,
    500, 500, 334, 260, 334, 584]
_HELV_B = [278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + [
    333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722,
    778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556, 611, 556,
    611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778, 556,
    556, 500, 389, 280, 389, 584]
FONTS = {"F1": ("Helvetica", _HELV), "F2": ("Helvetica-Bold", _HELV_B), "F3": ("Courier", None)}
_TRANSLIT = {"\u2192": "->", "\u2190": "<-", "\u2265": ">=", "\u2264": "<=", "\u2260": "!=", "\u2713": "v",
             "\u2717": "x", "\u00a0": " ", "\u2009": " ", "\u202f": " ", "\u2212": "-", "\u2011": "-"}


def _clean(s) -> str:
    s = "" if s is None else str(s)
    for k, v in _TRANSLIT.items():
        s = s.replace(k, v)
    s = s.replace("\t", "    ").replace("\r", "")
    return s.encode("cp1252", errors="replace").decode("cp1252")


def text_width(s: str, font: str, size: float) -> float:
    if font == "F3":
        return len(s) * 0.6 * size
    table = FONTS[font][1]
    return sum(table[ord(ch) - 32] if 32 <= ord(ch) <= 126 else 556 for ch in s) * size / 1000


def wrap(s: str, font: str, size: float, width: float) -> List[str]:
    out = []
    for para in _clean(s).split("\n"):
        if font == "F3":
            n = max(8, int(width / (0.6 * size)))
            indent = re.match(r"\s*", para).group(0)[: n // 2]
            line = ""
            for word in re.split(r"(\s+)", para):
                if not word:
                    continue
                if len(line) + len(word) <= n or not line.strip():
                    line += word
                    while len(line) > n:
                        out.append(line[:n])
                        line = indent + "  " + line[n:]
                else:
                    out.append(line.rstrip())
                    line = indent + "  " + word.lstrip()
            out.append(line.rstrip())
            continue
        line = ""
        for word in re.split(r"(\s+)", para):
            if not word:
                continue
            if line and text_width(line + word, font, size) <= width:
                line += word
                continue
            if line.strip():
                out.append(line.rstrip())
            line = ""
            word = word.strip()
            while word and text_width(word, font, size) > width:      # a token longer than the line
                cut = len(word)
                while cut > 1 and text_width(word[:cut], font, size) > width:
                    cut -= 1
                out.append(word[:cut])
                word = word[cut:]
            line = word
        out.append(line.rstrip())
    return out


def _rgb(hexcol: str) -> Tuple[float, float, float]:
    h = hexcol.lstrip("#")
    return tuple(int(h[i:i + 2], 16) / 255 for i in (0, 2, 4))


def _esc(s: str) -> bytes:
    raw = _clean(s).encode("cp1252", errors="replace")
    out = bytearray()
    for b in raw:
        if b in (0x28, 0x29, 0x5C):
            out += b"\\" + bytes([b])
        elif b < 32 or b > 126:
            out += f"\\{b:03o}".encode()
        else:
            out.append(b)
    return bytes(out)


# --------------------------------------------------------------------------- #
# Images (logo)
# --------------------------------------------------------------------------- #
def _jpeg(data: bytes) -> Optional[dict]:
    i = 2
    while i + 9 < len(data):
        if data[i] != 0xFF:
            i += 1
            continue
        marker = data[i + 1]
        if marker in (0xC0, 0xC1, 0xC2):
            h, w, comps = struct.unpack(">HHB", data[i + 5:i + 10])
            cs = {1: "/DeviceGray", 3: "/DeviceRGB"}.get(comps)
            return {"w": w, "h": h, "cs": cs, "bpc": 8, "filter": "/DCTDecode", "data": data} if cs else None
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            i += 2
            continue
        i += 2 + struct.unpack(">H", data[i + 2:i + 4])[0]
    return None


def _png(data: bytes) -> Optional[dict]:
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    pos, idat, plte, trns = 8, b"", b"", b""
    w = h = depth = ctype = interlace = 0
    while pos + 8 <= len(data):
        ln, typ = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + ln]
        if typ == b"IHDR":
            w, h, depth, ctype, _, _, interlace = struct.unpack(">IIBBBBB", body)
        elif typ == b"IDAT":
            idat += body
        elif typ == b"PLTE":
            plte = body
        elif typ == b"tRNS":
            trns = body
        elif typ == b"IEND":
            break
        pos += 12 + ln
    if not w or interlace or w * h > 4_000_000:
        return None
    chans = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}.get(ctype)
    if chans is None or depth not in (1, 2, 4, 8, 16):
        return None
    raw = zlib.decompress(idat)
    bpp = max(1, chans * depth // 8)
    stride = (w * chans * depth + 7) // 8
    rows, prev, p = [], bytearray(stride), 0
    for _ in range(h):
        f, line = raw[p], bytearray(raw[p + 1:p + 1 + stride])
        p += 1 + stride
        for i in range(stride):
            a = line[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            if f == 1:
                line[i] = (line[i] + a) & 255
            elif f == 2:
                line[i] = (line[i] + b) & 255
            elif f == 3:
                line[i] = (line[i] + ((a + b) >> 1)) & 255
            elif f == 4:
                pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        rows.append(line)
        prev = line

    def samples(line):
        if depth == 8:
            return line
        if depth == 16:
            return line[0::2]
        per, mask, out = 8 // depth, (1 << depth) - 1, bytearray()
        for byte in line:
            for k in range(per):
                out.append((byte >> (8 - depth * (k + 1))) & mask)
        return out[:w * chans]

    rgb, alpha = bytearray(), bytearray()
    scale = 255 // ((1 << depth) - 1) if depth < 8 else 1
    for line in rows:
        s = samples(line)
        for x in range(w):
            if ctype == 3:
                idx = s[x]
                rgb += plte[idx * 3:idx * 3 + 3] or b"\0\0\0"
                alpha.append(trns[idx] if idx < len(trns) else 255)
            elif ctype == 0:
                g = s[x] * scale
                rgb += bytes((g, g, g))
                alpha.append(255)
            elif ctype == 4:
                g = s[2 * x]
                rgb += bytes((g, g, g))
                alpha.append(s[2 * x + 1])
            elif ctype == 2:
                rgb += bytes(s[3 * x:3 * x + 3])
                alpha.append(255)
            else:
                rgb += bytes(s[4 * x:4 * x + 3])
                alpha.append(s[4 * x + 3])
    img = {"w": w, "h": h, "cs": "/DeviceRGB", "bpc": 8, "filter": "/FlateDecode", "data": zlib.compress(bytes(rgb))}
    if any(a != 255 for a in alpha):
        img["smask"] = zlib.compress(bytes(alpha))
    return img


def load_image(data: bytes) -> Optional[dict]:
    try:
        if data[:3] == b"\xff\xd8\xff":
            return _jpeg(data)
        return _png(data)
    except (zlib.error, struct.error, IndexError, ValueError):
        return None


# --------------------------------------------------------------------------- #
# Document builder
# --------------------------------------------------------------------------- #
class Doc:
    def __init__(self, accent: str):
        self.accent = accent
        self.pages: List[dict] = []
        self.y = 0.0
        self.new_page()

    # ---- primitives
    def new_page(self):
        self.pages.append({"ops": [], "links": []})
        self.y = TOP

    @property
    def ops(self):
        return self.pages[-1]["ops"]

    def color(self, hexcol, stroke=False):
        r, g, b = _rgb(hexcol)
        self.ops.append(f"{r:.3f} {g:.3f} {b:.3f} {'RG' if stroke else 'rg'}".encode())

    def text(self, x, y, s, font="F1", size=10, col=INK):
        self.color(col)
        self.ops.append(b"BT /" + font.encode() + f" {size} Tf {x:.2f} {y:.2f} Td (".encode() + _esc(s) + b") Tj ET")

    def rect(self, x, y, w, h, fill=None, stroke=None, width=0.6):
        if fill:
            self.color(fill)
        if stroke:
            self.color(stroke, True)
            self.ops.append(f"{width} w".encode())
        op = "B" if fill and stroke else "f" if fill else "S"
        self.ops.append(f"{x:.2f} {y:.2f} {w:.2f} {h:.2f} re {op}".encode())

    def line(self, x1, y1, x2, y2, col=RULE, width=0.6):
        self.color(col, True)
        self.ops.append(f"{width} w {x1:.2f} {y1:.2f} m {x2:.2f} {y2:.2f} l S".encode())

    def link(self, x, y, w, h, url):
        self.pages[-1]["links"].append((x, y, w, h, url))

    def need(self, h):
        if self.y - h < BOTTOM:
            self.new_page()

    def gap(self, h):
        self.y -= h

    # ---- blocks
    def para(self, s, font="F1", size=9.5, col=INK, indent=0, leading=None, width=None):
        leading = leading or size * 1.35
        for ln in wrap(s, font, size, (width or CONTENT_W) - indent):
            self.need(leading)
            self.y -= leading
            self.text(MARGIN + indent, self.y + leading * 0.25, ln, font, size, col)

    def heading(self, s, size=15, rule=True):
        self.need(size * 2.2 + 30)
        self.y -= size * 1.5
        self.text(MARGIN, self.y, s, "F2", size, INK)
        if rule:
            self.y -= 6
            self.line(MARGIN, self.y, MARGIN + CONTENT_W, self.y, self.accent, 1.2)
        self.y -= 8

    def pill(self, x, y, label, col, size=7.5):
        w = text_width(label.upper(), "F2", size) + 10
        self.rect(x, y - 3, w, size + 6, fill=col)
        self.text(x + 5, y, label.upper(), "F2", size, "#ffffff")
        return w

    def code(self, s, indent=0, size=7.6):
        leading = size * 1.32
        lines = wrap(s, "F3", size, CONTENT_W - indent - 12)
        i = 0
        while i < len(lines):
            self.need(leading + 8)
            room = int((self.y - BOTTOM - 8) // leading)
            chunk = lines[i:i + max(1, room)]
            h = len(chunk) * leading + 8
            self.rect(MARGIN + indent, self.y - h, CONTENT_W - indent, h, fill=CODE_BG)
            yy = self.y - 4
            for ln in chunk:
                yy -= leading
                self.text(MARGIN + indent + 6, yy + leading * 0.25, ln, "F3", size, "#273340")
            self.y -= h
            i += len(chunk)

    def table(self, cols: List[Tuple[str, float]], rows: List[List], size=8.5, colors: Optional[List[List]] = None,
              links: Optional[List[List]] = None, pills: Optional[int] = None, indent: float = 0,
              bold: Optional[int] = None, zebra: bool = False):
        left, full = MARGIN + indent, CONTENT_W - indent
        widths = [w * full for _, w in cols]
        pad, leading = 4, size * 1.3

        def header():
            h = leading + 2 * pad
            self.need(h + leading + 2 * pad)
            self.rect(left, self.y - h, full, h, fill=SOFT)
            x = left
            for (name, _), w in zip(cols, widths):
                self.text(x + pad, self.y - pad - leading * 0.8, name, "F2", size - 0.5, MUTED)
                x += w
            self.y -= h

        header()
        for ri, row in enumerate(rows):
            cells = [wrap(str(c), "F2" if ci == bold else "F1", size, w - 2 * pad) if (pills is None or ci != pills)
                     else [str(c)] for ci, (c, w) in enumerate(zip(row, widths))]
            h = max(len(c) for c in cells) * leading + 2 * pad
            if self.y - h < BOTTOM:
                self.new_page()
                header()
            if zebra and ri % 2:
                self.rect(left, self.y - h, full, h, fill="#f8f9fa")
            x = left
            for ci, (lines, w) in enumerate(zip(cells, widths)):
                if pills is not None and ci == pills:
                    sev = lines[0]
                    self.pill(x + pad, self.y - pad - leading * 0.8, sev, SEV_COLOR.get(sev, MUTED), size - 1.5)
                else:
                    col = (colors[ri][ci] if colors and colors[ri][ci] else INK)
                    for li, ln in enumerate(lines):
                        yy = self.y - pad - leading * (li + 0.8)
                        self.text(x + pad, yy, ln, "F2" if ci == bold else "F1", size, col)
                        if links and links[ri][ci] and li == 0:
                            self.link(x + pad, yy - 2, text_width(ln, "F1", size), size + 2, links[ri][ci])
                x += w
            self.y -= h
            self.line(left, self.y, left + full, self.y)

    # ---- serialise
    def build(self, header_left: str, header_right: str, footer_left: str, logo: Optional[dict]) -> bytes:
        objs: List[bytes] = []

        def add(b: bytes) -> int:
            objs.append(b)
            return len(objs)

        font_ids = {k: add(f"<< /Type /Font /Subtype /Type1 /BaseFont /{name} /Encoding /WinAnsiEncoding >>".encode())
                    for k, (name, _) in FONTS.items()}
        img_id = None
        if logo:
            smask = ""
            if logo.get("smask"):
                sid = add(f"<< /Type /XObject /Subtype /Image /Width {logo['w']} /Height {logo['h']} /ColorSpace "
                          f"/DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length {len(logo['smask'])} >>\nstream\n"
                          .encode() + logo["smask"] + b"\nendstream")
                smask = f" /SMask {sid} 0 R"
            img_id = add(f"<< /Type /XObject /Subtype /Image /Width {logo['w']} /Height {logo['h']} /ColorSpace "
                         f"{logo['cs']} /BitsPerComponent {logo['bpc']} /Filter {logo['filter']}{smask} /Length "
                         f"{len(logo['data'])} >>\nstream\n".encode() + logo["data"] + b"\nendstream")
        res = "<< /Font << " + " ".join(f"/{k} {v} 0 R" for k, v in font_ids.items()) + " >>" + \
              (f" /XObject << /Im1 {img_id} 0 R >>" if img_id else "") + " >>"
        pages_id = len(objs) + 2 * len(self.pages) + sum(len(p["links"]) for p in self.pages) + 1
        kids, total = [], len(self.pages)
        for n, page in enumerate(self.pages, 1):
            extra = self._chrome(n, total, header_left, header_right, footer_left, logo if n == 1 else None, page)
            stream = zlib.compress(b"\n".join(page["ops"] + extra))
            cid = add(f"<< /Length {len(stream)} /Filter /FlateDecode >>\nstream\n".encode() + stream + b"\nendstream")
            annots = []
            for (x, y, w, h, url) in page["links"]:
                annots.append(add(f"<< /Type /Annot /Subtype /Link /Rect [{x:.2f} {y:.2f} {x + w:.2f} {y + h:.2f}] "
                                  f"/Border [0 0 0] /A << /S /URI /URI (".encode() + _esc(url) + b") >> >>"))
            ann = (" /Annots [" + " ".join(f"{a} 0 R" for a in annots) + "]") if annots else ""
            kids.append(add(f"<< /Type /Page /Parent {pages_id} 0 R /MediaBox [0 0 {PAGE_W} {PAGE_H}] "
                            f"/Resources {res} /Contents {cid} 0 R{ann} >>".encode()))
        real_pages_id = add(f"<< /Type /Pages /Kids [{' '.join(f'{k} 0 R' for k in kids)}] /Count {len(kids)} >>".encode())
        if real_pages_id != pages_id:          # fix up forward references if the estimate was off
            for i, k in enumerate(kids):
                objs[k - 1] = objs[k - 1].replace(f"/Parent {pages_id} 0 R".encode(), f"/Parent {real_pages_id} 0 R".encode())
        info = add(b"<< /Title (" + _esc(header_right) + b") /Producer (" + _esc(header_left) + b") >>")
        catalog = add(f"<< /Type /Catalog /Pages {real_pages_id} 0 R >>".encode())
        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for i, body in enumerate(objs, 1):
            offsets.append(len(out))
            out += f"{i} 0 obj\n".encode() + body + b"\nendobj\n"
        xref = len(out)
        out += f"xref\n0 {len(objs) + 1}\n0000000000 65535 f \n".encode()
        out += b"".join(f"{o:010d} 00000 n \n".encode() for o in offsets)
        out += f"trailer\n<< /Size {len(objs) + 1} /Root {catalog} 0 R /Info {info} 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
        return bytes(out)

    def _chrome(self, n, total, left, right, foot, logo, page) -> List[bytes]:
        saved = self.pages
        self.pages = [{"ops": [], "links": []}]
        if n > 1:
            self.text(MARGIN, PAGE_H - 34, left, "F2", 8, MUTED)
            self.text(MARGIN + CONTENT_W - text_width(_clean(right), "F1", 8), PAGE_H - 34, right, "F1", 8, MUTED)
            self.line(MARGIN, PAGE_H - 42, MARGIN + CONTENT_W, PAGE_H - 42)
        self.line(MARGIN, 40, MARGIN + CONTENT_W, 40)
        label = f"Page {n} of {total}"
        self.text(MARGIN + CONTENT_W - text_width(label, "F1", 8), 28, label, "F1", 8, MUTED)
        if foot:
            self.text(MARGIN, 28, wrap(foot, "F1", 8, CONTENT_W - 80)[0], "F1", 8, MUTED)
        ops = self.pages[0]["ops"]
        if logo:
            h = 34.0
            w = h * logo["w"] / logo["h"]
            if w > 170:
                w, h = 170.0, 170.0 * logo["h"] / logo["w"]
            ops.append(f"q {w:.2f} 0 0 {h:.2f} {MARGIN:.2f} {PAGE_H - 30 - h:.2f} cm /Im1 Do Q".encode())
        self.pages = saved
        return ops


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #
def _counts(r) -> Dict[str, int]:
    c = {s: 0 for s in SEVERITIES}
    for f in r.findings:
        c[f.severity] = c.get(f.severity, 0) + 1
    return c


SEV_MEANING = [
    ("critical", "Can be exploited from the Internet or gives full control of the device. Fix immediately."),
    ("high", "Significant exposure or a missing core control. Fix as a priority (suggested: within 30 days)."),
    ("medium", "Weakens the defences or the ability to detect attacks. Plan the fix (suggested: within 90 days)."),
    ("low", "Hardening and good practice. Fix during normal maintenance."),
    ("info", "For awareness: inventory, context or items that pass no traffic today. No action required."),
]
RATING = {"A": "good", "B": "fair", "C": "needs improvement", "D": "weak", "F": "poor"}


def _sorted(findings):
    return sorted(findings, key=lambda f: -SEV_RANK.get(f.severity, 0))


def _first_sentence(t: str) -> str:
    m = re.match(r"(.+?[.!?])(\s|$)", t or "")
    return (m.group(1) if m else t or "").strip()


def _col_widths(columns: List[str]) -> List[Tuple[str, float]]:
    weights = {"Rule": 1.6, "From > To": 1.1, "Source": 1.1, "Destination": 1.3, "Service": 1.4, "Action": 0.7,
               "Status": 0.8}
    w = [weights.get(c, 1.0) for c in columns]
    tot = sum(w)
    return [(c, x / tot) for c, x in zip(columns, w)]


def _label(d: Doc, text: str):
    d.need(30)
    d.gap(5)
    d.para(text.upper(), "F2", 7.5, MUTED)
    d.gap(1)


def render_pdf(reports, generated: str, brand: Optional[dict] = None, version: str = "", customer: str = "") -> bytes:
    brand = brand or {}
    accent = brand.get("accent") if re.fullmatch(r"#[0-9a-fA-F]{6}", brand.get("accent") or "") else "#0e6ba8"
    product = brand.get("product_name") or "netaudit"
    title = brand.get("report_title") or "Network infrastructure security review"
    company = brand.get("company") or ""
    footer_note = brand.get("report_footer") or ""
    logo = None
    m = re.match(r"^data:image/(png|jpeg);base64,([A-Za-z0-9+/=]+)$", brand.get("logo_data_uri") or "")
    if m:
        import base64
        logo = load_image(base64.b64decode(m.group(2)))
    d = Doc(accent)
    reports = sorted(reports, key=lambda x: x.score)

    # references F-01.. in reading order (device by device, most severe first; observations last)
    refs: Dict[int, str] = {}
    n = o = 0
    for r in reports:
        for f in _sorted([f for f in r.findings if f.severity != "info"]):
            n += 1
            refs[id(f)] = f"F-{n:02d}"
    for r in reports:
        for f in [f for f in r.findings if f.severity == "info"]:
            o += 1
            refs[id(f)] = f"O-{o:02d}"

    totals = {s: 0 for s in SEVERITIES}
    for r in reports:
        for s_, k in _counts(r).items():
            totals[s_] += k
    avg = round(sum(r.score for r in reports) / len(reports)) if reports else 0
    grade = "A" if avg >= 90 else "B" if avg >= 75 else "C" if avg >= 60 else "D" if avg >= 40 else "F"
    kev = sum(1 for r in reports for v in (getattr(r, "vulns", []) or []) if v.get("kev"))

    # ---------------- cover ----------------
    d.y = PAGE_H * 0.62
    d.rect(MARGIN, d.y + 14, 46, 4, fill=accent)
    for ln in wrap(title, "F2", 26, CONTENT_W):
        d.y -= 32
        d.text(MARGIN, d.y, ln, "F2", 26, INK)
    d.gap(10)
    d.para("Configuration security assessment", size=13, col=MUTED)
    d.gap(26)
    facts = [("Prepared for", customer or "-"), ("Prepared by", company or product),
             ("Devices assessed", ", ".join(r.hostname for r in reports) if len(reports) <= 4 else f"{len(reports)} devices"),
             ("Date", generated), ("Classification", footer_note or "Confidential")]
    for k, v in facts:
        d.need(18)
        d.y -= 18
        d.text(MARGIN, d.y, k, "F1", 9.5, MUTED)
        for i, ln in enumerate(wrap(v, "F2", 10.5, CONTENT_W - 130)):
            if i:
                d.y -= 14
            d.text(MARGIN + 130, d.y, ln, "F2", 10.5, INK)

    # ---------------- executive summary ----------------
    d.new_page()
    d.heading("Executive summary", 17)
    names = ", ".join(r.hostname for r in reports[:6]) + (" and others" if len(reports) > 6 else "")
    summary = (f"We reviewed the configuration of {len(reports)} network device{'s' if len(reports) != 1 else ''} "
               f"({names}). The review found {totals['critical']} critical, {totals['high']} high, {totals['medium']} "
               f"medium and {totals['low']} low-severity issues")
    summary += (f", and {kev} firmware vulnerabilit{'ies' if kev != 1 else 'y'} known to be exploited in the wild."
                if kev else ".")
    summary += f" Overall rating: {grade} ({avg}/100), which we assess as {RATING[grade]}."
    if not totals["critical"] and not totals["high"]:
        summary += " No critical or high-severity issues were found."
    d.para(summary, size=10, leading=14)
    d.gap(12)
    cards = [("Overall rating", f"{grade}  {avg}/100", accent)] + [(s_.capitalize(), str(totals[s_]), SEV_COLOR[s_])
                                                                  for s_ in SEVERITIES[:4]]
    cw, ch, gap = (CONTENT_W - 4 * 8) / 5, 54, 8
    d.need(ch)
    for i, (label, value, col) in enumerate(cards):
        x = MARGIN + i * (cw + gap)
        d.rect(x, d.y - ch, cw, ch, fill="#ffffff", stroke=RULE)
        d.rect(x, d.y - ch, 3, ch, fill=col)
        d.text(x + 12, d.y - 28, value, "F2", 18 if i else 15, col)
        d.text(x + 12, d.y - 44, label, "F1", 8.5, MUTED)
    d.y -= ch + 8

    actions = [(r, f) for r in reports for f in _sorted(r.findings) if f.severity in ("critical", "high", "medium")
               and "(rule disabled)" not in f.title][:6]
    if actions:
        d.heading("Priority actions", 13)
        for i, (r, f) in enumerate(actions, 1):
            text = f"{_first_sentence(f.recommendation)}"
            d.need(30)
            d.y -= 14
            d.text(MARGIN, d.y, f"{i}.", "F2", 10, accent)
            first = True
            for ln in wrap(f"{f.title} ({refs[id(f)]}, {r.hostname})", "F2", 9.5, CONTENT_W - 18):
                if not first:
                    d.y -= 12.5
                d.text(MARGIN + 18, d.y, ln, "F2", 9.5, INK)
                first = False
            d.para(text, size=9, col=MUTED, indent=18)
            d.gap(2)
        d.gap(6)

    d.heading("Scope", 13)
    d.table([("Device", .2), ("Platform", .22), ("Firmware", .15), ("Configuration file", .31), ("Rating", .12)],
            [[r.hostname, r.model or r.vendor, r.version or "unknown", r.source.split("/")[-1].split("\\")[-1],
              f"{r.grade}  {r.score}/100"] for r in reports], size=8.5, bold=0)
    d.gap(10)
    d.heading("How to read the severities", 13)
    d.table([("Severity", .15), ("Meaning", .85)], [[s_, t] for s_, t in SEV_MEANING], pills=0, size=8.5)

    # ---------------- findings summary ----------------
    d.new_page()
    d.heading("Findings summary", 17)
    nobs = sum(1 for r in reports for f in r.findings if f.severity == "info")
    d.para("Every finding is described in detail, with the affected items and how to fix it, in the device sections "
           "that follow." + (f" {nobs} observations (Info, references O-xx) are listed at the end of each device "
                             "section." if nobs else ""), size=9, col=MUTED)
    d.gap(6)
    rows = []
    for r in reports:
        for f in _sorted([f for f in r.findings if f.severity != "info"]):
            rows.append([f.severity, refs[id(f)], f.title, r.hostname])
    if rows:
        d.table([("Severity", .14), ("Ref", .08), ("Finding", .58), ("Device", .2)], rows, pills=0, size=8.5,
                bold=1, zebra=True)
    else:
        d.para("No issues above Info severity were found.", size=10)

    # ---------------- accepted risks ----------------
    acc_rows = [[refs.get(id(f), ""), r.hostname, f.title, f.accepted.get("owner", ""), f.accepted.get("expires", "")
                 + (" (expired)" if f.accepted.get("expired") else ""), f.accepted.get("reason", "")]
                for r in reports for f in _sorted(r.findings) if getattr(f, "accepted", None)]
    if acc_rows:
        d.gap(14)
        d.heading(f"Accepted risks ({len(acc_rows)})", 13, rule=False)
        d.para("Findings the owner has decided to accept for a stated reason and period. They remain listed and are "
               "re-assessed when the acceptance expires; while valid they do not lower the score.", size=9, col=MUTED)
        d.table([("Ref", .07), ("Device", .14), ("Finding", .33), ("Owner", .12), ("Until", .12), ("Reason", .22)],
                acc_rows, size=7.6, bold=0, zebra=True)

    # ---------------- compliance mapping ----------------
    pairs = [(refs[id(f)], f) for r in reports for f in _sorted(r.findings) if f.severity != "info"]
    if any(getattr(f, "controls", None) for _, f in pairs):
        try:
            import compliance
        except ImportError:
            compliance = None
        if compliance:
            d.new_page()
            d.heading("Compliance mapping", 17)
            d.para("Each finding is mapped to the controls it provides evidence against. Use this to see which "
                   "requirements of a framework are affected; it is not a certification result. A framework you "
                   "are not assessed against can be ignored.", size=9, col=MUTED)
            for fw, name in compliance.FRAMEWORKS:
                rows = [[cid, title, ", ".join(rf)] for cid, title, rf in compliance.summary(pairs, fw)]
                if not rows:
                    continue
                d.gap(8)
                d.heading(name, 12.5, rule=False)
                d.table([("Control", .13), ("Requirement", .5), ("Findings", .37)], rows, size=8, bold=0, zebra=True)

    # ---------------- detailed findings ----------------
    for r in reports:
        d.new_page()
        d.heading(f"Detailed findings: {r.hostname}", 16)
        meta = " | ".join(x for x in (r.model or r.vendor, f"firmware {r.version}" if r.version else "",
                                      f"rating {r.grade} ({r.score}/100)") if x)
        d.para(meta, size=9, col=MUTED)
        d.gap(4)
        cov = getattr(r, "coverage", None) or []
        if cov:
            _label(d, "Assessment coverage")
            d.gap(2)
            word = {"issues": "Issues found", "clean": "No issues", "limited": "Not fully assessed",
                    "not_covered": "Not assessed"}
            colr = {"issues": SEV_COLOR["high"], "clean": "#2e7d32", "limited": SEV_COLOR["medium"],
                    "not_covered": MUTED}
            rows = [[c["label"], word.get(c["status"], c["status"]), c["detail"]] for c in cov]
            d.table([("Area", .3), ("Result", .2), ("Detail", .5)], rows, size=8,
                    colors=[[None, colr.get(c["status"]), None] for c in cov], bold=0)
            d.gap(6)
        issues = _sorted([f for f in r.findings if f.severity != "info"])
        infos = [f for f in r.findings if f.severity == "info"]
        for f in issues:
            _finding_block(d, f, refs[id(f)], accent)
        if infos:
            d.gap(8)
            d.heading("Observations", 13)
            d.para("For awareness; these items need no action unless they no longer match your intent.", size=9, col=MUTED)
            d.gap(2)
            for f in infos:
                _finding_block(d, f, refs[id(f)], accent, compact=True)
        _vuln_section(d, r, accent)

    # ---------------- appendix: checks performed ----------------
    if any(getattr(r, "checks", None) for r in reports):
        d.new_page()
        d.heading("Appendix: checks performed", 17)
        d.para("Every automated check run against each device and its result. 'No issue' means the check ran and "
               "raised nothing; for checks that only apply when a feature is configured (for example VPN "
               "policies), it can also mean the feature is not in use.", size=9, col=MUTED)
        for r in reports:
            chk = getattr(r, "checks", None) or []
            if not chk:
                continue
            d.gap(8)
            n_issue = sum(1 for c in chk if c["result"] == "issue")
            d.heading(f"{r.hostname}: {len(chk)} checks, {n_issue} with issues", 12, rule=False)
            rows = [[c["id"], c["title"], "Issue" if c["result"] == "issue" else "No issue"] for c in chk]
            d.table([("Check", .17), ("What it looks for", .65), ("Result", .18)], rows, size=7.5,
                    colors=[[None, None, SEV_COLOR["high"] if c["result"] == "issue" else "#2e7d32"] for c in chk],
                    bold=0, zebra=True)

    # ---------------- methodology ----------------
    d.new_page()
    d.heading("Methodology and limitations", 15)
    for t in (f"The configuration files listed under Scope were analysed offline by {product} {version} on {generated}. "
              "No connection was made to the devices and nothing was changed on them.",
              "Each setting was checked against vendor hardening guidance and common benchmarks. Findings describe "
              "the configuration as exported; settings changed after the export are not reflected.",
              "Disabled access rules are reported for completeness and marked '(rule disabled)'. They pass no traffic, "
              "so they carry a reduced severity; the evidence states the severity they would have if re-enabled.",
              "Firmware versions were compared with the NIST National Vulnerability Database, the CISA Known Exploited "
              "Vulnerabilities catalogue and FIRST EPSS scores as available on the report date. Entries marked "
              "'possible match' must be confirmed against the vendor advisory.",
              "Findings are mapped by topic to NIST SP 800-53 Rev. 5, PCI DSS v4.0.1, ISO/IEC 27001:2022 Annex A and "
              "CIS Controls v8.1. The mapping shows which requirements a finding is evidence against; it is not a "
              "compliance certification, and controls that need process or interview evidence are outside its scope.",
              "Each device section starts with its assessment coverage: the areas that were checked, the areas that "
              "could not be fully assessed (for example because the firmware model was unknown) and the areas "
              "with no automated checks for that platform, which need a manual review.",
              "Ratings: each finding lowers the device score (critical 25, high 10, medium 4, low 1 point); the overall "
              "rating is the average device score (A 90+, B 75+, C 60+, D 40+, F below 40)."):
        d.para(t, size=9.5, leading=13.5)
        d.gap(6)

    footer = " - ".join(x for x in (company, footer_note) if x)
    return d.build(product, title + (f" - {customer}" if customer else ""), footer, logo)


def render_change_pdf(res: dict, generated: str, brand: Optional[dict] = None, version: str = "",
                      customer: str = "") -> bytes:
    """Before/after comparison of two exports of one device (fleet.compare output)."""
    brand = brand or {}
    accent = brand.get("accent") if re.fullmatch(r"#[0-9a-fA-F]{6}", brand.get("accent") or "") else "#0e6ba8"
    product = brand.get("product_name") or "netaudit"
    company = brand.get("company") or ""
    footer_note = brand.get("report_footer") or ""
    logo = None
    m = re.match(r"^data:image/(png|jpeg);base64,([A-Za-z0-9+/=]+)$", brand.get("logo_data_uri") or "")
    if m:
        import base64
        logo = load_image(base64.b64decode(m.group(2)))
    b, a = res.get("before") or {}, res.get("after") or {}
    title = f"Change review: {a.get('hostname') or b.get('hostname') or 'device'}"
    d = Doc(accent)
    d.y = PAGE_H * 0.62
    d.rect(MARGIN, d.y + 14, 46, 4, fill=accent)
    for ln in wrap(title, "F2", 26, CONTENT_W):
        d.y -= 32
        d.text(MARGIN, d.y, ln, "F2", 26, INK)
    d.gap(10)
    d.para("Configuration change validation", size=13, col=MUTED)
    d.gap(26)
    for k, v in (("Prepared for", customer or "-"), ("Prepared by", company or product),
                 ("Earlier export", f"{b.get('source', '')}  ({b.get('grade', '')} {b.get('score', '')}/100)"),
                 ("Later export", f"{a.get('source', '')}  ({a.get('grade', '')} {a.get('score', '')}/100)"),
                 ("Date", generated), ("Classification", footer_note or "Confidential")):
        d.need(18)
        d.y -= 18
        d.text(MARGIN, d.y, k, "F1", 9.5, MUTED)
        d.text(MARGIN + 130, d.y, str(v)[:90], "F2", 10.5, INK)
    d.new_page()
    d.heading("Summary", 17)
    fixed, new, chg = res.get("fixed", []), res.get("new", []), res.get("severity_changed", [])
    txt = (f"Between the two exports, {len(fixed)} finding{'s were' if len(fixed) != 1 else ' was'} fixed and "
           f"{len(new)} new finding{'s were' if len(new) != 1 else ' was'} introduced; {len(chg)} changed severity "
           f"and {len(res.get('unchanged', []))} are unchanged. The score went from {b.get('score')} to {a.get('score')}.")
    if not res.get("same_device", True):
        txt += " Note: the two files have different hostnames or platforms; confirm they are the same device."
    if res.get("cves_fixed") or res.get("cves_new"):
        txt += (f" Firmware: {len(res.get('cves_fixed', []))} CVEs no longer apply, "
                f"{len(res.get('cves_new', []))} new.")
    d.para(txt, size=10, leading=14)
    for heading, items, extra in (("Introduced by the change", new, None), ("Fixed by the change", fixed, None),
                                  ("Severity changed", chg, "before")):
        d.gap(12)
        d.heading(f"{heading} ({len(items)})", 13, rule=False)
        if not items:
            d.para("None.", size=9.5, col=MUTED)
            continue
        rows = [[f["severity"].capitalize() + (f" (was {f['before']})" if extra else ""), f["title"], f["check_id"]]
                for f in items]
        d.table([("Severity", .18), ("Finding", .62), ("Check", .2)], rows, size=8,
                colors=[[SEV_COLOR.get(f["severity"]), None, None] for f in items], bold=0, zebra=True)
    diff = res.get("config_diff") or []
    if diff:
        d.new_page()
        d.heading(f"Configuration changes (+{res.get('lines_added', 0)} / -{res.get('lines_removed', 0)} lines)", 15)
        d.para("Secret values are hidden. Lines starting with + were added in the later export, - were removed.",
               size=9, col=MUTED)
        d.gap(6)
        for ln in diff[2:]:
            col = "#2e7d32" if ln.startswith("+") else SEV_COLOR["critical"] if ln.startswith("-") else MUTED
            for part in wrap(ln or " ", "F3", 7.4, CONTENT_W) or [" "]:
                d.need(10)
                d.y -= 9.6
                d.text(MARGIN, d.y, part, "F3", 7.4, col)
        if res.get("config_diff_truncated"):
            d.gap(4)
            d.para("The difference is truncated to its first 600 lines.", size=8.5, col=MUTED)
    footer = " - ".join(x for x in (company, footer_note) if x)
    return d.build(product, title + (f" - {customer}" if customer else ""), footer, logo)


def _finding_block(d: Doc, f, ref: str, accent: str, compact: bool = False):
    tbl = getattr(f, "table", None) or None
    title_lines = wrap(f.title, "F2", 10.5 if not compact else 9.5, CONTENT_W)
    est = 40 + len(title_lines) * 14 + len(wrap(f.evidence or "", "F1", 9, CONTENT_W)) * 12
    if not compact:
        est += len(wrap(f.recommendation or "", "F1", 9, CONTENT_W)) * 12 + 20
        if getattr(f, "fix", ""):
            est += 24 + len(wrap(f.fix, "F3", 7.6, CONTENT_W - 12)) * 10.1
    if tbl:
        est += 26 + min(len(tbl["rows"]), 6) * 22
    if getattr(f, "controls", None) and not compact:
        est += 34
    d.need(est if est < TOP - BOTTOM else 200)
    d.gap(8)
    d.line(MARGIN, d.y, MARGIN + CONTENT_W, d.y)
    d.gap(16)
    pw = d.pill(MARGIN, d.y, f.severity, SEV_COLOR.get(f.severity, MUTED))
    if "(rule disabled)" in f.title or "(rules not in effect)" in f.title:
        pw += 6 + d.pill(MARGIN + pw + 6, d.y, "rule disabled" if "disabled" in f.title else "not in effect", "#6b7280")
    acc = getattr(f, "accepted", None)
    if acc:
        pw += 6 + d.pill(MARGIN + pw + 6, d.y, "acceptance expired" if acc.get("expired") else "accepted risk",
                         SEV_COLOR["medium"] if acc.get("expired") else "#6b7280")
    meta = f"{ref}   {f.category}   check {f.check_id}"
    d.text(MARGIN + pw + 8, d.y, meta, "F1", 8, MUTED)
    for ln in title_lines:
        d.y -= 15
        d.text(MARGIN, d.y, ln, "F2", 10.5 if not compact else 9.5, INK)
    if f.evidence:
        _label(d, "Observation" + (f" (line {f.line})" if f.line else ""))
        d.para(f.evidence, size=9, leading=12)
    if tbl:
        _label(d, f"Affected items ({len(tbl['rows'])})")
        d.gap(2)
        cols = tbl.get("columns") or [f"Column {i + 1}" for i in range(len(tbl["rows"][0]))]
        colors = [[(SEV_COLOR["high"] if str(v) == "Disabled" else None) if c == "Status" else None
                   for c, v in zip(cols, row)] for row in tbl["rows"]]
        d.table(_col_widths(cols), [[str(v) for v in row] for row in tbl["rows"]], size=7.6, colors=colors,
                bold=0, zebra=True)
    if f.recommendation:
        _label(d, "Recommendation")
        d.para(f.recommendation, size=9, leading=12)
    if acc:
        _label(d, "Risk acceptance" + (" (expired)" if acc.get("expired") else ""))
        d.para(f"Accepted by {acc.get('owner', '')} until {acc.get('expires', '')}: "
               f"{acc.get('reason', '').rstrip(' .')}."
               + (" The acceptance has expired, so this finding counts again." if acc.get("expired") else
                  " This finding does not lower the score while the acceptance is valid."), size=9, leading=12)
    ctl = getattr(f, "controls", None) or {}
    if ctl and not compact:
        names = {"nist": "NIST SP 800-53", "pci": "PCI DSS", "iso": "ISO 27001", "cis": "CIS Controls"}
        _label(d, "Standards")
        d.para("   ".join(f"{names[k]}: {', '.join(v)}" for k, v in ctl.items() if k in names), size=8.5,
               col=MUTED, leading=11.5)
    if getattr(f, "fix", "") and not compact:
        _label(d, "How to fix")
        d.gap(2)
        d.code(f.fix)
    d.gap(4)


def _vuln_section(d: Doc, r, accent: str):
    vulns = getattr(r, "vulns", []) or []
    note = getattr(r, "feed_note", "")
    if not vulns and not note:
        return
    d.gap(10)
    d.heading(f"Firmware vulnerabilities ({len(vulns)})", 13)
    if note:
        d.para(note, size=9, col=MUTED)
        d.gap(4)
    if not vulns:
        d.para("No published vulnerabilities match this firmware version.", size=9.5)
        return
    rows, colors, links = [], [], []
    for v in vulns:
        ep = f"{v['epss'] * 100:.1f}%" if v.get("epss") is not None else "-"
        kev = ("Yes (CISA KEV)" + (", ransomware" if v.get("ransomware") else "")) if v.get("kev") else "No"
        fixed = v.get("fixed_in") or ("after " + v["last_affected"] if v.get("last_affected") else "see advisory")
        rows.append([v.get("priority", ""), v.get("id", ""), str(v.get("score") or "-"), kev, ep, fixed,
                     (v.get("remediation") or "")[:420]])
        colors.append([None, accent, None, SEV_COLOR["critical"] if v.get("kev") else None, None, None, MUTED])
        links.append([None, v.get("nvd") or "", None, None, None, None, None])
    d.table([("Priority", .1), ("CVE", .15), ("CVSS", .06), ("Exploited", .12), ("EPSS", .07),
             ("Fixed in", .12), ("Remediation", .38)], rows, size=7.6, colors=colors, links=links, zebra=True)
