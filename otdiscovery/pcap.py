"""
pcap.py - read classic pcap and pcapng captures (optionally gzip-compressed) without third-party code.

read(path) yields (timestamp: float, linktype: int, frame: bytes). Truncated or corrupt captures stop
at the last complete packet; the reader never raises on malformed packet data, only on a file that
is not a capture at all (CaptureError).
"""
import gzip
import struct
from typing import BinaryIO, Iterator, Tuple

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
    b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9),
}
PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
MAX_PACKET = 262144          # larger "packets" mean a corrupt record; stop rather than allocate


class CaptureError(Exception):
    pass


def _open(path: str, limit: int) -> BinaryIO:
    fh = open(path, "rb")
    head = fh.read(2)
    fh.seek(0)
    if head == b"\x1f\x8b":
        fh.close()
        return _Capped(gzip.open(path, "rb"), limit)
    return fh


class _Capped:
    """A decompressing reader that stops at `limit` bytes (no zip-bomb captures)."""

    def __init__(self, fh, limit: int):
        self.fh, self.left = fh, limit

    def read(self, n: int = -1) -> bytes:
        if self.left <= 0:
            raise CaptureError("the decompressed capture is larger than the upload limit")
        data = self.fh.read(min(n, self.left) if n >= 0 else self.left)
        self.left -= len(data)
        return data

    def tell(self) -> int:
        return self.fh.fileobj.tell() if hasattr(self.fh, "fileobj") and self.fh.fileobj else 0

    def close(self):
        self.fh.close()


def kind(path: str) -> str:
    """'pcap', 'pcapng' or '' (not a capture)."""
    try:
        fh = _open(path, 1 << 20)
        magic = fh.read(4)
        fh.close()
    except (OSError, EOFError, CaptureError):
        return ""
    if magic in PCAP_MAGICS:
        return "pcap"
    if magic == PCAPNG_SHB:
        return "pcapng"
    return ""


def read(path: str, limit: int = 1 << 40, progress=None) -> Iterator[Tuple[float, int, bytes]]:
    fh = _open(path, limit)
    try:
        magic = fh.read(4)
        if magic in PCAP_MAGICS:
            yield from _pcap(fh, magic, progress)
        elif magic == PCAPNG_SHB:
            yield from _pcapng(fh, magic, progress)
        else:
            raise CaptureError("not a pcap or pcapng capture")
    finally:
        fh.close()


def _pcap(fh, magic: bytes, progress) -> Iterator[Tuple[float, int, bytes]]:
    end, scale = PCAP_MAGICS[magic]
    hdr = fh.read(20)
    if len(hdr) < 20:
        raise CaptureError("capture header is truncated")
    linktype = struct.unpack(end + "I", hdr[16:20])[0] & 0x0FFFFFFF
    rec = struct.Struct(end + "IIII")
    n = 0
    while True:
        h = fh.read(16)
        if len(h) < 16:
            return
        sec, frac, incl, _orig = rec.unpack(h)
        if incl > MAX_PACKET:
            return
        data = fh.read(incl)
        if len(data) < incl:
            return
        n += 1
        if progress and n % 20000 == 0:
            progress(fh.tell())
        yield sec + frac * scale, linktype, data


def _pcapng(fh, first: bytes, progress) -> Iterator[Tuple[float, int, bytes]]:
    end = "<"
    ifaces = []                     # (linktype, ts_scale) per interface in the current section
    block_type = first
    n = 0
    while True:
        if block_type is None:
            block_type = fh.read(4)
            if len(block_type) < 4:
                return
        raw_len = fh.read(4)
        if len(raw_len) < 4:
            return
        if block_type == PCAPNG_SHB:
            bom = fh.read(4)
            end = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">" if bom == b"\x1a\x2b\x3c\x4d" else None
            if end is None:
                raise CaptureError("pcapng section header has an unknown byte order")
            blen = struct.unpack(end + "I", raw_len)[0]
            if blen < 28 or blen > 1 << 24:
                return
            fh.read(blen - 12)
            ifaces = []
            block_type = None
            continue
        btype = struct.unpack(end + "I", block_type)[0]
        blen = struct.unpack(end + "I", raw_len)[0]
        if blen < 12 or blen % 4 or blen > MAX_PACKET + 64 and btype in (2, 3, 6) or blen > 1 << 24:
            return
        body = fh.read(blen - 8)
        if len(body) < blen - 8:
            return
        body = body[:-4]            # trailing block length
        block_type = None
        if btype == 1:              # Interface Description Block
            lt = struct.unpack(end + "H", body[0:2])[0]
            ifaces.append((lt, _tsresol(body[8:], end)))
        elif btype == 6:            # Enhanced Packet Block
            if len(body) < 20:
                continue
            iid, hi, lo, cap, _orig = struct.unpack(end + "IIIII", body[:20])
            if iid >= len(ifaces):
                continue
            lt, scale = ifaces[iid]
            n += 1
            if progress and n % 20000 == 0:
                progress(fh.tell())
            yield ((hi << 32) | lo) * scale, lt, body[20:20 + cap]
        elif btype == 3:            # Simple Packet Block (interface 0, no timestamp)
            if ifaces and len(body) >= 4:
                orig = struct.unpack(end + "I", body[:4])[0]
                yield 0.0, ifaces[0][0], body[4:4 + orig]
        elif btype == 2:            # obsolete Packet Block
            if len(body) < 20:
                continue
            iid, _drops, hi, lo, cap, _orig = struct.unpack(end + "HHIIII", body[:20])
            if iid < len(ifaces):
                lt, scale = ifaces[iid]
                yield ((hi << 32) | lo) * scale, lt, body[20:20 + cap]


def _tsresol(opts: bytes, end: str) -> float:
    i = 0
    while i + 4 <= len(opts):
        code, ln = struct.unpack(end + "HH", opts[i:i + 4])
        if code == 0:
            break
        if code == 9 and ln >= 1:
            v = opts[i + 4]
            return 2.0 ** -(v & 0x7F) if v & 0x80 else 10.0 ** -v
        i += 4 + ln + (-ln % 4)
    return 1e-6
