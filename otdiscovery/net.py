"""
net.py - link, network and transport decoding, and per-direction TCP reassembly.

Only what asset discovery needs is decoded. Anything malformed returns None and is counted by the
caller; nothing here raises on packet content.
"""
import socket
import struct
from typing import Dict, Optional, Tuple

ETH_IPV4, ETH_IPV6, ETH_ARP, ETH_VLAN, ETH_QINQ = 0x0800, 0x86DD, 0x0806, 0x8100, 0x88A8
VLAN_TAGS = (0x8100, 0x88A8, 0x9100)

# Industrial and infrastructure protocols that run directly on Ethernet
L2_PROTOCOLS = {
    0x8892: "PROFINET", 0x88B8: "IEC 61850 GOOSE", 0x88BA: "IEC 61850 Sampled Values",
    0x88A4: "EtherCAT", 0x88AB: "Ethernet POWERLINK", 0x88CD: "SERCOS III", 0x88E3: "MRP (media redundancy)",
    0x88F7: "PTP (IEEE 1588)", 0x892F: "HSR", 0x88CC: "LLDP", 0x888E: "802.1X (EAPOL)", 0x88E5: "MACsec",
    0x8809: "LACP", 0x88B5: "Local experimental", 0x22F0: "AVB/TSN", 0x891D: "TTEthernet",
}

_ip4 = socket.inet_ntoa


def _ip6(b: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6, b)


def mac(b: bytes) -> str:
    return b.hex(":")


class Frame:
    __slots__ = ("ts", "length", "smac", "dmac", "vlan", "etype", "l2", "llc", "ipver", "src", "dst",
                 "proto", "ttl", "frag", "sport", "dport", "flags", "seq", "payload", "icmp_type")

    def __init__(self):
        self.smac = self.dmac = None
        self.vlan = None
        self.etype = 0
        self.l2 = b""
        self.llc = None
        self.ipver = 0
        self.src = self.dst = None
        self.proto = 0
        self.ttl = 0
        self.frag = False
        self.sport = self.dport = 0
        self.flags = 0
        self.seq = 0
        self.payload = b""
        self.icmp_type = None


def decode(ts: float, linktype: int, data: bytes) -> Optional[Frame]:
    f = Frame()
    f.ts, f.length = ts, len(data)
    try:
        if linktype == 1:                                   # Ethernet
            if len(data) < 14:
                return None
            f.dmac, f.smac = data[0:6], data[6:12]
            et = (data[12] << 8) | data[13]
            off = 14
            while et in VLAN_TAGS and len(data) >= off + 4:
                if f.vlan is None:
                    f.vlan = ((data[off] << 8) | data[off + 1]) & 0x0FFF
                et = (data[off + 2] << 8) | data[off + 3]
                off += 4
            if et <= 1500:                                  # 802.3 length + LLC
                f.etype = 0
                f.llc = data[off:off + et]
                return f
            f.etype = et
            body = data[off:]
        elif linktype in (101, 12, 14, 228, 229):           # raw IP
            body = data
            f.etype = ETH_IPV6 if (data[0] >> 4) == 6 else ETH_IPV4
        elif linktype == 113:                               # Linux cooked v1
            if len(data) < 16:
                return None
            f.etype = (data[14] << 8) | data[15]
            if data[4:6] == b"\x00\x06":
                f.smac = data[6:12]
            body = data[16:]
        elif linktype == 276:                               # Linux cooked v2
            if len(data) < 20:
                return None
            f.etype = (data[0] << 8) | data[1]
            if data[11] == 6:
                f.smac = data[12:18]
            body = data[20:]
        elif linktype in (0, 108):                          # BSD loopback
            if len(data) < 4:
                return None
            fam = struct.unpack("<I" if linktype == 0 else ">I", data[:4])[0]
            f.etype = ETH_IPV4 if fam == 2 else ETH_IPV6 if fam in (10, 24, 28, 30) else 0
            body = data[4:]
        else:
            return None
        if f.etype == ETH_IPV4:
            return _ipv4(f, body)
        if f.etype == ETH_IPV6:
            return _ipv6(f, body)
        f.l2 = body
        return f
    except (IndexError, struct.error, ValueError, OSError):
        return None


def _ipv4(f: Frame, b: bytes) -> Optional[Frame]:
    if len(b) < 20 or b[0] >> 4 != 4:
        return None
    ihl = (b[0] & 0x0F) * 4
    total = (b[2] << 8) | b[3]
    if ihl < 20 or total < ihl:
        return None
    b = b[:total] if total <= len(b) else b
    f.ipver, f.proto, f.ttl = 4, b[9], b[8]
    f.src, f.dst = _ip4(b[12:16]), _ip4(b[16:20])
    fo = ((b[6] << 8) | b[7]) & 0x1FFF
    if fo:                                                  # non-first fragment: no transport header
        f.frag = True
        return f
    return _l4(f, b[ihl:])


def _ipv6(f: Frame, b: bytes) -> Optional[Frame]:
    if len(b) < 40 or b[0] >> 4 != 6:
        return None
    f.ipver, f.ttl = 6, b[7]
    f.src, f.dst = _ip6(b[8:24]), _ip6(b[24:40])
    nh, off = b[6], 40
    for _ in range(6):                                      # extension headers
        if nh in (0, 43, 60) and len(b) >= off + 8:
            nh, off = b[off], off + (b[off + 1] + 1) * 8
        elif nh == 44 and len(b) >= off + 8:
            if ((b[off + 2] << 8) | b[off + 3]) & 0xFFF8:
                f.proto, f.frag = b[off], True
                return f
            nh, off = b[off], off + 8
        else:
            break
    f.proto = nh
    return _l4(f, b[off:])


def _l4(f: Frame, b: bytes) -> Frame:
    if f.proto == 6 and len(b) >= 20:
        f.sport, f.dport = (b[0] << 8) | b[1], (b[2] << 8) | b[3]
        f.seq = struct.unpack(">I", b[4:8])[0]
        f.flags = b[13]
        f.payload = b[(b[12] >> 4) * 4:]
    elif f.proto == 17 and len(b) >= 8:
        f.sport, f.dport = (b[0] << 8) | b[1], (b[2] << 8) | b[3]
        f.payload = b[8:]
    elif f.proto in (1, 58) and b:
        f.icmp_type = b[0]
        f.payload = b[4:]
    return f


# --------------------------------------------------------------------------- #
# TCP reassembly
# --------------------------------------------------------------------------- #
SYN, FIN, RST, ACK = 0x02, 0x01, 0x04, 0x10
MASK = 0xFFFFFFFF
MAX_BUF = 512 * 1024         # a parser that cannot frame this much has lost sync: drop and resync
MAX_PENDING = 8


class Half:
    """One direction of a TCP connection: the in-order bytes not yet consumed by a parser."""
    __slots__ = ("nxt", "buf", "pend", "gaps", "state", "proto", "closed")

    def __init__(self, nxt: int):
        self.nxt = nxt
        self.buf = bytearray()
        self.pend: Dict[int, bytes] = {}
        self.gaps = 0
        self.state = None           # parser-specific per-direction state
        self.proto = None
        self.closed = False


class TcpTracker:
    def __init__(self, max_streams: int = 100000):
        self.halves: Dict[Tuple, Half] = {}
        self.max = max_streams
        self.dropped = 0

    def add(self, f: Frame) -> Optional[Half]:
        """Feed a TCP segment; returns the direction's Half when new in-order bytes were appended."""
        key = (f.src, f.sport, f.dst, f.dport)
        h = self.halves.get(key)
        if f.flags & SYN:
            if h is None:
                if len(self.halves) >= self.max:
                    self.dropped += 1
                    return None
                h = self.halves[key] = Half((f.seq + 1) & MASK)
            elif not h.buf:
                h.nxt = (f.seq + 1) & MASK
            return None
        data = f.payload
        if h is None:
            if not data:
                return None
            if len(self.halves) >= self.max:
                self.dropped += 1
                return None
            h = self.halves[key] = Half(f.seq)
        if f.flags & (FIN | RST):
            h.closed = True
        if not data:
            return None
        rel = (f.seq - h.nxt) & MASK
        added = False
        if rel == 0:
            h.buf += data
            h.nxt = (h.nxt + len(data)) & MASK
            added = True
        elif rel > 0x7FFFFFFF:                              # retransmission / overlap
            back = 0x100000000 - rel
            if back < len(data):
                h.buf += data[back:]
                h.nxt = (h.nxt + len(data) - back) & MASK
                added = True
        elif not h.buf and not h.pend:                      # gap with nothing waiting: resume here
            h.buf += data
            h.nxt = (f.seq + len(data)) & MASK
            h.gaps += 1
            h.state = None
            added = True
        else:                                               # out of order: hold briefly
            h.pend[f.seq] = data
            if len(h.pend) > MAX_PENDING:                   # a real gap: skip to the earliest held segment
                first = min(h.pend, key=lambda s: (s - h.nxt) & MASK)
                h.nxt = first
                h.buf.clear()
                h.state = None
                h.gaps += 1
                added = True
        if h.pend:
            progressed = True
            while progressed and h.pend:
                progressed = False
                for s in list(h.pend):
                    r = (s - h.nxt) & MASK
                    seg = h.pend[s]
                    if r == 0 or (r > 0x7FFFFFFF and 0x100000000 - r < len(seg)):
                        skip = 0 if r == 0 else 0x100000000 - r
                        h.buf += seg[skip:]
                        h.nxt = (h.nxt + len(seg) - skip) & MASK
                        del h.pend[s]
                        progressed = added = True
                    elif r > 0x7FFFFFFF:
                        del h.pend[s]
        if len(h.buf) > MAX_BUF:
            h.buf.clear()
            h.state = None
            h.gaps += 1
            return None
        return h if added else None

    def forget(self, f: Frame):
        self.halves.pop((f.src, f.sport, f.dst, f.dport), None)
