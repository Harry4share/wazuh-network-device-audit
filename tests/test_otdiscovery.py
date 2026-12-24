"""Tests for OT asset discovery: synthetic captures built here, so no third-party captures are needed."""
import gzip
import os
import shutil
import socket
import struct
import sys
import tempfile
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from otdiscovery import model, pcap, report, rules, service  # noqa: E402

MAC = {"plc": b"\x00\x1b\x1b\x01\x02\x03", "hmi": b"\x00\x0c\x29\xaa\xbb\xcc", "ews": b"\x00\x0c\x29\x11\x22\x33",
       "rogue": b"\x00\x0c\x29\xde\xad\x01", "bc": b"\xff" * 6}
IP = {"plc": "10.1.1.10", "hmi": "10.1.2.20", "ews": "10.1.2.30", "rogue": "10.1.2.99"}


def csum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack(f"!{len(b) // 2}H", b))
    s = (s >> 16) + (s & 0xFFFF)
    return ~(s + (s >> 16)) & 0xFFFF


def eth(src, dst, etype, payload):
    return MAC.get(dst, dst if isinstance(dst, bytes) else MAC["bc"]) + MAC[src] + struct.pack("!H", etype) + payload


def ipv4(src, dst, proto, payload):
    h = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, proto, 0,
                    socket.inet_aton(IP[src]), socket.inet_aton(IP.get(dst, dst)))
    return h[:10] + struct.pack("!H", csum(h)) + h[12:] + payload


class Conn:
    """A TCP conversation with correct sequence numbers."""

    def __init__(self, cap, client, server, port, cport=50000):
        self.cap, self.c, self.s, self.port, self.cport = cap, client, server, port, cport
        self.seq = {client: 1000, server: 5000}
        self.seg(client, b"", 0x02)
        self.seg(server, b"", 0x12)

    def seg(self, who, data, flags=0x18):
        other = self.s if who == self.c else self.c
        sp, dp = (self.cport, self.port) if who == self.c else (self.port, self.cport)
        tcp = struct.pack("!HHIIBBHHH", sp, dp, self.seq[who], self.seq[other], 0x50, flags, 8192, 0, 0) + data
        self.seq[who] += len(data) + (1 if flags & 0x02 else 0)
        self.cap.append(eth(who, other, 0x0800, ipv4(who, other, 6, tcp)))

    def req(self, data):
        self.seg(self.c, data)

    def resp(self, data):
        self.seg(self.s, data)


def udp(cap, src, dst, sport, dport, data, dmac=None):
    u = struct.pack("!HHHH", sport, dport, 8 + len(data), 0) + data
    cap.append(eth(src, dmac or dst, 0x0800, ipv4(src, dst, 17, u)))


def write_pcap(frames, path, gz=False):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    t = 1_700_000_000
    for i, f in enumerate(frames):
        out += struct.pack("<IIII", t + i, 0, len(f), len(f)) + f
    with (gzip.open if gz else open)(path, "wb") as fh:
        fh.write(out)


def mbap(tid, uid, pdu):
    return struct.pack("!HHHB", tid, 0, len(pdu) + 1, uid) + pdu


def tpkt(data):
    cotp = b"\x02\xf0\x80" + data
    return struct.pack("!BBH", 3, 0, 4 + len(cotp)) + cotp


def s7_job(param, data=b""):
    return b"\x32\x01\x00\x00\x00\x01" + struct.pack("!HH", len(param), len(data)) + param + data


def plant_capture():
    cap = []
    # ARP: PLC, and a rogue host claiming the PLC's address (spoofing)
    for who in ("plc", "hmi", "ews"):
        cap.append(eth(who, "bc", 0x0806, b"\x00\x01\x08\x00\x06\x04\x00\x02" + MAC[who] + socket.inet_aton(IP[who])
                       + b"\0" * 6 + socket.inet_aton(IP[who])))
    cap.append(eth("rogue", "bc", 0x0806, b"\x00\x01\x08\x00\x06\x04\x00\x02" + MAC["rogue"] + socket.inet_aton(IP["plc"])
                   + b"\0" * 6 + socket.inet_aton(IP["hmi"])))
    # HMI polls and writes over Modbus; asks for device identification
    c = Conn(cap, "hmi", "plc", 502)
    c.req(mbap(1, 1, b"\x03\x00\x00\x00\x0a"))
    c.resp(mbap(1, 1, b"\x03\x14" + b"\0" * 20))
    c.req(mbap(2, 1, b"\x06\x00\x10\x00\x01"))
    c.resp(mbap(2, 1, b"\x06\x00\x10\x00\x01"))
    c.req(mbap(3, 1, b"\x2b\x0e\x01\x00"))
    objs = b"".join(bytes([i, len(v)]) + v for i, v in enumerate([b"Schneider Electric", b"BMX P34 2020", b"v3.10"]))
    c.resp(mbap(3, 1, b"\x2b\x0e\x01\x01\x00\x00\x03" + objs))
    # a second host also writes (rogue master) and forces listen-only mode
    r = Conn(cap, "rogue", "plc", 502, 51000)
    r.req(mbap(9, 1, b"\x10\x00\x00\x00\x01\x02\x00\x07"))
    r.req(mbap(10, 1, b"\x08\x00\x04\x00\x00"))
    # engineering workstation: S7 PG connection, SZL read, stop and download over ISO-TSAP
    e = Conn(cap, "ews", "plc", 102, 52000)
    e.req(struct.pack("!BBH", 3, 0, 22) + b"\x11\xe0\x00\x00\x00\x01\x00\xc1\x02\x01\x00\xc2\x02\x01\x02\xc0\x01\x0a")
    e.resp(struct.pack("!BBH", 3, 0, 22) + b"\x11\xd0\x00\x01\x00\x01\x00\xc1\x02\x01\x00\xc2\x02\x01\x02\xc0\x01\x0a")
    e.req(tpkt(s7_job(b"\xf0\x00\x00\x01\x00\x01\x01\xe0")))
    rec1 = struct.pack("!H", 1) + b"6ES7 315-2EH14-0AB0 " + struct.pack("!HHH", 0xC0, 0, 4)
    rec7 = struct.pack("!H", 7) + b" " * 20 + struct.pack("!HHH", 0xC0, 0x5603, 0x0206)
    szl = struct.pack("!HHHH", 0x0011, 0, 28, 2) + rec1 + rec7
    ud_param = b"\x00\x01\x12\x08\x12\x84\x01\x01\x00\x00\x00\x00"
    ud_data = b"\xff\x09" + struct.pack("!H", len(szl)) + szl
    e.resp(tpkt(b"\x32\x07\x00\x00\x00\x02" + struct.pack("!HH", len(ud_param), len(ud_data)) + ud_param + ud_data))
    e.req(tpkt(s7_job(b"\x29\x00\x00\x00\x00\x00\x09P_PROGRAM")))
    e.req(tpkt(s7_job(b"\x1a\x00\x01\x00\x00\x00\x00\x00\x09_0800001P\x0d1000068000068")))
    # clear-text FTP login to the PLC
    f = Conn(cap, "ews", "plc", 21, 53000)
    f.resp(b"220 PLC FTP server ready\r\n")
    f.req(b"USER admin\r\n")
    f.req(b"PASS secret-value\r\n")
    f.req(b"STOR update.bin\r\n")
    # EtherNet/IP ListIdentity broadcast and answer
    udp(cap, "ews", "10.1.2.255", 2222, 44818, struct.pack("<HHII8sI", 0x63, 0, 0, 0, b"\0" * 8, 0), MAC["bc"])
    item = struct.pack("<H", 1) + struct.pack(">HH4s8s", 2, 44818, socket.inet_aton(IP["plc"]), b"\0" * 8) + \
        struct.pack("<HHHBBHI", 1, 14, 55, 20, 11, 0, 0x01020304) + bytes([13]) + b"1756-L71/B LOG" + b"\x03"
    body = struct.pack("<H", 1) + struct.pack("<HH", 0x0C, len(item)) + item
    udp(cap, "plc", "ews", 44818, 2222, struct.pack("<HHII8sI", 0x63, len(body), 0, 0, b"\0" * 8, 0) + body)
    return cap


class T(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.cap = os.path.join(cls.tmp, "plant.pcap")
        write_pcap(plant_capture(), cls.cap)
        cls.an = model.Analyzer()
        cls.an.read_file(cls.cap)
        cls.inv = cls.an.finish()
        cls.assets = {a["key"]: a for a in cls.inv["assets"]}
        cls.findings = rules.evaluate(cls.inv, cls.an, {}, None)
        cls.checks = {f["check_id"] for f in cls.findings}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_reader_formats(self):
        self.assertEqual(pcap.kind(self.cap), "pcap")
        gz = os.path.join(self.tmp, "plant.pcap.gz")
        write_pcap(plant_capture(), gz, gz=True)
        self.assertEqual(sum(1 for _ in pcap.read(gz)), sum(1 for _ in pcap.read(self.cap)))
        bad = os.path.join(self.tmp, "x.txt")
        with open(bad, "w") as fh:
            fh.write("hello")
        self.assertEqual(pcap.kind(bad), "")

    def test_identity(self):
        plc = self.assets[IP["plc"]]
        idn = {k: v["value"] for k, v in plc["identity"].items()}
        self.assertEqual(idn["order_number"], "6ES7 315-2EH14-0AB0")
        self.assertIn("V3.2.6", plc["observed_values"].get("firmware", []) + [idn["firmware"]])
        self.assertIn("Schneider Electric", plc["observed_values"].get("vendor", []) + [idn["vendor"]])
        self.assertEqual(plc["role"], "PLC / controller")
        self.assertEqual(self.assets[IP["ews"]]["role"], "Engineering workstation")
        self.assertEqual(self.assets[IP["hmi"]]["role"], "HMI / SCADA")

    def test_findings(self):
        for c in ("OT-MODE-001", "OT-PROG-001", "OT-DOS-001", "OT-AUTH-001", "OT-ARP-001", "OT-MASTER-001",
                  "OT-DISC-001", "OT-FW-001"):
            self.assertIn(c, self.checks, c)
        mode = next(f for f in self.findings if f["check_id"] == "OT-MODE-001")
        self.assertEqual(mode["severity"], "critical")
        self.assertIn("T0858", [t["id"] for t in mode["techniques"]])

    def test_no_secret_values(self):
        blob = repr(self.inv) + repr(self.findings)
        self.assertNotIn("secret-value", blob)
        ftp = next(f for f in self.findings if f["check_id"] == "OT-AUTH-001" and f["protocol"] == "FTP")
        self.assertTrue(any("admin" in e for e in ftp["evidence"]))

    def test_authorized_masters(self):
        s = service.validate({"authorized": [{"cidr": IP["hmi"], "label": "HMI", "actions": ["write"]},
                                             {"cidr": IP["ews"], "label": "EWS", "actions": ["all"]}],
                              "zones": [{"name": "Cell", "level": "1", "cidrs": ["10.1.1.0/24"]},
                                        {"name": "Ops", "level": "2", "cidrs": ["10.1.2.0/24"]}]})
        an = model.Analyzer(s)
        an.read_file(self.cap)
        inv = an.finish()
        fs = rules.evaluate(inv, an, s, None)
        cmd = [f for f in fs if f["check_id"] == "OT-CMD-001"]
        self.assertEqual({f["assets"][0] for f in cmd}, {IP["rogue"]})
        mode = next(f for f in fs if f["check_id"] == "OT-MODE-001")
        self.assertEqual((mode["severity"], mode["authorized"]), ("info", "EWS"))
        self.assertEqual({a["key"]: a["zone"] for a in inv["assets"]}[IP["plc"]], "Cell")

    def test_settings_validation(self):
        for bad in ({"zones": [{"name": "Z", "level": "9", "cidrs": ["10.0.0.0/8"]}]},
                    {"zones": [{"name": "Z", "level": "1", "cidrs": ["not-a-net"]}]},
                    {"authorized": [{"cidr": "10.0.0.1", "actions": []}]},
                    {"custom_ports": {"modbus": ["70000"]}},
                    {"severity_overrides": {"OT-MODE-001": "urgent"}}):
            with self.assertRaises(service.SettingsError):
                service.validate(bad)

    def test_service_job_baseline_and_reports(self):
        d = tempfile.mkdtemp()
        try:
            svc = service.Service(d, no_feeds=True)
            j = svc.create("alice")
            p = svc.upload_path(j["id"], "plant.pcap")
            shutil.copy(self.cap, p)
            svc.add_file(j["id"], "plant.pcap", p, os.path.getsize(p), "pcap")
            svc.start(j["id"], "alice")
            for _ in range(100):
                if svc.jobs[j["id"]]["status"] not in ("queued", "running"):
                    break
                time.sleep(0.1)
            self.assertEqual(svc.jobs[j["id"]]["status"], "done", svc.jobs[j["id"]].get("error"))
            self.assertFalse(os.path.exists(os.path.dirname(p)), "uploaded captures must be deleted")
            res = svc.result(j["id"])
            self.assertTrue(report.pdf(res, "ACME").startswith(b"%PDF"))
            self.assertTrue(report.excel(res).startswith(b"PK"))
            self.assertIn("OT asset discovery", report.page(res))
            b = svc.set_baseline(j["id"], "replace", "admin")
            self.assertGreater(b["devices"], 2)
            fs = rules.evaluate(res and self.inv, self.an, {}, svc.baseline())
            self.assertFalse([f for f in fs if f["check_id"].startswith("OT-NEW")])
            self.assertEqual(svc.changes()[0]["action"], "baseline")
        finally:
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
