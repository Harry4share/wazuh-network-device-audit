"""
ot_protocols.py - passive dissectors for industrial protocols.

Every dissector only reads traffic. It reports what it learns to the analyzer `ctx`:
    ctx.identity(host, field, value, source, confidence)   what a device says about itself
    ctx.op(client, server, proto, kind, detail, f)          an operation one host performed on another
    ctx.service(server, proto, port, transport) / ctx.client(host, proto)
    ctx.role(host, role, reason, weight)                    evidence for a device role
    ctx.cred(client, server, proto, user, how, f)           credentials sent without encryption (no values)

`kind` is one of: read, write, command, program_download, program_upload, program_modify, mode_change,
restart, firmware, config, time, security, file_write, file_read, file_delete, force_io, dos,
block_reporting, discovery, identify, session, diagnostic, auth, error, other.

Stream dissectors take (ctx, half, f, to_server) and consume complete PDUs from half.buf.
Datagram dissectors take (ctx, f, payload, to_server). Layer-2 dissectors take (ctx, f).
"""
import struct
from typing import Optional

# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


def text(b: bytes) -> str:
    """Printable text from a fixed-width or length-prefixed field (NULs and padding removed)."""
    s = bytes(b).split(b"\x00", 1)[0].decode("latin-1", "replace")
    s = "".join(ch if 32 <= ord(ch) < 127 or ord(ch) > 159 else " " for ch in s)
    return " ".join(s.split())


def printable_runs(b: bytes, minlen: int = 4):
    run = bytearray()
    for ch in bytes(b):
        if 32 <= ch < 127:
            run.append(ch)
            continue
        if len(run) >= minlen:
            yield run.decode()
        run = bytearray()
    if len(run) >= minlen:
        yield run.decode()


def ends(f, to_server):
    """(client, server) IPs for a packet, given its direction."""
    return (f.src, f.dst) if to_server else (f.dst, f.src)


# --------------------------------------------------------------------------- #
# Modbus/TCP and Schneider UMAS (function 90)
# --------------------------------------------------------------------------- #
MB_FUNC = {1: "Read Coils", 2: "Read Discrete Inputs", 3: "Read Holding Registers", 4: "Read Input Registers",
           5: "Write Single Coil", 6: "Write Single Register", 7: "Read Exception Status", 8: "Diagnostics",
           11: "Get Comm Event Counter", 12: "Get Comm Event Log", 15: "Write Multiple Coils",
           16: "Write Multiple Registers", 17: "Report Server ID", 20: "Read File Record",
           21: "Write File Record", 22: "Mask Write Register", 23: "Read/Write Multiple Registers",
           24: "Read FIFO Queue", 43: "Encapsulated Interface Transport", 90: "UMAS (Schneider Electric)"}
MB_READ = {1, 2, 3, 4, 7, 11, 12, 20, 24}
MB_WRITE = {5, 6, 15, 16, 21, 22, 23}
MB_DEVID = {0: "vendor", 1: "product_code", 2: "firmware", 3: "vendor_url", 4: "product", 5: "model",
            6: "application"}
MB_EXC = {1: "illegal function", 2: "illegal data address", 3: "illegal data value", 4: "server device failure",
          5: "acknowledge", 6: "server busy", 8: "memory parity error", 10: "gateway path unavailable",
          11: "gateway target failed to respond"}
# UMAS: 0x30-0x32 send a project from the engineering PC to the PLC; 0x33-0x35 read it back
UMAS = {0x01: ("session", "Initialize communication"), 0x02: ("identify", "Read PLC identification"),
        0x03: ("identify", "Read project information"), 0x04: ("identify", "Read PLC status"),
        0x06: ("identify", "Read memory card information"), 0x0A: ("other", "Repeat"),
        0x10: ("session", "Take PLC reservation"), 0x11: ("session", "Release PLC reservation"),
        0x12: ("session", "Keep alive"), 0x20: ("read", "Read memory block"), 0x22: ("read", "Read variables"),
        0x23: ("write", "Write variables"), 0x24: ("read", "Read coils/registers"),
        0x25: ("write", "Write coils/registers"), 0x26: ("read", "Enable data dictionary"),
        0x30: ("program_download", "Start project download to PLC"),
        0x31: ("program_download", "Download project block to PLC"),
        0x32: ("program_download", "End project download to PLC"),
        0x33: ("program_upload", "Start project upload from PLC"),
        0x34: ("program_upload", "Upload project block from PLC"),
        0x35: ("program_upload", "End project upload from PLC"),
        0x39: ("read", "Read Ethernet master data"), 0x40: ("mode_change", "Start PLC (RUN)"),
        0x41: ("mode_change", "Stop PLC"), 0x50: ("read", "Monitor PLC variables"),
        0x58: ("diagnostic", "Check PLC / diagnostic buffer"), 0x70: ("read", "Read I/O object"),
        0x71: ("write", "Write I/O object"), 0x73: ("read", "Get module status")}


def modbus_tcp(ctx, h, f, to_srv):
    buf = h.buf
    while len(buf) >= 8:
        tid, pid, ln = struct.unpack(">HHH", buf[:6])
        if pid != 0 or ln < 2 or ln > 260:
            buf.clear()
            return
        if len(buf) < 6 + ln:
            return
        uid, pdu = buf[6], bytes(buf[7:6 + ln])
        del buf[:6 + ln]
        modbus_pdu(ctx, f, to_srv, tid, uid, pdu)


def modbus_pdu(ctx, f, to_srv, tid, uid, pdu):
    client, server = ends(f, to_srv)
    fc = pdu[0]
    key = ("mb", client, server, tid)
    if to_srv:
        ctx.service(server, "Modbus/TCP", f.dport, "tcp")
        ctx.client(client, "Modbus/TCP")
        ctx.pending_put(key, (fc, pdu[1:4]))
        name = MB_FUNC.get(fc, f"function {fc}")
        if fc in MB_READ:
            ctx.op(client, server, "Modbus", "read", f"{name} (unit {uid})", f)
        elif fc in MB_WRITE:
            addr = struct.unpack(">H", pdu[1:3])[0] if len(pdu) >= 3 else None
            where = f" at address {addr}" if addr is not None else ""
            ctx.op(client, server, "Modbus", "write", f"{name} (unit {uid}){where}", f)
        elif fc == 8 and len(pdu) >= 3:
            sub = struct.unpack(">H", pdu[1:3])[0]
            if sub == 1:
                ctx.op(client, server, "Modbus", "restart", f"Diagnostics: restart communications (unit {uid})", f)
            elif sub == 4:
                ctx.op(client, server, "Modbus", "dos", f"Diagnostics: force listen-only mode (unit {uid})", f)
            elif sub in (10, 20):
                ctx.op(client, server, "Modbus", "config", f"Diagnostics: clear counters (unit {uid})", f)
            else:
                ctx.op(client, server, "Modbus", "diagnostic", f"Diagnostics sub-function {sub} (unit {uid})", f)
        elif fc == 17:
            ctx.op(client, server, "Modbus", "identify", f"Report Server ID (unit {uid})", f)
        elif fc == 43 and len(pdu) >= 2:
            ctx.op(client, server, "Modbus", "identify" if pdu[1] == 14 else "other",
                   "Read Device Identification" if pdu[1] == 14 else f"Encapsulated interface {pdu[1]}", f)
        elif fc == 90 and len(pdu) >= 3:
            kind, label = UMAS.get(pdu[2], ("other", f"UMAS function 0x{pdu[2]:02x}"))
            ctx.op(client, server, "Modbus UMAS", kind, label, f)
            ctx.service(server, "Modbus UMAS (Schneider Electric)", f.dport, "tcp")
            ctx.identity(server, "vendor", "Schneider Electric", "UMAS (Modbus function 90) server", 4)
            if kind in ("program_download", "program_upload", "mode_change") or pdu[2] == 0x10:
                ctx.role(client, "Engineering workstation", f"UMAS: {label.lower()}", 3)
        else:
            ctx.op(client, server, "Modbus", "other", f"{name} (unit {uid})", f)
        return
    # response
    req = ctx.pending_pop(key)
    ctx.role(server, "PLC / controller", "answers Modbus requests", 1)
    ctx.modbus_unit(server, uid)
    if fc & 0x80:
        code = pdu[1] if len(pdu) > 1 else 0
        ctx.op(client, server, "Modbus", "error",
               f"Exception: {MB_EXC.get(code, f'code {code}')} for {MB_FUNC.get(fc & 0x7F, f'function {fc & 0x7F}')}", f)
        return
    if fc == 43 and len(pdu) >= 7 and pdu[1] == 14:
        n, i = pdu[6], 7
        for _ in range(n):
            if i + 2 > len(pdu):
                break
            oid, ln = pdu[i], pdu[i + 1]
            val = text(pdu[i + 2:i + 2 + ln])
            i += 2 + ln
            field = MB_DEVID.get(oid)
            if field and val:
                ctx.identity(server, field, val, "Modbus Read Device Identification", 5)
    elif fc == 17 and len(pdu) >= 3:
        for run in printable_runs(pdu[2:2 + pdu[1]], 4):
            ctx.identity(server, "server_id", run, "Modbus Report Server ID", 3)
            break
    elif fc == 90 and req and req[0] == 90 and req[1][1:2] == b"\x02" and len(pdu) > 4 and pdu[2] == 0xFE:
        runs = sorted(printable_runs(pdu[3:], 4), key=len, reverse=True)
        if runs:
            ctx.identity(server, "model", runs[0].strip(), "UMAS Read PLC identification", 4)


# --------------------------------------------------------------------------- #
# ISO-on-TCP (port 102): S7comm, S7comm-plus, IEC 61850 MMS
# --------------------------------------------------------------------------- #
S7_JOB = {0x00: ("other", "CPU services"), 0xF0: ("session", "Setup communication"),
          0x04: ("read", "Read variable"), 0x05: ("write", "Write variable"),
          0x1A: ("program_download", "Request download"), 0x1B: ("program_download", "Download block"),
          0x1C: ("program_download", "Download ended"), 0x1D: ("program_upload", "Start upload"),
          0x1E: ("program_upload", "Upload"), 0x1F: ("program_upload", "End upload"),
          0x28: ("command", "PLC control"), 0x29: ("mode_change", "PLC stop")}
S7_PI = {"P_PROGRAM": ("mode_change", "Start PLC program (P_PROGRAM)"),
         "_INSE": ("program_download", "Activate downloaded block (_INSE)"),
         "_DELE": ("program_modify", "Delete block (_DELE)"),
         "_GARB": ("config", "Compress PLC memory (_GARB)"),
         "_MODU": ("config", "Copy RAM to ROM (_MODU)"),
         "_EXEC": ("command", "Execute (_EXEC)")}
S7_BLOCK = {"08": "OB", "0A": "DB", "0B": "SDB", "0C": "FC", "0D": "SFC", "0E": "FB", "0F": "SFB"}
S7_AREA = {0x81: "inputs", 0x82: "outputs", 0x83: "flags (M)", 0x84: "data block", 0x85: "instance DB",
           0x1C: "counters", 0x1D: "timers", 0x80: "direct peripheral"}
SZL_0011 = {1: "order_number", 6: "hardware", 7: "firmware"}
SZL_001C = {1: "name", 2: "module_name", 3: "plant_id", 5: "serial", 7: "module_type", 8: "memory_card_serial",
            0x0B: "location"}


def iso_tsap(ctx, h, f, to_srv):
    buf = h.buf
    while len(buf) >= 7:
        if buf[0] != 3 or buf[1] != 0:
            buf.clear()
            return
        ln = (buf[2] << 8) | buf[3]
        if ln < 7:
            buf.clear()
            return
        if len(buf) < ln:
            return
        pkt = bytes(buf[4:ln])
        del buf[:ln]
        cl = pkt[0]
        ctype = pkt[1] & 0xF0
        client, server = ends(f, to_srv)
        if ctype == 0xE0 and to_srv:                        # connection request: TSAPs
            ctx.service(server, "ISO-TSAP (S7/MMS)", f.dport, "tcp")
            _cotp_cr(ctx, f, client, server, pkt[7:1 + cl])
        elif ctype == 0xF0:                                 # data
            eot = len(pkt) > 2 and pkt[2] & 0x80
            data = pkt[1 + cl:]
            st = h.state if isinstance(h.state, bytearray) else bytearray()
            st += data
            if not eot:
                h.state = st if len(st) < 65536 else bytearray()
                continue
            h.state = None
            data = bytes(st)
            if not data:
                continue
            if data[0] == 0x32:
                tsap = ctx.conn_state(("cotp", client, server, f.sport if to_srv else f.dport), "tsap")
                if tsap:
                    _s7_tsap(ctx, f, client, server, tsap)
                    ctx.conn_state(("cotp", client, server, f.sport if to_srv else f.dport), "tsap", ())
                s7comm(ctx, f, to_srv, data)
            elif data[0] == 0x72:
                ctx.service(server, "S7comm-plus", f.dport if to_srv else f.sport, "tcp")
                ctx.client(client, "S7comm-plus")
                ctx.identity(server, "vendor", "Siemens", "S7comm-plus server", 4)
                ctx.role(server, "PLC / controller", "S7comm-plus server (S7-1200/1500)", 3)
                if len(data) > 1:
                    ctx.op(client, server, "S7comm-plus", "session", f"S7comm-plus protocol version {data[1]}", f)
            else:
                mms(ctx, f, to_srv, data)


def _cotp_cr(ctx, f, client, server, params):
    i = 0
    while i + 2 <= len(params):
        code, ln = params[i], params[i + 1]
        val = params[i + 2:i + 2 + ln]
        i += 2 + ln
        if code != 0xC2:
            continue
        s = text(val)
        if s.startswith("SIMATIC-ROOT-ES"):
            ctx.role(client, "Engineering workstation", "opened a TIA Portal engineering (ES) connection", 3)
            ctx.op(client, server, "S7comm-plus", "session", "Engineering connection (SIMATIC-ROOT-ES)", f)
        elif s.startswith("SIMATIC-ROOT-HMI"):
            ctx.role(client, "HMI / SCADA", "opened a SIMATIC HMI connection", 3)
            ctx.op(client, server, "S7comm-plus", "session", "HMI connection (SIMATIC-ROOT-HMI)", f)
        elif len(val) == 2 and val[0] in (1, 2, 3):
            # S7 TSAP (connection type + rack/slot); MMS uses similar values, so decide at the first S7 PDU
            ctx.conn_state(("cotp", client, server, f.sport), "tsap", (val[0], val[1]))


def _s7_tsap(ctx, f, client, server, tsap):
    kind = {1: "PG (programming device)", 2: "OP (operator panel)", 3: "S7 basic"}[tsap[0]]
    ctx.op(client, server, "S7comm", "session", f"{kind} connection to rack {tsap[1] >> 5} slot {tsap[1] & 0x1F}", f)
    if tsap[0] == 1:
        ctx.role(client, "Engineering workstation", "opened an S7 programming-device (PG) connection", 2)
    elif tsap[0] == 2:
        ctx.role(client, "HMI / SCADA", "opened an S7 operator-panel (OP) connection", 2)


def s7comm(ctx, f, to_srv, d):
    if len(d) < 10:
        return
    client, server = ends(f, to_srv)
    rosctr = d[1]
    plen, dlen = struct.unpack(">HH", d[6:10])
    hdr = 12 if rosctr in (2, 3) else 10
    param, data = d[hdr:hdr + plen], d[hdr + plen:hdr + plen + dlen]
    if rosctr == 1 and param:
        ctx.service(server, "S7comm", 102, "tcp")
        ctx.client(client, "S7comm")
        fn = param[0]
        kind, label = S7_JOB.get(fn, ("other", f"function 0x{fn:02x}"))
        if fn in (0x1A, 0x1D) and len(param) > 9:
            fname = text(param[9:9 + param[8]])
            if fname.startswith("_"):
                label += _s7_block(param[9:9 + param[8]])
            elif fname:
                kind = "firmware" if fn == 0x1A else "file_read"
                label += f" of {fname} (not a program block: firmware or module data)"
        elif fn == 0x28:
            svc = _s7_pi_name(param)
            kind, label = S7_PI.get(svc, ("command", f"PLC control ({svc or 'unknown service'})"))
        elif fn == 0x05:
            label += _s7_items(param)
        elif fn == 0x04:
            label += f" ({param[1] if len(param) > 1 else 0} items)"
        dl = ("s7dl", client, server)
        if fn == 0x1A:
            ctx.conn_state(dl, "kind", kind)
        elif fn in (0x1B, 0x1C) and ctx.conn_state(dl, "kind") == "firmware":
            kind, label = "firmware", label.replace("Download", "Firmware download")
            if fn == 0x1C:
                ctx.conn_state(dl, "kind", "program_download")
        ctx.op(client, server, "S7comm", kind, label, f)
        if kind in ("program_download", "program_upload", "program_modify", "mode_change", "firmware"):
            ctx.role(client, "Engineering workstation", f"S7: {label.lower()}", 3)
    elif rosctr == 3 and len(d) >= 12:
        ctx.role(server, "PLC / controller", "answers S7comm jobs", 2)
        ctx.identity(server, "vendor", "Siemens", "S7comm server", 4)
        if d[10] or d[11]:
            fn = param[0] if param else 0
            ctx.op(client, server, "S7comm", "error",
                   f"{S7_JOB.get(fn, ('', f'function 0x{fn:02x}'))[1]} rejected (error 0x{d[10]:02x}{d[11]:02x})", f)
    elif rosctr == 7 and len(param) >= 8 and param[0:3] == b"\x00\x01\x12":
        tg, sub = param[5], param[6]
        typ, grp = tg >> 4, tg & 0x0F
        if typ == 4:                                        # request
            ctx.service(server, "S7comm", 102, "tcp")
            ctx.client(client, "S7comm")
            if grp == 4 and sub == 1 and len(data) >= 8:
                szl = struct.unpack(">H", data[4:6])[0]
                if szl & 0xFF in (0x24, 0x74):
                    ctx.op(client, server, "S7comm", "read", f"Read operating state (SZL 0x{szl:04x})", f)
                else:
                    ctx.op(client, server, "S7comm", "identify", f"Read system status list (SZL 0x{szl:04x})", f)
            elif grp == 3:
                ctx.op(client, server, "S7comm", "discovery", "List/inspect program blocks", f)
            elif grp == 5 and sub == 1:
                ctx.op(client, server, "S7comm", "auth", "PLC password sent (obfuscated, reversible)", f)
                ctx.cred(client, server, "S7comm", "", "PLC protection password (reversibly obfuscated)", f)
            elif grp == 5 and sub == 2:
                ctx.op(client, server, "S7comm", "security", "Clear PLC password (logout)", f)
            elif grp == 7 and sub in (2, 4):
                ctx.op(client, server, "S7comm", "time", "Set PLC clock", f)
            elif grp == 7:
                ctx.op(client, server, "S7comm", "read", "Read PLC clock", f)
            elif grp == 1:
                ctx.op(client, server, "S7comm", "read", "Mode-transition subscription", f)
            elif grp == 2:
                ctx.op(client, server, "S7comm", "read", "Cyclic data", f)
            elif grp == 4:
                ctx.op(client, server, "S7comm", "read", {2: "Message service (alarms/diagnostics)", 3: "Diagnostic message",
                       0x0B: "Alarm acknowledge", 0x0C: "Alarm subscription", 0x13: "Read alarm status"}.get(
                       sub, "Read system status list" if sub == 1 else f"CPU function {sub}"), f)
            else:
                ctx.op(client, server, "S7comm", "other", f"Userdata group {grp} function {sub}", f)
        elif typ == 8:                                      # response
            ctx.identity(server, "vendor", "Siemens", "S7comm server", 4)
            if grp == 4 and sub == 1 and len(data) >= 12 and data[0] == 0xFF:
                _szl(ctx, server, data[4:])


def _s7_block(fname: bytes) -> str:
    s = text(fname)
    if len(s) >= 8 and s[0] == "_":
        return f" ({S7_BLOCK.get(s[1:3], 'block')}{int(s[3:8]) if s[3:8].isdigit() else s[3:8]})"
    return f" ({s})" if s else ""


def _s7_pi_name(param: bytes) -> str:
    if len(param) < 11:
        return ""
    pb = struct.unpack(">H", param[8:10])[0]
    i = 10 + pb
    if i < len(param):
        return text(param[i + 1:i + 1 + param[i]])
    return ""


def _s7_items(param: bytes) -> str:
    n, out, i = (param[1] if len(param) > 1 else 0), [], 2
    for _ in range(min(n, 20)):
        if i + 12 > len(param) or param[i] != 0x12:
            break
        db = struct.unpack(">H", param[i + 6:i + 8])[0]
        area = param[i + 8]
        addr = int.from_bytes(param[i + 9:i + 12], "big")
        out.append(f"DB{db}.{addr >> 3}" if area == 0x84 else f"{S7_AREA.get(area, hex(area))} {addr >> 3}")
        i += 2 + param[i + 1]
    return f": {', '.join(sorted(set(out))[:4])}" if out else ""


def _szl(ctx, server, d: bytes):
    if len(d) < 8:
        return
    szl, _idx, reclen, count = struct.unpack(">HHHH", d[:8])
    recs = d[8:]
    for k in range(count):
        r = recs[k * reclen:(k + 1) * reclen]
        if len(r) < reclen or reclen < 4:
            break
        idx = struct.unpack(">H", r[:2])[0]
        if szl & 0xFF == 0x11 and reclen >= 28:
            field = SZL_0011.get(idx)
            a1, a2 = struct.unpack(">HH", r[24:28])
            if field == "order_number":
                v = text(r[2:22])
                if v:
                    ctx.identity(server, "order_number", v, "S7 SZL 0x0011 module identification", 5)
                    ctx.identity(server, "model", v, "S7 SZL 0x0011 module identification", 4)
            elif field == "firmware" and a1 >> 8 == 0x56:
                ctx.identity(server, "firmware", f"V{a1 & 0xFF}.{a2 >> 8}.{a2 & 0xFF}",
                             "S7 SZL 0x0011 firmware version", 5)
            elif field == "hardware" and a2:
                ctx.identity(server, "hardware", str(a2), "S7 SZL 0x0011 hardware version", 5)
        elif szl & 0xFF == 0x1C and reclen >= 34:
            field = SZL_001C.get(idx)
            v = text(r[2:34])
            if field and v:
                ctx.identity(server, field, v, "S7 SZL 0x001C component identification", 5)


# IEC 61850 / ISO 9506 MMS ---------------------------------------------------- #
MMS_SVC = {0: "status", 1: "getNameList", 2: "identify", 3: "rename", 4: "read", 5: "write",
           6: "getVariableAccessAttributes", 12: "getNamedVariableListAttributes", 19: "takeControl",
           20: "relinquishControl", 26: "initiateDownloadSequence", 27: "downloadSegment",
           28: "terminateDownloadSequence", 29: "initiateUploadSequence", 30: "uploadSegment",
           31: "terminateUploadSequence", 32: "requestDomainDownload", 33: "requestDomainUpload",
           34: "loadDomainContent", 35: "storeDomainContent", 36: "deleteDomain", 37: "getDomainAttributes",
           38: "createProgramInvocation", 39: "deleteProgramInvocation", 40: "start", 41: "stop", 42: "resume",
           43: "reset", 44: "kill", 45: "getProgramInvocationAttributes", 46: "obtainFile", 63: "getAlarmSummary",
           65: "readJournal", 66: "writeJournal", 67: "initializeJournal", 72: "fileOpen", 73: "fileRead",
           74: "fileClose", 75: "fileRename", 76: "fileDelete", 77: "fileDirectory"}
MMS_KIND = {1: "discovery", 2: "identify", 4: "read", 5: "write", 6: "discovery", 12: "discovery", 37: "discovery",
            19: "command", 20: "command", 26: "program_download", 27: "program_download",
            28: "program_download", 32: "program_download", 34: "program_download", 29: "program_upload",
            30: "program_upload", 31: "program_upload", 33: "program_upload", 35: "program_upload",
            36: "program_modify", 38: "program_modify", 39: "program_modify", 40: "mode_change",
            41: "mode_change", 42: "mode_change", 43: "restart", 44: "restart", 46: "file_write",
            66: "write", 67: "file_delete", 72: "file_read", 73: "file_read", 75: "file_write",
            76: "file_delete", 77: "discovery"}


def ber(b: bytes, i: int):
    """(class_constructed_byte, tag_number, value_start, value_end) at offset i, or None."""
    if i >= len(b):
        return None
    t0 = b[i]
    tag = t0 & 0x1F
    i += 1
    if tag == 0x1F:
        tag = 0
        while i < len(b):
            tag = (tag << 7) | (b[i] & 0x7F)
            i += 1
            if not b[i - 1] & 0x80:
                break
    if i >= len(b):
        return None
    ln = b[i]
    i += 1
    if ln & 0x80:
        n = ln & 0x7F
        if n == 0 or n > 3 or i + n > len(b):
            return None
        ln = int.from_bytes(b[i:i + n], "big")
        i += n
    if i + ln > len(b):
        return None
    return t0, tag, i, i + ln


MMS_PDU = {0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0x8B, 0x8C, 0x8D}


def mms(ctx, f, to_srv, data: bytes):
    client, server = ends(f, to_srv)
    if data[0] in MMS_PDU:                                  # MMS directly on COTP (no session/presentation)
        t = ber(data, 0)
    else:
        # full ISO stack: the MMS PDU sits in presentation-data-values for context 3
        at = data.find(b"\x02\x01\x03\xa0")
        if at < 0:
            if data[:1] in (b"\x0d", b"\x0e"):
                ctx.service(server, "IEC 61850 MMS", 102, "tcp")
                ctx.client(client, "IEC 61850 MMS")
            return
        wrap = ber(data, at + 3)
        t = ber(data, wrap[2]) if wrap else None
    if not t:
        return
    t0, tag, vs, ve = t
    ctx.service(server, "IEC 61850 MMS", 102, "tcp")
    ctx.client(client, "IEC 61850 MMS")
    ctx.role(server, "IED / protection relay", "IEC 61850 MMS server", 2)
    if t0 == 0xA8 and to_srv:
        ctx.op(client, server, "MMS", "session", "MMS association (initiate)", f)
    elif t0 == 0x8B and to_srv:
        ctx.op(client, server, "MMS", "session", "MMS conclude", f)
    elif t0 == 0xA0:                                        # confirmed-RequestPDU
        inv = ber(data, vs)
        if not inv:
            return
        svc = ber(data, inv[3])
        if not svc:
            return
        name = MMS_SVC.get(svc[1], f"service {svc[1]}")
        kind = MMS_KIND.get(svc[1], "other")
        body = data[svc[2]:svc[3]]
        if svc[1] == 5:                                     # write: IEC 61850 control or settings?
            if b"$CO$" in body:
                kind, name = "command", "IEC 61850 control (" + ("select" if b"SBO" in body else "operate") + ")"
            elif b"$SP$" in body or b"$SG$" in body or b"$SE$" in body:
                kind, name = "config", "Write settings (setting group / set point)"
        ctx.op(client, server, "MMS", kind, name, f)
    elif t0 == 0xA1:                                        # confirmed-ResponsePDU
        inv = ber(data, vs)
        svc = ber(data, inv[3]) if inv else None
        if svc and svc[0] == 0xA2 and svc[1] == 2:          # identify response
            j, fields = svc[2], {0: "vendor", 1: "model", 2: "firmware"}
            while j < svc[3]:
                e = ber(data, j)
                if not e:
                    break
                if e[1] in fields and e[0] & 0xE0 == 0x80:
                    v = text(data[e[2]:e[3]])
                    if v:
                        ctx.identity(server, fields[e[1]], v, "MMS Identify", 5)
                j = e[3]


# --------------------------------------------------------------------------- #
# EtherNet/IP and CIP
# --------------------------------------------------------------------------- #
ENIP_CMD = {0x0004: "ListServices", 0x0063: "ListIdentity", 0x0064: "ListInterfaces", 0x0065: "RegisterSession",
            0x0066: "UnRegisterSession", 0x006F: "SendRRData", 0x0070: "SendUnitData"}
CIP_SVC = {0x01: "Get Attributes All", 0x02: "Set Attributes All", 0x03: "Get Attribute List",
           0x04: "Set Attribute List", 0x05: "Reset", 0x06: "Start", 0x07: "Stop", 0x08: "Create", 0x09: "Delete",
           0x0A: "Multiple Service Packet", 0x0D: "Apply Attributes", 0x0E: "Get Attribute Single",
           0x10: "Set Attribute Single", 0x11: "Find Next Object Instance", 0x15: "Restore", 0x16: "Save",
           0x17: "No Operation", 0x18: "Get Member", 0x19: "Set Member", 0x1A: "Insert Member",
           0x1B: "Remove Member", 0x4B: "Execute PCCC / vendor service", 0x4C: "Read Tag", 0x4D: "Write Tag",
           0x4E: "Forward Close / Read-Modify-Write Tag", 0x4F: "vendor service 0x4f", 0x50: "vendor service 0x50",
           0x52: "Unconnected Send / Read Tag Fragmented", 0x53: "Write Tag Fragmented", 0x54: "Forward Open",
           0x5B: "Large Forward Open"}
CIP_CLASS = {0x01: "Identity", 0x02: "Message Router", 0x04: "Assembly", 0x06: "Connection Manager",
             0x43: "Time Sync", 0x47: "Device Level Ring", 0x48: "QoS", 0x5D: "CIP Security", 0x67: "PCCC",
             0x68: "Program (Logix)", 0x69: "Task (Logix)", 0x6A: "Routine (Logix)", 0x6B: "Symbol (Logix)",
             0x6C: "Template (Logix)", 0x70: "Task (Logix)", 0x72: "Controller (Logix)", 0x8B: "Wall Clock Time",
             0x8E: "Controller (Logix)", 0xA1: "Non-Volatile Storage", 0xAC: "Controller security (Logix)",
             0xF4: "Port", 0xF5: "TCP/IP Interface", 0xF6: "Ethernet Link", 0x37: "File"}
CIP_SET = {0x02, 0x04, 0x10, 0x08, 0x09, 0x15, 0x19, 0x1A, 0x1B, 0x0D}
CIP_GET = {0x01, 0x03, 0x0E, 0x11, 0x18}
CIP_CONFIG_CLASSES = {0xF5: "IP settings", 0xF6: "Ethernet port settings", 0x43: "time synchronisation",
                      0x48: "QoS", 0x5D: "CIP security", 0x47: "ring (DLR) settings", 0xF4: "port settings"}
CIP_TIME_CLASSES = {0x8B, 0x43}
LOGIX_PROGRAM = {0x68, 0x69, 0x6A, 0x6C, 0x70, 0x72, 0x8E}


def enip_tcp(ctx, h, f, to_srv):
    buf = h.buf
    while len(buf) >= 24:
        cmd, ln = struct.unpack("<HH", buf[:4])
        if cmd not in ENIP_CMD and cmd not in (0x0001, 0x0065):
            buf.clear()
            return
        if len(buf) < 24 + ln:
            return
        pkt = bytes(buf[:24 + ln])
        del buf[:24 + ln]
        enip(ctx, f, to_srv, pkt)


def enip_udp(ctx, f, payload, to_srv):
    if len(payload) >= 24:
        enip(ctx, f, to_srv, payload)


def enip(ctx, f, to_srv, pkt: bytes):
    cmd, ln, _sess, status = struct.unpack("<HHII", pkt[:12])
    sender = pkt[12:20]
    body = pkt[24:24 + ln]
    client, server = ends(f, to_srv)
    if to_srv:
        ctx.service(server, "EtherNet/IP", f.dport, "udp" if f.proto == 17 else "tcp")
        ctx.client(client, "EtherNet/IP")
    if cmd in (0x0063, 0x0004, 0x0064):
        if to_srv:
            bcast = ctx.is_broadcast(f)
            ctx.op(client, server if not bcast else "broadcast", "EtherNet/IP", "discovery",
                   f"{ENIP_CMD[cmd]}{' (broadcast)' if bcast else ''}", f)
        elif cmd == 0x0063 and len(body) >= 2:
            _list_identity(ctx, server, body)
        return
    if cmd == 0x0065 and to_srv:
        ctx.op(client, server, "EtherNet/IP", "session", "RegisterSession", f)
        return
    if cmd not in (0x006F, 0x0070) or len(body) < 8:
        return
    count = struct.unpack("<H", body[6:8])[0]
    i = 8
    for _ in range(min(count, 8)):
        if i + 4 > len(body):
            break
        typ, il = struct.unpack("<HH", body[i:i + 4])
        item = body[i + 4:i + 4 + il]
        i += 4 + il
        if typ == 0x00B2:
            cip(ctx, f, to_srv, item, ("u", client, server, sender), 0)
        elif typ == 0x00B1 and len(item) > 2:
            cip(ctx, f, to_srv, item[2:], ("c", client, server, item[:0]), 0)


def _list_identity(ctx, server, body):
    count = struct.unpack("<H", body[:2])[0]
    i = 2
    for _ in range(min(count, 4)):
        if i + 4 > len(body):
            return
        typ, il = struct.unpack("<HH", body[i:i + 4])
        it = body[i + 4:i + 4 + il]
        i += 4 + il
        if typ != 0x0C or len(it) < 33:
            continue
        vendor, devtype, prod, rmaj, rmin, _st, serial = struct.unpack("<HHHBBHI", it[18:32])
        name = text(it[33:33 + it[32]])
        _cip_identity(ctx, server, vendor, devtype, prod, rmaj, rmin, serial, name, "EtherNet/IP ListIdentity")


def _cip_identity(ctx, host, vendor, devtype, prod, rmaj, rmin, serial, name, source):
    ctx.identity(host, "vendor", ctx.ref("cip_vendor", vendor, f"CIP vendor {vendor}"), source, 5)
    ctx.identity(host, "cip_vendor_id", str(vendor), source, 5)
    ctx.identity(host, "device_type", ctx.ref("cip_device_type", devtype, f"CIP device type {devtype}"), source, 5)
    ctx.identity(host, "product_code", str(prod), source, 5)
    ctx.identity(host, "firmware", f"{rmaj}.{rmin:03d}", source, 5)
    if serial:
        ctx.identity(host, "serial", f"0x{serial:08x}", source, 5)
    if name:
        ctx.identity(host, "model", name, source, 5)
    role = {14: "PLC / controller", 2: "Drive", 19: "Drive", 37: "Drive", 45: "Drive", 46: "Drive",
            7: "I/O module / field device", 12: "I/O module / field device", 35: "I/O module / field device",
            42: "I/O module / field device", 24: "HMI / SCADA", 44: "Network switch"}.get(devtype)
    if role:
        ctx.role(host, role, f"CIP identity says device type {ctx.ref('cip_device_type', devtype, devtype)}", 4)


def _cip_path(p: bytes):
    cls = inst = attr = None
    tags = []
    i = 0
    while i < len(p):
        s = p[i]
        if s == 0x91 and i + 1 < len(p):                    # ANSI extended symbol (Logix tag name)
            n = p[i + 1]
            tags.append(text(p[i + 2:i + 2 + n]))
            i += 2 + n + (n & 1)
        elif s in (0x20, 0x24, 0x30, 0x28):
            v = p[i + 1] if i + 1 < len(p) else 0
            cls, inst, attr = (v, inst, attr) if s == 0x20 else (cls, v, attr) if s in (0x24, 0x28) else (cls, inst, v)
            i += 2
        elif s in (0x21, 0x25, 0x31, 0x29):
            v = struct.unpack("<H", p[i + 2:i + 4])[0] if i + 4 <= len(p) else 0
            cls, inst, attr = (v, inst, attr) if s == 0x21 else (cls, v, attr) if s in (0x25, 0x29) else (cls, inst, v)
            i += 4
        elif s in (0x22, 0x26, 0x32):
            i += 6
        else:
            break
    return cls, inst, attr, tags


def cip(ctx, f, to_srv, m: bytes, pkey, depth):
    if len(m) < 2 or depth > 3:
        return
    client, server = ends(f, to_srv)
    svc = m[0]
    if svc & 0x80:                                          # response
        if len(m) < 4 or not pkey or pkey[0] != "u":
            return
        req = ctx.pending_pop(("cip",) + pkey[1:])
        status, ext = m[2], m[3]
        payload = m[4 + ext * 2:]
        ctx.role(server, "PLC / controller", "answers CIP requests", 1)
        if req and status == 0 and req[0] == 0x01 and req[1] == 0x01 and len(payload) >= 15:
            vendor, devtype, prod, rmaj, rmin, _st, serial = struct.unpack("<HHHBBHI", payload[:14])
            name = text(payload[15:15 + payload[14]])
            if req[2]:      # routed through the backplane: another module in the same chassis
                ctx.note(server, "chassis_modules", f"{name or 'module'} ({ctx.ref('cip_vendor', vendor, vendor)}, "
                         f"firmware {rmaj}.{rmin:03d}, serial 0x{serial:08x})")
            else:
                _cip_identity(ctx, server, vendor, devtype, prod, rmaj, rmin, serial, name, "CIP Identity object")
        elif status and req:
            ctx.op(client, server, "CIP", "error",
                   f"{CIP_SVC.get(req[0], hex(req[0]))} on {CIP_CLASS.get(req[1], f'class 0x{(req[1] or 0):02x}')} "
                   f"refused (status 0x{status:02x})", f)
        return
    psize = m[1] * 2
    path, payload = m[2:2 + psize], m[2 + psize:]
    cls, _inst, attr, tags = _cip_path(path)
    if pkey and pkey[0] == "u":
        ctx.pending_put(("cip",) + pkey[1:], (svc, cls, depth > 0))
    if cls == 0x06 and svc == 0x52 and len(payload) >= 4:   # Unconnected Send: the embedded request
        size = struct.unpack("<H", payload[2:4])[0]
        cip(ctx, f, to_srv, payload[4:4 + size], pkey, depth + 1)
        return
    if svc == 0x0A and len(payload) >= 2:                   # Multiple Service Packet
        n = struct.unpack("<H", payload[:2])[0]
        offs = [struct.unpack("<H", payload[2 + 2 * k:4 + 2 * k])[0] for k in range(min(n, 64))
                if 4 + 2 * k <= len(payload)]
        for k, o in enumerate(offs):
            end = offs[k + 1] if k + 1 < len(offs) else len(payload)
            cip(ctx, f, to_srv, payload[o:end], None, depth + 1)
        return
    cname = CIP_CLASS.get(cls, f"class 0x{cls:02x}" if cls is not None else "object")
    sname = CIP_SVC.get(svc, f"service 0x{svc:02x}")
    tag_svc = {0x4C: "Read Tag", 0x4D: "Write Tag", 0x4E: "Read-Modify-Write Tag", 0x52: "Read Tag Fragmented",
               0x53: "Write Tag Fragmented"}
    label = f"{sname} on {cname}" if not tags else f"{tag_svc.get(svc, sname)} {', '.join(tags[:3])}"
    if cls == 0x06 and svc in (0x54, 0x5B):
        kind, label = "session", "Forward Open (CIP connection)"
    elif cls == 0x06 and svc == 0x4E:
        kind, label = "session", "Forward Close"
    elif cls == 0x01 and svc == 0x05:
        kind = "restart"
        label = "Reset (Identity object)" + (" - factory defaults" if payload[:1] in (b"\x01", b"\x02") else "")
    elif svc in (0x06, 0x07):
        kind = "mode_change"
        label = f"{'Start' if svc == 0x06 else 'Stop'} {cname}"
    elif cls == 0xA1 and svc not in CIP_GET:
        kind, label = "firmware", f"Firmware update ({sname} on Non-Volatile Storage)"
    elif cls == 0x67 and svc == 0x4B:
        kind, label = _pccc(payload)
    elif cls == 0xAC and svc not in CIP_GET:
        kind, label = "security", "Controller lock/unlock (Logix security object)"
    elif cls in CIP_TIME_CLASSES and svc in CIP_SET:
        kind, label = "time", f"{sname} on {cname} (set controller clock)"
    elif cls in CIP_CONFIG_CLASSES and svc in CIP_SET:
        kind, label = "config", f"{sname} on {cname} ({CIP_CONFIG_CLASSES[cls]})"
    elif cls in LOGIX_PROGRAM and (svc in CIP_SET or svc == 0x50):
        kind, label = "program_download", f"Logix project change: {sname} on {cname}"
    elif cls == 0x6A and svc == 0x4F:
        kind, label = "program_upload", "Logix routine read (project upload)"
    elif tags and svc in (0x4D, 0x53, 0x4E):
        kind = "write"
    elif tags and svc in (0x4C, 0x52):
        kind = "read"
    elif svc in CIP_SET:
        kind = "write"
    elif svc in CIP_GET or svc in (0x4C, 0x52):
        kind = "identify" if cls == 0x01 else "read"
    else:
        kind = "other"
    ctx.op(client, server, "CIP", kind, label, f)
    if kind in ("program_download", "program_upload", "firmware", "mode_change", "security"):
        ctx.role(client, "Engineering workstation", f"CIP: {label.lower()}", 3)


def _pccc(p: bytes):
    """PCCC carried in CIP (MicroLogix/SLC/PLC-5)."""
    if not p:
        return "other", "PCCC"
    i = p[0]                                                # requestor ID length
    if i + 5 > len(p):
        return "other", "PCCC"
    cmd, fnc = p[i], p[i + 4] if i + 4 < len(p) else None
    if cmd == 0x0F and fnc == 0x80:
        return "mode_change", "PCCC change mode"
    if cmd == 0x0F and fnc in (0xAA, 0xAB, 0xA9, 0x67, 0xAF):
        return "write", "PCCC protected typed write"
    if cmd == 0x0F and fnc in (0xA2, 0xA1, 0x68):
        return "read", "PCCC protected typed read"
    if cmd == 0x0F and fnc in (0x11, 0x17, 0x18, 0x52, 0x53, 0x55, 0x56, 0x57):
        return "program_download", f"PCCC program/memory function 0x{fnc:02x}"
    if cmd == 0x06:
        return "identify", "PCCC diagnostic status"
    return "other", f"PCCC command 0x{cmd:02x}"


# --------------------------------------------------------------------------- #
# DNP3
# --------------------------------------------------------------------------- #
DNP3_FC = {0: "Confirm", 1: "Read", 2: "Write", 3: "Select", 4: "Operate", 5: "Direct Operate",
           6: "Direct Operate No Ack", 7: "Immediate Freeze", 8: "Immediate Freeze No Ack", 9: "Freeze and Clear",
           10: "Freeze and Clear No Ack", 11: "Freeze With Time", 12: "Freeze With Time No Ack", 13: "Cold Restart",
           14: "Warm Restart", 15: "Initialize Data", 16: "Initialize Application", 17: "Start Application",
           18: "Stop Application", 19: "Save Configuration", 20: "Enable Unsolicited", 21: "Disable Unsolicited",
           22: "Assign Class", 23: "Delay Measurement", 24: "Record Current Time", 25: "Open File",
           26: "Close File", 27: "Delete File", 28: "Get File Info", 29: "Authenticate File", 30: "Abort File",
           31: "Activate Config", 32: "Authentication Request", 33: "Authentication Error",
           129: "Response", 130: "Unsolicited Response", 131: "Authentication Response"}
DNP3_KIND = {1: "read", 2: "write", 3: "command", 4: "command", 5: "command", 6: "command", 7: "command",
             8: "command", 9: "command", 10: "command", 11: "command", 12: "command", 13: "restart",
             14: "restart", 15: "mode_change", 16: "mode_change", 17: "mode_change", 18: "mode_change",
             19: "config", 20: "config", 21: "block_reporting", 22: "config", 23: "time", 24: "time",
             25: "file_write", 26: "other", 27: "file_delete", 28: "file_read", 29: "auth", 30: "other",
             31: "config", 32: "auth", 33: "auth"}
DNP3_ATTR = {252: "vendor", 250: "model", 242: "firmware", 243: "hardware", 248: "serial", 247: "name",
             246: "user_id", 245: "location"}


def dnp3_tcp(ctx, h, f, to_srv):
    buf = h.buf
    while len(buf) >= 10:
        if buf[0] != 0x05 or buf[1] != 0x64:
            k = buf.find(b"\x05\x64", 1)
            if k < 0:
                buf.clear()
                return
            del buf[:k]
            continue
        ln = buf[2]
        if ln < 5:
            del buf[:2]
            continue
        n = ln - 5
        total = 10 + n + 2 * ((n + 15) // 16)
        if len(buf) < total:
            return
        frame = bytes(buf[:total])
        del buf[:total]
        dnp3_frame(ctx, f, frame, h)


def dnp3_udp(ctx, f, payload, to_srv):
    i = 0
    while i + 10 <= len(payload) and payload[i:i + 2] == b"\x05\x64":
        n = payload[i + 2] - 5
        total = 10 + max(n, 0) + 2 * ((max(n, 0) + 15) // 16)
        dnp3_frame(ctx, f, payload[i:i + total], None)
        i += total


def dnp3_frame(ctx, f, frame: bytes, h):
    ctrl = frame[3]
    dest, src = struct.unpack("<HH", frame[4:8])
    from_master = bool(ctrl & 0x80)
    master, outstation = (f.src, f.dst) if from_master else (f.dst, f.src)
    ctx.service(outstation, "DNP3", 20000, "udp" if f.proto == 17 else "tcp")
    ctx.client(master, "DNP3")
    ctx.identity(outstation, "dnp3_address", str(dest if from_master else src), "DNP3 link layer", 5)
    ctx.identity(master, "dnp3_master_address", str(src if from_master else dest), "DNP3 link layer", 5)
    ctx.role(outstation, "RTU / outstation", "DNP3 outstation", 3)
    ctx.role(master, "HMI / SCADA", "DNP3 master", 2)
    user = bytearray()
    for k in range(10, len(frame), 18):
        user += frame[k:k + 16]
    if not user:
        if from_master and ctrl & 0x40:
            ctx.op(master, outstation, "DNP3", "session", "Link layer " + {0: "reset link", 2: "test link",
                   9: "request link status"}.get(ctrl & 0x0F, f"function {ctrl & 0x0F}"), f)
        return
    th = user[0]
    app = bytes(user[1:])
    st = h.state if h is not None and isinstance(h.state, bytearray) else None
    if th & 0x40:
        st = bytearray(app)
    elif st is not None:
        st += app
    else:
        return
    if not th & 0x80:
        if h is not None:
            h.state = st if len(st) < 65536 else None
        return
    if h is not None:
        h.state = None
    app = bytes(st)
    if len(app) < 2:
        return
    fc = app[1]
    if fc < 0x80:
        if fc == 0:
            return
        kind = DNP3_KIND.get(fc, "other")
        label = f"{DNP3_FC.get(fc, f'function {fc}')} (outstation {dest})"
        if fc == 2 and app[2:4] == b"\x32\x01":
            kind, label = "time", f"Write time and date (outstation {dest})"
        elif fc == 2 and app[2:3] == b"\x50":
            label = f"Write internal indications (outstation {dest})"
        ctx.op(master, outstation, "DNP3", kind, label, f)
        if fc in (32, 33):
            ctx.identity(outstation, "dnp3_secure_auth", "yes", "DNP3 Secure Authentication", 5)
    else:
        if fc == 131:
            ctx.identity(outstation, "dnp3_secure_auth", "yes", "DNP3 Secure Authentication", 5)
        _dnp3_attrs(ctx, outstation, app[4:])


def _dnp3_attrs(ctx, host, objs: bytes):
    i = 0
    for _ in range(40):
        if i + 5 > len(objs) or objs[i] != 0:
            return
        var, qual = objs[i + 1], objs[i + 2]
        if qual == 0x00:
            i += 5
        elif qual == 0x01:
            i += 7
        else:
            return
        if i + 2 > len(objs):
            return
        dtype, ln = objs[i], objs[i + 1]
        val = objs[i + 2:i + 2 + ln]
        i += 2 + ln
        field = DNP3_ATTR.get(var)
        if field and dtype == 1:
            v = text(val)
            if v:
                ctx.identity(host, field, v, "DNP3 device attributes (group 0)", 5)


# --------------------------------------------------------------------------- #
# IEC 60870-5-104
# --------------------------------------------------------------------------- #
IEC104_CMD = {45: "single command", 46: "double command", 47: "regulating step command",
              48: "set point (normalised)", 49: "set point (scaled)", 50: "set point (float)",
              51: "bitstring command", 58: "single command with time", 59: "double command with time",
              60: "regulating step command with time", 61: "set point (normalised) with time",
              62: "set point (scaled) with time", 63: "set point (float) with time",
              64: "bitstring command with time"}
IEC104_OTHER = {100: ("read", "general interrogation"), 101: ("read", "counter interrogation"),
                102: ("read", "read command"), 103: ("time", "clock synchronisation"),
                105: ("restart", "reset process"), 107: ("other", "test command with time"),
                110: ("config", "parameter (normalised)"), 111: ("config", "parameter (scaled)"),
                112: ("config", "parameter (float)"), 113: ("config", "parameter activation"),
                120: ("file_write", "file ready"), 121: ("file_write", "section ready"),
                122: ("file_read", "call directory / select file"), 123: ("file_write", "last section"),
                124: ("file_write", "ack file"), 125: ("file_write", "file segment"),
                126: ("file_read", "directory"), 127: ("file_read", "query log")}


def iec104(ctx, h, f, to_srv):
    buf = h.buf
    client, server = ends(f, to_srv)
    while len(buf) >= 6:
        if buf[0] != 0x68:
            k = buf.find(b"\x68", 1)
            if k < 0:
                buf.clear()
                return
            del buf[:k]
            continue
        total = buf[1] + 2
        if total < 6:
            del buf[:1]
            continue
        if len(buf) < total:
            return
        apdu = bytes(buf[:total])
        del buf[:total]
        ctx.service(server, "IEC 60870-5-104", 2404, "tcp")
        ctx.client(client, "IEC 60870-5-104")
        ctx.role(server, "RTU / outstation", "IEC 104 controlled station", 3)
        ctx.role(client, "HMI / SCADA", "IEC 104 controlling station", 2)
        c1 = apdu[2]
        if c1 & 1 == 0 and len(apdu) >= 12:
            asdu = apdu[6:]
            tid, cot, ca = asdu[0], asdu[2] & 0x3F, asdu[4] | (asdu[5] << 8)
            ctx.identity(server, "iec104_common_address", str(ca), "IEC 104 ASDU", 4)
            if tid in IEC104_CMD and to_srv and cot in (6, 8):
                ioa = asdu[6] | asdu[7] << 8 | asdu[8] << 16 if len(asdu) >= 9 else 0
                qual = asdu[9] if len(asdu) > 9 else 0
                se = " select" if tid in (45, 46, 47, 58, 59, 60) and qual & 0x80 else ""
                ctx.op(client, server, "IEC 104", "command",
                       f"{IEC104_CMD[tid]}{se}{' (deactivate)' if cot == 8 else ''} to CA {ca} IOA {ioa}", f)
            elif tid in IEC104_OTHER and to_srv:
                kind, label = IEC104_OTHER[tid]
                ctx.op(client, server, "IEC 104", kind, f"{label} (CA {ca})", f)
            elif tid == 70 and not to_srv:
                ctx.op(client, server, "IEC 104", "other", f"station reported end of initialisation (CA {ca})", f)
                ctx.note(server, "restart_reported", f"IEC 104 end of initialisation (CA {ca})")
        elif c1 & 3 == 3 and to_srv:
            fn = c1 & 0xFC
            if fn in (0x04, 0x10):
                ctx.op(client, server, "IEC 104", "session", "STARTDT" if fn == 0x04 else "STOPDT", f)


# --------------------------------------------------------------------------- #
# BACnet/IP
# --------------------------------------------------------------------------- #
BAC_UNCONF = {0: "I-Am", 1: "I-Have", 2: "COV notification", 3: "event notification", 4: "private transfer",
              5: "text message", 6: "time synchronisation", 7: "Who-Has", 8: "Who-Is", 9: "UTC time synchronisation",
              10: "write group", 13: "Who-Am-I", 14: "You-Are"}
BAC_CONF = {0: "acknowledgeAlarm", 1: "confirmedCOVNotification", 2: "confirmedEventNotification",
            3: "getAlarmSummary", 4: "getEnrollmentSummary", 5: "subscribeCOV", 6: "atomicReadFile",
            7: "atomicWriteFile", 8: "addListElement", 9: "removeListElement", 10: "createObject",
            11: "deleteObject", 12: "readProperty", 13: "readPropertyConditional", 14: "readPropertyMultiple",
            15: "writeProperty", 16: "writePropertyMultiple", 17: "deviceCommunicationControl",
            18: "confirmedPrivateTransfer", 19: "confirmedTextMessage", 20: "reinitializeDevice", 24: "authenticate",
            25: "requestKey", 26: "readRange", 27: "lifeSafetyOperation", 28: "subscribeCOVProperty",
            29: "getEventInformation"}
BAC_KIND = {6: "file_read", 7: "file_write", 8: "write", 9: "write", 10: "config", 11: "config", 12: "read",
            13: "read", 14: "read", 15: "write", 16: "write", 17: "dos", 18: "other", 20: "restart", 26: "read",
            27: "command", 0: "other", 5: "read", 28: "read", 29: "read", 3: "read", 4: "read"}
BAC_PROPS = {77: "name", 121: "vendor", 70: "model", 44: "firmware", 12: "software", 28: "description",
             58: "location", 120: "bacnet_vendor_id"}


def _bac_tag(b, i):
    """(tag_number, is_context, length_or_type, value_start) for a BACnet tag; None at the end."""
    if i >= len(b):
        return None
    t = b[i]
    num, ctxc, lvt = t >> 4, bool(t & 0x08), t & 0x07
    i += 1
    if num == 15:
        num = b[i]
        i += 1
    if lvt == 5:
        lvt = b[i]
        i += 1
        if lvt == 254:
            lvt = struct.unpack(">H", b[i:i + 2])[0]
            i += 2
    return num, ctxc, lvt, i


def _bac_uint(b):
    return int.from_bytes(b, "big") if b else 0


def bacnet(ctx, f, p, to_srv):
    if len(p) < 4 or p[0] != 0x81:
        return
    func, blen = p[1], struct.unpack(">H", p[2:4])[0]
    p = p[:blen]
    off = 4
    origin = f.src
    if func == 0x04 and len(p) >= 10:                      # Forwarded-NPDU carries the original sender
        origin = ".".join(str(x) for x in p[4:8])
        off = 10
    elif func not in (0x0A, 0x0B, 0x09):
        if func in (0x05, 0x01, 0x02, 0x06, 0x08):
            ctx.op(f.src, f.dst, "BACnet", "config" if func in (0x01, 0x08) else "session",
                   {0x05: "Register foreign device", 0x01: "Write broadcast distribution table",
                    0x02: "Read broadcast distribution table", 0x06: "Read foreign device table",
                    0x08: "Delete foreign device table entry"}[func], f)
        return
    npdu = p[off:]
    if len(npdu) < 2 or npdu[0] != 1:
        return
    ctl = npdu[1]
    i = 2
    if ctl & 0x20:
        i += 3 + npdu[i + 2]
    if ctl & 0x08:
        i += 3 + npdu[i + 2]
    if ctl & 0x20:
        i += 1
    if ctl & 0x80:                                          # network layer message (router discovery)
        ctx.op(origin, "broadcast" if func == 0x0B else f.dst, "BACnet", "discovery", "Network layer message", f)
        return
    apdu = npdu[i:]
    if not apdu:
        return
    ptype = apdu[0] >> 4
    ctx.service(origin, "BACnet/IP", 47808, "udp") if ptype in (2, 3) else None
    if ptype == 1 and len(apdu) >= 2:                      # unconfirmed
        svc = apdu[1]
        name = BAC_UNCONF.get(svc, f"service {svc}")
        if svc == 0:
            _bac_iam(ctx, origin, apdu[2:])
        elif svc in (8, 7, 13):
            ctx.op(origin, "broadcast" if func == 0x0B else f.dst, "BACnet", "discovery", name, f)
        elif svc in (6, 9):
            ctx.op(origin, "broadcast" if func == 0x0B else f.dst, "BACnet", "time", name, f)
        elif svc == 10:
            ctx.op(origin, "broadcast" if func == 0x0B else f.dst, "BACnet", "write", name, f)
        return
    if ptype == 0 and len(apdu) >= 4:                      # confirmed request
        seg = apdu[0] & 0x08
        svc = apdu[5] if seg and len(apdu) > 5 else apdu[3]
        invoke = apdu[2]
        name = BAC_CONF.get(svc, f"service {svc}")
        kind = BAC_KIND.get(svc, "other")
        body = apdu[6:] if seg else apdu[4:]
        if svc == 17:
            label = "DeviceCommunicationControl" + (" (disable)" if _bac_dcc_disable(body) else " (enable)")
            kind = "dos" if _bac_dcc_disable(body) else "config"
        elif svc == 20:
            label = "ReinitializeDevice"
        elif svc == 15 and _bac_objtype(body) == 8:
            kind, label = "config", "writeProperty on the Device object"
        else:
            label = name
        ctx.client(origin, "BACnet/IP")
        ctx.service(f.dst, "BACnet/IP", 47808, "udp")
        ctx.op(origin, f.dst, "BACnet", kind, label, f)
        ctx.pending_put(("bac", origin, f.dst, invoke), svc)
        return
    if ptype == 3 and len(apdu) >= 3:                      # complex ack
        seg = apdu[0] & 0x08
        svc = apdu[4] if seg and len(apdu) > 4 else apdu[2]
        body = apdu[5:] if seg else apdu[3:]
        ctx.role(origin, "Building automation controller", "answers BACnet requests", 2)
        if svc == 12:
            _bac_rp_ack(ctx, origin, body)
        elif svc == 14:
            _bac_rpm_ack(ctx, origin, body)


def _bac_objtype(b):
    t = _bac_tag(b, 0)
    if t and t[1] and t[0] == 0 and t[2] == 4:
        return _bac_uint(b[t[3]:t[3] + 4]) >> 22
    return None


def _bac_dcc_disable(b):
    i = 0
    while True:
        t = _bac_tag(b, i)
        if not t:
            return False
        num, c, ln, vs = t
        if c and num == 1:
            return _bac_uint(b[vs:vs + ln]) in (1, 2)
        i = vs + (ln if ln < 6 or not c else 0)


def _bac_iam(ctx, host, b):
    vals = []
    i = 0
    while len(vals) < 4:
        t = _bac_tag(b, i)
        if not t:
            break
        num, _c, ln, vs = t
        vals.append((num, b[vs:vs + ln]))
        i = vs + ln
    if len(vals) >= 4 and vals[0][0] == 12:
        oid = _bac_uint(vals[0][1])
        ctx.identity(host, "bacnet_device_instance", str(oid & 0x3FFFFF), "BACnet I-Am", 5)
        vid = _bac_uint(vals[3][1])
        ctx.identity(host, "vendor", ctx.ref("bacnet_vendor", vid, f"BACnet vendor {vid}"), "BACnet I-Am", 5)
        ctx.service(host, "BACnet/IP", 47808, "udp")
        ctx.role(host, "Building automation controller", "announces itself with BACnet I-Am", 3)


def _bac_value(b, i):
    """Decode one application-tagged value: (python value, next index)."""
    t = _bac_tag(b, i)
    if not t:
        return None, len(b)
    num, c, ln, vs = t
    raw = b[vs:vs + ln]
    if c:
        return None, vs + ln
    if num == 7 and raw:                                    # character string
        return text(raw[1:]), vs + ln
    if num in (2, 9):
        return _bac_uint(raw), vs + ln
    return None, vs + ln


def _bac_prop(ctx, host, prop, val):
    field = BAC_PROPS.get(prop)
    if field is None or val in (None, ""):
        return
    if field == "bacnet_vendor_id":
        ctx.identity(host, "vendor", ctx.ref("bacnet_vendor", val, f"BACnet vendor {val}"), "BACnet ReadProperty", 5)
    else:
        ctx.identity(host, field, str(val), "BACnet ReadProperty", 5 if field != "description" else 3)


def _bac_rp_ack(ctx, host, b):
    i, prop = 0, None
    t = _bac_tag(b, i)
    if not t or t[0] != 0:
        return
    if _bac_uint(b[t[3]:t[3] + 4]) >> 22 != 8:             # only the Device object describes the device
        return
    i = t[3] + t[2]
    t = _bac_tag(b, i)
    if not t or t[0] != 1:
        return
    prop = _bac_uint(b[t[3]:t[3] + t[2]])
    i = t[3] + t[2]
    t = _bac_tag(b, i)
    if t and t[0] == 2 and t[1] and t[2] < 6:
        i = t[3] + t[2]
        t = _bac_tag(b, i)
    if not t or t[0] != 3 or t[2] != 6:
        return
    val, _ = _bac_value(b, t[3])
    _bac_prop(ctx, host, prop, val)


def _bac_rpm_ack(ctx, host, b):
    i = 0
    for _ in range(64):
        t = _bac_tag(b, i)
        if not t or t[0] != 0 or not t[1] or t[2] != 4:
            return
        is_dev = _bac_uint(b[t[3]:t[3] + 4]) >> 22 == 8
        i = t[3] + 4
        t = _bac_tag(b, i)                                  # opening tag 1
        if not t or t[2] != 6:
            return
        i = t[3]
        for _ in range(128):
            t = _bac_tag(b, i)
            if not t:
                return
            if t[2] == 7 and t[0] == 1:                     # closing tag 1
                i = t[3]
                break
            if t[0] != 2:
                return
            prop = _bac_uint(b[t[3]:t[3] + t[2]])
            i = t[3] + t[2]
            t = _bac_tag(b, i)
            if t and t[0] == 3 and t[2] < 6:                # array index
                i = t[3] + t[2]
                t = _bac_tag(b, i)
            if not t or t[2] != 6:
                return
            if t[0] == 4:
                val, i = _bac_value(b, t[3])
                if is_dev:
                    _bac_prop(ctx, host, prop, val)
            depth = 1                                       # skip to the matching closing tag
            while depth and i < len(b):
                tt = _bac_tag(b, i)
                if not tt:
                    return
                if tt[1] and tt[2] == 6:
                    depth += 1
                    i = tt[3]
                elif tt[1] and tt[2] == 7:
                    depth -= 1
                    i = tt[3]
                else:
                    i = tt[3] + tt[2]


# --------------------------------------------------------------------------- #
# OPC UA binary
# --------------------------------------------------------------------------- #
OPCUA_SVC = {428: ("discovery", "GetEndpoints"), 422: ("discovery", "FindServers"),
             461: ("session", "CreateSession"), 467: ("session", "ActivateSession"),
             527: ("discovery", "Browse"), 533: ("discovery", "BrowseNext"),
             554: ("discovery", "TranslateBrowsePaths"), 631: ("read", "Read"), 664: ("read", "HistoryRead"),
             673: ("write", "Write"), 700: ("write", "HistoryUpdate"), 712: ("command", "Call (method)"),
             488: ("config", "AddNodes"), 500: ("config", "DeleteNodes"), 437: ("config", "RegisterServer"),
             787: ("read", "CreateSubscription"), 751: ("read", "CreateMonitoredItems")}
OPCUA_TOKENS = {321: "anonymous", 324: "username", 327: "certificate", 940: "issued token"}


def _ua_string(b, i):
    if i + 4 > len(b):
        return None, len(b)
    n = struct.unpack("<i", b[i:i + 4])[0]
    if n < 0:
        return "", i + 4
    if n > 4096 or i + 4 + n > len(b):
        return None, len(b)
    return b[i + 4:i + 4 + n].decode("utf-8", "replace"), i + 4 + n


def _ua_nodeid(b, i):
    if i >= len(b):
        return None, i
    e = b[i]
    if e == 0x00 and i + 2 <= len(b):
        return b[i + 1], i + 2
    if e == 0x01 and i + 4 <= len(b):
        return struct.unpack("<H", b[i + 2:i + 4])[0], i + 4
    if e == 0x02 and i + 7 <= len(b):
        return struct.unpack("<I", b[i + 3:i + 7])[0], i + 7
    return None, i


def opcua(ctx, h, f, to_srv):
    buf = h.buf
    client, server = ends(f, to_srv)
    while len(buf) >= 8:
        mt = bytes(buf[:3])
        if mt not in (b"HEL", b"ACK", b"OPN", b"MSG", b"CLO", b"ERR", b"RHE"):
            buf.clear()
            return
        size = struct.unpack("<I", buf[4:8])[0]
        if size < 8 or size > 1 << 24:
            buf.clear()
            return
        if len(buf) < size:
            return
        m = bytes(buf[:size])
        del buf[:size]
        ctx.service(server, "OPC UA", f.dport if to_srv else f.sport, "tcp")
        ctx.client(client, "OPC UA")
        conn = ("ua", client, server, f.sport if to_srv else f.dport)
        if mt == b"HEL" and to_srv:
            url, _ = _ua_string(m, 28)
            if url:
                ctx.identity(server, "opcua_endpoint", url, "OPC UA Hello", 4)
        elif mt == b"OPN":
            pol, _ = _ua_string(m, 12)
            if pol:
                name = pol.rsplit("#", 1)[-1]
                ctx.conn_state(conn, "policy", name)
                ctx.identity(server, "opcua_security_policy", name, "OPC UA OpenSecureChannel", 4)
                if to_srv:
                    ctx.op(client, server, "OPC UA", "session", f"Secure channel, policy {name}", f)
        elif mt == b"MSG" and ctx.conn_state(conn, "policy") == "None":
            nid, j = _ua_nodeid(m, 24)
            if to_srv and nid in OPCUA_SVC:
                kind, label = OPCUA_SVC[nid]
                ctx.op(client, server, "OPC UA", kind, label, f)
                if nid == 467:
                    _ua_activate(ctx, client, server, m, f)
            elif not to_srv and nid in (431, 464):
                _ua_server_desc(ctx, server, m[j:])


def _ua_activate(ctx, client, server, m, f):
    for tid, label in OPCUA_TOKENS.items():
        enc = b"\x01\x00" + struct.pack("<H", tid)
        k = m.find(enc)
        if k < 0:
            continue
        ctx.identity(server, "opcua_user_token", label, "OPC UA ActivateSession", 4)
        if tid == 321:
            ctx.op(client, server, "OPC UA", "auth", "Anonymous session on an unsecured channel", f)
        elif tid == 324:
            _pol, j = _ua_string(m, k + 9)                  # ExtensionObject: encoding(1) length(4) body
            user, j = _ua_string(m, j)
            _pw, j = _ua_string(m, j)
            alg, _ = _ua_string(m, j)
            how = "OPC UA user name and password on an unsecured channel" + \
                  ("" if alg else " (password not encrypted)")
            ctx.cred(client, server, "OPC UA", user or "", how, f)
        return


def _ua_server_desc(ctx, server, b):
    strings = []
    i = 0
    while i < len(b) and len(strings) < 40:
        s, j = _ua_string(b, i)
        if s and 3 < len(s) < 300 and s.isprintable():
            strings.append(s)
            i = j
        else:
            i += 1
    uris = [s for s in strings if s.startswith(("urn:", "http://", "https://"))]
    if len(uris) >= 2:
        ctx.identity(server, "opcua_application_uri", uris[0], "OPC UA server description", 4)
        ctx.identity(server, "opcua_product_uri", uris[1], "OPC UA server description", 4)
        k = strings.index(uris[1])
        if k + 1 < len(strings) and not strings[k + 1].startswith(("urn:", "http", "opc.tcp")):
            ctx.identity(server, "software", strings[k + 1], "OPC UA server description", 3)


# --------------------------------------------------------------------------- #
# PROFINET (DCP, RT, IO-CM) and IEC 61850 GOOSE / Sampled Values
# --------------------------------------------------------------------------- #
DCP_ROLE = {1: "IO device", 2: "IO controller", 4: "IO multidevice", 8: "PN supervisor"}
PNIO_IF = {"dea00001-6c97-11d1-8271-00a02442df7d": "device", "dea00002-6c97-11d1-8271-00a02442df7d": "controller",
           "dea00003-6c97-11d1-8271-00a02442df7d": "supervisor",
           "dea00004-6c97-11d1-8271-00a02442df7d": "parameter server"}
PNIO_OP = {0: ("session", "Connect (establish application relation)"), 1: ("session", "Release"),
           2: ("read", "Read record"), 3: ("config", "Write record (parameters)"),
           4: ("command", "Control (application ready / prm end)"), 5: ("read", "Read implicit")}


def profinet(ctx, f):
    d = f.l2
    if len(d) < 2:
        return
    fid = (d[0] << 8) | d[1]
    src = ctx.l2host(f.smac)
    if 0xFEFC <= fid <= 0xFEFF:
        _dcp(ctx, f, fid, d[2:], src)
    elif 0x8000 <= fid <= 0xBFFF or 0xC000 <= fid <= 0xFBFF:
        ctx.op(src, ctx.l2host(f.dmac), "PROFINET", "read", "Cyclic real-time I/O data", f)
        ctx.service(src, "PROFINET RT (cyclic I/O)", 0, "ethernet")
    elif fid in (0xFC01, 0xFE01):
        ctx.op(src, ctx.l2host(f.dmac), "PROFINET", "other", "Alarm", f)


def _dcp(ctx, f, fid, d, src):
    if len(d) < 10:
        return
    sid, stype = d[0], d[1]
    dlen = struct.unpack(">H", d[8:10])[0]
    blocks = d[10:10 + dlen]
    dst = ctx.l2host(f.dmac)
    if sid == 5 and stype == 0:
        ctx.op(src, "multicast", "PROFINET DCP", "discovery", "Identify request", f)
        return
    if sid == 4 and stype == 0:
        what = []
        for opt, sub, val in _dcp_blocks(blocks, qualifier=True):
            if opt == 1:
                what.append("IP address")
            elif opt == 2 and sub == 2:
                what.append(f"station name '{text(val)}'")
            elif opt == 5 and sub in (5, 6):
                what.append("factory reset")
            elif opt == 5 and sub == 3:
                what.append("flash LED (signal)")
            elif opt == 5:
                what.append(f"control {sub}")
        kind = "restart" if any("factory" in w for w in what) else "config"
        ctx.op(src, dst, "PROFINET DCP", kind, "Set " + (", ".join(what) or "parameters"), f)
        ctx.role(src, "Engineering workstation", "sent PROFINET DCP Set", 2)
        return
    if sid == 3 and stype == 0:
        ctx.op(src, dst, "PROFINET DCP", "identify", "Get", f)
        return
    if stype != 1 or sid not in (3, 5, 6):
        return
    host = src
    ctx.service(host, "PROFINET", 0, "ethernet")
    for opt, sub, val in _dcp_blocks(blocks, qualifier=True):
        if opt == 1 and sub == 2 and len(val) >= 12:
            ip = ".".join(str(x) for x in val[0:4])
            if ip != "0.0.0.0":
                ctx.bind_ip(f.smac, ip, "PROFINET DCP")
        elif opt == 2 and sub == 1:
            v = text(val)
            if v:
                ctx.identity(host, "model", v, "PROFINET DCP (type of station)", 5)
        elif opt == 2 and sub == 2:
            v = text(val)
            if v:
                ctx.identity(host, "name", v, "PROFINET DCP (name of station)", 5)
        elif opt == 2 and sub == 3 and len(val) >= 4:
            vid, did = struct.unpack(">HH", val[:4])
            ctx.identity(host, "profinet_id", f"vendor 0x{vid:04x} device 0x{did:04x}", "PROFINET DCP", 5)
            if vid == 0x002A:
                ctx.identity(host, "vendor", "Siemens", "PROFINET DCP vendor ID", 5)
        elif opt == 2 and sub == 4 and val:
            roles = [r for b, r in DCP_ROLE.items() if val[0] & b]
            ctx.identity(host, "profinet_role", ", ".join(roles), "PROFINET DCP", 5)
            if val[0] & 2:
                ctx.role(host, "PLC / controller", "PROFINET IO controller", 4)
            elif val[0] & 1:
                ctx.role(host, "I/O module / field device", "PROFINET IO device", 3)


def _dcp_blocks(b, qualifier):
    i = 0
    while i + 4 <= len(b):
        opt, sub, ln = b[i], b[i + 1], struct.unpack(">H", b[i + 2:i + 4])[0]
        val = b[i + 4:i + 4 + ln]
        if qualifier and opt not in (0xFF,) and len(val) >= 2:
            val = val[2:]                                   # BlockInfo / BlockQualifier
        yield opt, sub, val
        i += 4 + ln + (ln & 1)


def pnio_cm(ctx, f, p, to_srv):
    """PROFINET IO context management (DCE/RPC over UDP 34964)."""
    if len(p) < 80 or p[0] != 4:
        return
    ptype = p[1]
    le = bool(p[4] & 0x10)
    u = p[24:40]
    if le:
        u = u[3::-1] + u[5:3:-1] + u[7:5:-1] + u[8:]
    uid = u.hex()
    uid = f"{uid[:8]}-{uid[8:12]}-{uid[12:16]}-{uid[16:20]}-{uid[20:]}"
    iface = PNIO_IF.get(uid)
    if not iface:
        return
    opnum = struct.unpack("<H" if le else ">H", p[68:70])[0]
    if ptype == 0:                                          # request
        kind, label = PNIO_OP.get(opnum, ("other", f"operation {opnum}"))
        ctx.service(f.dst, "PROFINET IO-CM", 34964, "udp")
        ctx.client(f.src, "PROFINET IO-CM")
        ctx.op(f.src, f.dst, "PROFINET IO-CM", kind, f"{label} on {iface} interface", f)
        if iface == "device" and opnum == 0:
            ctx.role(f.src, "PLC / controller", "opens PROFINET IO application relations (IO controller)", 3)
            ctx.role(f.dst, "I/O module / field device", "accepts PROFINET IO connections (IO device)", 3)
    elif ptype == 2:
        _pn_im0(ctx, f.src, p[80:])


def _pn_im0(ctx, host, b):
    k = 0
    while True:
        k = b.find(b"\x00\x20", k)
        if k < 0 or k + 6 + 54 > len(b):
            return
        if b[k + 4:k + 6] == b"\x01\x00":
            r = b[k + 6:]
            ctx.identity(host, "order_number", text(r[2:22]), "PROFINET I&M0", 5)
            ctx.identity(host, "serial", text(r[22:38]), "PROFINET I&M0", 5)
            if r[40:41] in (b"V", b"R", b"P", b"U", b"T"):
                ctx.identity(host, "firmware", f"{chr(r[40])}{r[41]}.{r[42]}.{r[43]}", "PROFINET I&M0", 5)
            ctx.identity(host, "hardware", str(struct.unpack(">H", r[38:40])[0]), "PROFINET I&M0", 5)
            vid = struct.unpack(">H", r[0:2])[0]
            if vid == 0x002A:
                ctx.identity(host, "vendor", "Siemens", "PROFINET I&M0", 5)
            return
        k += 2


def goose(ctx, f):
    d = f.l2
    if len(d) < 10:
        return
    appid = (d[0] << 8) | d[1]
    host = ctx.l2host(f.smac)
    ctx.service(host, "IEC 61850 GOOSE", 0, "ethernet")
    ctx.role(host, "IED / protection relay", "publishes IEC 61850 GOOSE", 4)
    pdu = ber(d, 8)
    if not pdu:
        return
    j, info = pdu[2], {}
    while j < pdu[3]:
        e = ber(d, j)
        if not e:
            break
        if e[1] in (0, 2, 3, 7) and e[0] & 0xC0 == 0x80:
            info[e[1]] = d[e[2]:e[3]]
        j = e[3]
    ref = text(info.get(0, b""))
    if ref:
        ctx.identity(host, "goose_control_block", ref, "IEC 61850 GOOSE", 5)
        ctx.identity(host, "name", ref.split("/")[0], "IEC 61850 GOOSE (logical device)", 3)
    test = info.get(7, b"\x00")
    ctx.op(host, "multicast", "GOOSE", "other",
           f"GOOSE publication APPID 0x{appid:04x}{' (simulation flag set)' if test and test[0] else ''}", f)


def sampled_values(ctx, f):
    d = f.l2
    host = ctx.l2host(f.smac)
    ctx.service(host, "IEC 61850 Sampled Values", 0, "ethernet")
    ctx.role(host, "IED / protection relay", "publishes IEC 61850 Sampled Values (merging unit)", 4)
    k = d.find(b"\x80", 8)
    if k > 0 and k + 2 < len(d) and d[k + 1] < 65:
        sv = text(d[k + 2:k + 2 + d[k + 1]])
        if sv:
            ctx.identity(host, "sv_id", sv, "IEC 61850 Sampled Values", 4)


# --------------------------------------------------------------------------- #
# Omron FINS, Mitsubishi MC protocol, Beckhoff ADS, Niagara Fox, C37.118, HART-IP
# --------------------------------------------------------------------------- #
FINS = {0x0101: ("read", "Memory area read"), 0x0102: ("write", "Memory area write"),
        0x0103: ("write", "Memory area fill"), 0x0104: ("read", "Multiple memory area read"),
        0x0105: ("write", "Memory area transfer"), 0x0201: ("read", "Parameter area read"),
        0x0202: ("config", "Parameter area write"), 0x0203: ("config", "Parameter area clear"),
        0x0220: ("read", "Data link table read"), 0x0221: ("config", "Data link table write"),
        0x0304: ("security", "Program area protect"), 0x0305: ("security", "Program area protect clear"),
        0x0306: ("program_upload", "Program area read"), 0x0307: ("program_download", "Program area write"),
        0x0308: ("program_modify", "Program area clear"), 0x0401: ("mode_change", "RUN"),
        0x0402: ("mode_change", "STOP"), 0x0403: ("restart", "Reset"),
        0x0501: ("identify", "Controller data read"), 0x0502: ("identify", "Connection data read"),
        0x0601: ("read", "Controller status read"), 0x0620: ("read", "Cycle time read"),
        0x0701: ("read", "Clock read"), 0x0702: ("time", "Clock write"), 0x0C01: ("session", "Access right acquire"),
        0x0C02: ("session", "Access right forced acquire"), 0x0C03: ("session", "Access right release"),
        0x2101: ("config", "Error clear"), 0x2102: ("read", "Error log read"),
        0x2103: ("block_reporting", "Error log clear"), 0x2201: ("discovery", "File name read"),
        0x2202: ("file_read", "Single file read"), 0x2203: ("file_write", "Single file write"),
        0x2204: ("file_delete", "Memory card format"), 0x2205: ("file_delete", "File delete"),
        0x220C: ("program_download", "Program area file transfer"), 0x2210: ("file_read", "File memory read"),
        0x2211: ("file_write", "File memory write"), 0x2301: ("force_io", "Forced set/reset"),
        0x2302: ("force_io", "Forced set/reset cancel"), 0x2601: ("config", "Name set")}


def fins_udp(ctx, f, p, to_srv):
    if len(p) >= 12:
        _fins(ctx, f, p, to_srv)


def fins_tcp(ctx, h, f, to_srv):
    buf = h.buf
    while len(buf) >= 16:
        if buf[:4] != b"FINS":
            buf.clear()
            return
        ln = struct.unpack(">I", buf[4:8])[0]
        if ln < 8 or ln > 4096:
            buf.clear()
            return
        if len(buf) < 8 + ln:
            return
        cmd = struct.unpack(">I", buf[8:12])[0]
        frame = bytes(buf[16:8 + ln])
        del buf[:8 + ln]
        if cmd == 2 and len(frame) >= 12:
            _fins(ctx, f, frame, to_srv)


def _fins(ctx, f, p, to_srv):
    client, server = ends(f, to_srv)
    resp = bool(p[0] & 0x40)
    code = struct.unpack(">H", p[10:12])[0]
    if not resp:
        ctx.service(server, "Omron FINS", f.dport, "udp" if f.proto == 17 else "tcp")
        ctx.client(client, "Omron FINS")
        kind, label = FINS.get(code, ("other", f"command 0x{code:04x}"))
        ctx.op(client, server, "FINS", kind, label, f)
        if kind in ("program_download", "program_upload", "mode_change", "program_modify"):
            ctx.role(client, "Engineering workstation", f"FINS: {label.lower()}", 3)
    else:
        ctx.identity(server, "vendor", "Omron", "FINS responder", 4)
        ctx.role(server, "PLC / controller", "answers FINS commands", 3)
        if code == 0x0501 and len(p) >= 54 and p[12:14] == b"\x00\x00":
            model, ver = text(p[14:34]), text(p[34:54])
            if model:
                ctx.identity(server, "model", model, "FINS controller data read", 5)
            if ver:
                ctx.identity(server, "firmware", ver, "FINS controller data read", 5)


MC = {0x0401: ("read", "Batch read"), 0x0403: ("read", "Random read"), 0x0406: ("read", "Multiple block read"),
      0x1401: ("write", "Batch write"), 0x1402: ("write", "Random write"), 0x1406: ("write", "Multiple block write"),
      0x1001: ("mode_change", "Remote RUN"), 0x1002: ("mode_change", "Remote STOP"),
      0x1003: ("mode_change", "Remote PAUSE"), 0x1005: ("restart", "Remote latch clear"),
      0x1006: ("restart", "Remote RESET"), 0x0101: ("identify", "Read CPU model"),
      0x1630: ("auth", "Remote password unlock"), 0x1631: ("security", "Remote password lock"),
      0x1827: ("file_write", "File open"), 0x1829: ("file_write", "File write"), 0x1828: ("file_read", "File read"),
      0x1822: ("file_delete", "File delete"), 0x1820: ("file_write", "New file")}


def melsec_mc(ctx, h, f, to_srv):
    buf = h.buf
    while len(buf) >= 9:
        if buf[:2] not in (b"\x50\x00", b"\xd0\x00"):
            buf.clear()
            return
        ln = struct.unpack("<H", buf[7:9])[0]
        if len(buf) < 9 + ln:
            return
        frame = bytes(buf[:9 + ln])
        del buf[:9 + ln]
        _mc(ctx, f, to_srv, frame)


def melsec_mc_udp(ctx, f, p, to_srv):
    if len(p) >= 11 and p[:2] in (b"\x50\x00", b"\xd0\x00"):
        _mc(ctx, f, to_srv, p)


def _mc(ctx, f, to_srv, fr):
    client, server = ends(f, to_srv)
    if fr[0] == 0x50 and len(fr) >= 15:
        cmd = struct.unpack("<H", fr[11:13])[0]
        kind, label = MC.get(cmd, ("other", f"command 0x{cmd:04x}"))
        ctx.service(server, "MELSEC MC protocol", f.dport, "udp" if f.proto == 17 else "tcp")
        ctx.client(client, "MELSEC MC protocol")
        ctx.op(client, server, "MELSEC", kind, label, f)
        ctx.pending_put(("mc", client, server), cmd)
        if cmd == 0x1630:
            ctx.cred(client, server, "MELSEC MC protocol", "", "Remote password unlock (password in clear text)", f)
    elif fr[0] == 0xD0 and len(fr) >= 11:
        ctx.identity(server, "vendor", "Mitsubishi Electric", "MELSEC MC protocol responder", 4)
        ctx.role(server, "PLC / controller", "answers MELSEC MC commands", 3)
        cmd = ctx.pending_pop(("mc", client, server))
        if cmd == 0x0101 and fr[9:11] == b"\x00\x00" and len(fr) >= 27:
            m = text(fr[11:27])
            if m:
                ctx.identity(server, "model", m, "MELSEC Read CPU model", 5)


ADS_CMD = {1: ("identify", "Read device info"), 2: ("read", "Read"), 3: ("write", "Write"),
           4: ("read", "Read state"), 5: ("mode_change", "Write control (change ADS state)"),
           6: ("read", "Add notification"), 7: ("read", "Delete notification"), 8: ("read", "Notification"),
           9: ("write", "Read/write")}
ADS_STATE = {2: "RESET", 5: "RUN", 6: "STOP", 15: "CONFIG", 16: "RECONFIG", 12: "SHUTDOWN"}


def ads_tcp(ctx, h, f, to_srv):
    buf = h.buf
    while len(buf) >= 38:
        if buf[:2] != b"\x00\x00":
            buf.clear()
            return
        ln = struct.unpack("<I", buf[2:6])[0]
        if ln < 32 or ln > 1 << 20:
            buf.clear()
            return
        if len(buf) < 6 + ln:
            return
        ams = bytes(buf[6:6 + ln])
        del buf[:6 + ln]
        _ads(ctx, f, to_srv, ams)


def _ads(ctx, f, to_srv, a):
    client, server = ends(f, to_srv)
    tport = struct.unpack("<H", a[6:8])[0]
    cmd, flags = struct.unpack("<HH", a[16:20])
    data = a[32:]
    netid = ".".join(str(x) for x in a[0:6])
    if not flags & 1:                                       # request
        ctx.service(server, "Beckhoff ADS/AMS", 48898, "tcp")
        ctx.client(client, "Beckhoff ADS/AMS")
        ctx.identity(server, "ams_netid", netid, "ADS/AMS header", 4)
        kind, label = ADS_CMD.get(cmd, ("other", f"command {cmd}"))
        if cmd == 5 and len(data) >= 2:
            st = struct.unpack("<H", data[:2])[0]
            label = f"Set ADS state {ADS_STATE.get(st, st)} (port {tport})"
            kind = "restart" if st in (2, 16, 12) else "mode_change"
        elif cmd in (3, 9) and tport == 10000:
            kind, label = "config", "Write to TwinCAT system service (port 10000)"
        else:
            label = f"{label} (port {tport})"
        ctx.op(client, server, "ADS", kind, label, f)
        if kind in ("mode_change", "restart", "config"):
            ctx.role(client, "Engineering workstation", f"ADS: {label.lower()}", 3)
    else:
        ctx.identity(server, "vendor", "Beckhoff Automation", "ADS responder", 4)
        ctx.role(server, "PLC / controller", "TwinCAT ADS device", 3)
        if cmd == 1 and len(data) >= 24 and data[:4] == b"\x00\x00\x00\x00":
            ver = f"{data[4]}.{data[5]}.{struct.unpack('<H', data[6:8])[0]}"
            name = text(data[8:24])
            sport = struct.unpack("<H", a[14:16])[0]
            ctx.note(server, "ads_components", f"port {sport}: {name or 'component'} {ver}")


def ads_udp(ctx, f, p, to_srv):
    """TwinCAT discovery and route management (UDP 48899)."""
    if len(p) < 12 or p[:4] != b"\x03\x66\x14\x71":
        return
    svc = struct.unpack("<I", p[8:12])[0]
    client, server = ends(f, to_srv)
    ctx.service(server, "Beckhoff ADS discovery", 48899, "udp")
    if svc == 1:
        ctx.op(client, "broadcast" if ctx.is_broadcast(f) else server, "ADS", "discovery", "TwinCAT discovery", f)
    elif svc == 6:
        tags = _ads_tags(p[12 + 8 + 4:]) if len(p) > 24 else {}
        user = text(tags.get(0x0D, b""))
        ctx.op(client, server, "ADS", "config", "Add ADS route (remote access to the runtime)", f)
        ctx.role(client, "Engineering workstation", "adds TwinCAT routes", 3)
        if 0x02 in tags:
            ctx.cred(client, server, "Beckhoff ADS route", user, "AddRoute with user name and password in clear text", f)
    elif svc & 0x80000000:
        tags = _ads_tags(p[12 + 8 + 4:]) if len(p) > 24 else {}
        ctx.identity(f.src, "vendor", "Beckhoff Automation", "TwinCAT discovery reply", 4)
        name = text(tags.get(0x05, b""))
        if name:
            ctx.identity(f.src, "hostname", name, "TwinCAT discovery reply", 4)
        ver = tags.get(0x03, b"")
        if len(ver) >= 4:
            ctx.identity(f.src, "software", f"TwinCAT {ver[0]}.{ver[1]}.{struct.unpack('<H', ver[2:4])[0]}",
                         "TwinCAT discovery reply", 4)


def _ads_tags(b):
    out, i = {}, 0
    while i + 4 <= len(b) and len(out) < 32:
        tag, ln = struct.unpack("<HH", b[i:i + 4])
        out[tag] = b[i + 4:i + 4 + ln]
        i += 4 + ln
    return out


def fox(ctx, h, f, to_srv):
    buf = h.buf
    if len(buf) > 8192:
        buf.clear()
        return
    k = buf.find(b"\n}")
    if k < 0:
        return
    msg = bytes(buf[:k + 2]).decode("latin-1", "replace")
    del buf[:k + 2]
    client, server = ends(f, to_srv)
    ctx.service(server, "Niagara Fox", f.dport if to_srv else f.sport, "tcp")
    ctx.client(client, "Niagara Fox")
    vals = {}
    for line in msg.splitlines():
        if "=" in line:
            key, _, v = line.partition("=")
            vals[key.strip()] = v.split(":", 1)[1] if ":" in v else v
    host = f.src
    if not to_srv:
        ctx.identity(host, "vendor", "Tridium", "Niagara Fox hello", 4)
        for key, field in (("hostName", "hostname"), ("app.name", "software"), ("app.version", "firmware"),
                           ("station.name", "name"), ("os.name", "os")):
            if vals.get(key):
                ctx.identity(host, field, vals[key].strip(), "Niagara Fox hello", 5)
        ctx.role(host, "Building automation controller", "Niagara Fox station", 3)
    if "fox a" in msg and to_srv and ("username" in msg.lower() or "password" in msg.lower()):
        ctx.cred(client, server, "Niagara Fox", text(vals.get("username", "").encode()), "Fox login in clear text", f)


def c37118(ctx, f, p, to_srv):
    if len(p) < 20 or p[0] != 0xAA:
        return
    ftype = (p[1] >> 4) & 7
    idcode = struct.unpack(">H", p[4:6])[0]
    if ftype == 0:                                          # data frame from the PMU
        ctx.service(f.src, "IEEE C37.118 synchrophasor", f.sport, "udp" if f.proto == 17 else "tcp")
        ctx.role(f.src, "PMU", "sends synchrophasor data", 4)
        ctx.role(f.dst, "Phasor data concentrator", "receives synchrophasor data", 2)
        ctx.identity(f.src, "pmu_idcode", str(idcode), "C37.118", 5)
    elif ftype in (2, 3) and len(p) >= 36:                  # configuration frame
        stn = text(p[20:36])
        if stn:
            ctx.identity(f.src, "name", stn, "C37.118 configuration frame", 5)
    elif ftype == 4 and len(p) >= 16:                       # command frame from the PDC
        cmd = struct.unpack(">H", p[14:16])[0]
        label = {1: "Turn off transmission", 2: "Turn on transmission", 3: "Send header", 4: "Send CFG-1",
                 5: "Send CFG-2", 6: "Send CFG-3"}.get(cmd, f"command {cmd}")
        ctx.op(f.src, f.dst, "C37.118", "dos" if cmd == 1 else "read", label, f)


def c37118_tcp(ctx, h, f, to_srv):
    buf = h.buf
    while len(buf) >= 4:
        if buf[0] != 0xAA:
            buf.clear()
            return
        size = struct.unpack(">H", buf[2:4])[0]
        if size < 4:
            buf.clear()
            return
        if len(buf) < size:
            return
        c37118(ctx, f, bytes(buf[:size]), to_srv)
        del buf[:size]


def presence(proto: str, server_role: Optional[str] = None, client_role: Optional[str] = None,
             vendor: Optional[str] = None):
    """A dissector for protocols recognised by port only: records the service and its users."""
    def handler(ctx, a, b, to_srv):
        if hasattr(a, "buf"):                               # stream: (ctx, half, f, to_srv)
            a.buf.clear()
            f = b
        else:                                               # datagram: (ctx, f, payload, to_srv)
            f = a
        client, server = ends(f, to_srv)
        ctx.service(server, proto, f.dport if to_srv else f.sport, "udp" if f.proto == 17 else "tcp")
        ctx.client(client, proto)
        if server_role:
            ctx.role(server, server_role, f"{proto} server", 2)
        if client_role:
            ctx.role(client, client_role, f"{proto} client", 2)
        if vendor:
            ctx.identity(server, "vendor", vendor, f"{proto} service", 2)
        ctx.op(client, server, proto, "session", f"{proto} session", f, quiet=True)
    return handler
