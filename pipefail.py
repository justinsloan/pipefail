#!/usr/bin/env python3
"""
Pipefail
A real-time monitoring interface for tracking multiple network targets.

Requires: pip install urwid
"""

import re
import socket
import struct
import subprocess
import sys
import threading
import time
import os
from collections import namedtuple

try:
    import urwid
except ImportError:
    print("This app requires the 'urwid' package. Install it with:\n"
          "    pip install urwid")
    sys.exit(1)

try:
    from wcwidth import wcswidth as _wcswidth
except ImportError:
    _wcswidth = None

CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "monitors.conf")

# Printer-MIB / HOST-RESOURCES-MIB OIDs used for SNMP printer polling
OID_SYSDESCR = "1.3.6.1.2.1.1.1.0"
OID_SYSLOCATION = "1.3.6.1.2.1.1.6.0"
OID_PRINTER_STATUS = "1.3.6.1.2.1.25.3.5.1.1"
OID_ALERT_DESCRIPTION = "1.3.6.1.2.1.43.18.1.1.8"
OID_SUPPLY_DESCRIPTION = "1.3.6.1.2.1.43.11.1.1.6"
OID_SUPPLY_LEVEL = "1.3.6.1.2.1.43.11.1.1.9"
OID_SUPPLY_MAX_CAPACITY = "1.3.6.1.2.1.43.11.1.1.8"

PRINTER_STATUS_MAP = {
    "1": "other",
    "2": "unknown",
    "3": "idle",
    "4": "printing",
    "5": "warming up",
}

SNMP_LINE_RE = re.compile(r'^(\S+)\s*=\s*(?:([A-Za-z0-9_-]+):\s*)?(.*)$')

# Ping latency history / sparkline rendering
PING_HISTORY_MAXLEN = 40
SPARK_LEVELS = " \u2581\u2582\u2583\u2584\u2585\u2586\u2587\u2588"  # " ▁▂▃▄▅▆▇█"
LATENCY_OK_MS = 50      # below this -> "ok" (green)
LATENCY_WARN_MS = 150   # below this -> "warn" (yellow); at/above -> "fail" (red)


def _latency_attr(latency):
    """Map a ping latency (ms) to a palette attr name. None/<=0 means a
    lost/errored ping."""
    if latency is None or latency <= 0:
        return "fail"
    if latency < LATENCY_OK_MS:
        return "ok"
    if latency < LATENCY_WARN_MS:
        return "warn"
    return "fail"


def _build_ping_sparkline(history, width=PING_HISTORY_MAXLEN):
    """Build a compact, auto-scaled sparkline from a Monitor's ping_history
    (list of (timestamp, latency_ms) tuples; latency 0 = lost/errored ping).
    Returns a list of (attr, char) pairs, oldest sample first, suitable for
    use directly as urwid text markup or flattened into plain text."""
    samples = history[-width:]
    if not samples:
        return []

    latencies = [lat for _, lat in samples if lat and lat > 0]
    lo = min(latencies) if latencies else 0
    hi = max(latencies) if latencies else 0
    span = hi - lo

    spark = []
    for _, lat in samples:
        if not lat or lat <= 0:
            spark.append(("fail", "\u2717"))  # ✗ dropped/errored ping
            continue
        if span <= 0:
            level = len(SPARK_LEVELS) // 2  # flat history -> a neutral mid-height bar
        else:
            level = 1 + int(round((lat - lo) / span * (len(SPARK_LEVELS) - 2)))
            level = max(1, min(level, len(SPARK_LEVELS) - 1))
        spark.append((_latency_attr(lat), SPARK_LEVELS[level]))
    return spark


# ---------------------------------------------------------------------------
# SNMP Trap Receiver
# ---------------------------------------------------------------------------

TRAP_PORT = 162
TRAP_MAX_ENTRIES = 200

TrapEntry = namedtuple("TrapEntry", ["timestamp", "source_ip", "version", "community", "pdu_type", "summary"])

# BER/ASN.1 tag constants
_BER_INTEGER   = 0x02
_BER_OCTET_STR = 0x04
_BER_OID       = 0x06
_BER_SEQUENCE  = 0x30
_BER_PDU_TRAP_V1   = 0xA4  # SNMPv1 Trap-PDU
_BER_PDU_TRAP_V2   = 0xA7  # SNMPv2c/v3 snmpV2-Trap
_BER_PDU_INFORM    = 0xA6  # InformRequest


def _ber_decode_length(data, offset):
    """Decode a BER length field. Returns (length, new_offset)."""
    if offset >= len(data):
        raise ValueError("truncated")
    b = data[offset]
    offset += 1
    if b < 0x80:
        return b, offset
    num_bytes = b & 0x7F
    if num_bytes == 0 or offset + num_bytes > len(data):
        raise ValueError("invalid length encoding")
    length = 0
    for _ in range(num_bytes):
        length = (length << 8) | data[offset]
        offset += 1
    return length, offset


def _ber_decode_tlv(data, offset):
    """Decode one TLV at offset. Returns (tag, value_bytes, next_offset)."""
    if offset >= len(data):
        raise ValueError("truncated")
    tag = data[offset]
    offset += 1
    length, offset = _ber_decode_length(data, offset)
    if offset + length > len(data):
        raise ValueError("value truncated")
    value = data[offset:offset + length]
    return tag, value, offset + length


def _ber_decode_oid(raw):
    """Decode a BER OID value bytes into a dotted string."""
    if not raw:
        return ""
    out = []
    first = raw[0]
    out.append(str(first // 40))
    out.append(str(first % 40))
    val = 0
    for b in raw[1:]:
        if b & 0x80:
            val = (val << 7) | (b & 0x7F)
        else:
            val = (val << 7) | b
            out.append(str(val))
            val = 0
    return ".".join(out)


def _ber_decode_varbinds(data):
    """Walk a VarBindList SEQUENCE body and return a list of 'oid=value' strings."""
    results = []
    offset = 0
    while offset < len(data):
        try:
            # Each VarBind is a SEQUENCE { OID, value }
            tag, vb_body, offset = _ber_decode_tlv(data, offset)
            if tag != _BER_SEQUENCE:
                continue
            vb_off = 0
            oid_str = ""
            val_str = ""
            # OID
            t, v, vb_off = _ber_decode_tlv(vb_body, vb_off)
            if t == _BER_OID:
                oid_str = _ber_decode_oid(v)
            # Value (any type — just show bytes or decoded form)
            t2, v2, _ = _ber_decode_tlv(vb_body, vb_off)
            if t2 == _BER_INTEGER:
                n = int.from_bytes(v2, "big", signed=True)
                val_str = str(n)
            elif t2 == _BER_OCTET_STR:
                try:
                    val_str = v2.decode("utf-8", errors="replace")
                except Exception:
                    val_str = v2.hex()
            elif t2 == _BER_OID:
                val_str = _ber_decode_oid(v2)
            else:
                val_str = f"0x{v2.hex()}"
            if oid_str:
                results.append(f"{oid_str}={val_str}")
        except Exception:
            break
    return results


def _parse_snmp_trap(data, source_ip):
    """Parse a raw SNMP packet (bytes) into a TrapEntry.
    Supports SNMPv1 Trap-PDU, SNMPv2c snmpV2-Trap, and InformRequest.
    Returns a TrapEntry, falling back to a raw summary on any parse error."""
    ts = time.strftime("%H:%M:%S")
    try:
        offset = 0
        # Outer SEQUENCE
        tag, msg_body, _ = _ber_decode_tlv(data, offset)
        if tag != _BER_SEQUENCE:
            raise ValueError("not a SEQUENCE")
        offset = 0
        # version INTEGER
        tag, ver_bytes, offset = _ber_decode_tlv(msg_body, offset)
        version_num = int.from_bytes(ver_bytes, "big") if tag == _BER_INTEGER else 0
        version_str = {0: "v1", 1: "v2c", 3: "v3"}.get(version_num, f"v{version_num}")
        # community OCTET STRING
        tag, comm_bytes, offset = _ber_decode_tlv(msg_body, offset)
        community = comm_bytes.decode("utf-8", errors="replace") if tag == _BER_OCTET_STR else ""
        # PDU
        tag, pdu_body, _ = _ber_decode_tlv(msg_body, offset)
        pdu_names = {
            _BER_PDU_TRAP_V1: "Trap-v1",
            _BER_PDU_TRAP_V2: "SNMPv2-Trap",
            _BER_PDU_INFORM:  "InformRequest",
        }
        pdu_type = pdu_names.get(tag, f"PDU-0x{tag:02X}")

        # For v2c traps / InformRequest: skip request-id, error-status,
        # error-index then decode varbinds
        summary = ""
        if tag in (_BER_PDU_TRAP_V2, _BER_PDU_INFORM):
            poff = 0
            for _ in range(3):   # skip req-id, err-status, err-index
                _, _, poff = _ber_decode_tlv(pdu_body, poff)
            _, vbl_body, _ = _ber_decode_tlv(pdu_body, poff)
            vbs = _ber_decode_varbinds(vbl_body)
            summary = "  ".join(vbs[:4])  # show first 4 bindings
        elif tag == _BER_PDU_TRAP_V1:
            # v1 Trap: enterprise OID, agent-addr, generic-trap, specific-trap,
            # time-stamp, varbind-list
            poff = 0
            t, v, poff = _ber_decode_tlv(pdu_body, poff)
            enterprise = _ber_decode_oid(v) if t == _BER_OID else ""
            poff += 0  # agent-addr (skip)
            for _ in range(4):
                try:
                    _, _, poff = _ber_decode_tlv(pdu_body, poff)
                except Exception:
                    break
            try:
                _, vbl_body, _ = _ber_decode_tlv(pdu_body, poff)
                vbs = _ber_decode_varbinds(vbl_body)
            except Exception:
                vbs = []
            summary = enterprise
            if vbs:
                summary += "  " + "  ".join(vbs[:3])

        return TrapEntry(ts, source_ip, version_str, community, pdu_type,
                         summary if summary else "(no varbinds)")
    except Exception as exc:
        return TrapEntry(ts, source_ip, "?", "", "RAW",
                         f"{len(data)}B  parse-err: {exc}  hex: {data[:16].hex()}")


# Common MIB subtrees useful for a quick "what does this device expose" scan.
DISCOVERY_PRESETS = [
    ("System info (sysDescr etc.)", "1.3.6.1.2.1.1"),
    ("Interfaces table", "1.3.6.1.2.1.2.2.1"),
    ("Host Resources (CPU/storage/devices)", "1.3.6.1.2.1.25"),
    ("Printer MIB", "1.3.6.1.2.1.43"),
    ("Full MIB-2 tree", "1.3.6.1.2.1"),
]


def snmp_version_flag(version):
    return "-v1" if version == "1" else "-v2c"


def snmp_check_enabled(target, community="public", version="2c", timeout=2):
    """Quick reachability probe: does this device respond to SNMP at all?
    Returns (True, sysDescr) on success or (False, reason) on failure."""
    try:
        p = subprocess.run(
            ["snmpget", snmp_version_flag(version), "-c", community,
             "-t", str(timeout), "-r", "1", "-On", target, OID_SYSDESCR],
            capture_output=True, text=True, timeout=timeout + 3
        )
        if p.returncode == 0 and p.stdout.strip() and "No Such" not in p.stdout:
            m = SNMP_LINE_RE.match(p.stdout.strip().splitlines()[0])
            value = m.group(3).strip().strip('"') if m else p.stdout.strip()
            return True, value
        reason = p.stderr.strip() or p.stdout.strip() or "No response (timeout)"
        return False, reason
    except FileNotFoundError:
        return False, "snmpget not found - install net-snmp (e.g. 'apt install snmp')"
    except subprocess.TimeoutExpired:
        return False, "Request timed out"
    except Exception as e:
        return False, str(e)


def snmp_discover_oids(target, community="public", version="2c",
                        base_oid="1.3.6.1.2.1.1", max_results=100, timeout=8):
    """Walk a MIB subtree and return a list of (oid, type, value) tuples for
    every OID the device actually returns. Used to help a user pick a
    relevant OID for a Custom OID monitor without having to know it up front."""
    try:
        p = subprocess.run(
            ["snmpwalk", snmp_version_flag(version), "-c", community,
             "-t", "2", "-r", "1", "-On", target, base_oid],
            capture_output=True, text=True, timeout=timeout
        )
    except FileNotFoundError:
        return [], "snmpwalk not found - install net-snmp (e.g. 'apt install snmp')"
    except subprocess.TimeoutExpired:
        return [], "Walk timed out"
    except Exception as e:
        return [], str(e)

    results = []
    for line in p.stdout.splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        m = SNMP_LINE_RE.match(line)
        if not m:
            continue
        oid, vtype, value = m.group(1), m.group(2), m.group(3)
        value = value.strip().strip('"')
        if value and "No Such" not in value:
            results.append((oid.lstrip("."), vtype or "", value))
        if len(results) >= max_results:
            break
    if not results and p.stderr.strip():
        return [], p.stderr.strip()
    return results, None


class Monitor:
    """Polling logic for a single target. UI-agnostic - unchanged from the
    curses version so ping/SNMP behavior stays identical."""

    def __init__(self, target, interval, mtype="ping", community="public", snmp_version="2c", custom_oid=""):
        self.target = target
        self.interval = interval
        self.mtype = mtype  # "ping", "printer", "custom", "https", "cert"
        self.community = community
        self.snmp_version = snmp_version
        self.custom_oid = custom_oid

        # Ping stats
        self.packets = 0
        self.losses = 0
        self.min_latency = None
        self.max_latency = 0
        self.total_latency = 0
        self.last_result = "pending"
        self.last_latency = None
        self.last_status = "pending"
        self.next_ping = time.time()
        self.ping_history = []
        self.in_flight = False

        # Printer (SNMP) stats
        self.sysdescr = ""
        self.location = ""
        self.printer_status = "unknown"
        self.alerts = []
        self.supplies = []

        # Custom OID (SNMP) stats
        self.last_value = ""
        self.last_value_type = ""
        self.value_history = []

        # HTTPS stats (HTTP response code + latency)
        self.http_status_code = None
        self.http_response_time = None
        self.http_history = []  # [(timestamp, status_code, latency_ms), ...]

        # Certificate (SSL/TLS) stats
        self.cert_subject = ""
        self.cert_subject_org = ""
        self.cert_issuer = ""
        self.cert_issuer_org = ""
        self.cert_expiry_date = None  # datetime object
        self.cert_days_until_expiry = None
        self.cert_valid = False

    def check_async(self):
        """Kick off a ping/SNMP poll on a background thread so it never
        blocks the UI loop. If a check for this monitor is already
        running, skip this cycle rather than piling up threads."""
        if self.in_flight:
            return
        self.in_flight = True
        t = threading.Thread(target=self._check_worker, daemon=True)
        t.start()

    def _check_worker(self):
        try:
            if self.mtype == "printer":
                self.poll_snmp()
            elif self.mtype == "custom":
                self.poll_custom_oid()
            elif self.mtype == "https":
                self.check_https()
            elif self.mtype == "cert":
                self.check_ssl_cert()
            else:
                self.ping()
        finally:
            self.in_flight = False

    def _snmp_base_args(self):
        ver_flag = "-v1" if self.snmp_version == "1" else "-v2c"
        return [ver_flag, "-c", self.community, "-t", "2", "-r", "1"]

    @staticmethod
    def _parse_snmp_lines(output, base_oid):
        """Parse snmpwalk/snmpget output into {index_suffix: (type, value)}
        keyed by the OID suffix relative to base_oid."""
        results = {}
        base_norm = base_oid.lstrip(".")
        for line in output.splitlines():
            line = line.strip()
            if not line or "=" not in line:
                continue
            m = SNMP_LINE_RE.match(line)
            if not m:
                continue
            oid, vtype, value = m.group(1), m.group(2), m.group(3)
            value = value.strip().strip('"')
            oid_norm = oid.lstrip(".")
            if oid_norm.startswith(base_norm):
                suffix = oid_norm[len(base_norm):].lstrip(".")
            else:
                suffix = oid_norm
            results[suffix] = (vtype, value)
        return results

    def _snmp_get(self, oid):
        try:
            p = subprocess.run(
                ["snmpget"] + self._snmp_base_args() + ["-On", self.target, oid],
                capture_output=True, text=True, timeout=5
            )
            if p.returncode == 0 and p.stdout.strip():
                return self._parse_snmp_lines(p.stdout, oid)
        except Exception:
            pass
        return {}

    def _snmp_walk(self, oid):
        try:
            p = subprocess.run(
                ["snmpwalk"] + self._snmp_base_args() + ["-On", self.target, oid],
                capture_output=True, text=True, timeout=5
            )
            if p.returncode == 0:
                return self._parse_snmp_lines(p.stdout, oid)
        except Exception:
            pass
        return {}

    def poll_snmp(self):
        try:
            ok_any = False

            descr_map = self._snmp_get(OID_SYSDESCR)
            if descr_map:
                _, value = next(iter(descr_map.values()))
                self.sysdescr = value
                ok_any = True

            location_map = self._snmp_get(OID_SYSLOCATION)
            if location_map:
                _, value = next(iter(location_map.values()))
                self.location = value
                ok_any = True

            status_map = self._snmp_walk(OID_PRINTER_STATUS)
            if status_map:
                _, value = next(iter(sorted(status_map.items())))[1]
                code_match = re.search(r'-?\d+', value)
                if code_match:
                    self.printer_status = PRINTER_STATUS_MAP.get(code_match.group(), f"code {code_match.group()}")
                ok_any = True

            alert_map = self._snmp_walk(OID_ALERT_DESCRIPTION)
            alerts = []
            for _, (vtype, value) in sorted(alert_map.items()):
                if value and "No Such" not in value:
                    alerts.append(value)
            self.alerts = alerts
            if alert_map:
                ok_any = True

            descs = self._snmp_walk(OID_SUPPLY_DESCRIPTION)
            levels = self._snmp_walk(OID_SUPPLY_LEVEL)
            maxes = self._snmp_walk(OID_SUPPLY_MAX_CAPACITY)

            supplies = []
            for suffix, (_, name) in sorted(descs.items()):
                lvl_raw = levels.get(suffix, (None, None))[1]
                max_raw = maxes.get(suffix, (None, None))[1]
                percent = None
                try:
                    lvl = int(lvl_raw)
                    mx = int(max_raw) if max_raw not in (None, "") else None
                    if lvl >= 0:
                        if mx and mx > 0:
                            percent = int(lvl * 100 / mx)
                        elif mx is None or mx == 100:
                            percent = lvl if 0 <= lvl <= 100 else None
                except (TypeError, ValueError):
                    percent = None
                supplies.append({"name": name, "percent": percent})
            self.supplies = supplies
            if descs:
                ok_any = True

            if ok_any:
                self.packets += 1
                self.last_status = "ok"
                toner_bits = []
                for s in self.supplies[:2]:
                    pct = f"{s['percent']}%" if s['percent'] is not None else "?"
                    toner_bits.append(f"{s['name']}:{pct}")
                toner_summary = (" | " + ", ".join(toner_bits)) if toner_bits else ""
                self.last_result = f"OK {self.printer_status}{toner_summary} {time.strftime('%H:%M:%S')}"
            else:
                self.losses += 1
                self.last_status = "fail"
                self.last_result = f"FAIL (no SNMP response) {time.strftime('%H:%M:%S')}"

        except Exception:
            self.losses += 1
            self.last_status = "fail"
            self.last_result = f"ERROR {time.strftime('%H:%M:%S')}"

    def poll_custom_oid(self):
        try:
            if not self.custom_oid:
                self.losses += 1
                self.last_status = "fail"
                self.last_result = "ERROR: no OID configured"
                return

            result = self._snmp_get(self.custom_oid)
            if result:
                vtype, value = next(iter(result.values()))
                self.last_value = value
                self.last_value_type = vtype or ""
                self.packets += 1
                self.last_status = "ok"
                self.last_result = f"OK {value} {time.strftime('%H:%M:%S')}"
                self.value_history.append((time.time(), value))
                if len(self.value_history) > 20:
                    self.value_history.pop(0)
            else:
                self.losses += 1
                self.last_status = "fail"
                self.last_result = f"FAIL (no SNMP response) {time.strftime('%H:%M:%S')}"

        except Exception:
            self.losses += 1
            self.last_status = "fail"
            self.last_result = f"ERROR {time.strftime('%H:%M:%S')}"

    def ping(self):
        try:
            result = subprocess.run(
                ["ping", "-c", "1", "-W", "2", self.target],
                capture_output=True,
                text=True,
                timeout=3
            )
            if result.returncode == 0 and "bytes from" in result.stdout:
                for line in result.stdout.split("\n"):
                    if "time=" in line:
                        parts = line.split("time=")
                        if len(parts) > 1:
                            latency_str = parts[1].split()[0]
                            latency = int(float(latency_str.replace("ms", "")))
                            self.packets += 1
                            self.total_latency += latency
                            if self.min_latency is None or latency < self.min_latency:
                                self.min_latency = latency
                            if latency > self.max_latency:
                                self.max_latency = latency
                            self.last_latency = latency
                            self.last_status = "ok"
                            self.last_result = f"OK {latency}ms"
                            self.ping_history.append((time.time(), latency))
                            if len(self.ping_history) > PING_HISTORY_MAXLEN:
                                self.ping_history.pop(0)
                            return True
                self.last_result = "OK (no latency)"
                return True
            else:
                self.losses += 1
                self.last_status = "fail"
                self.last_result = "FAIL"
                self.ping_history.append((time.time(), 0))
                if len(self.ping_history) > PING_HISTORY_MAXLEN:
                    self.ping_history.pop(0)
                return False
        except Exception:
            self.losses += 1
            self.last_status = "fail"
            self.last_result = "ERROR"
            self.ping_history.append((time.time(), 0))
            if len(self.ping_history) > PING_HISTORY_MAXLEN:
                self.ping_history.pop(0)
            return False

    def check_https(self):
        """Check HTTP/HTTPS endpoint: measure response time and capture status code."""
        import urllib.request
        import urllib.error
        import ssl
        try:
            url = self.target if self.target.startswith("http") else f"https://{self.target}"
            ssl_context = ssl.create_default_context()
            ssl_context.check_hostname = False
            ssl_context.verify_mode = ssl.CERT_NONE
            start = time.time()
            try:
                req = urllib.request.Request(url, method="HEAD")
                with urllib.request.urlopen(req, timeout=5, context=ssl_context) as response:
                    latency = int((time.time() - start) * 1000)
                    status = response.status
            except urllib.error.HTTPError as e:
                latency = int((time.time() - start) * 1000)
                status = e.code
            self.http_status_code = status
            self.http_response_time = latency
            self.http_history.append((time.time(), status, latency))
            if len(self.http_history) > PING_HISTORY_MAXLEN:
                self.http_history.pop(0)
            self.packets += 1
            if 200 <= status < 400:
                self.last_status = "ok"
                self.last_result = f"OK {status} {latency}ms"
            elif 400 <= status < 500:
                self.last_status = "warn"
                self.last_result = f"WARN {status} {latency}ms"
            else:
                self.last_status = "fail"
                self.last_result = f"FAIL {status} {latency}ms"
        except urllib.error.URLError as e:
            self.losses += 1
            self.last_status = "fail"
            self.last_result = f"FAIL {str(e)[:30]}"
        except Exception as e:
            self.losses += 1
            self.last_status = "fail"
            self.last_result = f"ERROR {str(e)[:30]}"

    def check_ssl_cert(self):
        """Check SSL/TLS certificate expiry on a host:port."""
        import ssl
        import socket
        from datetime import datetime, timezone
        try:
            host_port = self.target
            # Strip URL scheme (e.g. https://example.com/ -> example.com)
            for scheme in ("https://", "http://"):
                if host_port.startswith(scheme):
                    host_port = host_port[len(scheme):]
                    break
            # Strip trailing slash and any path component
            host_port = host_port.split("/")[0]
            if ":" not in host_port:
                host_port = f"{host_port}:443"
            host, port_str = host_port.rsplit(":", 1)
            port = int(port_str)
            
            # CERT_NONE skips verification so self-signed / internal-CA certs
            # do not abort the handshake. getpeercert() returns {} in this
            # mode, so we fetch the raw DER bytes and decode them separately.
            import tempfile
            import os
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert_der = ssock.getpeercert(binary_form=True)
            if not cert_der:
                raise ValueError("Server did not present a certificate")
            cert_pem = ssl.DER_cert_to_PEM_cert(cert_der)
            fd, tmp_path = tempfile.mkstemp(suffix=".pem")
            try:
                with os.fdopen(fd, "w") as f:
                    f.write(cert_pem)
                cert = ssl._ssl._test_decode_cert(tmp_path)
            finally:
                os.unlink(tmp_path)
            
            # Extract subject and issuer
            subject_tuple = dict(x[0] for x in cert.get("subject", []))
            self.cert_subject = subject_tuple.get("commonName", "N/A")
            self.cert_subject_org = subject_tuple.get("organizationName", "N/A")
            issuer_tuple = dict(x[0] for x in cert.get("issuer", []))
            self.cert_issuer = issuer_tuple.get("commonName", "N/A")
            self.cert_issuer_org = issuer_tuple.get("organizationName", "N/A")
            
            # Parse expiry date
            expiry_str = cert.get("notAfter", "")
            expiry_dt = datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
            # Make timezone-aware (certificate dates are in UTC)
            expiry_dt = expiry_dt.replace(tzinfo=timezone.utc)
            self.cert_expiry_date = expiry_dt
            days_remaining = (expiry_dt - datetime.now(timezone.utc)).days
            self.cert_days_until_expiry = max(0, days_remaining)
            self.cert_valid = days_remaining > 0
            
            self.packets += 1
            if days_remaining > 30:
                self.last_status = "ok"
                self.last_result = f"OK expires in {self.cert_days_until_expiry}d"
            elif days_remaining > 7:
                self.last_status = "warn"
                self.last_result = f"WARN expires in {self.cert_days_until_expiry}d"
            elif days_remaining > 0:
                self.last_status = "warn"
                self.last_result = f"ALERT expires in {self.cert_days_until_expiry}d!"
            else:
                self.last_status = "fail"
                self.last_result = "FAIL cert expired"
        except Exception as e:
            self.losses += 1
            self.last_status = "fail"
            self.last_result = f"ERROR {str(e)[:30]}"

    def get_avg_latency(self):
        if self.packets > 0:
            return self.total_latency // self.packets
        return None

    def get_success_rate(self):
        if self.packets + self.losses > 0:
            return 100 * self.packets // (self.packets + self.losses)
        return 0


def _visual_width(s):
    """Best-effort terminal display width of a string. Uses wcwidth when
    available (accurate for emoji/wide glyphs); otherwise falls back to a
    heuristic that treats common emoji ranges as double-width so fixed-width
    layout columns don't drift when an icon replaces a plain-text label."""
    if _wcswidth is not None:
        w = _wcswidth(s)
        if w is not None and w >= 0:
            return w
    width = 0
    for ch in s:
        cp = ord(ch)
        if cp == 0x200D or (0xFE00 <= cp <= 0xFE0F):
            continue  # zero-width joiners / variation selectors
        if (0x1100 <= cp <= 0x115F) or (0x2E80 <= cp <= 0xA4CF) or \
           (0xAC00 <= cp <= 0xD7A3) or (0xF900 <= cp <= 0xFAFF) or \
           (0xFF00 <= cp <= 0xFF60) or (0xFFE0 <= cp <= 0xFFE6) or \
           (0x1F300 <= cp <= 0x1FAFF) or (0x20000 <= cp <= 0x3FFFD):
            width += 2
        else:
            width += 1
    return width


def _pad_visual(s, width):
    """Left-justify s to the given terminal display width (like f"{s:<N}"
    but width-aware, so double-width icons don't throw off alignment)."""
    pad = width - _visual_width(s)
    return s + (" " * pad if pad > 0 else "")


class MenuButton(urwid.WidgetWrap):
    """A clickable, keyboard-activatable button with no '< >' decoration.
    Emits a 'click' signal on Enter/Space or left mouse click."""

    signals = ["click"]

    def __init__(self, label, attr="button", focus_attr="button_focus"):
        self._icon = urwid.SelectableIcon(label, 0)
        self._icon.set_wrap_mode("clip")
        self._attrmap = urwid.AttrMap(self._icon, attr, focus_attr)
        super().__init__(self._attrmap)

    def set_label(self, text):
        self._icon.set_text(text)

    def set_attr(self, attr, focus_attr="selected"):
        self._attrmap.set_attr_map({None: attr})
        self._attrmap.set_focus_map({None: focus_attr})

    def selectable(self):
        return True

    def keypress(self, size, key):
        if key in (" ", "enter"):
            self._emit("click")
            return None
        return key

    def mouse_event(self, size, event, button, col, row, focus):
        if event == "mouse press" and button == 1:
            self._emit("click")
            return True
        return False


class MonitorRow(MenuButton):
    """One selectable/clickable row in the monitor list. Clicking or
    pressing Enter/Space selects it for the detail panel."""

    def __init__(self, app, index):
        self.app = app
        self.index = index
        super().__init__("")
        urwid.connect_signal(self, "click", lambda w: self.app.select_monitor(self.index))
        self.refresh()

    def keypress(self, size, key):
        if key == "enter":
            # Select this monitor and show its details
            self.app.select_monitor(self.index)
            self.app.action_view_individual()
            return None
        elif key == " ":
            # Space just selects the monitor
            self.app.select_monitor(self.index)
            return None
        return key

    def refresh(self):
        m = self.app.monitors[self.index]
        has_alert = m.last_status == "ok" and m.mtype == "printer" and bool(m.alerts)

        if m.last_status == "fail":
            icon, status_attr = "XX", "fail"
        elif has_alert:
            icon, status_attr = "\u26A0\uFE0F", "alert"  # ⚠️
        elif m.last_status == "ok":
            icon, status_attr = "OK", "ok"
        else:
            icon, status_attr = "??", "warn"

        type_label = self.app.type_label(m.mtype)
        target = (m.target[:15] + "...") if len(m.target) > 15 else m.target
        # Show the SNMP status alongside any active alert (e.g. low toner,
        # paper jam) rather than one replacing the other, so both are
        # visible in the list without having to open the detail panel.
        if m.mtype == "printer" and m.last_status == "ok":
            summary = m.printer_status
            if has_alert:
                count_tag = f"({len(m.alerts)}) " if len(m.alerts) > 1 else ""
                summary = f"{summary} | ALERT {count_tag}{m.alerts[0]}"
        else:
            summary = m.last_result
        text = f"{_pad_visual(icon, 2)} {_pad_visual(type_label, 4)} {target:<15} {summary[:20]}"
        self.set_label(text)
        self.set_attr(status_attr, "selected")


class PingMonitorApp:
    def __init__(self):
        self.monitors = []
        self.selected_idx = 0
        self.start_time = time.time()
        self.mode = "menu"          # "menu", "monitoring", "traps", or "dialog"
        self.pre_trap_mode = "menu" # mode to return to when leaving trap view
        self.dialog_stack = []      # list of (prev_mode, prev_widget)

        # SNMP trap receiver state
        self.trap_list = []                 # list of TrapEntry (newest first)
        self.trap_lock = threading.Lock()
        self.trap_listener_error = None     # string if binding failed
        self.trap_count_total = 0

        self.load_config()

        # Shared header widgets (updated every tick regardless of screen)
        self.title_text = urwid.Text(("title", " PIPEFAIL DASHBOARD "), align="center")
        self.info_text = urwid.Text("", align="center")

        # Monitor list + detail panel widgets
        self.monitor_listwalker = urwid.SimpleFocusListWalker([])
        self.monitor_listbox = urwid.ListBox(self.monitor_listwalker)
        self.detail_text = urwid.Text("")

        self.menu_view = self._build_menu_view()
        self.monitoring_view = self._build_monitoring_view()
        self.trap_view = self._build_trap_view()
        self._rebuild_monitor_rows()

        # Start trap listener
        t = threading.Thread(target=self._trap_listener_worker, daemon=True)
        t.start()

        palette = [
            ("title", "light cyan,bold", "default"),
            ("footer", "yellow", "default"),
            ("ok", "dark green", "default"),
            ("fail", "light red", "default"),
            ("warn", "yellow", "default"),
            ("alert", "light magenta,bold", "default"),
            ("button", "white", "dark blue"),
            ("button_focus", "white,bold", "dark red"),
            ("selected", "white,bold", "dark red"),
            ("edit", "black", "light gray"),
        ]

        self.loop = urwid.MainLoop(
            self.menu_view,
            palette=palette,
            unhandled_input=self.unhandled_input,
            handle_mouse=True,
        )

    # ------------------------------------------------------------------
    # SNMP Trap listener
    # ------------------------------------------------------------------

    def _trap_listener_worker(self):
        """Background daemon thread: binds UDP TRAP_PORT and receives traps
        forever.  Writes only to self.trap_list (under self.trap_lock) and
        self.trap_listener_error so there are no UI/thread-safety issues."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", TRAP_PORT))
            sock.settimeout(1.0)   # wake up every second so the thread can exit cleanly
        except PermissionError:
            self.trap_listener_error = (
                f"Cannot bind UDP port {TRAP_PORT}: permission denied. "
                "Run pipefail with sudo (or use authbind / setcap) to enable trap receiving."
            )
            return
        except OSError as e:
            self.trap_listener_error = f"Cannot bind UDP port {TRAP_PORT}: {e}"
            return

        while True:
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except Exception:
                break
            source_ip = addr[0]
            entry = _parse_snmp_trap(data, source_ip)
            with self.trap_lock:
                self.trap_list.insert(0, entry)   # newest first
                if len(self.trap_list) > TRAP_MAX_ENTRIES:
                    self.trap_list.pop()
                self.trap_count_total += 1

    # ------------------------------------------------------------------
    # Config persistence
    # ------------------------------------------------------------------

    def load_config(self):
        if not os.path.exists(CONFIG_FILE):
            return
        try:
            with open(CONFIG_FILE, "r") as f:
                for line in f:
                    line = line.strip()
                    if "|" in line:
                        parts = line.split("|")
                        target = parts[0]
                        interval = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 5
                        mtype = parts[2] if len(parts) > 2 and parts[2] else "ping"
                        community = parts[3] if len(parts) > 3 and parts[3] else "public"
                        snmp_version = parts[4] if len(parts) > 4 and parts[4] else "2c"
                        custom_oid = parts[5] if len(parts) > 5 else ""
                        self.monitors.append(Monitor(target, interval, mtype, community, snmp_version, custom_oid))
        except Exception:
            pass

    def save_config(self):
        try:
            with open(CONFIG_FILE, "w") as f:
                for m in self.monitors:
                    f.write(f"{m.target}|{m.interval}|{m.mtype}|{m.community}|{m.snmp_version}|{m.custom_oid}\n")
        except Exception:
            pass

    def add_monitor(self, target, interval, mtype="ping", community="public", snmp_version="2c", custom_oid=""):
        self.monitors.append(Monitor(target, interval, mtype, community, snmp_version, custom_oid))
        self.selected_idx = len(self.monitors) - 1
        self.save_config()
        self._rebuild_monitor_rows()

    def remove_monitor(self, idx):
        if 0 <= idx < len(self.monitors):
            del self.monitors[idx]
            if self.selected_idx >= len(self.monitors):
                self.selected_idx = max(0, len(self.monitors) - 1)
            self.save_config()
            self._rebuild_monitor_rows()

    @staticmethod
    def type_label(mtype):
        return {
            "printer": "\U0001F5A8\uFE0F",  # 🖨️
            "https": "\U0001F310",          # 🌐
            "cert": "\U0001F512",           # 🔒
            "custom": "OID"
        }.get(mtype, "\U0001F4F6")         # 📶 for ping default

    # ------------------------------------------------------------------
    # Screen construction
    # ------------------------------------------------------------------

    def _header_widget(self):
        return urwid.Pile([self.title_text, self.info_text])

    def _build_menu_view(self):
        items = [
            ("Start Monitoring (s)", self.action_start_monitoring),
            ("Add Target (a)", self.action_add_target),
            ("Remove Target (d)", self.action_remove_target),
            ("View Individual (v)", self.action_view_individual),
            ("Discover SNMP (o)", self.action_discover_snmp),
            ("Trap Monitor (m)", self.action_trap_monitor),
            ("Exit (e)", self.action_exit),
        ]
        rows = []
        for label, cb in items:
            b = MenuButton(f"  {label}  ")
            urwid.connect_signal(b, "click", lambda w, cb=cb: cb())
            rows.append(b)
        listbox = urwid.ListBox(urwid.SimpleListWalker(rows))
        box = urwid.LineBox(listbox, title="MAIN MENU")
        overlay = urwid.Overlay(box, urwid.SolidFill(" "), "center", 40, "middle", len(items) + 2)
        frame = urwid.Frame(body=overlay, header=self._header_widget())
        return frame

    def _build_monitoring_view(self):
        list_box = urwid.LineBox(self.monitor_listbox, title="MONITORS")
        detail_filler = urwid.Filler(self.detail_text, valign="top")
        detail_box = urwid.LineBox(detail_filler, title="DETAILS")
        columns = urwid.Columns([("weight", 1, list_box), ("weight", 2, detail_box)])
        footer = urwid.Text(("footer", "\u2191/\u2193 or click: Select   A: Add   R: Remove   V: View   O: Discover SNMP   M: Traps   ESC: Menu"), align="center")
        frame = urwid.Frame(body=columns, header=self._header_widget(), footer=footer)
        return frame

    def _build_trap_view(self):
        """Build the SNMP Trap Monitor screen. The listwalker is stored on
        self so refresh_trap_view() can update it in place."""
        self.trap_listwalker = urwid.SimpleListWalker([urwid.Text("Waiting for traps...")])
        trap_listbox = urwid.ListBox(self.trap_listwalker)
        trap_box = urwid.LineBox(trap_listbox, title="SNMP TRAP MONITOR")
        footer = urwid.Text(
            ("footer", f"Listening on UDP port {TRAP_PORT}   C: Clear list   ESC/M: Back"),
            align="center",
        )
        frame = urwid.Frame(body=trap_box, header=self._header_widget(), footer=footer)
        return frame

    def refresh_trap_view(self):
        """Rebuild the trap listwalker contents from self.trap_list.
        Called every tick while in 'traps' mode."""
        with self.trap_lock:
            snapshot = list(self.trap_list)
            total = self.trap_count_total

        rows = []
        if self.trap_listener_error:
            rows.append(urwid.Text(("fail", f"ERROR: {self.trap_listener_error}")))
            rows.append(urwid.Text(""))
        else:
            status = (
                f"Listening on UDP {TRAP_PORT}  |  "
                f"Received: {total}  |  Showing: {len(snapshot)} (max {TRAP_MAX_ENTRIES})"
            )
            rows.append(urwid.Text(("ok", status)))
            rows.append(urwid.Text(("footer", f"{'Time':<10} {'Source':<16} {'Ver':<4} {'Community':<12} {'PDU Type':<14} Summary")))
            rows.append(urwid.Divider("-"))

        if not snapshot and not self.trap_listener_error:
            rows.append(urwid.Text("  (no traps received yet)"))
        else:
            for entry in snapshot:
                community_display = (entry.community[:10] + "...") if len(entry.community) > 12 else entry.community
                line = (
                    f"{entry.timestamp:<10} "
                    f"{entry.source_ip:<16} "
                    f"{entry.version:<4} "
                    f"{community_display:<12} "
                    f"{entry.pdu_type:<14} "
                    f"{entry.summary}"
                )
                # Colour-code by PDU type
                if "Trap" in entry.pdu_type:
                    attr = "warn"
                elif entry.pdu_type == "RAW":
                    attr = "fail"
                else:
                    attr = "ok"
                rows.append(urwid.Text((attr, line)))

        self.trap_listwalker[:] = rows

    def _rebuild_monitor_rows(self):
        rows = [MonitorRow(self, i) for i in range(len(self.monitors))]
        self.monitor_listwalker[:] = rows
        if rows:
            self.selected_idx = min(self.selected_idx, len(rows) - 1)
            try:
                self.monitor_listbox.set_focus(self.selected_idx)
            except IndexError:
                pass
        self.refresh_detail()

    def refresh_monitor_rows(self):
        for row in self.monitor_listwalker:
            row.refresh()

    def select_monitor(self, index):
        self.selected_idx = index
        try:
            self.monitor_listbox.set_focus(index)
        except IndexError:
            pass
        self.refresh_detail()

    # ------------------------------------------------------------------
    # Detail panel rendering
    # ------------------------------------------------------------------

    def refresh_detail(self):
        if not self.monitors or self.selected_idx >= len(self.monitors):
            self.detail_text.set_text("No monitor selected.")
            return
        m = self.monitors[self.selected_idx]
        header = [f"Target: {m.target}", f"Interval: {m.interval}s", ""]
        if m.mtype == "printer":
            lines = header + self._printer_detail_lines(m)
            self.detail_text.set_text("\n".join(lines))
        elif m.mtype == "custom":
            lines = header + self._custom_detail_lines(m)
            self.detail_text.set_text("\n".join(lines))
        elif m.mtype == "https":
            lines = header + self._https_detail_lines(m)
            self.detail_text.set_text("\n".join(lines))
        elif m.mtype == "cert":
            lines = header + self._cert_detail_lines(m)
            self.detail_text.set_text("\n".join(lines))
        else:
            # Ping monitors get a colorized sparkline, so build urwid text
            # markup instead of a single plain string.
            markup = ["\n".join(header) + "\n"] + self._ping_detail_markup(m)
            self.detail_text.set_text(markup)

    @staticmethod
    def _ping_stats_lines(m):
        """Summary lines shared by both the plain and colorized ping detail
        views (everything above the history sparkline)."""
        avg = m.get_avg_latency()
        success = m.get_success_rate()
        lines = [f"Last: {m.last_result}", "",
                 f"Sent: {m.packets}  Lost: {m.losses}  Success: {success}%"]
        if avg is not None:
            lines.append(f"Latency: Min={m.min_latency}ms  Avg={avg}ms  Max={m.max_latency}ms")
        else:
            lines.append("Latency: N/A")
        lines.append("")
        lines.append(f"History (last {PING_HISTORY_MAXLEN}, oldest\u2192newest):")
        return lines

    @staticmethod
    def _ping_detail_lines(m):
        """Plain-text rendering (no color) used by the static 'View
        Individual' popup dialog."""
        lines = PingMonitorApp._ping_stats_lines(m)
        spark = _build_ping_sparkline(m.ping_history)
        if not spark:
            lines.append("  (no data yet)")
            return lines
        latencies = [lat for _, lat in m.ping_history[-PING_HISTORY_MAXLEN:] if lat and lat > 0]
        if latencies:
            lines.append(f"  max {max(latencies)}ms")
        lines.append("  " + "".join(ch for _, ch in spark))
        if latencies:
            lines.append(f"  min {min(latencies)}ms")
        else:
            lines.append("  (all pings lost/errored)")
        return lines

    @staticmethod
    def _ping_detail_markup(m):
        """Same content as _ping_detail_lines, but the sparkline is built as
        urwid text markup (list of (attr, char) pairs) so it renders in
        color in the live DETAILS panel."""
        stats = PingMonitorApp._ping_stats_lines(m)
        markup = ["\n".join(stats) + "\n"]
        spark = _build_ping_sparkline(m.ping_history)
        if not spark:
            markup.append("  (no data yet)")
            return markup
        latencies = [lat for _, lat in m.ping_history[-PING_HISTORY_MAXLEN:] if lat and lat > 0]
        if latencies:
            markup.append(f"  max {max(latencies)}ms\n")
        markup.append("  ")
        markup.extend(spark)
        if latencies:
            markup.append(f"\n  min {min(latencies)}ms")
        else:
            markup.append("\n  (all pings lost/errored)")
        return markup

    @staticmethod
    def _printer_detail_lines(m):
        success = m.get_success_rate()
        lines = [f"Last: {m.last_result}",
                 f"Polls: {m.packets}  Failed: {m.losses}  Success: {success}%",
                 f"SysDescr: {m.sysdescr or '(not yet polled)'}",
                 f"Location: {m.location or '(not set)'}",
                 f"Status: {m.printer_status}",
                 "",
                 "Alerts:"]
        if not m.alerts:
            lines.append("  None")
        else:
            for a in m.alerts[:4]:
                lines.append(f"  {a}")
            if len(m.alerts) > 4:
                lines.append(f"  (+{len(m.alerts) - 4} more)")
        lines.append("")
        lines.append("Toner / Supplies:")
        if not m.supplies:
            lines.append("  N/A (not yet polled)")
        else:
            for s in m.supplies:
                pct = f"{s['percent']}%" if s['percent'] is not None else "unknown"
                lines.append(f"  {s['name']}: {pct}")
        return lines

    @staticmethod
    def _custom_detail_lines(m):
        success = m.get_success_rate()
        lines = [f"OID: {m.custom_oid or '(none configured)'}",
                 f"Community: {m.community} | v{m.snmp_version}",
                 f"Last: {m.last_result}",
                 f"Polls: {m.packets}  Failed: {m.losses}  Success: {success}%",
                 f"Current Value: {m.last_value or 'N/A'}",
                 "",
                 "Value History (last 10):"]
        for ts, val in m.value_history[-10:]:
            ts_str = time.strftime("%H:%M:%S", time.localtime(ts))
            lines.append(f"  [{ts_str}] {val}")
        return lines

    @staticmethod
    def _https_detail_lines(m):
        success = m.get_success_rate()
        lines = [f"Last: {m.last_result}",
                 f"Requests: {m.packets}  Failed: {m.losses}  Success: {success}%",
                 ""]
        if m.http_response_time is not None:
            lines.append(f"Last Status: {m.http_status_code}")
            lines.append(f"Last Response Time: {m.http_response_time}ms")
        else:
            lines.append("Last Status: N/A")
            lines.append("Last Response Time: N/A")
        lines.append("")
        lines.append("Response Time History (last 10):")
        if not m.http_history:
            lines.append("  (no data yet)")
        else:
            for _, status, latency in m.http_history[-10:]:
                lines.append(f"  [{status}] {latency}ms")
        return lines

    @staticmethod
    def _cert_detail_lines(m):
        lines = [f"Last: {m.last_result}",
                 f"Checks: {m.packets}  Errors: {m.losses}",
                 ""]
        if m.cert_subject:
            lines.append(f"Subject: {m.cert_subject}")
            lines.append(f"Subject Org: {m.cert_subject_org}")
            lines.append(f"Issuer: {m.cert_issuer}")
            lines.append(f"Issuer Org: {m.cert_issuer_org}")
        else:
            lines.append("Subject: N/A")
            lines.append("Subject Org: N/A")
            lines.append("Issuer: N/A")
            lines.append("Issuer Org: N/A")
        lines.append("")
        if m.cert_expiry_date:
            expiry_str = m.cert_expiry_date.strftime("%Y-%m-%d %H:%M:%S UTC")
            lines.append(f"Expiry Date: {expiry_str}")
            lines.append(f"Days Remaining: {m.cert_days_until_expiry}")
            if m.cert_days_until_expiry <= 0:
                lines.append("WARNING: Certificate has EXPIRED!")
            elif m.cert_days_until_expiry <= 7:
                lines.append(f"WARNING: Certificate expires in {m.cert_days_until_expiry} days!")
            elif m.cert_days_until_expiry <= 30:
                lines.append(f"NOTE: Certificate expires in {m.cert_days_until_expiry} days")
        else:
            lines.append("Expiry Date: N/A")
            lines.append("Days Remaining: N/A")
        return lines

    def _build_detail_message(self, m):
        header = [f"Monitor: {self.type_label(m.mtype)} {m.target}", f"Interval: {m.interval}s"]
        if m.mtype == "printer":
            header[-1] += f" | Community: {m.community} | v{m.snmp_version}"
            body = self._printer_detail_lines(m)
        elif m.mtype == "custom":
            body = self._custom_detail_lines(m)
        elif m.mtype == "https":
            body = self._https_detail_lines(m)
        elif m.mtype == "cert":
            body = self._cert_detail_lines(m)
        else:
            body = self._ping_detail_lines(m)
        return "\n".join(header + [""] + body)

    # ------------------------------------------------------------------
    # Dialog stack management
    # ------------------------------------------------------------------

    def push_dialog(self, box_widget, width, height, title=""):
        self.dialog_stack.append((self.mode, self.loop.widget))
        self.mode = "dialog"
        box = urwid.LineBox(box_widget, title=title)
        self.loop.widget = urwid.Overlay(box, self.loop.widget, "center", width, "middle", height)

    def pop_dialog(self):
        if not self.dialog_stack:
            return
        prev_mode, prev_widget = self.dialog_stack.pop()
        self.mode = prev_mode
        self.loop.widget = prev_widget

    def replace_dialog(self, box_widget, width, height, title=""):
        if self.dialog_stack:
            self.pop_dialog()
        self.push_dialog(box_widget, width, height, title)

    @staticmethod
    def _dialog_listbox(widgets):
        return urwid.ListBox(urwid.SimpleListWalker(widgets))

    def show_message(self, text, title="Info"):
        lines = text.split("\n")
        body = [urwid.Text(line) for line in lines]
        ok = MenuButton("  OK  ")
        urwid.connect_signal(ok, "click", lambda w: self.pop_dialog())
        rows = body + [urwid.Divider(), ok]
        width = min(max((len(l) for l in lines), default=20) + 6, 74)
        width = max(width, len(title) + 8)
        height = min(len(rows) + 3, 22)
        self.replace_dialog(self._dialog_listbox(rows), width, height, title=title)

    # ------------------------------------------------------------------
    # Menu actions
    # ------------------------------------------------------------------

    def action_start_monitoring(self):
        self.mode = "monitoring"
        self.loop.widget = self.monitoring_view
        self._rebuild_monitor_rows()

    def action_exit(self):
        raise urwid.ExitMainLoop()

    def action_trap_monitor(self):
        self.pre_trap_mode = self.mode
        self.mode = "traps"
        self.loop.widget = self.trap_view
        self.refresh_trap_view()

    def action_add_target(self):
        options = [
            ("Ping (ICMP)", "ping"),
            ("HTTP/HTTPS (Status+Latency)", "https"),
            ("SSL/TLS Certificate", "cert"),
            ("Printer (SNMP)", "printer"),
            ("Custom OID (SNMP)", "custom"),
        ]
        rows = []
        for label, mtype in options:
            b = MenuButton(f"  {label}  ")
            urwid.connect_signal(b, "click", lambda w, mtype=mtype: self._add_target_choose_type(mtype))
            rows.append(b)
        cancel = MenuButton("  Cancel  ")
        urwid.connect_signal(cancel, "click", lambda w: self.pop_dialog())
        rows += [urwid.Divider(), cancel]
        self.push_dialog(self._dialog_listbox(rows), 45, len(rows) + 2, title="Add New Monitor")

    def _add_target_choose_type(self, mtype):
        if mtype == "https":
            fields = [("target", "URL or host:port (e.g. example.com or https://api.example.com):", "")]
            fields.append(("interval", "Interval (sec):", "60"))
        elif mtype == "cert":
            fields = [("target", "Host:port (e.g. example.com:443 or example.com):", "")]
            fields.append(("interval", "Interval (sec):", "3600"))
        else:
            fields = [("target", "Target (IP/host):", "")]
            fields.append(("interval", "Interval (sec):", "5" if mtype == "ping" else "10"))
        if mtype in ("printer", "custom"):
            fields.append(("community", "Community:", "public"))
            fields.append(("version", "SNMP Version (1/2c):", "2c"))
        if mtype == "custom":
            fields.append(("oid", "OID (e.g. 1.3.6.1.2.1.1.5.0):", ""))
        self._show_add_form(mtype, fields)

    def _show_add_form(self, mtype, fields):
        edits = {}
        rows = []
        for key, label, default in fields:
            edit = urwid.Edit(f"{label} ", default)
            edits[key] = edit
            rows.append(urwid.AttrMap(edit, "edit"))
        submit = MenuButton("  Add  ")
        cancel = MenuButton("  Cancel  ")
        urwid.connect_signal(submit, "click", lambda w: self._submit_add_form(mtype, edits))
        urwid.connect_signal(cancel, "click", lambda w: self.pop_dialog())
        rows.append(urwid.Divider())
        rows.append(urwid.Columns([submit, cancel]))
        title = {
            "ping": "Add Ping Monitor",
            "https": "Add HTTP/HTTPS Monitor",
            "cert": "Add Certificate Monitor",
            "printer": "Add SNMP Printer",
            "custom": "Add Custom OID Monitor",
        }.get(mtype, "Add Monitor")
        self.replace_dialog(self._dialog_listbox(rows), 58, len(rows) + 3, title=title)

    def _submit_add_form(self, mtype, edits):
        target = edits["target"].edit_text.strip()
        if not target:
            self.show_message("Target is required!")
            return
        interval_str = edits["interval"].edit_text.strip()
        default_interval = 5 if mtype == "ping" else 10
        interval = int(interval_str) if interval_str.isdigit() else default_interval

        community = edits["community"].edit_text.strip() if "community" in edits else "public"
        community = community or "public"

        version = edits["version"].edit_text.strip() if "version" in edits else "2c"
        version = version if version in ("1", "2c") else "2c"

        custom_oid = edits["oid"].edit_text.strip() if "oid" in edits else ""
        if mtype == "custom" and not custom_oid:
            self.show_message("An OID is required for this monitor type!")
            return

        self.add_monitor(target, interval, mtype=mtype, community=community,
                          snmp_version=version, custom_oid=custom_oid)
        self.pop_dialog()
        self.show_message(f"Monitor added: {target}")

    def action_remove_target(self):
        if not self.monitors:
            self.show_message("No monitors to remove!")
            return
        
        # Remove the currently selected monitor with confirmation
        m = self.monitors[self.selected_idx]
        label = f"{self.type_label(m.mtype)} {m.target} ({m.interval}s)"
        
        # Create confirmation dialog
        confirm_text = urwid.Text(f"Remove monitor:\n{label}?\n\nAre you sure?")
        yes_btn = MenuButton("  Yes  ")
        no_btn = MenuButton("  No  ")
        urwid.connect_signal(yes_btn, "click", lambda w: self._confirm_remove(self.selected_idx))
        urwid.connect_signal(no_btn, "click", lambda w: self.pop_dialog())
        rows = [confirm_text, urwid.Divider(), urwid.Columns([yes_btn, no_btn])]
        self.push_dialog(self._dialog_listbox(rows), 50, 10, title="Confirm Removal")

    def _confirm_remove(self, i):
        target = self.monitors[i].target if i < len(self.monitors) else "?"
        self.remove_monitor(i)
        self.pop_dialog()
        self.show_message(f"Monitor removed: {target}")

    def action_view_individual(self):
        if not self.monitors:
            self.show_message("No monitors configured!")
            return
        
        # View the currently selected monitor with editable interval
        m = self.monitors[self.selected_idx]
        self._show_monitor_detail_edit(self.selected_idx, m)

    def _show_monitor_detail_edit(self, idx, m):
        """Show monitor details with editable interval field."""
        # Build detail text (non-editable)
        msg = self._build_detail_message(m)
        detail_text = urwid.Text(msg)
        detail_filler = urwid.Filler(detail_text, valign="top")
        
        # Create editable interval field
        interval_edit = urwid.Edit(f"Interval (sec): ", str(m.interval))
        
        # Create buttons
        update_btn = MenuButton("  Update  ")
        close_btn = MenuButton("  Close  ")
        urwid.connect_signal(update_btn, "click", lambda w: self._update_interval(idx, interval_edit))
        urwid.connect_signal(close_btn, "click", lambda w: self.pop_dialog())
        
        # Layout
        rows = [
            urwid.Text("Monitor Details", align="center"),
            urwid.Divider(),
            detail_filler,
            urwid.Divider(),
            urwid.AttrMap(interval_edit, "edit"),
            urwid.Divider(),
            urwid.Columns([update_btn, close_btn])
        ]
        
        self.push_dialog(self._dialog_listbox(rows), 60, 20, title="Monitor Details")

    def _update_interval(self, idx, interval_edit):
        """Update the monitor's interval."""
        try:
            new_interval = int(interval_edit.edit_text.strip())
            if new_interval <= 0:
                self.show_message("Interval must be greater than 0!")
                return
            self.monitors[idx].interval = new_interval
            self.save_config()
            self.pop_dialog()
            self.show_message(f"Interval updated to {new_interval}s")
        except ValueError:
            self.show_message("Invalid interval! Please enter a number.")

    # ------------------------------------------------------------------
    # SNMP discovery ("is SNMP enabled?" + "what OIDs does it expose?")
    # ------------------------------------------------------------------

    def action_discover_snmp(self):
        edits = {
            "target": urwid.Edit("Target (IP/host): ", ""),
            "community": urwid.Edit("Community: ", "public"),
            "version": urwid.Edit("SNMP Version (1/2c): ", "2c"),
            "base_oid": urwid.Edit("Base OID to scan: ", DISCOVERY_PRESETS[0][1]),
        }
        rows = [urwid.AttrMap(edits[k], "edit") for k in ("target", "community", "version", "base_oid")]
        rows.append(urwid.Divider())
        rows.append(urwid.Text("Quick presets (click to fill Base OID):"))
        for label, oid in DISCOVERY_PRESETS:
            b = MenuButton(f"  {label}  ")
            urwid.connect_signal(b, "click", lambda w, oid=oid: edits["base_oid"].set_edit_text(oid))
            rows.append(b)

        submit = MenuButton("  Scan  ")
        cancel = MenuButton("  Cancel  ")
        urwid.connect_signal(submit, "click", lambda w: self._start_discovery(edits))
        urwid.connect_signal(cancel, "click", lambda w: self.pop_dialog())
        rows.append(urwid.Divider())
        rows.append(urwid.Columns([submit, cancel]))
        self.replace_dialog(self._dialog_listbox(rows), 62, min(len(rows) + 3, 22),
                             title="Discover SNMP")

    def _start_discovery(self, edits):
        target = edits["target"].edit_text.strip()
        if not target:
            self.show_message("Target is required!")
            return
        community = edits["community"].edit_text.strip() or "public"
        version = edits["version"].edit_text.strip()
        version = version if version in ("1", "2c") else "2c"
        base_oid = edits["base_oid"].edit_text.strip() or DISCOVERY_PRESETS[0][1]

        self._discovery_state = {"done": False}
        t = threading.Thread(
            target=self._discovery_worker,
            args=(target, community, version, base_oid),
            daemon=True,
        )
        t.start()

        self.show_message(f"Scanning {target} ...\nChecking SNMP and walking {base_oid}",
                           title="Discovering")
        self.loop.set_alarm_in(0.3, self._poll_discovery)

    def _discovery_worker(self, target, community, version, base_oid):
        """Runs on a background thread. Only writes to a plain dict - the
        actual UI update happens on the main/event-loop thread via the
        urwid alarm in _poll_discovery, so this stays thread-safe."""
        enabled, msg = snmp_check_enabled(target, community, version)
        results, err = ([], None)
        if enabled:
            results, err = snmp_discover_oids(target, community, version, base_oid=base_oid)
        self._discovery_state = {
            "done": True,
            "enabled": enabled,
            "message": msg,
            "results": results,
            "walk_error": err,
            "target": target,
            "community": community,
            "version": version,
            "base_oid": base_oid,
        }

    def _poll_discovery(self, loop=None, user_data=None):
        state = getattr(self, "_discovery_state", None)
        if not state or not state.get("done"):
            self.loop.set_alarm_in(0.3, self._poll_discovery)
            return
        self.pop_dialog()  # dismiss the "Scanning..." message
        if not state["enabled"]:
            self.show_message(
                f"SNMP is NOT enabled/reachable on {state['target']}:\n{state['message']}\n\n"
                "Check that:\n"
                "  - the SNMP service/agent is running on the device\n"
                "  - the community string and version are correct\n"
                "  - a firewall isn't blocking UDP/161",
                title="SNMP Check Failed",
            )
            return
        self._show_discovery_results(state)

    def _show_discovery_results(self, state):
        results = state["results"]
        header = urwid.Text(f"SNMP is ENABLED on {state['target']}\nsysDescr: {state['message'][:70]}")
        rows = [header, urwid.Divider()]
        if not results:
            extra = f"\n({state['walk_error']})" if state.get("walk_error") else ""
            rows.append(urwid.Text(f"No OIDs found under {state['base_oid']}.{extra}"))
        else:
            rows.append(urwid.Text(f"{len(results)} OID(s) found under {state['base_oid']} "
                                    "- click one to create a Custom OID monitor from it:"))
            rows.append(urwid.Divider())
            for oid, vtype, value in results:
                type_tag = f"({vtype}) " if vtype else ""
                label = f"{oid} = {type_tag}{value}"
                if len(label) > 70:
                    label = label[:67] + "..."
                b = MenuButton(label)
                urwid.connect_signal(b, "click", lambda w, oid=oid: self._discovery_pick(oid, state))
                rows.append(b)
        cancel = MenuButton("  Close  ")
        urwid.connect_signal(cancel, "click", lambda w: self.pop_dialog())
        rows += [urwid.Divider(), cancel]
        self.replace_dialog(self._dialog_listbox(rows), 78, min(len(rows) + 2, 24),
                             title="Discovery Results")

    def _discovery_pick(self, oid, state):
        self.pop_dialog()
        fields = [
            ("target", "Target (IP/host):", state["target"]),
            ("interval", "Interval (sec):", "10"),
            ("community", "Community:", state["community"]),
            ("version", "SNMP Version (1/2c):", state["version"]),
            ("oid", "OID (e.g. 1.3.6.1.2.1.1.5.0):", oid),
        ]
        self._show_add_form("custom", fields)

    # ------------------------------------------------------------------
    # Input handling
    # ------------------------------------------------------------------

    def unhandled_input(self, key):
        if isinstance(key, tuple):
            return  # raw mouse move/report events; widgets already handled clicks

        if self.mode == "dialog":
            if key == "esc":
                self.pop_dialog()
            return

        if self.mode == "traps":
            if key in ("esc", "m", "M"):
                # Return to whichever screen launched the trap view
                self.mode = self.pre_trap_mode
                if self.pre_trap_mode == "monitoring":
                    self.loop.widget = self.monitoring_view
                else:
                    self.loop.widget = self.menu_view
            elif key in ("c", "C"):
                with self.trap_lock:
                    self.trap_list.clear()
                    self.trap_count_total = 0
                self.refresh_trap_view()
            return

        if self.mode == "menu":
            if key in ("1", "s", "S"):
                self.action_start_monitoring()
            elif key in ("2", "a", "A"):
                self.action_add_target()
            elif key in ("3", "d", "D"):
                self.action_remove_target()
            elif key in ("4", "v", "V"):
                self.action_view_individual()
            elif key in ("o", "O"):
                self.action_discover_snmp()
            elif key in ("m", "M"):
                self.action_trap_monitor()
            elif key in ("5", "e", "E", "q", "Q", "esc"):
                self.action_exit()
            return

        if self.mode == "monitoring":
            if key == "esc" or key in ("s", "S"):
                self.mode = "menu"
                self.loop.widget = self.menu_view
            elif key in ("a", "A"):
                self.action_add_target()
            elif key in ("r", "R"):
                self.action_remove_target()
            elif key in ("v", "V"):
                self.action_view_individual()
            elif key in ("o", "O"):
                self.action_discover_snmp()
            elif key in ("m", "M"):
                self.action_trap_monitor()
            return

    # ------------------------------------------------------------------
    # Main loop / polling
    # ------------------------------------------------------------------

    def refresh_header(self):
        uptime = int(time.time() - self.start_time)
        days = uptime // 86400
        hours = (uptime % 86400) // 3600
        minutes = (uptime % 3600) // 60
        if days:
            uptime_str = f"{days}d {hours}h {minutes}m"
        elif hours:
            uptime_str = f"{hours}h {minutes}m"
        else:
            uptime_str = f"{minutes}m"
        info = f"Monitors: {len(self.monitors)} | Uptime: {uptime_str} | Time: {time.strftime('%H:%M:%S')}"
        self.info_text.set_text(info)

    def tick(self, loop=None, user_data=None):
        self.refresh_header()

        if self.mode == "monitoring":
            now = time.time()
            for m in self.monitors:
                if now >= m.next_ping:
                    m.check_async()
                    m.next_ping = now + m.interval

            if self.monitors:
                try:
                    self.selected_idx = self.monitor_listbox.focus_position
                except IndexError:
                    pass

            self.refresh_monitor_rows()
            self.refresh_detail()

        elif self.mode == "traps":
            self.refresh_trap_view()

        self.loop.set_alarm_in(0.5, self.tick)

    def run(self):
        self.tick()
        self.loop.run()


def main():
    app = PingMonitorApp()
    app.run()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)
