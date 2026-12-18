"""Turn a Scapy packet into a small, JSON-friendly "packet summary" dict.

Design rules
* Only fields that really exist in the packet are stored (no None / empty).
* Payload bytes are NEVER stored. For TLS we keep handshake metadata (type,
  version, server name, cipher); for HTTP only method, host, path without
  query string, and status code. Cookies, headers and bodies are ignored.
* Layers are accessed by name, so the module works with real Scapy packets
  and with the lightweight fake packets used in the tests.
"""
import re
from datetime import datetime

from .protocol_detector import (
    detect_protocol, flags_to_int, layer_payload, tcp_flags_string,
)

# ---- lookup tables ---------------------------------------------------------
ICMP_TYPES = {0: "Echo Reply", 3: "Destination Unreachable", 5: "Redirect",
              8: "Echo Request", 11: "Time Exceeded"}
DNS_QTYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
              16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS"}
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
              4: "NOTIMP", 5: "REFUSED"}
RECORD_NAMES = {20: "Change Cipher Spec", 21: "Alert", 22: "Handshake",
                23: "Application Data"}
HANDSHAKE_NAMES = {0: "Hello Request", 1: "Client Hello", 2: "Server Hello",
                   4: "New Session Ticket", 8: "Encrypted Extensions",
                   11: "Certificate", 12: "Server Key Exchange",
                   13: "Certificate Request", 14: "Server Hello Done",
                   15: "Certificate Verify", 16: "Client Key Exchange",
                   20: "Finished"}
TLS_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
                0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
CIPHER_SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
    0xC02F: "ECDHE-RSA-AES128-GCM-SHA256", 0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305", 0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
    0x009C: "RSA-AES128-GCM-SHA256",
}
ARP_OPS = {1: "request", 2: "reply"}

_CONTROL_CHARS = re.compile(r"[^\x20-\x7e]")


# ---- small helpers ---------------------------------------------------------
def format_time(timestamp):
    """HH:MM:SS.mmm in local time."""
    return datetime.fromtimestamp(timestamp).strftime("%H:%M:%S.%f")[:-3]


def _clean(text, limit=120):
    """Printable ASCII only, truncated. Packet text is untrusted input."""
    return _CONTROL_CHARS.sub("?", str(text))[:limit]


def _text(value):
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return _clean(value, 255)


def _nth(collection, index):
    """Item ``index`` of a list *or* of a Scapy packet chain, else None."""
    try:
        return collection[index]
    except (IndexError, KeyError, TypeError):
        return None


def _compact(data):
    """Drop None and empty values (0 and False are kept)."""
    return {k: v for k, v in data.items()
            if v is not None and v != "" and v != []}


def _u8(data, pos):
    if pos + 1 > len(data):
        raise IndexError
    return data[pos]


def _u16(data, pos):
    if pos + 2 > len(data):
        raise IndexError
    return int.from_bytes(data[pos:pos + 2], "big")


# ---- TLS -------------------------------------------------------------------
def _parse_extensions(data):
    """Return {extension_type: bytes} from a TLS extension block."""
    found, pos = {}, 0
    while pos + 4 <= len(data):
        ext_type, ext_len = _u16(data, pos), _u16(data, pos + 2)
        found[ext_type] = data[pos + 4:pos + 4 + ext_len]
        pos += 4 + ext_len
    return found


def _highest_version(versions):
    known = [v for v in versions if v in TLS_VERSIONS]  # skips GREASE values
    return max(known) if known else None


def _parse_client_hello(msg, result):
    try:
        client_version = _u16(msg, 0)
        pos = 2 + 32                                  # version + random
        pos += 1 + _u8(msg, pos)                       # session id
        pos += 2 + _u16(msg, pos)                      # cipher suites
        pos += 1 + _u8(msg, pos)                       # compression methods
        ext_len = _u16(msg, pos)
        extensions = _parse_extensions(msg[pos + 2:pos + 2 + ext_len])
    except IndexError:
        return
    result["version"] = TLS_VERSIONS.get(client_version)
    sni = extensions.get(0)
    if sni and len(sni) >= 5 and sni[2] == 0:          # name type 0 = host_name
        name_len = _u16(sni, 3)
        result["sni"] = _clean(sni[5:5 + name_len].decode("ascii", "replace"), 255)
    versions = extensions.get(43)
    if versions and len(versions) >= 3:
        listed = [int.from_bytes(versions[i:i + 2], "big")
                  for i in range(1, 1 + versions[0], 2) if i + 2 <= len(versions)]
        best = _highest_version(listed)
        if best:
            result["version"] = TLS_VERSIONS[best]
    alpn = extensions.get(16)
    if alpn and len(alpn) >= 3:
        names, pos = [], 2
        while pos < len(alpn):
            size = alpn[pos]
            names.append(_clean(alpn[pos + 1:pos + 1 + size].decode("ascii", "replace"), 20))
            pos += 1 + size
        result["alpn"] = names


def _parse_server_hello(msg, result):
    try:
        server_version = _u16(msg, 0)
        pos = 2 + 32
        pos += 1 + _u8(msg, pos)                       # session id
        cipher = _u16(msg, pos)
        pos += 3                                       # cipher + compression
        ext_len = _u16(msg, pos)
        extensions = _parse_extensions(msg[pos + 2:pos + 2 + ext_len])
    except IndexError:
        return
    result["version"] = TLS_VERSIONS.get(server_version)
    result["cipher"] = CIPHER_SUITES.get(cipher, "0x%04x" % cipher)
    chosen = extensions.get(43)
    if chosen and len(chosen) == 2:
        result["version"] = TLS_VERSIONS.get(int.from_bytes(chosen, "big"), result["version"])


def _parse_handshake_body(body, result):
    pos = 0
    while pos + 4 <= len(body):
        h_type = body[pos]
        h_len = int.from_bytes(body[pos + 1:pos + 4], "big")
        if h_type not in HANDSHAKE_NAMES:
            break                                      # encrypted/unknown data
        if pos + 4 + h_len > len(body) and h_type not in (1, 2, 11):
            break
        message = body[pos + 4:pos + 4 + h_len]
        result["handshakes"].append(HANDSHAKE_NAMES[h_type])
        if h_type == 1:
            _parse_client_hello(message, result)
        elif h_type == 2:
            _parse_server_hello(message, result)
        pos += 4 + h_len


def parse_tls(payload):
    """Extract TLS metadata from the start of a TCP payload.

    Returns a dict with ``records`` and ``handshakes`` (lists of names) and,
    when present, ``version``, ``sni``, ``cipher`` and ``alpn``. Never raises.
    """
    result = {"records": [], "handshakes": []}
    pos = 0
    while pos + 5 <= len(payload):
        content_type = payload[pos]
        version = int.from_bytes(payload[pos + 1:pos + 3], "big")
        length = int.from_bytes(payload[pos + 3:pos + 5], "big")
        if content_type not in RECORD_NAMES or (version >> 8) != 3:
            break
        result["records"].append(RECORD_NAMES[content_type])
        if content_type == 22:
            _parse_handshake_body(payload[pos + 5:pos + 5 + length], result)
        pos += 5 + length
    return result


# ---- HTTP ------------------------------------------------------------------
def parse_http(payload):
    """Method/host/path (no query string) or status code. Never raises."""
    try:
        head = payload[:1024].split(b"\r\n\r\n", 1)[0].decode("latin-1")
        lines = head.split("\r\n")
        first = lines[0]
        if first.startswith("HTTP/"):
            parts = first.split(" ", 2)
            return {"kind": "response", "status": int(parts[1]),
                    "reason": _clean(parts[2] if len(parts) > 2 else "", 40)}
        method, target = first.split(" ")[:2]
        host = next((ln.split(":", 1)[1].strip() for ln in lines[1:]
                     if ln.lower().startswith("host:")), None)
        return {"kind": "request", "method": _clean(method, 10),
                "host": _clean(host, 100) if host else None,
                "path": _clean(target.split("?", 1)[0], 120)}
    except (ValueError, IndexError):
        return None


# ---- DNS -------------------------------------------------------------------
def _parse_dns(dns, summary):
    is_response = bool(getattr(dns, "qr", 0))
    summary["dns_id"] = getattr(dns, "id", None)
    summary["dns_is_response"] = is_response
    question = _nth(getattr(dns, "qd", None), 0)
    qname = qtype = None
    if question is not None:
        qname = _text(getattr(question, "qname", b"")).rstrip(".")
        qtype = DNS_QTYPES.get(getattr(question, "qtype", None),
                               "TYPE%s" % getattr(question, "qtype", "?"))
        summary["dns_query"] = qname
        summary["dns_qtype"] = qtype
    answers = []
    if is_response:
        rcode = int(getattr(dns, "rcode", 0) or 0)
        summary["dns_rcode"] = DNS_RCODES.get(rcode, str(rcode))
        for i in range(int(getattr(dns, "ancount", 0) or 0)):
            record = _nth(getattr(dns, "an", None), i)
            if record is None:
                break
            rtype = DNS_QTYPES.get(getattr(record, "type", None), "TYPE%s" % getattr(record, "type", "?"))
            answers.append("%s %s" % (rtype, _text(getattr(record, "rdata", "")).rstrip(".")))
        summary["dns_answers"] = answers
    # human readable info line
    if not is_response:
        summary["info"] = "Standard query %s %s" % (qtype or "?", qname or "?")
    else:
        result = ", ".join(a.split(" ", 1)[1] for a in answers) or summary.get("dns_rcode", "no answer")
        summary["info"] = "Standard query response %s %s -> %s" % (qtype or "?", qname or "?", result)


# ---- main entry point ------------------------------------------------------
def parse_packet(pkt):
    """Build the summary dict for one packet (no ``id`` - the store adds it)."""
    protocol, transport = detect_protocol(pkt)
    timestamp = float(pkt.time)
    s = {"timestamp": timestamp, "time": format_time(timestamp),
         "protocol": protocol, "transport": transport, "length": len(pkt)}

    if pkt.haslayer("Ether"):
        ether = pkt.getlayer("Ether")
        s["src_mac"], s["dst_mac"] = ether.src, ether.dst

    if pkt.haslayer("IP"):
        ip = pkt.getlayer("IP")
        s.update(ip_version=4, src_ip=ip.src, dst_ip=ip.dst, ttl=ip.ttl)
    elif pkt.haslayer("IPv6"):
        ip6 = pkt.getlayer("IPv6")
        s.update(ip_version=6, src_ip=ip6.src, dst_ip=ip6.dst, ttl=ip6.hlim)

    if protocol == "ARP":
        _parse_arp(pkt.getlayer("ARP"), s)
    elif protocol == "ICMP":
        _parse_icmp(pkt.getlayer("ICMP"), s)
    elif transport == "TCP":
        _parse_tcp(pkt.getlayer("TCP"), s, protocol)
    elif transport == "UDP":
        udp = pkt.getlayer("UDP")
        s["src_port"], s["dst_port"] = udp.sport, udp.dport
        s["udp_payload_len"] = len(layer_payload(udp))
        s["info"] = "%s -> %s Len=%d" % (udp.sport, udp.dport, s["udp_payload_len"])
    else:
        _parse_other(pkt, s)

    if protocol == "DNS":
        _parse_dns(pkt.getlayer("DNS"), s)
    return _compact(s)


def _parse_arp(arp, s):
    op = int(arp.op)
    s.update(src_ip=arp.psrc, dst_ip=arp.pdst, arp_op=ARP_OPS.get(op, str(op)),
             arp_sender_ip=arp.psrc, arp_sender_mac=arp.hwsrc,
             arp_target_ip=arp.pdst, arp_target_mac=arp.hwdst)
    if op == 1:
        s["info"] = "Who has %s? Tell %s" % (arp.pdst, arp.psrc)
    elif op == 2:
        s["info"] = "%s is at %s" % (arp.psrc, arp.hwsrc)
    else:
        s["info"] = "ARP operation %d" % op


def _parse_icmp(icmp, s):
    icmp_type, code = int(icmp.type), int(icmp.code)
    s.update(icmp_type=icmp_type, icmp_code=code,
             icmp_type_name=ICMP_TYPES.get(icmp_type, "Type %d" % icmp_type))
    if icmp_type in (0, 8):
        s["icmp_id"], s["icmp_seq"] = int(icmp.id), int(icmp.seq)
        label = "request" if icmp_type == 8 else "reply"
        s["info"] = "Echo (ping) %s id=0x%04x, seq=%d, ttl=%s" % (
            label, s["icmp_id"], s["icmp_seq"], s.get("ttl", "?"))
    else:
        s["info"] = s["icmp_type_name"]


def _parse_tcp(tcp, s, protocol):
    flags = flags_to_int(tcp.flags)
    payload = layer_payload(tcp)
    s.update(src_port=tcp.sport, dst_port=tcp.dport, tcp_flags=tcp_flags_string(flags),
             tcp_seq=int(tcp.seq), tcp_ack=int(tcp.ack), tcp_window=int(tcp.window),
             tcp_payload_len=len(payload))
    s["info"] = "%s -> %s [%s] Seq=%d Ack=%d Len=%d" % (
        tcp.sport, tcp.dport, s["tcp_flags"] or "no flags", s["tcp_seq"],
        s["tcp_ack"], len(payload))
    if protocol == "TLS":
        tls = parse_tls(payload)
        s.update(tls_records=tls["records"], tls_handshake=tls["handshakes"],
                 tls_version=tls.get("version"), tls_sni=tls.get("sni"),
                 tls_cipher=tls.get("cipher"), tls_alpn=tls.get("alpn"))
        label = ", ".join(tls["handshakes"]) or ", ".join(tls["records"]) or "TLS"
        if tls.get("sni"):
            label += " (SNI: %s)" % tls["sni"]
        s["info"] = label
    elif protocol == "HTTP":
        http = parse_http(payload)
        if http:
            s.update(http_kind=http["kind"], http_method=http.get("method"),
                     http_host=http.get("host"), http_path=http.get("path"),
                     http_status=http.get("status"))
            if http["kind"] == "request":
                s["info"] = "%s %s%s" % (http["method"], http.get("host") or "", http["path"])
            else:
                s["info"] = "HTTP %d %s" % (http["status"], http["reason"])


def _parse_other(pkt, s):
    if pkt.haslayer("IPv6") and int(getattr(pkt.getlayer("IPv6"), "nh", 0)) == 58:
        s["info"] = "ICMPv6 (IPv6 neighbour discovery / echo / router messages)"
    elif pkt.haslayer("IP"):
        s["info"] = "IPv4 protocol number %s" % pkt.getlayer("IP").proto
    else:
        s["info"] = "Non-IP frame"


# ---- display helper --------------------------------------------------------
_SECTIONS = (
    ("General", (("id", "Packet No."), ("time", "Time"), ("length", "Length (bytes)"),
                 ("protocol", "Protocol"), ("transport", "Transport"))),
    ("Ethernet", (("src_mac", "Source MAC"), ("dst_mac", "Destination MAC"))),
    ("Network", (("ip_version", "IP version"), ("src_ip", "Source IP"),
                 ("dst_ip", "Destination IP"), ("ttl", "TTL / hop limit"))),
    ("Transport", (("src_port", "Source port"), ("dst_port", "Destination port"),
                   ("tcp_flags", "TCP flags"), ("tcp_seq", "Sequence number"),
                   ("tcp_ack", "Acknowledgement number"), ("tcp_window", "Window size"),
                   ("tcp_payload_len", "TCP payload (bytes)"),
                   ("udp_payload_len", "UDP payload (bytes)"))),
    ("ARP", (("arp_op", "Operation"), ("arp_sender_ip", "Sender IP"),
             ("arp_sender_mac", "Sender MAC"), ("arp_target_ip", "Target IP"),
             ("arp_target_mac", "Target MAC"))),
    ("ICMP", (("icmp_type_name", "Type"), ("icmp_type", "Type number"),
              ("icmp_code", "Code"), ("icmp_id", "Identifier"), ("icmp_seq", "Sequence"))),
    ("DNS", (("dns_id", "Transaction ID"), ("dns_is_response", "Is response"),
             ("dns_query", "Query name"), ("dns_qtype", "Query type"),
             ("dns_rcode", "Response code"), ("dns_answers", "Answers"))),
    ("TLS", (("tls_records", "Record types"), ("tls_handshake", "Handshake messages"),
             ("tls_version", "Version"), ("tls_sni", "Server name (SNI)"),
             ("tls_cipher", "Cipher suite"), ("tls_alpn", "ALPN protocols"))),
    ("HTTP", (("http_kind", "Kind"), ("http_method", "Method"), ("http_host", "Host"),
              ("http_path", "Path (no query)"), ("http_status", "Status"))),
    ("Summary", (("info", "Info"),)),
)


def describe_packet(summary):
    """Group a summary into display sections; absent fields are skipped."""
    sections = []
    for title, fields in _SECTIONS:
        rows = []
        for key, label in fields:
            if key not in summary:
                continue
            value = summary[key]
            if isinstance(value, list):
                value = ", ".join(str(v) for v in value)
            elif isinstance(value, bool):
                value = "yes" if value else "no"
            rows.append({"label": label, "value": str(value)})
        if rows:
            sections.append({"title": title, "fields": rows})
    return sections
