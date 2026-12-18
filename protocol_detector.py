"""Protocol identification.

Works on any object that offers the small part of Scapy's Packet interface we
need: ``haslayer(name)``, ``getlayer(name)`` and ``.payload``. Layers are looked
up by *name* (``"IP"``, ``"TCP"`` ...) so this module never imports Scapy and
can be unit-tested with the fake packets in ``tests/fake_packets.py``.

Every packet is labelled once with its highest-level protocol:
ARP, ICMP, DNS, TLS, HTTP, TCP, UDP or Other. ``transport`` records the
carrier ("TCP"/"UDP") so a DNS query is "DNS" over "UDP".
"""

# ---- TCP flags -------------------------------------------------------------
TCP_FLAG_BITS = (
    ("FIN", 0x01),
    ("SYN", 0x02),
    ("RST", 0x04),
    ("PSH", 0x08),
    ("ACK", 0x10),
    ("URG", 0x20),
    ("ECE", 0x40),
    ("CWR", 0x80),
)
_SCAPY_FLAG_LETTERS = {"F": 0x01, "S": 0x02, "R": 0x04, "P": 0x08,
                       "A": 0x10, "U": 0x20, "E": 0x40, "C": 0x80}


def flags_to_int(flags):
    """Convert a Scapy flag value (int, FlagValue or "SA" string) to an int."""
    if flags is None:
        return 0
    try:
        return int(flags)
    except (TypeError, ValueError):
        value = 0
        for letter in str(flags):
            value |= _SCAPY_FLAG_LETTERS.get(letter, 0)
        return value


def tcp_flag_names(flags):
    """Return the list of flag names that are set, e.g. ['SYN', 'ACK']."""
    value = flags_to_int(flags)
    return [name for name, bit in TCP_FLAG_BITS if value & bit]


def tcp_flags_string(flags):
    """'SYN,ACK' style string (empty string when no flag is set)."""
    return ",".join(tcp_flag_names(flags))


def tcp_handshake_stage(flags):
    """Label the first two packets of the three-way handshake.

    SYN only      -> "SYN"       (client opens the connection)
    SYN and ACK   -> "SYN-ACK"   (server accepts)
    The final ACK looks like any other ACK, so it is recognised later by
    matching sequence numbers (see analysis/protocol_analysis.py).
    """
    value = flags_to_int(flags)
    if value & 0x02 and not value & 0x04:
        return "SYN-ACK" if value & 0x10 else "SYN"
    return None


# ---- payload sniffing ------------------------------------------------------
HTTP_REQUEST_PREFIXES = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ",
                         b"OPTIONS ", b"PATCH ", b"CONNECT ")


def looks_like_tls(payload):
    """True when the bytes start with a plausible TLS record header.

    Header = type (20-23), major version 3, minor 0-4, 2-byte length.
    """
    if not payload or len(payload) < 5:
        return False
    content_type, major, minor = payload[0], payload[1], payload[2]
    length = int.from_bytes(payload[3:5], "big")
    return (content_type in (20, 21, 22, 23) and major == 3
            and minor in (0, 1, 2, 3, 4) and 0 < length <= 18432)


def looks_like_http(payload):
    """True for a plain-text HTTP/1.x request or response start line."""
    if not payload:
        return False
    return payload.startswith(HTTP_REQUEST_PREFIXES) or payload.startswith(b"HTTP/1.")


def layer_payload(layer):
    """Bytes carried by a layer (b'' when there is none)."""
    if layer is None:
        return b""
    try:
        return bytes(layer.payload)
    except Exception:  # defensive: malformed packets must never crash capture
        return b""


def detect_protocol(pkt):
    """Return ``(protocol, transport)`` for a packet.

    ``transport`` is "TCP", "UDP" or None. Order matters: an ICMP error
    message contains a copy of the offending TCP/UDP header, so ICMP is
    checked before TCP/UDP.
    """
    if pkt.haslayer("ARP"):
        return "ARP", None
    if pkt.haslayer("ICMP"):
        return "ICMP", None

    transport = None
    layer = None
    if pkt.haslayer("TCP"):
        transport, layer = "TCP", pkt.getlayer("TCP")
    elif pkt.haslayer("UDP"):
        transport, layer = "UDP", pkt.getlayer("UDP")

    if transport and pkt.haslayer("DNS"):
        return "DNS", transport
    if transport == "TCP":
        payload = layer_payload(layer)
        if looks_like_tls(payload):
            return "TLS", "TCP"
        if looks_like_http(payload):
            return "HTTP", "TCP"
        return "TCP", "TCP"
    if transport == "UDP":
        return "UDP", "UDP"
    return "Other", None
