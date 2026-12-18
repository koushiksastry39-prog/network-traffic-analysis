"""Filter captured packet summaries (no new capture needed).

Semantics follow Wireshark: the "TCP" filter matches every packet carried by
TCP (including TLS and HTTP); "UDP" includes DNS over UDP.
"""
import ipaddress

PROTOCOL_FILTERS = ("ALL", "TCP", "UDP", "ICMP", "DNS", "ARP", "TLS", "HTTP")


def normalize_ip(value):
    """Return the canonical text of an IP address, or None for empty input.

    Raises ValueError for text that is not an IP address.
    """
    if value is None or not str(value).strip():
        return None
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        raise ValueError("Invalid IP address: %s" % str(value)[:50])


def _same_ip(packet_value, wanted):
    if packet_value is None:
        return False
    if packet_value == wanted:
        return True
    try:
        return str(ipaddress.ip_address(packet_value)) == wanted
    except ValueError:
        return False


def matches_protocol(packet, protocol):
    protocol = (protocol or "ALL").upper()
    if protocol == "ALL":
        return True
    if protocol in ("TCP", "UDP"):
        return packet.get("transport") == protocol
    return str(packet.get("protocol", "")).upper() == protocol


def apply_filters(packets, protocol=None, src_ip=None, dst_ip=None):
    """Return the packets matching ALL given criteria (empty criteria are ignored)."""
    protocol = (protocol or "ALL").upper()
    if protocol not in PROTOCOL_FILTERS:
        raise ValueError("Unknown protocol filter: %s" % protocol[:20])
    src, dst = normalize_ip(src_ip), normalize_ip(dst_ip)
    result = []
    for packet in packets:
        if not matches_protocol(packet, protocol):
            continue
        if src and not _same_ip(packet.get("src_ip"), src):
            continue
        if dst and not _same_ip(packet.get("dst_ip"), dst):
            continue
        result.append(packet)
    return result
