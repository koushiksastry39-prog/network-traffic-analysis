"""Protocol statistics for the dashboard and reports.

Each packet is counted ONCE, under its highest-level protocol. A DNS query is
counted under DNS (not again under UDP); a TLS record under TLS (not TCP).
"""
import math
from collections import Counter

from packet_capture.parser import format_time

PROTOCOL_ORDER = ("TCP", "UDP", "ICMP", "DNS", "ARP", "TLS", "HTTP", "Other")


def protocol_counts(packets):
    """{'TCP': n, ...} with every known protocol present (zero when absent)."""
    counts = {name: 0 for name in PROTOCOL_ORDER}
    for packet in packets:
        name = packet.get("protocol", "Other")
        counts[name if name in counts else "Other"] += 1
    return counts


def packets_over_time(packets, max_points=30):
    """Histogram of packet timestamps: {labels, values, bucket_seconds}."""
    if not packets:
        return {"labels": [], "values": [], "bucket_seconds": 1}
    stamps = [p["timestamp"] for p in packets]
    low, high = min(stamps), max(stamps)
    span = high - low
    bucket = max(1, math.ceil(span / max_points)) if span > 0 else 1
    start = int(low // bucket * bucket)
    values = [0] * (int((high - start) // bucket) + 1)
    for stamp in stamps:
        values[int((stamp - start) // bucket)] += 1
    labels = [format_time(start + i * bucket)[:8] for i in range(len(values))]
    return {"labels": labels, "values": values, "bucket_seconds": bucket}


def top_talkers(packets, limit=5):
    """Most active source IP addresses: [{'ip', 'packets', 'bytes'}]."""
    count, size = Counter(), Counter()
    for packet in packets:
        ip = packet.get("src_ip")
        if ip:
            count[ip] += 1
            size[ip] += packet.get("length", 0)
    return [{"ip": ip, "packets": n, "bytes": size[ip]} for ip, n in count.most_common(limit)]


def protocol_statistics(packets):
    """Table for the Reports page: protocol, packets, share %, bytes."""
    counts = protocol_counts(packets)
    sizes = Counter()
    for packet in packets:
        name = packet.get("protocol", "Other")
        sizes[name if name in counts else "Other"] += packet.get("length", 0)
    total = len(packets)
    return [{"protocol": name, "packets": counts[name],
             "percent": round(100.0 * counts[name] / total, 1) if total else 0.0,
             "bytes": sizes[name]} for name in PROTOCOL_ORDER]


def build_dashboard_stats(packets, total_captured=None, recent_limit=15):
    """Everything the dashboard needs in one dict."""
    return {
        "total_captured": len(packets) if total_captured is None else total_captured,
        "retained": len(packets),
        "counts": protocol_counts(packets),
        "timeline": packets_over_time(packets),
        "top_talkers": top_talkers(packets),
        "recent": list(reversed(packets[-recent_limit:])),
    }
