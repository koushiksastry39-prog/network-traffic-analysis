"""CSV export of packet SUMMARIES (not the original capture - use PCAP for that)."""
import csv
import io
from datetime import datetime

CSV_COLUMNS = ["id", "timestamp", "protocol", "transport", "src_ip", "dst_ip", "src_port",
               "dst_port", "src_mac", "dst_mac", "ttl", "length", "tcp_flags", "dns_query",
               "tls_sni", "info"]
_DANGEROUS_START = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(value):
    """Neutralise spreadsheet formulas. DNS names / SNI come from the network
    and could start with '=' - Excel would execute that as a formula."""
    text = "" if value is None else str(value)
    return "'" + text if text.startswith(_DANGEROUS_START) else text


def packets_to_csv(packets):
    """Return CSV text for a list of packet summaries."""
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(CSV_COLUMNS)
    for packet in packets:
        row = []
        for column in CSV_COLUMNS:
            value = packet.get(column)
            if column == "timestamp" and value is not None:
                value = datetime.fromtimestamp(value).isoformat(timespec="milliseconds")
            row.append(safe_cell(value))
        writer.writerow(row)
    return out.getvalue()
