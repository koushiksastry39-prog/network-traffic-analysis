"""Protocol analysis: explanations plus analysis of the captured packets.

Each ``*_analysis`` function takes a list of packet summaries and returns a
dict with:
  summary - [{label, value}] headline numbers
  tables  - [{title, columns, rows}] generic tables rendered by protocols.js
  plus raw lists (``handshakes``, ``transactions`` ...) used by the tests and
  by experiments.py.
"""
from collections import Counter, defaultdict

PROTOCOL_INFO = {
    "arp": {
        "title": "ARP - Address Resolution Protocol", "layer": "Link layer (Layer 2/3)",
        "filter": "arp",
        "intro": "ARP finds the MAC (hardware) address that belongs to an IPv4 address "
                 "on the local network. Ethernet frames are delivered by MAC address, "
                 "so a host must learn the MAC of the next hop before it can send.",
        "steps": ["The host wants to reach 192.168.1.1 and has no MAC for it in its ARP cache.",
                  "It broadcasts an ARP Request to ff:ff:ff:ff:ff:ff: \"Who has 192.168.1.1? Tell 192.168.1.10\".",
                  "Only the owner of 192.168.1.1 answers with a unicast ARP Reply: \"192.168.1.1 is at aa:bb:cc:dd:ee:ff\".",
                  "The asker stores the pair in its ARP cache (view it with: arp -a) and sends the frame."],
        "note": "ARP has no authentication, which is why ARP spoofing is possible on untrusted LANs.",
    },
    "dns": {
        "title": "DNS - Domain Name System", "layer": "Application layer (UDP/TCP port 53)",
        "filter": "dns",
        "intro": "DNS translates names such as example.com into IP addresses.",
        "steps": ["The application asks the OS resolver for example.com.",
                  "If the answer is not cached, the resolver sends a DNS query (usually UDP port 53) to the configured DNS server.",
                  "The DNS server (recursively, if needed) asks root, TLD and authoritative servers.",
                  "The answer returns in a DNS response with the same transaction ID, holding A (IPv4) / AAAA (IPv6) / CNAME records.",
                  "The client connects to the returned IP address."],
        "note": "Transaction ID and the query name link a response to its query.",
    },
    "tcp": {
        "title": "TCP - Transmission Control Protocol", "layer": "Transport layer",
        "filter": "tcp",
        "intro": "TCP gives reliable, ordered, connection-oriented delivery using sequence numbers, acknowledgements and retransmission.",
        "steps": ["SYN: the client sends a segment with the SYN flag and an initial sequence number x.",
                  "SYN-ACK: the server replies with SYN+ACK, its own sequence number y and acknowledgement x+1.",
                  "ACK: the client sends ACK with acknowledgement y+1. The connection is ESTABLISHED.",
                  "Data flows with PSH/ACK segments; the connection is closed with FIN/ACK (or RST)."],
        "note": "The app identifies the handshake by matching sequence and acknowledgement numbers, not just flags.",
    },
    "udp": {
        "title": "UDP - User Datagram Protocol", "layer": "Transport layer",
        "filter": "udp",
        "intro": "UDP is connectionless: no handshake, no acknowledgements, no retransmission and no ordering. "
                 "It is fast and light, ideal for DNS, DHCP, streaming and VoIP.",
        "steps": ["The sender builds a datagram with source port, destination port, length and checksum.",
                  "It is sent immediately - the receiver is not asked first.",
                  "The receiver may or may not reply; the application handles loss if it matters."],
        "note": "QUIC / HTTP-3 also runs over UDP port 443 and is shown here simply as UDP.",
    },
    "icmp": {
        "title": "ICMP - Internet Control Message Protocol", "layer": "Network layer",
        "filter": "icmp",
        "intro": "ICMP reports errors and tests reachability. The ping command uses ICMP Echo Request (type 8) and Echo Reply (type 0).",
        "steps": ["ping sends an Echo Request carrying an identifier and a sequence number.",
                  "The destination answers with an Echo Reply copying the same identifier and sequence number.",
                  "The time between the two is the round-trip time (RTT); a missing reply means loss or a filtered host.",
                  "Other types help troubleshooting: Destination Unreachable (3), Time Exceeded (11, used by tracert)."],
        "note": "Windows ping sends 32 bytes of data and the TTL of the reply reveals the hops/OS default.",
    },
    "tls": {
        "title": "TLS / HTTPS", "layer": "Between transport and application (TCP port 443)",
        "filter": "tls",
        "intro": "HTTPS is HTTP carried inside TLS. TLS authenticates the server and encrypts the data.",
        "steps": ["Client Hello: supported versions, cipher suites and the server name (SNI) in clear text.",
                  "Server Hello: chosen version and cipher suite (TLS 1.2 also sends Certificate in clear text).",
                  "Key exchange completes; both sides switch to encrypted records (Change Cipher Spec / Finished).",
                  "Application Data records then carry the encrypted HTTP requests and responses."],
        "note": "The HTTPS payload is encrypted, so an ordinary capture cannot show pages, passwords or cookies. "
                "In TLS 1.3 even the certificate is encrypted; this app only shows the clear-text metadata.",
    },
}

WELL_KNOWN_PORTS = {53: "DNS", 67: "DHCP server", 68: "DHCP client", 80: "HTTP", 123: "NTP",
                    137: "NetBIOS", 138: "NetBIOS", 443: "HTTPS / QUIC", 1900: "SSDP",
                    5353: "mDNS", 5355: "LLMNR"}


def _table(title, columns, rows):
    return {"title": title, "columns": columns, "rows": rows}


def _stat(label, value):
    return {"label": label, "value": value}


def _flags(packet):
    return set(filter(None, packet.get("tcp_flags", "").split(",")))


def _endpoint(ip, port):
    return "%s:%s" % (ip, port) if port is not None else str(ip)


# ---- ARP -------------------------------------------------------------------
def arp_analysis(packets):
    arp = [p for p in packets if p.get("protocol") == "ARP"]
    requests = [p for p in arp if p.get("arp_op") == "request"]
    replies = [p for p in arp if p.get("arp_op") == "reply"]
    pending = defaultdict(list)             # (asker ip, wanted ip) -> requests
    for req in requests:
        pending[(req["arp_sender_ip"], req["arp_target_ip"])].append(req)
    resolved, answered = [], set()
    for rep in replies:
        key = (rep["arp_target_ip"], rep["arp_sender_ip"])
        req = pending[key].pop(0) if pending.get(key) else None
        if req:
            answered.add(req["id"])
        resolved.append({"request_id": req["id"] if req else None, "reply_id": rep["id"],
                         "ip": rep["arp_sender_ip"], "mac": rep["arp_sender_mac"],
                         "asked_by": rep["arp_target_ip"]})
    unanswered = [r for r in requests if r["id"] not in answered]
    return {
        "protocol": "ARP", "requests": requests, "replies": replies,
        "resolved": resolved, "unanswered": unanswered,
        "summary": [_stat("ARP packets", len(arp)), _stat("Requests", len(requests)),
                    _stat("Replies", len(replies)), _stat("IP -> MAC mappings learned", len({r['ip'] for r in resolved}))],
        "tables": [
            _table("ARP requests and replies",
                   ["No.", "Time", "Type", "Sender IP", "Sender MAC", "Target IP", "Target MAC"],
                   [[p["id"], p["time"], p["arp_op"], p["arp_sender_ip"], p["arp_sender_mac"],
                     p["arp_target_ip"], p["arp_target_mac"]] for p in arp]),
            _table("Resolved addresses (IP -> MAC)", ["IP address", "MAC address", "Asked by", "Request No.", "Reply No."],
                   [[r["ip"], r["mac"], r["asked_by"], r["request_id"] or "-", r["reply_id"]] for r in resolved]),
        ],
    }


# ---- DNS -------------------------------------------------------------------
def dns_analysis(packets):
    dns = [p for p in packets if p.get("protocol") == "DNS"]
    queries = [p for p in dns if not p.get("dns_is_response")]
    responses = [p for p in dns if p.get("dns_is_response")]
    waiting = defaultdict(list)
    for q in queries:
        waiting[(q.get("src_ip"), q.get("src_port"), q.get("dns_id"),
                 str(q.get("dns_query", "")).lower())].append(q)
    transactions, answered = [], set()
    for resp in responses:
        key = (resp.get("dst_ip"), resp.get("dst_port"), resp.get("dns_id"),
               str(resp.get("dns_query", "")).lower())
        query = waiting[key].pop(0) if waiting.get(key) else None
        if query:
            answered.add(query["id"])
        transactions.append(_transaction(query, resp))
    for q in queries:
        if q["id"] not in answered:
            transactions.append(_transaction(q, None))
    transactions.sort(key=lambda t: t["query_id"] or t["response_id"])
    domains = Counter(q.get("dns_query") for q in queries if q.get("dns_query"))
    return {
        "protocol": "DNS", "queries": queries, "responses": responses, "transactions": transactions,
        "summary": [_stat("DNS packets", len(dns)), _stat("Queries", len(queries)),
                    _stat("Responses", len(responses)), _stat("Distinct domains", len(domains))],
        "tables": [
            _table("DNS transactions (query matched with response)",
                   ["Query No.", "Response No.", "Domain", "Type", "DNS server", "Resolved to", "Status", "Response time"],
                   [[t["query_id"] or "-", t["response_id"] or "-", t["name"], t["qtype"], t["server"],
                     ", ".join(t["answers"]) or "-", t["rcode"],
                     "%.1f ms" % t["response_ms"] if t["response_ms"] is not None else "-"] for t in transactions]),
            _table("Most queried domains", ["Domain", "Queries"], [[d, n] for d, n in domains.most_common(10)]),
        ],
    }


def _transaction(query, response):
    base = query or response
    return {
        "query_id": query["id"] if query else None,
        "response_id": response["id"] if response else None,
        "name": base.get("dns_query", "?"), "qtype": base.get("dns_qtype", "?"),
        "client": base.get("src_ip") if query else response.get("dst_ip"),
        "server": query.get("dst_ip") if query else response.get("src_ip"),
        "answers": response.get("dns_answers", []) if response else [],
        "rcode": response.get("dns_rcode", "NOERROR") if response else "no response",
        "response_ms": ((response["timestamp"] - query["timestamp"]) * 1000.0
                        if query and response else None),
    }


# ---- TCP -------------------------------------------------------------------
def find_tcp_handshakes(packets):
    """Match SYN -> SYN-ACK -> ACK by endpoints AND sequence numbers."""
    tcp = [p for p in packets if p.get("transport") == "TCP"]
    flows = defaultdict(list)
    for p in tcp:
        flows[(p["src_ip"], p["src_port"], p["dst_ip"], p["dst_port"])].append(p)
    mask = 0xFFFFFFFF
    handshakes = []
    for syn in tcp:
        if _flags(syn) != {"SYN"}:
            continue
        hs = {"client": _endpoint(syn["src_ip"], syn["src_port"]),
              "server": _endpoint(syn["dst_ip"], syn["dst_port"]),
              "syn": syn["id"], "syn_ack": None, "ack": None, "complete": False, "duration_ms": None}
        reverse = (syn["dst_ip"], syn["dst_port"], syn["src_ip"], syn["src_port"])
        synack = next((p for p in flows[reverse] if p["id"] > syn["id"] and _flags(p) == {"SYN", "ACK"}
                       and p.get("tcp_ack") == (syn["tcp_seq"] + 1) & mask), None)
        if synack:
            hs["syn_ack"] = synack["id"]
            forward = (syn["src_ip"], syn["src_port"], syn["dst_ip"], syn["dst_port"])
            final = next((p for p in flows[forward] if p["id"] > synack["id"]
                          and "ACK" in _flags(p) and not _flags(p) & {"SYN", "RST", "FIN"}
                          and p.get("tcp_ack") == (synack["tcp_seq"] + 1) & mask
                          and p.get("tcp_seq") == (syn["tcp_seq"] + 1) & mask), None)
            if final:
                hs.update(ack=final["id"], complete=True,
                          duration_ms=(final["timestamp"] - syn["timestamp"]) * 1000.0)
        handshakes.append(hs)
    return handshakes


def tcp_analysis(packets):
    tcp = [p for p in packets if p.get("transport") == "TCP"]
    flag_counts = Counter()
    for p in tcp:
        for name in _flags(p):
            flag_counts[name] += 1
    handshakes = find_tcp_handshakes(packets)
    ports = Counter(p["dst_port"] for p in tcp if _flags(p) == {"SYN"})
    complete = [h for h in handshakes if h["complete"]]
    return {
        "protocol": "TCP", "handshakes": handshakes, "flag_counts": dict(flag_counts),
        "summary": [_stat("TCP packets (incl. TLS/HTTP)", len(tcp)),
                    _stat("SYN", flag_counts["SYN"] - sum(1 for p in tcp if _flags(p) == {"SYN", "ACK"})),
                    _stat("SYN-ACK", sum(1 for p in tcp if _flags(p) == {"SYN", "ACK"})),
                    _stat("Complete 3-way handshakes", len(complete))],
        "tables": [
            _table("Three-way handshakes", ["Client", "Server", "SYN No.", "SYN-ACK No.", "ACK No.", "Result", "Duration"],
                   [[h["client"], h["server"], h["syn"], h["syn_ack"] or "-", h["ack"] or "-",
                     "complete" if h["complete"] else "incomplete",
                     "%.1f ms" % h["duration_ms"] if h["duration_ms"] is not None else "-"] for h in handshakes]),
            _table("TCP flag counts", ["Flag", "Packets"], [[k, v] for k, v in sorted(flag_counts.items())]),
            _table("TCP packets (latest 100)", ["No.", "Time", "Source", "Destination", "Flags", "Length"],
                   [[p["id"], p["time"], _endpoint(p["src_ip"], p["src_port"]),
                     _endpoint(p["dst_ip"], p["dst_port"]), p.get("tcp_flags", ""), p["length"]]
                    for p in tcp[-100:]]),
            _table("Servers contacted (destination ports of SYN packets)", ["Port", "Service", "Connections"],
                   [[port, WELL_KNOWN_PORTS.get(port, "-"), n] for port, n in ports.most_common(10)]),
        ],
    }


# ---- UDP -------------------------------------------------------------------
def udp_analysis(packets):
    udp = [p for p in packets if p.get("transport") == "UDP"]
    ports = Counter(min(p["src_port"], p["dst_port"]) for p in udp)
    return {
        "protocol": "UDP", "packets": udp,
        "summary": [_stat("UDP packets (incl. DNS)", len(udp)),
                    _stat("Non-DNS UDP", sum(1 for p in udp if p["protocol"] != "DNS")),
                    _stat("Distinct port pairs", len({(p["src_port"], p["dst_port"]) for p in udp}))],
        "tables": [
            _table("UDP packets (latest 100)", ["No.", "Time", "Source", "Destination", "Length", "Carries"],
                   [[p["id"], p["time"], _endpoint(p["src_ip"], p["src_port"]),
                     _endpoint(p["dst_ip"], p["dst_port"]), p["length"], p["protocol"]] for p in udp[-100:]]),
            _table("Busiest ports", ["Port", "Service", "Packets"],
                   [[port, WELL_KNOWN_PORTS.get(port, "-"), n] for port, n in ports.most_common(10)]),
        ],
    }


# ---- ICMP ------------------------------------------------------------------
def icmp_analysis(packets):
    icmp = [p for p in packets if p.get("protocol") == "ICMP"]
    waiting = defaultdict(list)
    for p in icmp:
        if p.get("icmp_type") == 8:
            waiting[(p["src_ip"], p["dst_ip"], p.get("icmp_id"), p.get("icmp_seq"))].append(p)
    pings, answered = [], set()
    for p in icmp:
        if p.get("icmp_type") != 0:
            continue
        key = (p["dst_ip"], p["src_ip"], p.get("icmp_id"), p.get("icmp_seq"))
        req = waiting[key].pop(0) if waiting.get(key) else None
        if req:
            answered.add(req["id"])
            pings.append({"request_id": req["id"], "reply_id": p["id"], "source": req["src_ip"],
                          "destination": req["dst_ip"], "icmp_id": req["icmp_id"], "seq": req["icmp_seq"],
                          "rtt_ms": (p["timestamp"] - req["timestamp"]) * 1000.0, "reply_ttl": p.get("ttl")})
    lost = [p for p in icmp if p.get("icmp_type") == 8 and p["id"] not in answered]
    other = [p for p in icmp if p.get("icmp_type") not in (0, 8)]
    return {
        "protocol": "ICMP", "pings": pings, "unanswered": lost,
        "summary": [_stat("ICMP packets", len(icmp)), _stat("Echo requests", sum(1 for p in icmp if p.get("icmp_type") == 8)),
                    _stat("Echo replies", sum(1 for p in icmp if p.get("icmp_type") == 0)),
                    _stat("Requests without reply", len(lost))],
        "tables": [
            _table("Ping exchanges (request matched with reply)",
                   ["Source", "Destination", "Identifier", "Seq", "Request No.", "Reply No.", "RTT", "Reply TTL"],
                   [[x["source"], x["destination"], "0x%04x" % x["icmp_id"], x["seq"], x["request_id"],
                     x["reply_id"], "%.1f ms" % x["rtt_ms"], x["reply_ttl"]] for x in pings]
                   + [[p["src_ip"], p["dst_ip"], "0x%04x" % p["icmp_id"], p["icmp_seq"], p["id"], "-",
                       "no reply", "-"] for p in lost]),
            _table("Other ICMP messages", ["No.", "Time", "Source", "Destination", "Type"],
                   [[p["id"], p["time"], p["src_ip"], p["dst_ip"], p["icmp_type_name"]] for p in other]),
        ],
    }


# ---- TLS -------------------------------------------------------------------
def tls_analysis(packets):
    tls = [p for p in packets if p.get("protocol") == "TLS"]
    sessions = {}
    for p in tls:
        key = tuple(sorted([(p["src_ip"], p["src_port"]), (p["dst_ip"], p["dst_port"])]))
        s = sessions.setdefault(key, {"client": None, "server": None, "sni": None, "version": None,
                                      "cipher": None, "messages": [], "app_data": 0, "first_id": p["id"]})
        names = p.get("tls_handshake", [])
        if "Client Hello" in names:
            s["client"], s["server"] = _endpoint(p["src_ip"], p["src_port"]), _endpoint(p["dst_ip"], p["dst_port"])
            s["sni"] = p.get("tls_sni") or s["sni"]
        if "Server Hello" in names:
            s["cipher"] = p.get("tls_cipher") or s["cipher"]
        if p.get("tls_version") and (s["version"] is None or "Server Hello" in names):
            s["version"] = p["tls_version"]
        for name in names:
            s["messages"].append(name)
        s["app_data"] += p.get("tls_records", []).count("Application Data")
    rows = list(sessions.values())
    hellos = sum(1 for p in tls if "Client Hello" in p.get("tls_handshake", []))
    return {
        "protocol": "TLS", "sessions": rows, "client_hellos": hellos,
        "server_hellos": sum(1 for p in tls if "Server Hello" in p.get("tls_handshake", [])),
        "summary": [_stat("TLS packets", len(tls)), _stat("Client Hello", hellos),
                    _stat("Server Hello", sum(1 for p in tls if "Server Hello" in p.get("tls_handshake", []))),
                    _stat("Encrypted data records", sum(s["app_data"] for s in rows))],
        "tables": [
            _table("TLS sessions", ["Client", "Server", "Server name (SNI)", "Version", "Cipher suite", "Handshake messages seen", "Encrypted records"],
                   [[s["client"] or "?", s["server"] or "?", s["sni"] or "-", s["version"] or "-", s["cipher"] or "-",
                     " > ".join(s["messages"]) or "-", s["app_data"]] for s in rows]),
            _table("TLS packets (latest 100)", ["No.", "Time", "Source", "Destination", "Info"],
                   [[p["id"], p["time"], _endpoint(p["src_ip"], p["src_port"]),
                     _endpoint(p["dst_ip"], p["dst_port"]), p["info"]] for p in tls[-100:]]),
        ],
        "note": "Application Data records are encrypted - their contents cannot be read from a capture.",
    }


ANALYZERS = {"arp": arp_analysis, "dns": dns_analysis, "tcp": tcp_analysis,
             "udp": udp_analysis, "icmp": icmp_analysis, "tls": tls_analysis}


def analyze(name, packets):
    """Run one analyzer by name; KeyError for unknown names."""
    return ANALYZERS[name](packets)
