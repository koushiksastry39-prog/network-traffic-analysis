"""The five practical experiments + automatic checking against captured packets."""
from .protocol_analysis import arp_analysis, dns_analysis, icmp_analysis, tcp_analysis, tls_analysis

CMD = "Command Prompt"
PS = "PowerShell"

EXPERIMENTS = [
    {
        "id": "dns", "number": 1, "title": "DNS query and response analysis", "protocol": "DNS",
        "objective": "Observe how a host resolves a domain name into an IP address using DNS over UDP port 53.",
        "commands": [
            {"shell": CMD, "cmd": "ipconfig /flushdns", "why": "Empty the local DNS cache so a real query is sent."},
            {"shell": CMD, "cmd": "nslookup example.com", "why": "Send a DNS query and print the answer."},
            {"shell": PS, "cmd": "Resolve-DnsName example.com -Type A -DnsOnly", "why": "PowerShell alternative to nslookup."},
        ],
        "steps": ["Start the app and open Packet Capture. Tick the authorisation box and click Start (live).",
                  "Run ipconfig /flushdns, then nslookup example.com in a terminal.",
                  "Wait two seconds, click Stop, and set the protocol filter to DNS.",
                  "Click the query and the response and compare their transaction IDs."],
        "wireshark_filter": "dns && dns.qry.name == \"example.com\"", "app_filter": "DNS",
        "expected": ["A DNS query with type A for example.com sent from your IP to your DNS server, destination port 53.",
                    "A DNS response with the same transaction ID containing the resolved IP address.",
                    "Response time of a few milliseconds to tens of milliseconds."],
        "explanation": [{"packet": "Standard query A example.com", "meaning": "Your PC asks the DNS server for the IPv4 address."},
                        {"packet": "Standard query response A example.com", "meaning": "The server replies; the Answers field holds the IP."},
                        {"packet": "Source port (random) / destination port 53", "meaning": "UDP port 53 is DNS; the client port is random and echoed back in the response."}],
        "conclusion": "DNS resolves names to IP addresses with a simple UDP request/response matched by transaction ID, before any connection to the website starts.",
    },
    {
        "id": "tcp", "number": 2, "title": "TCP three-way handshake analysis", "protocol": "TCP",
        "objective": "Identify SYN, SYN-ACK and ACK packets that open a TCP connection.",
        "commands": [
            {"shell": CMD, "cmd": "curl.exe -I http://example.com", "why": "Open a TCP connection to port 80 and request only the headers."},
            {"shell": PS, "cmd": "curl.exe -I http://example.com", "why": "Use curl.exe - in PowerShell plain 'curl' is an alias of Invoke-WebRequest."},
            {"shell": PS, "cmd": "Test-NetConnection example.com -Port 80", "why": "Alternative that also performs a handshake."},
        ],
        "steps": ["Start a live capture.", "Run the curl.exe command.", "Stop the capture and select the TCP filter.",
                  "Find the three packets whose flags are SYN, SYN+ACK and ACK (the Protocols page lists them automatically)."],
        "wireshark_filter": "tcp.port == 80 && (tcp.flags.syn == 1 || tcp.flags.fin == 1 || tcp.flags.ack == 1)", "app_filter": "TCP",
        "expected": ["Packet 1: client -> server, flags [SYN], sequence number x.",
                    "Packet 2: server -> client, flags [SYN, ACK], acknowledgement x+1.",
                    "Packet 3: client -> server, flags [ACK], acknowledgement y+1.",
                    "An HTTP request follows, then FIN/ACK packets when the connection closes."],
        "explanation": [{"packet": "SYN", "meaning": "Client asks to open a connection and announces its initial sequence number."},
                        {"packet": "SYN-ACK", "meaning": "Server agrees, announces its own sequence number and acknowledges x+1."},
                        {"packet": "ACK", "meaning": "Client acknowledges y+1; both sides are now ESTABLISHED."}],
        "conclusion": "TCP needs three packets to synchronise sequence numbers before data is sent, which is what makes it reliable and connection-oriented.",
    },
    {
        "id": "arp", "number": 3, "title": "ARP request and reply analysis", "protocol": "ARP",
        "objective": "See how a host discovers the MAC address of another device on the same LAN.",
        "commands": [
            {"shell": CMD, "cmd": "ipconfig", "why": "Find your Default Gateway address (for example 192.168.1.1)."},
            {"shell": CMD, "cmd": "arp -a", "why": "Show the current ARP cache."},
            {"shell": CMD, "cmd": "arp -d *", "why": "Clear the ARP cache (needs an Administrator Command Prompt)."},
            {"shell": CMD, "cmd": "ping -n 1 192.168.1.1", "why": "Replace with your gateway; forces a fresh ARP lookup."},
        ],
        "steps": ["Open an Administrator Command Prompt, run ipconfig and note the gateway IP.",
                  "Start a live capture (the app also needs Administrator rights).",
                  "Run arp -d * and then ping -n 1 <gateway>.", "Stop and filter by ARP; run arp -a to confirm the new entry."],
        "wireshark_filter": "arp", "app_filter": "ARP",
        "expected": ["A broadcast ARP request: \"Who has <gateway>? Tell <your IP>\" to ff:ff:ff:ff:ff:ff.",
                    "A unicast ARP reply: \"<gateway> is at <MAC>\".", "The MAC appears in arp -a afterwards."],
        "explanation": [{"packet": "ARP request (op 1)", "meaning": "Broadcast question to every host on the LAN."},
                        {"packet": "ARP reply (op 2)", "meaning": "Only the owner answers, directly to the asker."}],
        "conclusion": "ARP maps IPv4 addresses to MAC addresses on a local network, which is required before Ethernet frames can be delivered.",
    },
    {
        "id": "icmp", "number": 4, "title": "ICMP ping analysis", "protocol": "ICMP",
        "objective": "Capture ICMP Echo Request and Echo Reply packets and measure round-trip time.",
        "commands": [
            {"shell": CMD, "cmd": "ping -n 4 8.8.8.8", "why": "Send four echo requests to a public DNS server."},
            {"shell": PS, "cmd": "Test-Connection 8.8.8.8 -Count 4", "why": "PowerShell alternative."},
            {"shell": CMD, "cmd": "tracert -d 8.8.8.8", "why": "Optional: shows ICMP Time Exceeded messages from each router."},
        ],
        "steps": ["Start a live capture.", "Run ping -n 4 8.8.8.8.", "Stop and select the ICMP filter.",
                  "Compare the identifier/sequence of each request with its reply on the Protocols page."],
        "wireshark_filter": "icmp", "app_filter": "ICMP",
        "expected": ["Four Echo Request packets (type 8) and four Echo Reply packets (type 0).",
                    "The same identifier, increasing sequence numbers 1-4, 32 bytes of data.",
                    "A reply TTL such as 117 or 118 (public server) and an RTT in milliseconds."],
        "explanation": [{"packet": "Echo Request (type 8)", "meaning": "Is the host reachable?"},
                        {"packet": "Echo Reply (type 0)", "meaning": "Yes - same ID and sequence number returned."},
                        {"packet": "TTL", "meaning": "Starts at 64/128/255 and drops by one per router, hinting at the hop count."}],
        "conclusion": "ICMP provides connectivity testing and error reporting; ping uses it to prove reachability and measure latency. Pinging 127.0.0.1 will not appear on a normal adapter, so ping an external address.",
    },
    {
        "id": "tls", "number": 5, "title": "TLS handshake analysis", "protocol": "TLS",
        "objective": "Identify the TLS handshake of an HTTPS connection and understand what remains encrypted.",
        "commands": [
            {"shell": CMD, "cmd": "curl.exe -I https://example.com", "why": "Opens TCP 443, performs a TLS handshake and requests headers."},
            {"shell": PS, "cmd": "curl.exe -I https://example.com", "why": "Use curl.exe, not the PowerShell alias."},
            {"shell": PS, "cmd": "Test-NetConnection example.com -Port 443", "why": "Alternative TCP test (no TLS)."},
        ],
        "steps": ["Start a live capture.", "Run the curl.exe HTTPS command.", "Stop and select the TLS filter.",
                  "Open the Client Hello (note the server name) and the Server Hello (note version and cipher)."],
        "wireshark_filter": "tls.handshake.type == 1 || tls.handshake.type == 2", "app_filter": "TLS",
        "expected": ["TCP three-way handshake to port 443 first.", "Client Hello with the server name example.com (SNI) and supported versions.",
                    "Server Hello with the chosen TLS version and cipher suite.",
                    "Then only 'Application Data' records - the HTTP content is encrypted."],
        "explanation": [{"packet": "Client Hello", "meaning": "Lists versions, ciphers and the website name in clear text."},
                        {"packet": "Server Hello", "meaning": "Chooses the parameters. TLS 1.3 encrypts the rest of the handshake."},
                        {"packet": "Application Data", "meaning": "Encrypted HTTP request/response - unreadable without the session keys."}],
        "conclusion": "TLS protects the contents of HTTPS traffic; an observer only sees metadata such as IP addresses, the server name, sizes and timing.",
    },
]

_BY_ID = {e["id"]: e for e in EXPERIMENTS}


def get_experiment(experiment_id):
    return _BY_ID.get(experiment_id)


def evaluate_experiment(experiment_id, packets):
    """Check captured packets for the evidence an experiment should produce.

    Returns {"id", "status": "pass" | "partial" | "no_data", "checks": [{label, ok}]}.
    """
    if experiment_id not in _BY_ID:
        raise KeyError(experiment_id)
    checks = []

    def check(label, ok):
        checks.append({"label": label, "ok": bool(ok)})

    if experiment_id == "dns":
        a = dns_analysis(packets)
        check("DNS query captured", a["queries"])
        check("DNS response captured", a["responses"])
        check("Query matched with a response that has an IP answer",
              any(t["response_id"] and t["query_id"] and t["answers"] for t in a["transactions"]))
    elif experiment_id == "tcp":
        a = tcp_analysis(packets)
        check("SYN seen", a["handshakes"])
        check("SYN-ACK seen", any(h["syn_ack"] for h in a["handshakes"]))
        check("Final ACK completes a handshake", any(h["complete"] for h in a["handshakes"]))
    elif experiment_id == "arp":
        a = arp_analysis(packets)
        check("ARP request captured", a["requests"])
        check("ARP reply captured", a["replies"])
        check("Reply matched with a request", any(r["request_id"] for r in a["resolved"]))
    elif experiment_id == "icmp":
        a = icmp_analysis(packets)
        check("Echo request captured", any(p.get("icmp_type") == 8 for p in packets))
        check("Echo reply captured", any(p.get("icmp_type") == 0 for p in packets))
        check("Request matched with reply (RTT measured)", a["pings"])
    else:
        a = tls_analysis(packets)
        check("Client Hello captured", a["client_hellos"])
        check("Server Hello captured", a["server_hellos"])
        check("Server name (SNI) visible", any(s["sni"] for s in a["sessions"]))
    passed = sum(c["ok"] for c in checks)
    status = "pass" if passed == len(checks) else ("partial" if passed else "no_data")
    return {"id": experiment_id, "status": status, "checks": checks}
