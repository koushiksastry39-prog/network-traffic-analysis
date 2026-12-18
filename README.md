# Network Traffic Analysis and Protocol Investigation Using Wireshark

A beginner-friendly, professional Computer Networks project. A Flask web dashboard captures packets
with Scapy, identifies protocols (ARP, DNS, TCP, UDP, ICMP, TLS, HTTP), visualises them with Chart.js,
and guides you through five hands-on experiments that you verify independently in Wireshark.

> **Authorisation:** capture traffic only on networks you own or have explicit permission to monitor.
> The app listens on `127.0.0.1` only, never stores packet payloads in its summaries, and asks you to
> confirm authorisation before every live capture.

---

## 1. Project introduction

Every web page you open triggers a chain of protocols: ARP finds the router, DNS finds the server,
TCP connects, TLS encrypts, HTTP asks for the page. This project makes that chain visible. You generate
traffic with everyday commands (`ping`, `nslookup`, `curl.exe`), capture it in the app, and compare
what the app shows with Wireshark.

## 2. Problem statement

Textbooks describe protocols abstractly; students rarely see real packets. There is a need for a simple
tool that captures live traffic, labels each packet with its protocol, explains what it means, and lets the
user check the result against an industry-standard analyser (Wireshark).

## 3. Project objectives

- Capture packets live (Scapy) and show timestamp, source/destination IP, ports, protocol and length.
- Identify and explain DNS, the TCP three-way handshake, UDP, ARP, ICMP ping, and TLS/HTTPS traffic.
- Show statistics with a protocol pie chart and a packets-over-time line chart.
- Provide five reproducible experiments with commands, filters and expected observations.
- Filter captured packets by protocol and IP without re-capturing.
- Export CSV (summaries), a PDF experiment report, and a PCAP (original capture).
- Work without administrator rights in **sample-data mode**, so you can always demo.

## 4. Technologies used

| Technology | Role |
|---|---|
| Python 3 | Main language |
| Flask | Web backend and JSON API |
| Scapy | Packet capture (`AsyncSniffer`) and dissection |
| HTML / CSS / JavaScript | Dashboard pages, dark NOC-style theme, interactivity |
| Chart.js | Pie chart and line chart |
| ReportLab | PDF experiment report |
| Wireshark + Npcap | Independent verification; Npcap is the capture driver on Windows |
| pytest | Unit tests (no live capture needed) |

No database is used: packets live in memory (the latest 20,000 are kept), which keeps the project simple.

## 5. System architecture

```
 Network interface (Wi-Fi / Ethernet)
          |  Npcap driver
          v
 +----------------------+  summary dict   +---------------------------+
 | Scapy AsyncSniffer   | --------------> | CaptureManager (capture.py)|
 | (background thread)  |  parse_packet() | thread-safe packet store   |
 +----------------------+                 +-------------+-------------+
   sample_packets.json  -- replay thread ----------------^|
                                                          | analysis/ (filters, statistics,
                                                          |            protocol_analysis, experiments)
                                          +---------------v---------------+
                                          | Flask app.py: pages + /api/*  |
                                          +---------------+---------------+
                                                          | JSON over HTTP (polling every 1-3 s)
                                          +---------------v---------------+
                                          | Browser: HTML + CSS + JS +    |
                                          | Chart.js dashboard            |
                                          +-------------------------------+
```

**Packet-capture workflow**

1. *Start* -> `/api/capture/start` -> `CaptureManager.start_live()` does a 0.5-second pre-flight sniff so
   permission, Npcap and interface errors are reported as readable messages, then starts Scapy's
   `AsyncSniffer`, which runs in its own thread (Flask is never blocked).
2. For every packet Scapy calls `_on_packet()`. `parser.parse_packet()` converts the packet to a small dict
   (IPs, ports, flags, DNS name, TLS server name ...). The raw packet is kept separately for PCAP export.
3. The dict gets an incrementing `id` and is stored under a lock. Each start has a *session number*; callbacks
   from an older session are ignored, so Stop/Start never produces duplicates or late packets.
4. The browser polls `/api/packets?since=<last id>` (incremental) and `/api/stats`. Filters are applied on the
   server to stored data - no new capture is needed.
5. *Stop* sets the flag first, then stops the sniffer outside the lock (no deadlock with the callback).

**How protocols are recognised** (`packet_capture/protocol_detector.py`): ARP layer -> ARP; ICMP layer -> ICMP;
DNS layer -> DNS; TCP whose payload starts with a valid TLS record header -> TLS; TCP payload starting with an
HTTP method/status line -> HTTP; other TCP -> TCP; UDP -> UDP. Each packet is counted **once**, under the
highest-level protocol (a DNS query counts as DNS, not again as UDP). The *filters* follow Wireshark
semantics instead: the TCP filter includes TLS/HTTP, the UDP filter includes DNS.

## 6. Project folder structure

```
network-traffic-analysis/
    app.py                  Flask app, routes, JSON API
    config.py               host, port, memory limit, sample replay speed
    requirements.txt
    README.md
    conftest.py             lets pytest find the project modules
    packet_capture/
        capture.py          CaptureManager: live thread, sample replay, packet store
        parser.py           Scapy packet -> summary dict, TLS/HTTP metadata, display helper
        protocol_detector.py  protocol identification, TCP flag helpers
    analysis/
        statistics.py       counts, timeline, top talkers
        filters.py          protocol / source IP / destination IP filtering
        protocol_analysis.py  per-protocol analysis + explanations (ARP, DNS, TCP, UDP, ICMP, TLS)
        experiments.py      the five experiments + automatic evidence check
    reports/
        csv_report.py       CSV export (formula-injection safe)
        pdf_report.py       PDF experiment report (ReportLab)
    templates/              base, dashboard, capture, packet_details, protocols, experiments, reports
    static/css/style.css
    static/js/              common.js, dashboard.js, capture.js, protocols.js, experiments.js
    static/images/          put your Wireshark screenshots here
    sample_data/            sample_packets.json + generate_sample_data.py
    tests/                  pytest tests + fake_packets.py (Scapy-free test packets)
```

## 7. Installation instructions (Windows)

Requirements: Windows 10/11, Python 3.10 or newer, and (for live capture) Wireshark/Npcap.

1. Install Python from <https://www.python.org/downloads/> and tick **Add python.exe to PATH**.
2. Open the project folder in **Command Prompt** or **PowerShell**.
3. Create a virtual environment and install the dependencies (section 9).

## 8. How to install Wireshark and Npcap on Windows

1. Download the installer from <https://www.wireshark.org/download.html> and run it.
2. Accept the licence and keep the default components. When the installer offers **Npcap**, let it install.
3. If you install Npcap separately (<https://npcap.com>), tick **"Install Npcap in WinPcap API-compatible Mode"**.
4. Do **not** tick "Restrict Npcap driver's access to Administrators only" unless you want to always run as admin.
5. Reboot if the installer asks. Check: open Wireshark - your Wi-Fi/Ethernet adapter should be listed.

## 9. How to install Python dependencies

**Command Prompt**
```bat
cd network-traffic-analysis
python -m venv venv
venv\Scripts\activate.bat
pip install -r requirements.txt
```

**PowerShell**
```powershell
cd network-traffic-analysis
python -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
```
If PowerShell blocks the activation script, run once:
`Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`

*Offline Chart.js (optional).* The dashboard loads Chart.js from a CDN. For a demo without internet, save a
local copy (the page falls back to it automatically):
```powershell
New-Item -ItemType Directory -Force static\js\vendor
Invoke-WebRequest https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js -OutFile static\js\vendor\chart.umd.min.js
```

## 10. How to run the Flask application

```bat
python app.py
```
Open **http://127.0.0.1:5000** in your browser. Stop the server with `Ctrl+C`.

*Demo without any privileges:* open **Packet Capture**, choose **Sample data**, click **Start capture** (the 36
sample packets replay in about 9 seconds) or **Load sample instantly**. The whole dashboard, protocol pages,
filters, experiment checks, CSV and PDF work with this data. PCAP export needs a live capture.

For live capture, run the terminal **as Administrator**: right-click Command Prompt / PowerShell ->
*Run as administrator*, activate the venv, then `python app.py`. (With the default Npcap setting, capturing
sometimes works without admin, but ARP experiment commands such as `arp -d *` need it anyway.)

## 11. How to start and stop packet capture

1. Open **Packet Capture**. Mode **Live capture**; pick your interface (usually the one with your IP address),
   or leave *Default interface*.
2. Tick **I am authorised to capture traffic on this network** and click **Start capture**.
   The top-right status turns green: *Capturing (live)*.
3. Generate traffic (section 12). Packets appear in the table; click one for its details.
4. Click **Stop capture**. Use **Apply filter** (protocol, source IP, destination IP) on the stored packets.
5. *Start* always begins a fresh capture; export CSV/PCAP first if you need the previous one.

Common messages: *Permission denied* -> use an Administrator terminal. *Npcap not found* -> install Npcap
(section 8). *Scapy not installed* -> `pip install scapy`.

## 12. How to perform the five experiments

Each experiment is on the **Experiments** page with commands, filter, expectations and a
**Check my capture** button that tells you whether the expected packets were found. Verify the same traffic in
Wireshark with the display filter shown.

| # | Experiment | Generate traffic (Command Prompt) | Wireshark display filter |
|---|---|---|---|
| 1 | DNS query/response | `ipconfig /flushdns` then `nslookup example.com` | `dns` |
| 2 | TCP three-way handshake | `curl.exe -I http://example.com` | `tcp.port == 80` |
| 3 | ARP request/reply | (Admin) `ipconfig`, `arp -d *`, `ping -n 1 <gateway>`, `arp -a` | `arp` |
| 4 | ICMP ping | `ping -n 4 8.8.8.8` | `icmp` |
| 5 | TLS handshake | `curl.exe -I https://example.com` | `tls.handshake.type == 1 \|\| tls.handshake.type == 2` |

PowerShell: use `curl.exe` (plain `curl` is an alias of `Invoke-WebRequest`), `Resolve-DnsName example.com`,
`Test-Connection 8.8.8.8 -Count 4`.

**Demonstration script for an interview (about 5 minutes)**

1. Start Wireshark (filter `dns || arp || icmp || tcp.flags.syn==1 || tls.handshake`) and the app capture side by side.
2. Run the five commands from the table in order. Stop both.
3. *DNS:* show the query (UDP 53) and response with the same transaction ID; app: Protocol Analysis -> DNS shows the
   matched transaction and response time.
4. *TCP:* point out SYN, SYN-ACK, ACK and that the app matches sequence numbers (ack = seq + 1).
5. *ARP:* broadcast "Who has", unicast "is at", then `arp -a`.
6. *ICMP:* four requests/replies, same identifier, increasing sequence, TTL of the reply.
7. *TLS:* Client Hello with server name, Server Hello with version/cipher, then only Application Data - explain
   that HTTPS content is encrypted.
8. Press **Check my capture** for each experiment, then generate the PDF report.

## 13. How to export reports

Open **Reports**.

| Export | What it is | Contains payloads? |
|---|---|---|
| CSV | One row per packet **summary** (optional protocol / IP filters) | No |
| PDF | Statistics + the result of each of the five experiments, your name and USN, screenshots found in `static/images` | No |
| PCAP | The **original capture** of the last live session, opens in Wireshark | **Yes** - treat as sensitive |

Summaries are not a capture: they cannot be re-analysed in Wireshark. Sample data has no PCAP and the PDF states
that it was produced from sample data.

## 14. Screenshots section

Take screenshots in Wireshark (and the app) and save them as:

```
static/images/experiment1_dns.png      static/images/experiment4_icmp.png
static/images/experiment2_tcp.png      static/images/experiment5_tls.png
static/images/experiment3_arp.png
```
They appear automatically in the Experiments page and in the PDF report. Until then a placeholder is shown.

| Dashboard | Packet capture | Protocol analysis |
|---|---|---|
| *(add `static/images/dashboard.png`)* | *(add `static/images/capture.png`)* | *(add `static/images/protocols.png`)* |

## 15. Limitations and future enhancements

**Limitations**
- Live capture, interface listing and PCAP export depend on Scapy and Npcap; they were **not** run in the
  environment where the code was written (no Scapy/Windows there). The parser, analysis, API, reports and sample
  mode are covered by 52 automated tests using fake packets; do a first live run on your laptop and fix any
  environment-specific issue before the interview.
- TLS 1.3 encrypts most of the handshake after the Server Hello, so certificates are not visible; HTTPS content is
  never readable. Segments in the middle of a TLS record show as plain TCP.
- QUIC/HTTP-3 (UDP 443), IPv6 neighbour discovery (ICMPv6) and other protocols appear as UDP / Other.
- TCP reassembly, retransmission analysis and IP fragmentation are not implemented.
- Packets are kept in memory only (latest 20,000, change with `NTA_MAX_PACKETS`).
- Capturing the Npcap *loopback* adapter works, but the app hides its own dashboard traffic on loopback.

**Future enhancements**: BPF capture filters, TCP stream following, RTT/retransmission charts, GeoIP lookup,
SQLite storage for long captures, loading existing PCAP files, TLS decryption with a key log file you create.

## Running the tests

```bat
python -m pytest -q
```
Tests need no network, Npcap or administrator rights. To rebuild the sample data:
`python sample_data/generate_sample_data.py`.

## Troubleshooting

| Problem | Fix |
|---|---|
| No packets appear | Choose the adapter that has your IP; run the terminal as Administrator; check Wireshark sees traffic. |
| `ping 127.0.0.1` not captured | Loopback traffic is not on Wi-Fi/Ethernet. Ping an external address. |
| Charts empty / message about Chart.js | No internet: follow *Offline Chart.js* in section 9. |
| Port 5000 busy | `set NTA_PORT=5050` (PowerShell: `$env:NTA_PORT=5050`) then `python app.py`. |
| ARP experiment shows nothing | Run `arp -d *` in an Administrator prompt right before `ping` to the gateway. |
