"""Flask application: web pages + JSON API for the traffic analyzer.

Run:  python app.py        then open http://127.0.0.1:5000
"""
import os
import tempfile
from datetime import datetime

from flask import Flask, Response, abort, jsonify, render_template, request

import config
from analysis.experiments import EXPERIMENTS, evaluate_experiment, get_experiment
from analysis.filters import PROTOCOL_FILTERS, apply_filters
from analysis.protocol_analysis import ANALYZERS, PROTOCOL_INFO, analyze
from analysis.statistics import build_dashboard_stats, protocol_statistics
from packet_capture.capture import CaptureError, CaptureManager, list_interfaces
from packet_capture.parser import describe_packet
from reports.csv_report import packets_to_csv
from reports.pdf_report import build_experiment_report

PROTOCOL_PAGES = ("arp", "dns", "tcp", "udp", "icmp", "tls")


def _hostname(header):
    """Host name part of a Host header ('[::1]:5000' -> '::1')."""
    if header.startswith("["):
        return header[1:header.find("]")]
    return header.split(":")[0]


def create_app(manager=None):
    app = Flask(__name__)
    manager = manager or CaptureManager(max_packets=config.MAX_PACKETS, ignore_port=config.PORT)
    app.config["manager"] = manager

    # ---- security guards ---------------------------------------------------
    @app.before_request
    def guard():
        if _hostname(request.host) not in config.ALLOWED_HOSTS:
            abort(400, "Unexpected Host header")
        # JSON-only POSTs force a CORS pre-flight, so other websites cannot
        # start/stop captures through the user's browser.
        if request.method == "POST" and not request.is_json:
            return jsonify(error="POST requests must send JSON"), 415

    @app.errorhandler(CaptureError)
    def capture_error(exc):
        return jsonify(error=str(exc)), 409

    @app.errorhandler(ValueError)
    def value_error(exc):
        return jsonify(error=str(exc)), 400

    # ---- helpers -----------------------------------------------------------
    def filters_from_request():
        return dict(protocol=request.args.get("protocol", "ALL"),
                    src_ip=request.args.get("src_ip"), dst_ip=request.args.get("dst_ip"))

    def screenshot_exists(experiment):
        name = "experiment%d_%s.png" % (experiment["number"], experiment["id"])
        return name if os.path.exists(os.path.join(config.SCREENSHOT_DIR, name)) else None

    # ---- pages -------------------------------------------------------------
    @app.route("/")
    def dashboard():
        return render_template("dashboard.html", active="dashboard")

    @app.route("/capture")
    def capture_page():
        return render_template("capture.html", active="capture",
                               protocols=PROTOCOL_FILTERS, preset=request.args.get("filter", "ALL"))

    @app.route("/packet")
    def packet_index():
        recent = list(reversed(manager.all_packets()[-30:]))
        return render_template("packet_details.html", active="packet", packet=None,
                               sections=[], recent=recent)

    @app.route("/packet/<int:packet_id>")
    def packet_page(packet_id):
        packet = manager.get_packet(packet_id)
        if packet is None:
            return render_template("packet_details.html", active="packet", packet=None, sections=[],
                                   recent=list(reversed(manager.all_packets()[-30:])),
                                   missing=packet_id), 404
        return render_template("packet_details.html", active="packet", packet=packet,
                               sections=describe_packet(packet), recent=[])

    @app.route("/protocols")
    def protocols_page():
        return render_template("protocols.html", active="protocols", info=PROTOCOL_INFO,
                               names=PROTOCOL_PAGES)

    @app.route("/experiments")
    def experiments_page():
        shots = {e["id"]: screenshot_exists(e) for e in EXPERIMENTS}
        return render_template("experiments.html", active="experiments", experiments=EXPERIMENTS,
                               shots=shots)

    @app.route("/reports")
    def reports_page():
        packets = manager.all_packets()
        status = manager.status()
        return render_template("reports.html", active="reports", stats=protocol_statistics(packets),
                               status=status, count=len(packets))

    # ---- JSON API ----------------------------------------------------------
    @app.get("/api/status")
    def api_status():
        return jsonify(manager.status())

    @app.get("/api/interfaces")
    def api_interfaces():
        return jsonify(interfaces=list_interfaces())

    @app.post("/api/capture/start")
    def api_start():
        data = request.get_json(silent=True) or {}
        mode = data.get("mode", "live")
        if mode == "sample":
            manager.start_sample(config.SAMPLE_DATA_PATH, config.SAMPLE_REPLAY_RATE)
        elif mode == "live":
            if data.get("authorized") is not True:
                return jsonify(error="Please confirm that you are authorised to capture traffic "
                                     "on this network."), 400
            interface = data.get("interface") or None
            if interface is not None:
                names = {i["name"] for i in list_interfaces()}
                if not isinstance(interface, str) or (names and interface not in names):
                    return jsonify(error="Unknown network interface."), 400
            manager.start_live(interface)
        else:
            return jsonify(error="mode must be 'live' or 'sample'"), 400
        return jsonify(manager.status())

    @app.post("/api/capture/stop")
    def api_stop():
        manager.stop()
        return jsonify(manager.status())

    @app.post("/api/capture/clear")
    def api_clear():
        manager.clear()
        return jsonify(manager.status())

    @app.post("/api/sample/load")
    def api_sample_load():
        manager.load_sample(config.SAMPLE_DATA_PATH)
        return jsonify(manager.status())

    @app.get("/api/packets")
    def api_packets():
        try:
            since = max(0, int(request.args.get("since", 0)))
            limit = min(config.API_MAX_LIMIT, max(1, int(request.args.get("limit", config.API_DEFAULT_LIMIT))))
        except ValueError:
            return jsonify(error="since and limit must be integers"), 400
        fresh, newest = manager.get_since(since)
        matched = apply_filters(fresh, **filters_from_request())
        return jsonify(packets=matched[-limit:], last_id=newest, total=manager.total_seen)

    @app.get("/api/packets/<int:packet_id>")
    def api_packet(packet_id):
        packet = manager.get_packet(packet_id)
        if packet is None:
            return jsonify(error="Packet not found (it may have been cleared)."), 404
        return jsonify(packet=packet, sections=describe_packet(packet))

    @app.get("/api/stats")
    def api_stats():
        packets = manager.all_packets()
        stats = build_dashboard_stats(packets, manager.total_seen, config.RECENT_PACKETS_LIMIT)
        stats["status"] = manager.status()
        return jsonify(stats)

    @app.get("/api/protocols/<name>")
    def api_protocol(name):
        if name not in ANALYZERS:
            return jsonify(error="Unknown protocol"), 404
        result = analyze(name, manager.all_packets())
        # Raw packet lists are for Python callers; the browser only needs summary/tables.
        return jsonify({k: result[k] for k in ("protocol", "summary", "tables", "note") if k in result})

    @app.get("/api/experiments/<experiment_id>/result")
    def api_experiment(experiment_id):
        if get_experiment(experiment_id) is None:
            return jsonify(error="Unknown experiment"), 404
        return jsonify(evaluate_experiment(experiment_id, manager.all_packets()))

    # ---- downloads ---------------------------------------------------------
    def stamp():
        return datetime.now().strftime("%Y%m%d_%H%M%S")

    @app.get("/export/csv")
    def export_csv():
        packets = apply_filters(manager.all_packets(), **filters_from_request())
        body = "\ufeff" + packets_to_csv(packets)       # BOM so Excel reads UTF-8
        return Response(body, mimetype="text/csv", headers={
            "Content-Disposition": "attachment; filename=packet_summary_%s.csv" % stamp()})

    @app.get("/export/pcap")
    def export_pcap():
        raw = manager.raw_packets()
        if not raw:
            return jsonify(error="No original packets available. PCAP export only works after a "
                                 "live capture; sample data contains summaries only."), 409
        from scapy.utils import wrpcap
        handle = tempfile.NamedTemporaryFile(suffix=".pcap", delete=False)
        handle.close()
        try:
            wrpcap(handle.name, raw)
            with open(handle.name, "rb") as fh:
                data = fh.read()
        finally:
            os.remove(handle.name)
        return Response(data, mimetype="application/vnd.tcpdump.pcap", headers={
            "Content-Disposition": "attachment; filename=capture_%s.pcap" % stamp()})

    @app.get("/export/pdf")
    def export_pdf():
        pdf = build_experiment_report(
            manager.all_packets(), mode=manager.mode or "live",
            student_name=request.args.get("name", "")[:80], usn=request.args.get("usn", "")[:30],
            title=request.args.get("title", "")[:100])
        return Response(pdf, mimetype="application/pdf", headers={
            "Content-Disposition": "attachment; filename=experiment_report_%s.pdf" % stamp()})

    return app


app = create_app()

if __name__ == "__main__":
    print("Network Traffic Analyzer running at http://%s:%d  (Ctrl+C to quit)" % (config.HOST, config.PORT))
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG, threaded=True)
