"""PDF experiment report built with ReportLab.

The report contains protocol statistics and, for each of the five
experiments, whether the captured packets contain the expected evidence.
It is generated from packet SUMMARIES - it is not a packet capture.
"""
import io
import os
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (Image, KeepTogether, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

from analysis.experiments import EXPERIMENTS, evaluate_experiment
from analysis.protocol_analysis import analyze
from analysis.statistics import protocol_statistics

STATUS_TEXT = {"pass": "PASS - evidence found", "partial": "PARTIAL - some evidence missing",
               "no_data": "NO DATA - experiment traffic not captured"}


def _t(value):
    """Escape text for ReportLab and keep to the Latin-1 range of the built-in font."""
    text = str(value).replace("\u2192", "->")
    return escape(text.encode("latin-1", "replace").decode("latin-1"))


def _grid(rows, widths=None, header=True):
    cells = [[Paragraph(_t(c), _CELL) for c in row] for row in rows]
    table = Table(cells, colWidths=widths, repeatRows=1 if header else 0)
    style = [("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9aa5b1")),
             ("VALIGN", (0, 0), (-1, -1), "TOP")]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dbe4ee")))
    table.setStyle(TableStyle(style))
    return table


_styles = getSampleStyleSheet()
_CELL = ParagraphStyle("cell", parent=_styles["BodyText"], fontSize=8, leading=10)
_BODY = ParagraphStyle("body", parent=_styles["BodyText"], fontSize=9.5, leading=13)


def _evidence_rows(experiment_id, packets):
    """A few rows of the matching analysis table for the report."""
    analysis = analyze(experiment_id, packets)
    table = analysis["tables"][0]
    return [table["columns"]] + table["rows"][:8]


def build_experiment_report(packets, mode="live", student_name="", usn="", title=""):
    """Return the PDF as bytes."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4, leftMargin=1.8 * cm, rightMargin=1.8 * cm,
                            topMargin=1.8 * cm, bottomMargin=1.8 * cm,
                            title=_t(title or "Network Traffic Analysis Report"))
    story = [Paragraph(_t(title or "Network Traffic Analysis and Protocol Investigation"), _styles["Title"]),
             Paragraph("Experiment report", _styles["Heading3"])]
    meta = [["Student", student_name or "-"], ["USN", usn or "-"],
            ["Generated", datetime.now().strftime("%d %b %Y, %H:%M")],
            ["Packets analysed", str(len(packets))],
            ["Data source", "SAMPLE DATA (simulated packets, not a real capture)" if mode == "sample"
             else "Live capture"]]
    story += [_grid(meta, [4 * cm, 12 * cm], header=False), Spacer(1, 10),
              Paragraph("This report was generated from packet summaries. It is not a packet capture "
                        "(PCAP); use the PCAP download for the original packets.", _BODY),
              Spacer(1, 10), Paragraph("Protocol statistics", _styles["Heading2"])]
    stats = [["Protocol", "Packets", "Share %", "Bytes"]] + [
        [r["protocol"], r["packets"], r["percent"], r["bytes"]] for r in protocol_statistics(packets)]
    story.append(_grid(stats, [4 * cm, 3 * cm, 3 * cm, 3 * cm]))

    for exp in EXPERIMENTS:
        result = evaluate_experiment(exp["id"], packets)
        block = [Spacer(1, 12),
                 Paragraph("Experiment %d: %s" % (exp["number"], _t(exp["title"])), _styles["Heading2"]),
                 Paragraph("<b>Objective:</b> %s" % _t(exp["objective"]), _BODY),
                 Paragraph("<b>Commands:</b> %s" % _t("; ".join(c["cmd"] for c in exp["commands"][:2])), _BODY),
                 Paragraph("<b>Wireshark display filter:</b> %s" % _t(exp["wireshark_filter"]), _BODY),
                 Paragraph("<b>Result:</b> %s" % STATUS_TEXT[result["status"]], _BODY)]
        for item in result["checks"]:
            block.append(Paragraph("&nbsp;&nbsp;[%s] %s" % ("x" if item["ok"] else " ", _t(item["label"])), _BODY))
        story.append(KeepTogether(block))
        rows = _evidence_rows(exp["id"], packets)
        if len(rows) > 1:
            width = 16.4 * cm / len(rows[0])
            story += [Spacer(1, 4), _grid(rows, [width] * len(rows[0]))]
        image = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                             "static", "images", "experiment%d_%s.png" % (exp["number"], exp["id"]))
        if os.path.exists(image):
            story += [Spacer(1, 4), Image(image, width=15 * cm, height=8 * cm, kind="proportional")]
        story += [Spacer(1, 4), Paragraph("<b>Conclusion:</b> %s" % _t(exp["conclusion"]), _BODY)]
    doc.build(story)
    return buffer.getvalue()
