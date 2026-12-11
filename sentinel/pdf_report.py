"""Render a PDF from the stored detection and investigation results."""

from html import escape
from io import BytesIO
from itertools import batched, chain

from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import LongTable, PageBreak, Paragraph, SimpleDocTemplate, Spacer, TableStyle

from .detection import RULES
from .storage import INVESTIGATION_STATUSES


NAVY = colors.HexColor("#142941")
TEAL = colors.HexColor("#127589")
SLATE = colors.HexColor("#41536A")
PALE = colors.HexColor("#EEF4F8")
MARGIN = 36
CONTENT_WIDTH = A4[0] - 2 * MARGIN - 12

pdfmetrics.registerFont(TTFont("ReportText", "Vera.ttf"))
pdfmetrics.registerFont(TTFont("ReportBold", "VeraBd.ttf"))


def summary_chart(labels, values, palette):
    """Draw horizontal bars using a shared zero baseline and visible values."""
    drawing = Drawing(CONTENT_WIDTH, 20 * len(labels) + 8)
    maximum = max(1, *values)
    bar_width = CONTENT_WIDTH - 193
    for index, (label, value, color) in enumerate(zip(labels, values, palette, strict=True)):
        y = drawing.height - 20 * (index + 1)
        drawing.add(String(0, y + 2, label, fontName="ReportText", fontSize=9, fillColor=NAVY))
        drawing.add(Rect(120, y, bar_width, 12, fillColor=PALE, strokeColor=None))
        if value:
            drawing.add(Rect(120, y, bar_width * value / maximum, 12, fillColor=color, strokeColor=None))
        drawing.add(String(CONTENT_WIDTH - 3, y + 2, f"{value:,}", textAnchor="end",
                           fontName="ReportBold", fontSize=9, fillColor=NAVY))
    return drawing


def footer(canvas, document):
    canvas.setFont("ReportText", 8)
    canvas.setFillColor(SLATE)
    canvas.drawString(MARGIN + 6, 24, "CyberSentinel AI  |  Login analysis")
    canvas.drawRightString(A4[0] - MARGIN - 6, 24, f"Page {document.page}")


def build_pdf(analysis, totals, settings, events, detection_label):
    output = BytesIO()
    document = SimpleDocTemplate(output, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN,
                                 topMargin=MARGIN, bottomMargin=MARGIN,
                                 title=f"CyberSentinel AI analysis {analysis['id']}", author="CyberSentinel AI")
    styles = getSampleStyleSheet()
    for name in ("Normal", "Title", "Heading2"):
        styles[name].fontName = "ReportText" if name == "Normal" else "ReportBold"
        styles[name].textColor = NAVY
    styles["Title"].alignment = 0
    styles["Title"].spaceAfter = 12
    styles.add(ParagraphStyle("Cell", parent=styles["Normal"], fontSize=8.5, leading=11.5))
    styles.add(ParagraphStyle("TableHeader", parent=styles["Cell"], fontName="ReportBold",
                              textColor=colors.white))
    styles.add(ParagraphStyle("Notice", parent=styles["Normal"], textColor=SLATE, spaceBefore=8, spaceAfter=8))
    fallback_used = False

    def paragraph(text, style="Normal"):
        nonlocal fallback_used
        glyphs = pdfmetrics.getFont(styles[style].fontName).face.charToGlyph
        characters = []
        for character in str(text):
            codepoint = ord(character)
            if character in "\r\n\t" or codepoint in glyphs:
                characters.append(character)
            else:
                characters.append(f" [U+{codepoint:04X}] ")
                fallback_used = True
        # Escape all data before ReportLab interprets the paragraph as markup.
        return Paragraph(escape("".join(characters)).replace("\n", "<br/>"), styles[style])

    story = [
        paragraph("Login analysis report", "Title"),
        paragraph(f"Analysis ID: {analysis['id']}"),
        paragraph(f"Filename: {analysis['filename']}"),
        paragraph(f"Analyzed (UTC): {analysis['created_at']}"),
        paragraph("Suspicious events require investigation and do not confirm an attack.", "Notice"),
        paragraph("Summary", "Heading2"),
        paragraph(f"Total events: {totals['total']:,}"),
        paragraph(f"Unique suspicious events: {totals['suspicious']:,}"),
        Spacer(1, 6),
        summary_chart(("Successful logins", "Failed logins"), (totals["successful"], totals["failed"]),
                      (TEAL, colors.HexColor("#A54D42"))),
        summary_chart(("Rules only", "ML only", "Rules + ML"),
                      (totals["rule_only"], totals["ml_only"], totals["combined"]),
                      (TEAL, colors.HexColor("#4A5A9E"), NAVY)),
        paragraph(f"Rule-flagged events: {totals['rules']:,}"),
        paragraph(f"ML-flagged events: {totals['ml']:,}"),
        paragraph("Rules and model used", "Heading2"),
        paragraph(f"Rolling rule window: {settings.window_minutes} minutes"),
    ]
    for switch, threshold, name, label in RULES:
        state = "Enabled" if getattr(settings, switch) else "Disabled"
        story.append(paragraph(f"{name} ({state}) - {label}: {getattr(settings, threshold)}"))
    story.extend([
        Spacer(1, 6),
        paragraph(f"Model version: {analysis['model_version'] or 'Unavailable'}"),
        paragraph(f"Training data: {analysis['model_training_data'] or 'Description unavailable for this analysis'}"),
    ])
    if analysis["model_message"]:
        story.append(paragraph(analysis["model_message"]))
    story.append(paragraph("Suspicious events", "Heading2"))

    headers = [paragraph(label, "TableHeader") for label in
               ("UTC / CSV row", "Username / IP", "Login / Detection", "Review status", "Detection reasons")]
    table_style = TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, PALE]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ])

    def event_row(event):
        reasons = "\n".join(f"{reason['method']} - {reason['name']}: {reason['reason']}"
                            for reason in event["reasons"])
        date, time = event["timestamp"].split("T", 1)
        return [paragraph(value, "Cell") for value in (
            f"{date}\n{time}\nCSV row {event['source_row']}",
            f"{event['username']}\n{event['ip_address']}",
            f"{event['status'].capitalize()}\n{detection_label(event)}",
            INVESTIGATION_STATUSES[event["investigation_status"]],
            reasons or "Unavailable",
        )]

    first = next(events, None)
    if first is None:
        story.append(paragraph("No suspicious events were recorded."))
    else:
        # Limit the work of splitting a long table by giving the layout engine blocks of rows.
        for index, block in enumerate(batched(chain((first,), events), 120)):
            if index:
                story.append(PageBreak())
            story.append(LongTable([headers, *map(event_row, block)], repeatRows=1, splitInRow=200, hAlign="LEFT",
                                   colWidths=(98, 92, 70, 70, CONTENT_WIDTH - 330), style=table_style))
    if fallback_used:
        story.append(paragraph("Characters outside the PDF font are shown as Unicode code points.", "Notice"))
    document.build(story, onFirstPage=footer, onLaterPages=footer)
    output.seek(0)
    return output
