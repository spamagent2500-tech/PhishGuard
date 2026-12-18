from __future__ import annotations

from datetime import datetime
from io import BytesIO
from typing import Any, cast
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.platypus import Flowable, SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, KeepTogether

NAVY = colors.HexColor("#0b1320")
GREEN = colors.HexColor("#39e6a5")
MUTED = colors.HexColor("#576579")


def _p(text: str, style: Any) -> Paragraph:
    safe = escape(str(text)).replace("\n", "<br/>")
    return Paragraph(safe, cast(ParagraphStyle, style))


def build_report(item: dict) -> BytesIO:
    result = item["result"]
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=0.65*inch, leftMargin=0.65*inch, topMargin=0.6*inch, bottomMargin=0.6*inch, title="PhishGuard Security Analysis")
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="PGTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=22, leading=27, textColor=NAVY, spaceAfter=6, alignment=TA_LEFT))
    styles.add(ParagraphStyle(name="PGSub", parent=styles["Normal"], fontSize=9, leading=13, textColor=MUTED))
    styles.add(ParagraphStyle(name="PGSection", parent=styles["Heading2"], fontSize=12, leading=15, textColor=NAVY, spaceBefore=13, spaceAfter=7))
    styles.add(ParagraphStyle(name="PGBody", parent=styles["BodyText"], fontSize=9, leading=13, spaceAfter=4, wordWrap="CJK"))
    styles.add(ParagraphStyle(name="PGSmall", parent=styles["BodyText"], fontSize=8, leading=11, textColor=MUTED))

    risk_color = {"LOW RISK": colors.HexColor("#159b69"), "MEDIUM RISK": colors.HexColor("#b48200"), "HIGH RISK": colors.HexColor("#ce3c4d")}.get(result["risk"], NAVY)
    story = [
        _p("PHISHGUARD", styles["PGSub"]),
        _p("Security analysis report", styles["PGTitle"]),
        _p(f"Generated {datetime.now().strftime('%Y-%m-%d %H:%M UTC')} · Scan #{item['id']}", styles["PGSub"]),
        Spacer(1, 15),
    ]
    score_table = Table([["ASSESSMENT", "RISK SCORE"], [result["risk"], f"{result['score']} / 100"]], colWidths=[4.8*inch, 1.8*inch])
    score_table.setStyle(TableStyle([
        ("BACKGROUND", (0,0), (-1,0), NAVY), ("TEXTCOLOR", (0,0), (-1,0), colors.white),
        ("FONTNAME", (0,0), (-1,0), "Helvetica-Bold"), ("FONTSIZE", (0,0), (-1,0), 8),
        ("BACKGROUND", (0,1), (-1,1), colors.HexColor("#f3f6f8")),
        ("TEXTCOLOR", (0,1), (0,1), risk_color), ("FONTNAME", (0,1), (-1,1), "Helvetica-Bold"),
        ("FONTSIZE", (0,1), (-1,1), 12), ("ALIGN", (1,0), (1,-1), "RIGHT"),
        ("BOX", (0,0), (-1,-1), 0.6, colors.HexColor("#dce4eb")), ("INNERGRID", (0,0), (-1,-1), 0.4, colors.HexColor("#dce4eb")),
        ("TOPPADDING", (0,0), (-1,-1), 9), ("BOTTOMPADDING", (0,0), (-1,-1), 9),
    ]))
    story.append(score_table)
    story.extend([_p("Analyzed input", styles["PGSection"]), _p(f"Type: {item['kind'].upper()}", styles["PGBody"]), _p(item["input_text"][:12000], styles["PGBody"])])
    story.append(_p("Detected indicators", styles["PGSection"]))
    for reason in result.get("reasons", []):
        points = f" (+{reason.get('points', 0)} pts)" if reason.get("points") else ""
        block: list[Flowable] = [_p(f"• {reason['title']}{points}", styles["PGBody"]), _p(reason["detail"], styles["PGSmall"]), Spacer(1, 4)]
        story.append(KeepTogether(block))
    if result.get("links"):
        story.append(_p("Embedded links", styles["PGSection"]))
        for link in result["links"]:
            story.append(_p(f"{link['risk']} · {link['score']}/100 · {link['url']}", styles["PGBody"]))
    story.append(_p("Recommended safety actions", styles["PGSection"]))
    for action in result.get("recommendations", []):
        story.append(_p(f"• {action}", styles["PGBody"]))
    story.extend([Spacer(1, 14), _p(result.get("disclaimer", ""), styles["PGSmall"]), _p("PhishGuard performs defensive analysis. Suspicious URLs are never opened or submitted automatically.", styles["PGSmall"])])
    doc.build(story)
    buffer.seek(0)
    return buffer
