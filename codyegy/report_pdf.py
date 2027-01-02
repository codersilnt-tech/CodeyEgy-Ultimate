"""Branded PDF export for CodyEgy normalized assessment JSON."""
from __future__ import annotations
import json
from pathlib import Path
from xml.sax.saxutils import escape

def export_pdf_report(report_path: str, output_path: str, *, client_name: str = "",
                      company_name: str = "CodyEgy", logo_path: str | None = None) -> str:
    try:
        from reportlab.lib import colors
        from reportlab.lib.enums import TA_CENTER
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak
    except ImportError as exc:
        raise RuntimeError("PDF export requires the optional reportlab dependency. Install with: pip install 'codyegy[reports]'") from exc
    data = json.loads(Path(report_path).read_text(encoding="utf-8"))
    output = Path(output_path).expanduser()
    output.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="CoverTitle", parent=styles["Title"], textColor=colors.HexColor("#17324C"), fontSize=23, leading=28, alignment=TA_CENTER))
    styles.add(ParagraphStyle(name="FindingTitle", parent=styles["Heading2"], textColor=colors.HexColor("#17324C"), spaceBefore=8))
    story = [Spacer(1, 28*mm), Paragraph(escape(company_name), styles["Heading1"]),
             Paragraph("WEB SECURITY ASSESSMENT", styles["CoverTitle"]),
             Paragraph("Confidential — Authorized Assessment", styles["Heading2"]),
             Spacer(1, 12*mm),
             Paragraph(f"Prepared for: {escape(client_name or 'Client name not supplied')}", styles["BodyText"]),
             Paragraph(f"Target: {escape(str(data.get('target', 'Not specified')))}", styles["BodyText"]),
             Paragraph(f"Assessment type: {escape(str(data.get('assessment_type', 'Not specified')))}", styles["BodyText"]),
             Spacer(1, 8*mm), Paragraph("Executive Summary", styles["Heading1"])]
    summary = data.get("summary", {})
    story.append(Paragraph(f"Total findings: {summary.get('total', len(data.get('findings', [])))}", styles["BodyText"]))
    counts = summary.get("severity_counts", {})
    table_data = [["Severity", "Count"]] + [[level, str(counts.get(level, 0))] for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")]
    table = Table(table_data, colWidths=[55*mm, 35*mm])
    table.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),colors.HexColor("#17324C")),
        ("TEXTCOLOR",(0,0),(-1,0),colors.white),("GRID",(0,0),(-1,-1),0.4,colors.grey),
        ("PADDING",(0,0),(-1,-1),6)]))
    story += [Spacer(1,4*mm), table, Spacer(1,8*mm), Paragraph("Detailed Findings", styles["Heading1"])]
    for item in data.get("findings", []):
        story.append(Paragraph(escape(str(item.get("title", "Untitled finding"))), styles["FindingTitle"]))
        for label, key in (("ID","id"),("Severity","severity"),("Status","status"),("Asset","asset"),
                           ("Description","description"),("Evidence","evidence"),("Recommendation","recommendation")):
            value = item.get(key, "")
            if isinstance(value, (dict, list)):
                value = json.dumps(value, ensure_ascii=False, indent=2)
            story.append(Paragraph(f"<b>{label}:</b> {escape(str(value))}", styles["BodyText"]))
            story.append(Spacer(1, 2*mm))
    limitations = data.get("limitations", [])
    if limitations:
        story.append(Paragraph("Scope and Limitations", styles["Heading1"]))
        for limitation in limitations:
            story.append(Paragraph("• " + escape(str(limitation)), styles["BodyText"]))
    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawString(18*mm, 12*mm, "CONFIDENTIAL — CodyEgy Security Assessment")
        canvas.drawRightString(A4[0]-18*mm, 12*mm, f"Page {doc.page}")
        canvas.restoreState()
    SimpleDocTemplate(str(output), pagesize=A4, rightMargin=18*mm, leftMargin=18*mm,
                      topMargin=18*mm, bottomMargin=20*mm, title="CodyEgy Web Security Assessment").build(story, onFirstPage=footer, onLaterPages=footer)
    return str(output)
