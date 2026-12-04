
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
)


def safe_text(value):
    """Safely convert dynamic values into PDF paragraph text."""
    if value is None or value == "":
        return "N/A"

    return escape(str(value))


def generate_pdf_report(report):
    """Generate a PDF security report and return its bytes."""

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm,
        title="PhishGuard Security Report",
        author="PhishGuard",
    )

    styles = getSampleStyleSheet()

    styles.add(
        ParagraphStyle(
            name="ReportTitle",
            parent=styles["Title"],
            fontSize=20,
            alignment=TA_CENTER,
            spaceAfter=15,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SectionTitle",
            parent=styles["Heading2"],
            fontSize=13,
            spaceBefore=12,
            spaceAfter=7,
        )
    )

    styles.add(
        ParagraphStyle(
            name="SmallText",
            parent=styles["Normal"],
            fontSize=8,
            leading=11,
        )
    )

    story = []

    summary = report.get("summary") or {}
    email = report.get("email") or {}
    scores = report.get("scores") or {}
    authentication = report.get("authentication") or {}

    # Title
    story.append(
        Paragraph("PhishGuard Security Report", styles["ReportTitle"])
    )

    story.append(
        Paragraph(
            "Automated Email Security Analysis",
            styles["Normal"],
        )
    )

    story.append(Spacer(1, 12))

    # General information
    metadata = [
        ["Report ID", safe_text(report.get("report_id"))],
        ["Generated At", safe_text(report.get("generated_at"))],
        ["Scan Type", safe_text(report.get("scan_type"))],
        ["Target", safe_text(report.get("target"))],
    ]

    metadata_table = Table(metadata, colWidths=[40 * mm, 125 * mm])

    metadata_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E8EEF5")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 7),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ])
    )

    story.append(metadata_table)

    # Risk summary
    story.append(
        Paragraph("1. Risk Summary", styles["SectionTitle"])
    )

    risk_data = [
        ["Risk Score", safe_text(summary.get("risk_score")) + " / 100"],
        ["Risk Level", safe_text(summary.get("risk_level"))],
        ["Verdict", safe_text(summary.get("verdict"))],
        [
            "Total Indicators",
            safe_text(summary.get("total_indicators")),
        ],
    ]

    risk_table = Table(risk_data, colWidths=[55 * mm, 110 * mm])

    risk_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E8EEF5")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 7),
        ])
    )

    story.append(risk_table)

    # Email information
    story.append(
        Paragraph("2. Email Information", styles["SectionTitle"])
    )

    email_data = [
        ["Sender", safe_text(email.get("sender"))],
        ["Recipient", safe_text(email.get("recipient"))],
        ["Subject", safe_text(email.get("subject"))],
        ["Reply-To", safe_text(email.get("reply_to"))],
    ]

    email_table = Table(email_data, colWidths=[40 * mm, 125 * mm])

    email_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#E8EEF5")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 7),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ])
    )

    story.append(email_table)

    # Component scores
    story.append(
        Paragraph("3. Risk Component Scores", styles["SectionTitle"])
    )

    score_data = [
        ["Component", "Score"],
        ["URL Analysis", safe_text(scores.get("url_score"))],
        ["Header Analysis", safe_text(scores.get("header_score"))],
        [
            "Authentication",
            safe_text(scores.get("authentication_score")),
        ],
    ]

    score_table = Table(score_data, colWidths=[100 * mm, 65 * mm])

    score_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#DCE6F1")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 7),
        ])
    )

    story.append(score_table)

    # Authentication results
    story.append(
        Paragraph("4. Email Authentication", styles["SectionTitle"])
    )

    auth_data = [
        ["Check", "Result"],
        ["SPF", safe_text(authentication.get("spf"))],
        ["DKIM", safe_text(authentication.get("dkim"))],
        ["DMARC Policy", safe_text(authentication.get("dmarc_policy"))],
        [
            "DMARC Alignment",
            safe_text(authentication.get("dmarc_alignment")),
        ],
    ]

    auth_table = Table(auth_data, colWidths=[100 * mm, 65 * mm])

    auth_table.setStyle(
        TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#DCE6F1")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("PADDING", (0, 0), (-1, -1), 7),
        ])
    )

    story.append(auth_table)

    # Indicators
    story.append(
        Paragraph("5. Detected Indicators", styles["SectionTitle"])
    )

    indicators = report.get("indicators") or []

    if indicators:
        indicator_data = [
            ["Source", "Code", "Description", "Points"]
        ]

        for item in indicators:
            indicator_data.append([
                safe_text(item.get("source")),
                safe_text(item.get("code")),
                Paragraph(
                    safe_text(item.get("description")),
                    styles["SmallText"],
                ),
                safe_text(item.get("points", 0)),
            ])

        indicator_table = Table(
            indicator_data,
            colWidths=[35 * mm, 35 * mm, 80 * mm, 15 * mm],
            repeatRows=1,
        )

        indicator_table.setStyle(
            TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#DCE6F1")),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                ("PADDING", (0, 0), (-1, -1), 6),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ])
        )

        story.append(indicator_table)

    else:
        story.append(
            Paragraph("No indicators were detected.", styles["Normal"])
        )

    # Recommendations
    story.append(
        Paragraph("6. Security Recommendations", styles["SectionTitle"])
    )

    recommendations = report.get("recommendations") or []

    recommendation_items = []

    for recommendation in recommendations:
        recommendation_items.append(
            Paragraph(
                "• " + safe_text(recommendation),
                styles["Normal"],
            )
        )
        recommendation_items.append(Spacer(1, 5))

    story.append(KeepTogether(recommendation_items))

    # Disclaimer
    story.append(
        Paragraph("7. Disclaimer", styles["SectionTitle"])
    )

    story.append(
        Paragraph(
            safe_text(report.get("disclaimer")),
            styles["SmallText"],
        )
    )

    document.build(story)

    pdf_bytes = buffer.getvalue()
    buffer.close()

    return pdf_bytes
