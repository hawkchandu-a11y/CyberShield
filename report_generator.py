
import os
from datetime import datetime
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether
)


REPORT_DIR = os.path.join(
    os.path.dirname(__file__),
    "reports"
)


def safe_text(value):
    """Safely escape text before adding it to PDF paragraphs."""
    return escape(str(value if value is not None else "N/A"))


def make_table(data, widths=None):

    table = Table(
        data,
        colWidths=widths,
        repeatRows=1
    )

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0),
         colors.HexColor("#123B65")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1),
         [colors.white, colors.HexColor("#F1F5F9")]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 7)
    ]))

    return table


def generate_pdf_report(scan_result):

    os.makedirs(REPORT_DIR, exist_ok=True)

    url_data = scan_result.get("url_analysis", {})
    domain_data = scan_result.get("domain_analysis") or {}
    vt_data = scan_result.get("virustotal") or {}

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    filename = f"CyberShield_Report_{timestamp}.pdf"

    filepath = os.path.join(
        REPORT_DIR,
        filename
    )

    document = SimpleDocTemplate(
        filepath,
        pagesize=A4,
        rightMargin=18 * mm,
        leftMargin=18 * mm,
        topMargin=18 * mm,
        bottomMargin=18 * mm
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "CyberShieldTitle",
        parent=styles["Title"],
        fontSize=25,
        textColor=colors.HexColor("#123B65"),
        spaceAfter=5
    )

    subtitle_style = ParagraphStyle(
        "CyberShieldSubtitle",
        parent=styles["Normal"],
        fontSize=11,
        textColor=colors.HexColor("#475569"),
        spaceAfter=15
    )

    heading_style = ParagraphStyle(
        "SectionHeading",
        parent=styles["Heading2"],
        fontSize=14,
        textColor=colors.HexColor("#123B65"),
        spaceBefore=14,
        spaceAfter=8
    )

    normal_style = styles["BodyText"]

    story = []

    # =====================================
    # REPORT HEADER
    # =====================================

    story.append(
        Paragraph("CyberShield", title_style)
    )

    story.append(
        Paragraph(
            "PHISHING &amp; THREAT DETECTION REPORT",
            subtitle_style
        )
    )

    story.append(
        Paragraph(
            f"<b>Generated:</b> "
            f"{datetime.now().strftime('%d-%m-%Y %H:%M:%S')}",
            normal_style
        )
    )

    story.append(Spacer(1, 10))

    # =====================================
    # 1. URL ANALYSIS
    # =====================================

    story.append(
        Paragraph("1. URL Analysis", heading_style)
    )

    url_table = [
        ["Parameter", "Result"],
        ["URL", safe_text(url_data.get("url"))],
        ["Valid URL", safe_text(url_data.get("valid"))],
        ["Hostname", safe_text(url_data.get("hostname"))],
        ["Protocol", safe_text(url_data.get("scheme"))],
        ["Risk Score", f"{safe_text(url_data.get('risk_score'))}/100"],
        ["Risk Level", safe_text(url_data.get("risk_level"))]
    ]

    story.append(
        make_table(
            url_table,
            [48 * mm, 118 * mm]
        )
    )

    # =====================================
    # 2. SECURITY FINDINGS
    # =====================================

    story.append(
        Paragraph("2. Security Findings", heading_style)
    )

    findings = url_data.get("findings", [])

    if findings:

        for finding in findings:

            story.append(
                Paragraph(
                    f"• {safe_text(finding)}",
                    normal_style
                )
            )

    else:

        story.append(
            Paragraph(
                "No suspicious URL indicators detected "
                "by the heuristic rules.",
                normal_style
            )
        )

    # =====================================
    # 3. DNS ANALYSIS
    # =====================================

    story.append(
        Paragraph("3. DNS Intelligence", heading_style)
    )

    dns = domain_data.get("dns", {})

    dns_table = [
        ["DNS Record", "Value"],
        [
            "A Records",
            safe_text(", ".join(dns.get("a_records", [])) or "Not available")
        ],
        [
            "MX Records",
            safe_text(", ".join(dns.get("mx_records", [])) or "Not available")
        ],
        [
            "NS Records",
            safe_text(", ".join(dns.get("ns_records", [])) or "Not available")
        ]
    ]

    story.append(
        make_table(
            dns_table,
            [48 * mm, 118 * mm]
        )
    )

    # =====================================
    # 4. SSL / TLS ANALYSIS
    # =====================================

    story.append(
        Paragraph("4. SSL/TLS Analysis", heading_style)
    )

    ssl_data = domain_data.get("ssl", {})

    ssl_table = [
        ["Parameter", "Result"],
        ["Checked", safe_text(ssl_data.get("checked"))],
        ["Certificate Valid", safe_text(ssl_data.get("valid"))],
        ["Expiry Date", safe_text(ssl_data.get("expiry"))],
        ["Days Remaining", safe_text(ssl_data.get("days_remaining"))],
        ["Message", safe_text(ssl_data.get("message"))]
    ]

    story.append(
        make_table(
            ssl_table,
            [48 * mm, 118 * mm]
        )
    )

    # =====================================
    # 5. VIRUSTOTAL ANALYSIS
    # =====================================

    story.append(
        Paragraph(
            "5. VirusTotal Threat Intelligence",
            heading_style
        )
    )

    if vt_data.get("success"):

        vt_table = [
            ["Parameter", "Result"],
            ["Malicious Detections", str(vt_data.get("malicious", 0))],
            ["Suspicious Detections", str(vt_data.get("suspicious", 0))],
            ["Harmless Detections", str(vt_data.get("harmless", 0))],
            ["Undetected", str(vt_data.get("undetected", 0))],
            ["Total Engines", str(vt_data.get("total_engines", 0))],
            ["Community Reputation", str(vt_data.get("reputation", 0))]
        ]

        story.append(
            make_table(
                vt_table,
                [70 * mm, 96 * mm]
            )
        )

        malicious = vt_data.get("malicious", 0)
        suspicious = vt_data.get("suspicious", 0)

        if malicious > 0:

            vt_status = (
                "Malicious detections reported by VirusTotal."
            )

        elif suspicious > 0:

            vt_status = (
                "Suspicious detections reported by VirusTotal."
            )

        else:

            vt_status = (
                "No malicious or suspicious detections "
                "reported by the available engines."
            )

        story.append(Spacer(1, 8))

        story.append(
            Paragraph(
                f"<b>VirusTotal Assessment:</b> "
                f"{safe_text(vt_status)}",
                normal_style
            )
        )

    else:

        story.append(
            Paragraph(
                "VirusTotal report unavailable: "
                + safe_text(vt_data.get("message", "Not checked")),
                normal_style
            )
        )

    # =====================================
    # 6. ANALYSIS ERRORS
    # =====================================

    errors = domain_data.get("errors", [])

    if errors:

        story.append(
            Paragraph("6. Analysis Messages", heading_style)
        )

        for error in errors:

            story.append(
                Paragraph(
                    f"• {safe_text(error)}",
                    normal_style
                )
            )

    # =====================================
    # DISCLAIMER
    # =====================================

    story.append(Spacer(1, 18))

    disclaimer = (
        "DISCLAIMER: This report combines heuristic URL analysis, "
        "DNS/TLS inspection and available VirusTotal reputation data. "
        "Detection results are not a guarantee of website safety. "
        "A zero-detection result does not prove that a URL is harmless. "
        "Use additional verification before making security decisions."
    )

    story.append(
        Paragraph(
            f"<i>{safe_text(disclaimer)}</i>",
            styles["Italic"]
        )
    )

    # =====================================
    # BUILD PDF
    # =====================================

    document.build(story)

    return filepath
