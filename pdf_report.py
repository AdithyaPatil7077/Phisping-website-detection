"""PDF scan report generator for PhishGuard using fpdf2."""

from io import BytesIO

from fpdf import FPDF

from detector.feature_extractor import redact_sensitive_url_params


def _safe_pdf_text(value: object) -> str:
    """Sanitize text for core PDF Latin-1 fonts while preserving readability."""
    text = "" if value is None else str(value)
    return text.encode("latin-1", errors="replace").decode("latin-1")


class _PhishGuardPDF(FPDF):
    """Custom PDF layout with PhishGuard header and page footer."""

    def header(self) -> None:
        self.set_fill_color(15, 23, 49)
        self.rect(0, 0, 210, 26, style="F")
        self.set_xy(12, 7)
        self.set_font("Helvetica", "B", 15)
        self.set_text_color(241, 245, 249)
        self.cell(0, 7, "PhishGuard - URL Security Analysis Report", new_x="LMARGIN", new_y="NEXT")
        self.set_x(12)
        self.set_font("Helvetica", "", 9)
        self.set_text_color(148, 163, 184)
        self.cell(
            0,
            5,
            "AI-Based Phishing Website Detection & URL Security Analyzer (Static Inspection)",
            new_x="LMARGIN",
            new_y="NEXT",
        )
        self.set_y(30)

    def footer(self) -> None:
        self.set_y(-14)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 116, 139)
        self.cell(
            0,
            8,
            f"PhishGuard Security Report | Page {self.page_no()} | Automated scans are never 100% definitive",
            align="C",
        )


def _section_heading(pdf: _PhishGuardPDF, title: str) -> None:
    pdf.ln(3)
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 11)
    pdf.set_text_color(30, 41, 59)
    pdf.set_fill_color(226, 232, 240)
    pdf.cell(pdf.epw, 7, _safe_pdf_text(title), fill=True, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(2)


def generate_scan_pdf(scan_record: dict) -> BytesIO:
    """Build a downloadable PDF scan report from a stored scan record and return a BytesIO buffer."""
    pdf = _PhishGuardPDF()
    pdf.set_margins(12, 30, 12)
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    # Summary metadata
    _section_heading(pdf, f"Scan Summary (Record #{scan_record.get('id', '-')})")

    risk_level = str(scan_record.get("risk_level", "Low"))
    if risk_level.lower() == "high":
        badge_color = (220, 38, 38)
    elif risk_level.lower() == "medium":
        badge_color = (217, 119, 6)
    else:
        badge_color = (22, 163, 74)

    label_col_w = 42
    val_col_w = pdf.epw - label_col_w

    summary_rows = [
        ("Scanned URL", redact_sensitive_url_params(scan_record.get("submitted_url", "-"))),
        ("Normalized URL", redact_sensitive_url_params(scan_record.get("normalized_url", "-"))),
        ("Prediction Result", scan_record.get("classification", "-")),
        ("Risk Score", f"{scan_record.get('risk_score', 0)} / 100"),
        ("Risk Category", risk_level),
        ("Detection Method", scan_record.get("detection_mode", "-")),
        ("Scan Date & Time", scan_record.get("scanned_at", "-")),
    ]
    if isinstance(scan_record.get("rf_phishing_probability"), (int, float)):
        summary_rows.insert(
            4,
            (
                "RF Phishing Vote",
                f"{scan_record['rf_phishing_probability'] * 100:.1f}% (uncalibrated ensemble vote)",
            ),
        )

    for label, val in summary_rows:
        y_start = pdf.get_y()
        pdf.set_xy(pdf.l_margin, y_start)
        pdf.set_font("Helvetica", "B", 9.5)
        pdf.set_text_color(51, 65, 85)
        pdf.cell(label_col_w, 6, _safe_pdf_text(f"{label}:"))

        if label in ("Prediction Result", "Risk Category"):
            pdf.set_font("Helvetica", "B", 9.5)
            pdf.set_text_color(*badge_color)
        else:
            pdf.set_font("Helvetica", "", 9.5)
            pdf.set_text_color(15, 23, 42)

        pdf.set_xy(pdf.l_margin + label_col_w, y_start)
        pdf.multi_cell(
            val_col_w,
            6,
            _safe_pdf_text(val),
            wrapmode="CHAR",
            new_x="LMARGIN",
            new_y="NEXT",
        )

    # Explanation
    _section_heading(pdf, "Analysis Explanation")
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(30, 41, 59)
    pdf.multi_cell(
        pdf.epw,
        5.5,
        _safe_pdf_text(scan_record.get("explanation", "-")),
        new_x="LMARGIN",
        new_y="NEXT",
    )

    # Extracted URL Features
    _section_heading(pdf, "Extracted URL Features")
    features = scan_record.get("features") or {}
    if features:
        matched_kw = ", ".join(features.get("matched_keywords") or []) or "None"
        feature_rows = [
            ("Total URL Length", f"{features.get('url_length', '-')} chars"),
            ("Domain Length", f"{features.get('domain_length', '-')} chars"),
            ("Hostname", str(features.get("hostname", "-"))),
            ("Number of Dots", str(features.get("num_dots", "-"))),
            ("Number of Hyphens", str(features.get("num_hyphens", "-"))),
            ("Number of Subdomains", str(features.get("num_subdomains", "-"))),
            ("Presence of IP Address", "Yes" if features.get("has_ip_address") else "No"),
            ("Presence of '@' Symbol", "Yes" if features.get("has_at_symbol") else "No"),
            ("HTTPS Availability", "Yes" if features.get("uses_https") else "No"),
            ("URL Shortening Service", "Yes" if features.get("is_shortened_url") else "No"),
            ("Suspicious Keywords", f"{features.get('suspicious_keyword_count', 0)} ({matched_kw})"),
            ("Unusual Chars / Encoding", str(features.get("unusual_char_count", 0))),
            ("Punycode ('xn--')", "Yes" if features.get("has_punycode") else "No"),
            ("High-Risk TLD Pattern", "Yes" if features.get("has_high_risk_tld") else "No"),
        ]
        feat_label_w = 62
        feat_val_w = pdf.epw - feat_label_w
        for idx, (fname, fval) in enumerate(feature_rows):
            pdf.set_x(pdf.l_margin)
            if idx % 2 == 0:
                pdf.set_fill_color(248, 250, 252)
            else:
                pdf.set_fill_color(255, 255, 255)
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(51, 65, 85)
            pdf.cell(feat_label_w, 6, _safe_pdf_text(fname), border=1, fill=True)
            pdf.set_font("Helvetica", "", 9)
            pdf.set_text_color(15, 23, 42)
            pdf.cell(
                feat_val_w,
                6,
                _safe_pdf_text(fval[:95]),
                border=1,
                fill=True,
                new_x="LMARGIN",
                new_y="NEXT",
            )
    else:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "I", 9)
        pdf.set_text_color(100, 116, 139)
        pdf.cell(
            pdf.epw,
            6,
            "Detailed feature metrics were not recorded for this legacy scan.",
            new_x="LMARGIN",
            new_y="NEXT",
        )

    # Detected Suspicious Indicators
    _section_heading(pdf, "Detected Suspicious Indicators")
    indicators = scan_record.get("suspicious_features") or []
    if indicators:
        for item in indicators:
            pdf.set_x(pdf.l_margin)
            title = item.get("feature", "Indicator")
            sev = str(item.get("severity", "low")).upper()
            detail = item.get("detail", "")
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(30, 41, 59)
            pdf.multi_cell(
                pdf.epw,
                5.5,
                _safe_pdf_text(f"[{sev}] {title}: {detail}"),
                new_x="LMARGIN",
                new_y="NEXT",
            )
    else:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "", 9.5)
        pdf.set_text_color(22, 163, 74)
        pdf.cell(
            pdf.epw,
            6,
            "No suspicious structural URL indicators were flagged.",
            new_x="LMARGIN",
            new_y="NEXT",
        )

    # Security Recommendations
    _section_heading(pdf, "Security Recommendations")
    recommendations = scan_record.get("recommendations") or []
    pdf.set_font("Helvetica", "", 9.5)
    pdf.set_text_color(30, 41, 59)
    for rec in recommendations:
        pdf.set_x(pdf.l_margin)
        pdf.multi_cell(
            pdf.epw,
            5.5,
            _safe_pdf_text(f"- {rec}"),
            new_x="LMARGIN",
            new_y="NEXT",
        )

    buffer = BytesIO()
    pdf_bytes = pdf.output()
    buffer.write(pdf_bytes)
    buffer.seek(0)
    return buffer
