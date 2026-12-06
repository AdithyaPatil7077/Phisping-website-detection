"""Rule-based heuristic phishing detector (fallback when no ML model is available).

Important design principles:
- Never claims any URL is 100% safe.
- Does not treat HTTPS as proof of legitimacy.
- Does not treat a single mild suspicious feature as definitive proof of phishing.
- Explicitly labels the score as a Heuristic Risk Score rather than a calibrated
  machine learning probability.
"""


def collect_suspicious_indicators(features: dict) -> tuple[list[dict], int]:
    """Inspect extracted URL features and return (indicators, heuristic_score).

    Each indicator is a dict with keys: feature, severity ('low'|'medium'|'high'), detail, weight.
    """
    indicators: list[dict] = []
    score = 0

    def add_indicator(feature: str, severity: str, detail: str, weight: int) -> None:
        nonlocal score
        indicators.append({
            "feature": feature,
            "severity": severity,
            "detail": detail,
        })
        score += weight

    # 1. IP address instead of domain name (strong phishing signal, though not sole proof)
    if features["has_ip_address"]:
        ip_detail = (
            "URL uses a raw or obfuscated IP address instead of a standard registered domain name."
        )
        if features.get("is_private_ip"):
            ip_detail += " This address belongs to a private/internal network range (never contacted by PhishGuard)."
        add_indicator(
            "IP Address Hostname",
            "high",
            ip_detail,
            30,
        )

    # 2. '@' symbol in URL (often used to obscure the real destination host)
    if features["has_at_symbol"]:
        add_indicator(
            "Presence of '@' Symbol",
            "high",
            "URL contains an '@' symbol, which browsers may treat as userinfo before the true destination domain.",
            30,
        )

    # 3. Brand impersonation in subdomain or hyphenated lookalike domain
    if features["brand_in_subdomain_or_hyphen"]:
        brands = ", ".join(features["matched_brands"])
        add_indicator(
            "Suspicious Domain / Brand Pattern",
            "high",
            f"Recognized brand term ({brands}) appears inside a subdomain or modified hyphenated domain.",
            28,
        )

    # 4. Punycode / IDN homograph pattern
    if features["has_punycode"]:
        add_indicator(
            "Punycode (IDN) Domain",
            "high",
            "Hostname uses 'xn--' Punycode encoding, which can sometimes disguise homograph lookalike characters.",
            22,
        )

    # 5. URL shortening service
    if features["is_shortened_url"]:
        add_indicator(
            "URL Shortening Service",
            "medium",
            "URL relies on a link shortener that hides the final destination until followed.",
            20,
        )

    # 6. Suspicious keywords
    kw_count = features["suspicious_keyword_count"]
    if kw_count >= 3:
        kws = ", ".join(features["matched_keywords"][:5])
        add_indicator(
            "Multiple Sensitive Keywords",
            "high",
            f"URL contains {kw_count} sensitive or urgency-related terms ({kws}).",
            22,
        )
    elif kw_count == 2:
        kws = ", ".join(features["matched_keywords"])
        add_indicator(
            "Sensitive Keywords Detected",
            "medium",
            f"URL contains sensitive terms ({kws}) commonly seen in credential-harvesting links.",
            12,
        )
    elif kw_count == 1:
        kw = features["matched_keywords"][0]
        add_indicator(
            "Single Sensitive Keyword",
            "low",
            f"URL contains the term '{kw}', which is common on legitimate login pages as well as phishing links.",
            6,
        )

    # 7. Subdomain depth
    subdomains = features["num_subdomains"]
    if subdomains >= 3:
        add_indicator(
            "Excessive Subdomains",
            "high",
            f"Hostname has {subdomains} subdomain levels, which is often used to obscure the true domain.",
            18,
        )
    elif subdomains == 2:
        add_indicator(
            "Multiple Subdomains",
            "low",
            f"Hostname has {subdomains} subdomain levels.",
            7,
        )

    # 8. Hyphens in domain
    domain_hyphens = features["domain_hyphens"]
    if domain_hyphens >= 3:
        add_indicator(
            "Excessive Domain Hyphens",
            "medium",
            f"Domain contains {domain_hyphens} hyphens, a pattern frequently used in deceptive lookalike domains.",
            16,
        )
    elif domain_hyphens == 2:
        add_indicator(
            "Multiple Domain Hyphens",
            "low",
            f"Domain contains {domain_hyphens} hyphens.",
            8,
        )

    # 9. URL length and domain length
    url_len = features["url_length"]
    if url_len >= 100:
        add_indicator(
            "Very Long URL",
            "medium",
            f"URL length is {url_len} characters, which can be used to hide suspicious parameters or domains.",
            14,
        )
    elif url_len >= 75:
        add_indicator(
            "Long URL",
            "low",
            f"URL length is {url_len} characters (longer than typical landing URLs).",
            7,
        )

    if features["domain_length"] >= 40:
        add_indicator(
            "Unusually Long Domain",
            "medium",
            f"Domain name is {features['domain_length']} characters long.",
            10,
        )

    # 10. Dots count
    if features["num_dots"] >= 5:
        add_indicator(
            "High Number of Dots",
            "medium",
            f"URL contains {features['num_dots']} dots, indicating deep nesting or obfuscated structure.",
            10,
        )

    # 11. Unusual characters / percent encoding / double slash in path
    if features["unusual_char_count"] >= 3:
        add_indicator(
            "Unusual Characters or Encoding",
            "medium",
            f"URL contains {features['unusual_char_count']} encoded or unusual special characters.",
            14,
        )
    elif features["has_percent_encoding"]:
        add_indicator(
            "Percent-Encoded Characters",
            "low",
            "URL uses percent-encoding, which can occasionally mask parameters or redirect targets.",
            5,
        )

    if features["has_double_slash_in_path"]:
        add_indicator(
            "Double Slash in Path",
            "medium",
            "URL path contains '//', which can indicate an open-redirect or deceptive path structure.",
            12,
        )

    # 12. High-risk TLD, non-standard port, and excessive digits in hostname
    if features["has_high_risk_tld"]:
        add_indicator(
            "Frequently Abused TLD",
            "medium",
            f"Domain uses the '.{features['tld']}' top-level domain, which appears more often in disposable campaigns.",
            12,
        )

    if features["has_non_standard_port"]:
        add_indicator(
            "Non-Standard Network Port",
            "medium",
            "URL specifies a non-standard HTTP/HTTPS port.",
            14,
        )

    if features["domain_digit_count"] >= 5 and not features["has_ip_address"]:
        add_indicator(
            "Many Digits in Domain",
            "low",
            f"Domain contains {features['domain_digit_count']} numeric digits.",
            8,
        )

    # 13. Lack of HTTPS (important: HTTPS itself is NOT proof of safety, so we only flag missing HTTPS)
    if not features["uses_https"]:
        add_indicator(
            "No HTTPS Encryption",
            "medium",
            "URL uses unencrypted HTTP rather than HTTPS. Note that HTTPS alone also does not guarantee legitimacy.",
            12,
        )

    # Safeguard: never let a single mild/medium indicator classify as Potentially Phishing alone
    if len(indicators) == 1 and score >= 60:
        score = 55

    bounded_score = max(0, min(100, score))
    return indicators, bounded_score


def classify_score(risk_score: int) -> tuple[str, str]:
    """Map a 0-100 score into (classification, risk_level)."""
    if risk_score >= 60:
        return "Potentially Phishing", "High"
    if risk_score >= 30:
        return "Suspicious", "Medium"
    return "Legitimate-looking", "Low"


def build_recommendations(classification: str, features: dict) -> list[str]:
    """Generate actionable, context-aware security recommendations."""
    recommendations: list[str] = []

    if classification == "Potentially Phishing":
        recommendations.extend([
            "Do not enter passwords, OTPs, banking details, or personal information on this site.",
            "Avoid clicking or opening this link directly; verify the organization's official website via a trusted search or saved bookmark.",
            "If you received this URL by email or SMS, inspect the sender address and report the message as suspected phishing.",
        ])
    elif classification == "Suspicious":
        recommendations.extend([
            "Exercise caution and verify the exact domain spelling before interacting with the page.",
            "Do not submit login credentials, OTPs, or payment information unless you independently confirm the site's authenticity.",
            "Navigate directly to the service by typing its official domain or using an existing trusted bookmark.",
        ])
    else:
        recommendations.extend([
            "Even when a URL appears legitimate-looking, no automated check can guarantee a website is 100% safe.",
            "Verify the exact domain spelling in your browser address bar before entering any sensitive information.",
            "Never share one-time passwords (OTPs), PINs, or banking credentials if a page unexpectedly requests them.",
        ])

    if features.get("is_shortened_url"):
        recommendations.append(
            "Because this is a shortened link, confirm where it redirects using a trusted link-preview tool before visiting."
        )
    if not features.get("uses_https"):
        recommendations.append(
            "This URL does not use HTTPS; avoid transmitting any private or sensitive data over an unencrypted connection."
        )

    return recommendations


def analyze_with_rules(features: dict) -> dict:
    """Analyze extracted URL features using the rule-based heuristic fallback engine."""
    indicators, risk_score = collect_suspicious_indicators(features)
    classification, risk_level = classify_score(risk_score)
    recommendations = build_recommendations(classification, features)

    if not indicators:
        explanation = (
            "Rule-based fallback analysis found no major structural phishing indicators in this URL. "
            "However, legitimate-looking URLs can still host deceptive content, so no URL is ever 100% safe."
        )
    else:
        top_names = ", ".join(item["feature"] for item in indicators[:3])
        explanation = (
            f"Rule-based fallback analysis assigned a heuristic risk score of {risk_score}/100 "
            f"({risk_level} risk) based on {len(indicators)} detected indicator(s), including: {top_names}. "
            "Note: Heuristic scores reflect structural URL patterns rather than a calibrated probability, "
            "and no automated scan can guarantee a website is 100% safe."
        )

    return {
        "classification": classification,
        "risk_score": risk_score,
        "rf_phishing_probability": None,
        "score_label": "Heuristic Risk Score",
        "risk_level": risk_level,
        "detection_mode": "Rule-based Fallback",
        "ml_available": False,
        "suspicious_features": indicators,
        "explanation": explanation,
        "recommendations": recommendations,
    }
