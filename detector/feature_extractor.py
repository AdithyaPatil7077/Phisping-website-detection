"""Static URL validation and lexical/structural feature extraction for PhishGuard.

Security guarantees:
- Never opens, fetches, resolves DNS for, or visits submitted URLs.
- Never executes remote content.
- Strictly validates and normalizes user input before analysis.
"""

import ipaddress
import re
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse


MAX_URL_LENGTH = 2048

# Commonly abused URL shortening domains
SHORTENER_DOMAINS = frozenset({
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rebrand.ly",
    "rb.gy",
    "shorturl.at",
    "tiny.cc",
    "bl.ink",
    "lnkd.in",
    "s.id",
    "v.gd",
    "short.io",
    "adf.ly",
    "bc.vc",
    "trib.al",
})

# Keywords commonly used in phishing URLs to create urgency or mimic authentication portals
SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "update",
    "secure",
    "account",
    "banking",
    "confirm",
    "password",
    "credential",
    "wallet",
    "support",
    "recover",
    "unlock",
    "suspend",
    "urgent",
    "webscr",
    "ebayisapi",
    "auth",
)

# Brand names frequently impersonated in deceptive subdomains or hyphenated lookalike domains
IMPERSONATED_BRANDS = (
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "netflix",
    "facebook",
    "instagram",
    "chase",
    "wellsfargo",
    "bankofamerica",
    "citibank",
    "hdfcbank",
    "icicibank",
    "sbi",
    "dropbox",
    "linkedin",
    "adobe",
    "outlook",
    "office365",
)

# Multi-part public suffixes handled cleanly for subdomain counting
MULTI_PART_TLDS = frozenset({
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "co.in",
    "gov.in",
    "ac.in",
    "edu.in",
    "org.in",
    "net.in",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "co.jp",
    "co.nz",
    "co.za",
    "com.br",
    "com.sg",
})

# TLDs frequently observed in disposable or low-cost phishing campaigns
HIGH_RISK_TLDS = frozenset({
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "click",
    "work",
    "zip",
    "mov",
    "icu",
    "buzz",
    "rest",
    "cam",
})

# Ordered numeric feature schema shared across rule-based and ML detectors
FEATURE_COLUMNS = [
    "url_length",
    "domain_length",
    "core_domain_length",
    "num_dots",
    "domain_dots",
    "num_hyphens",
    "domain_hyphens",
    "has_ip_address",
    "has_at_symbol",
    "num_subdomains",
    "non_www_subdomains",
    "is_shortened_url",
    "suspicious_keyword_count",
    "uses_https",
    "unusual_char_count",
    "has_percent_encoding",
    "has_double_slash_in_path",
    "has_punycode",
    "has_high_risk_tld",
    "has_non_standard_port",
    "domain_digit_count",
    "brand_in_subdomain_or_hyphen",
]

_SCHEME_PREFIX_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):")
_CONTROL_OR_SPACE_RE = re.compile(r"[\x00-\x1f\x7f\s]")
_PERCENT_ENCODING_RE = re.compile(r"%[0-9a-fA-F]{2}")
_HOSTNAME_LABEL_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
_HEX_OR_INT_IP_RE = re.compile(r"^(?:0x[0-9a-fA-F]+|\d{8,10})$")
_WINDOWS_DRIVE_RE = re.compile(r"^[a-zA-Z]:[\\/]")

BLOCKED_INTERNAL_HOSTS = frozenset({
    "localhost",
    "localhost.localdomain",
    "metadata.google.internal",
    "metadata.aws.internal",
    "169.254.169.254",
})


class URLValidationError(ValueError):
    """Raised when a submitted URL fails syntactic or safety validation."""


def _is_ip_hostname(hostname: str) -> bool:
    """Return True if hostname is a literal IPv4, IPv6, or integer/hex-encoded IP."""
    cleaned = hostname.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return bool(_HEX_OR_INT_IP_RE.match(cleaned))


def _check_ssrf_and_local_host(hostname: str) -> tuple[bool, bool]:
    """Check if hostname targets blocked local/loopback/metadata hosts or RFC1918 space.

    Returns (is_blocked_local_or_ssrf, is_private_ip).
    """
    cleaned = hostname.strip("[]").lower()

    if (
        cleaned in BLOCKED_INTERNAL_HOSTS
        or cleaned.endswith(".localhost")
        or cleaned.endswith(".local")
        or cleaned.endswith(".internal")
    ):
        return True, False

    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        if _HEX_OR_INT_IP_RE.match(cleaned):
            try:
                int_val = int(cleaned, 16) if cleaned.startswith("0x") else int(cleaned, 10)
                if 0 <= int_val <= 0xFFFFFFFF:
                    ip_obj = ipaddress.ip_address(int_val)
                else:
                    return False, False
            except ValueError:
                return False, False
        else:
            return False, False

    if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_link_local or ip_obj.is_multicast:
        return True, False
    return False, bool(ip_obj.is_private)


def validate_and_normalize_url(raw_url: str) -> str:
    """Validate user input and return a normalized HTTP/HTTPS URL string.

    Raises URLValidationError for empty, malformed, oversized, local/SSRF, or non-HTTP(S) inputs.
    """
    if not isinstance(raw_url, str):
        raise URLValidationError("Please enter a valid website URL.")

    candidate = raw_url.strip()
    if not candidate:
        raise URLValidationError("URL cannot be empty. Please enter a website URL.")

    if len(candidate) > MAX_URL_LENGTH:
        raise URLValidationError(
            f"URL is too long (maximum {MAX_URL_LENGTH} characters allowed)."
        )

    if _CONTROL_OR_SPACE_RE.search(candidate):
        raise URLValidationError(
            "URL contains invalid spaces or control characters."
        )

    # Block local filesystem paths and UNC network shares
    if _WINDOWS_DRIVE_RE.match(candidate) or candidate.startswith(("/", "\\\\")):
        raise URLValidationError(
            "Local file paths and internal network shares are blocked for security."
        )

    # Check scheme if present before normalizing
    scheme_match = _SCHEME_PREFIX_RE.match(candidate)
    if scheme_match:
        scheme = scheme_match.group(1).lower()
        if scheme not in ("http", "https"):
            raise URLValidationError(
                f"Unsupported URL scheme '{scheme}'. Only http:// and https:// URLs are supported."
            )
        if not candidate.lower().startswith((f"{scheme}://",)):
            raise URLValidationError("Malformed URL scheme. Expected 'http://' or 'https://'.")
    else:
        if candidate.startswith("//") or candidate.startswith("://"):
            raise URLValidationError("Malformed URL. Please include a valid domain such as https://example.com.")
        # Allow users to enter domain.tld/path without scheme; normalize to http://
        candidate = f"http://{candidate}"

    parsed = urlparse(candidate)
    hostname = (parsed.hostname or "").strip().lower()

    if not hostname:
        raise URLValidationError("URL is missing a valid domain name or IP address.")

    is_blocked_local, _ = _check_ssrf_and_local_host(hostname)
    if is_blocked_local:
        raise URLValidationError(
            "Loopback, local hostnames, and link-local metadata addresses are blocked for security."
        )

    # Validate port if explicitly supplied
    try:
        port = parsed.port
        if port is not None and not (1 <= port <= 65535):
            raise URLValidationError("URL contains an invalid port number.")
    except ValueError as exc:
        raise URLValidationError("URL contains an invalid port number.") from exc

    # Validate hostname syntax (either IP address or multi-label domain)
    if not _is_ip_hostname(hostname):
        if hostname.startswith(".") or hostname.endswith(".") or ".." in hostname:
            raise URLValidationError("Domain name contains invalid dot placement.")

        labels = hostname.split(".")
        if len(labels) < 2:
            raise URLValidationError(
                "Please enter a complete URL with a valid domain (for example, https://example.com)."
            )

        for label in labels:
            if not _HOSTNAME_LABEL_RE.match(label):
                raise URLValidationError(
                    "Domain name contains invalid characters or formatting."
                )

        tld = labels[-1]
        if len(tld) < 2 or tld.isdigit():
            raise URLValidationError("Domain has an invalid top-level domain (TLD).")

    # Rebuild normalized URL while preserving path/query/userinfo for analysis
    normalized = parsed._replace(
        scheme=parsed.scheme.lower(),
        netloc=parsed.netloc,
    ).geturl()
    return normalized


def _extract_domain_parts(hostname: str) -> tuple[int, str, str]:
    """Return (num_subdomains, registrable_domain, tld) for a non-IP hostname."""
    if not hostname or _is_ip_hostname(hostname) or hostname == "localhost":
        return 0, hostname, ""

    labels = hostname.split(".")
    if len(labels) <= 2:
        return 0, hostname, labels[-1]

    last_two = ".".join(labels[-2:])
    if last_two in MULTI_PART_TLDS:
        # e.g., sub.example.co.uk -> 1 subdomain, registrable = example.co.uk
        num_subdomains = max(0, len(labels) - 3)
        registrable = ".".join(labels[-3:]) if len(labels) >= 3 else hostname
        return num_subdomains, registrable, last_two

    num_subdomains = max(0, len(labels) - 2)
    registrable = ".".join(labels[-2:])
    return num_subdomains, registrable, labels[-1]


def extract_url_features(url: str) -> dict:
    """Extract lexical, structural, and domain-pattern features from a validated URL.

    Returns a dictionary containing numeric features (aligned with FEATURE_COLUMNS)
    plus descriptive metadata (such as matched suspicious keywords and hostname).
    """
    normalized_url = validate_and_normalize_url(url)
    parsed = urlparse(normalized_url)
    hostname = (parsed.hostname or "").lower()
    lower_url = normalized_url.lower()

    has_ip = int(_is_ip_hostname(hostname))
    _, is_private_ip = _check_ssrf_and_local_host(hostname)
    num_subdomains, registrable_domain, tld = _extract_domain_parts(hostname)

    # Check URL shorteners against hostname or registrable domain
    is_shortened = int(
        hostname in SHORTENER_DOMAINS or registrable_domain in SHORTENER_DOMAINS
    )

    # Suspicious keywords present anywhere in URL (path, query, or hostname)
    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lower_url]

    # Percent-encoded sequences and unusual characters
    percent_matches = _PERCENT_ENCODING_RE.findall(normalized_url)
    unusual_chars = sum(
        1 for ch in normalized_url if ch in ("@", "~", "$", "!", "*", ";", "\\")
    )
    non_ascii_count = sum(1 for ch in normalized_url if ord(ch) > 127)
    unusual_char_count = len(percent_matches) + unusual_chars + non_ascii_count

    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}"
    has_double_slash_in_path = int("//" in (parsed.path or ""))
    has_punycode = int("xn--" in hostname)
    has_high_risk_tld = int(tld in HIGH_RISK_TLDS)

    # Non-standard port check
    try:
        port = parsed.port
    except ValueError:
        port = None
    has_non_standard_port = int(
        port is not None and not (
            (parsed.scheme == "http" and port == 80)
            or (parsed.scheme == "https" and port == 443)
        )
    )

    # Detect potential brand impersonation (brand appears in subdomains or hyphenated domain,
    # rather than as the exact primary domain label)
    registrable_root = registrable_domain.split(".")[0] if registrable_domain else ""
    subdomain_part = hostname[: -len(registrable_domain)].rstrip(".") if registrable_domain and hostname.endswith(registrable_domain) else ""
    brand_matches = []
    for brand in IMPERSONATED_BRANDS:
        in_subdomain = brand in subdomain_part
        in_hyphenated_root = (
            brand in registrable_root
            and registrable_root != brand
            and ("-" in registrable_root or len(registrable_root) > len(brand) + 3)
        )
        if in_subdomain or in_hyphenated_root:
            brand_matches.append(brand)

    domain_digit_count = sum(1 for ch in hostname if ch.isdigit())
    core_hostname = hostname[4:] if hostname.startswith("www.") else hostname
    non_www_subdomains = max(0, num_subdomains - 1) if hostname.startswith("www.") else num_subdomains

    features = {
        "normalized_url": normalized_url,
        "scheme": parsed.scheme,
        "hostname": hostname,
        "registrable_domain": registrable_domain,
        "tld": tld,
        "url_length": len(normalized_url),
        "domain_length": len(hostname),
        "core_domain_length": len(core_hostname),
        "num_dots": normalized_url.count("."),
        "domain_dots": hostname.count("."),
        "num_hyphens": normalized_url.count("-"),
        "domain_hyphens": hostname.count("-"),
        "has_ip_address": has_ip,
        "is_private_ip": int(is_private_ip),
        "has_at_symbol": int("@" in parsed.netloc or "@" in normalized_url),
        "num_subdomains": num_subdomains,
        "non_www_subdomains": non_www_subdomains,
        "is_shortened_url": is_shortened,
        "suspicious_keyword_count": len(matched_keywords),
        "matched_keywords": matched_keywords,
        "uses_https": int(parsed.scheme == "https"),
        "unusual_char_count": unusual_char_count,
        "has_percent_encoding": int(len(percent_matches) > 0),
        "percent_encoding_count": len(percent_matches),
        "has_double_slash_in_path": has_double_slash_in_path,
        "has_punycode": has_punycode,
        "has_high_risk_tld": has_high_risk_tld,
        "has_non_standard_port": has_non_standard_port,
        "domain_digit_count": domain_digit_count,
        "brand_in_subdomain_or_hyphen": int(len(brand_matches) > 0),
        "matched_brands": brand_matches,
        "path_query_length": len(path_and_query) - 1,
    }
    return features


def features_to_vector(features: dict) -> list[int]:
    """Convert an extracted feature dictionary into an ordered numeric list."""
    return [int(features[col]) for col in FEATURE_COLUMNS]


SENSITIVE_QUERY_KEYS = frozenset({
    "password",
    "passwd",
    "pwd",
    "pass",
    "passcode",
    "token",
    "access_token",
    "id_token",
    "refresh_token",
    "auth_token",
    "api_key",
    "apikey",
    "secret",
    "otp",
    "pin",
})


def redact_sensitive_url_params(url: str) -> str:
    """Mask sensitive credential/token query parameters and userinfo passwords for safe storage/reports."""
    if not isinstance(url, str) or not url.strip():
        return url
    try:
        parsed = urlparse(url)
    except ValueError:
        return url

    netloc = parsed.netloc
    if "@" in netloc:
        userinfo, hostpart = netloc.rsplit("@", 1)
        if ":" in userinfo:
            user, _ = userinfo.split(":", 1)
            netloc = f"{user}:[REDACTED]@{hostpart}"

    query = parsed.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs = [
            (k, "[REDACTED]" if k.lower() in SENSITIVE_QUERY_KEYS and v != "" else v)
            for k, v in pairs
        ]
        query = urlencode(redacted_pairs, safe="[]")

    return urlunparse((parsed.scheme, netloc, parsed.path, parsed.params, query, parsed.fragment))
