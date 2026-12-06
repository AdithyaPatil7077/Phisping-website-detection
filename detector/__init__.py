"""PhishGuard URL detection orchestrator combining feature extraction, ML mode, and fallback."""

from config import Config
from detector.feature_extractor import (
    URLValidationError,
    extract_url_features,
    redact_sensitive_url_params,
)
from detector.ml_detector import MLPhishingDetector
from detector.rule_detector import analyze_with_rules


class PhishingDetectionEngine:
    """Coordinates URL validation, feature extraction, and ML/rule-based prediction."""

    def __init__(
        self,
        model_path: str = Config.MODEL_PATH,
        meta_path: str = Config.MODEL_META_PATH,
    ) -> None:
        self.ml_detector = MLPhishingDetector(model_path=model_path, meta_path=meta_path)

    @property
    def active_mode(self) -> str:
        """Return human-readable label of the currently active detection mode."""
        if self.ml_detector.is_available:
            return "Machine Learning (Random Forest)"
        return "Rule-based Fallback"

    @property
    def ml_available(self) -> bool:
        """Return True if a trained ML model is loaded."""
        return self.ml_detector.is_available

    def reload_model(self) -> bool:
        """Reload the ML model from disk (useful after training)."""
        return self.ml_detector.load_model()

    def scan_url(self, raw_url: str) -> dict:
        """Validate, extract features, and analyze a submitted URL.

        Raises URLValidationError if the input URL is invalid.
        """
        features = extract_url_features(raw_url)
        if self.ml_detector.is_available:
            analysis = self.ml_detector.predict(features)
        else:
            analysis = analyze_with_rules(features)

        return {
            "submitted_url": redact_sensitive_url_params(raw_url.strip()),
            "normalized_url": redact_sensitive_url_params(features["normalized_url"]),
            "features": {
                "url_length": features["url_length"],
                "domain_length": features["domain_length"],
                "num_dots": features["num_dots"],
                "domain_dots": features["domain_dots"],
                "num_hyphens": features["num_hyphens"],
                "domain_hyphens": features["domain_hyphens"],
                "has_ip_address": bool(features["has_ip_address"]),
                "is_private_ip": bool(features.get("is_private_ip", 0)),
                "has_at_symbol": bool(features["has_at_symbol"]),
                "num_subdomains": features["num_subdomains"],
                "is_shortened_url": bool(features["is_shortened_url"]),
                "suspicious_keyword_count": features["suspicious_keyword_count"],
                "matched_keywords": features["matched_keywords"],
                "uses_https": bool(features["uses_https"]),
                "unusual_char_count": features["unusual_char_count"],
                "has_percent_encoding": bool(features["has_percent_encoding"]),
                "percent_encoding_count": features["percent_encoding_count"],
                "has_double_slash_in_path": bool(features["has_double_slash_in_path"]),
                "has_punycode": bool(features["has_punycode"]),
                "has_high_risk_tld": bool(features["has_high_risk_tld"]),
                "has_non_standard_port": bool(features["has_non_standard_port"]),
                "domain_digit_count": features["domain_digit_count"],
                "brand_in_subdomain_or_hyphen": bool(features["brand_in_subdomain_or_hyphen"]),
                "matched_brands": features["matched_brands"],
                "hostname": features["hostname"],
                "registrable_domain": features["registrable_domain"],
                "tld": features["tld"],
                "scheme": features["scheme"],
                "path_query_length": features["path_query_length"],
            },
            **analysis,
        }


__all__ = ["PhishingDetectionEngine", "URLValidationError"]
