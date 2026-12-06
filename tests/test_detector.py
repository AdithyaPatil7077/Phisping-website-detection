"""Unit tests for URL validation, feature extraction, rule fallback, and ML pipeline."""

import pytest

from detector import PhishingDetectionEngine, URLValidationError
from detector.feature_extractor import (
    FEATURE_COLUMNS,
    extract_url_features,
    features_to_vector,
    redact_sensitive_url_params,
)
from detector.ml_detector import MLPhishingDetector
from detector.train_model import evaluate_existing_model, train_random_forest


def test_empty_and_invalid_urls_rejected():
    invalid_inputs = [
        "",
        "   ",
        "not a url",
        "justaword",
        "http://",
        "https://.",
        "javascript:alert(1)",
        "ftp://example.com/file",
        "file:///etc/passwd",
        r"C:\Windows\System32\drivers\etc\hosts",
        "http://localhost:5000/admin",
        "http://127.0.0.1/login",
        "http://0x7f000001/admin",
        "http://2130706433/admin",
        "http://169.254.169.254/latest/meta-data/",
        "http://exa mple.com",
        "https://" + ("a" * 2050) + ".com",
    ]
    for bad_url in invalid_inputs:
        with pytest.raises(URLValidationError):
            extract_url_features(bad_url)


def test_feature_extraction_for_legitimate_and_risky_urls():
    clean = extract_url_features("https://www.wikipedia.org/wiki/Security")
    assert clean["uses_https"] == 1
    assert clean["has_ip_address"] == 0
    assert clean["has_at_symbol"] == 0
    assert clean["is_shortened_url"] == 0
    assert clean["num_subdomains"] == 1
    assert len(features_to_vector(clean)) == len(FEATURE_COLUMNS)

    risky = extract_url_features(
        "http://192.168.1.10/paypal@login/verify/update?token=%20abc"
    )
    assert risky["uses_https"] == 0
    assert risky["has_ip_address"] == 1
    assert risky["has_at_symbol"] == 1
    assert risky["has_percent_encoding"] == 1
    assert risky["suspicious_keyword_count"] >= 3


def test_shortener_and_domain_patterns():
    short = extract_url_features("https://bit.ly/3xSample")
    assert short["is_shortened_url"] == 1

    puny = extract_url_features("https://xn--pypal-4ve.xyz/login")
    assert puny["has_punycode"] == 1
    assert puny["has_high_risk_tld"] == 1

    brand_sub = extract_url_features("https://paypal.com.verify-account-check.xyz/signin")
    assert brand_sub["brand_in_subdomain_or_hyphen"] == 1
    assert brand_sub["num_subdomains"] >= 2


def test_rule_fallback_classifications_and_safeguards(tmp_path):
    engine = PhishingDetectionEngine(
        model_path=str(tmp_path / "nonexistent.joblib"),
        meta_path=str(tmp_path / "nonexistent.json"),
    )
    assert engine.ml_available is False
    assert engine.active_mode == "Rule-based Fallback"

    # Clean URL -> Legitimate-looking, Low risk, never claims 100% safe
    res_clean = engine.scan_url("https://www.example.com/docs")
    assert res_clean["classification"] == "Legitimate-looking"
    assert res_clean["risk_level"] == "Low"
    assert res_clean["detection_mode"] == "Rule-based Fallback"
    assert res_clean["score_label"] == "Heuristic Risk Score"
    assert "100% safe" in res_clean["explanation"].lower()

    # Single mild indicator should not be classified as Potentially Phishing
    res_single = engine.scan_url("https://example.com/login")
    assert res_single["classification"] != "Potentially Phishing"

    # HTTPS alone must NOT prevent high-risk detection when strong phishing patterns exist
    res_https_phish = engine.scan_url(
        "https://paypal.com.secure-verify-login.xyz/account/update@confirm"
    )
    assert res_https_phish["classification"] == "Potentially Phishing"
    assert res_https_phish["risk_level"] == "High"
    assert res_https_phish["risk_score"] >= 60


def test_ml_training_and_inference_pipeline(tmp_path):
    """Verify train_model.py and MLPhishingDetector using an isolated temporary CSV."""
    csv_path = tmp_path / "sample_train.csv"
    rows = ["url,label"]
    legit_urls = [
        "https://www.google.com/search",
        "https://www.wikipedia.org/wiki/Python",
        "https://github.com/explore",
        "https://docs.python.org/3/",
        "https://www.mozilla.org/en-US/",
        "https://www.bbc.com/news",
        "https://www.nytimes.com/section/tech",
        "https://stackoverflow.com/questions",
        "https://www.kernel.org/",
        "https://www.w3.org/Standards/",
        "https://www.nasa.gov/missions",
        "https://www.mit.edu/research",
    ]
    phish_urls = [
        "http://192.168.1.1/paypal/login/verify/update",
        "http://secure-paypal-login.xyz/account/confirm",
        "http://apple.com.verify-id-alert.tk/signin@update",
        "http://microsoft-office365-recover.top/auth/password",
        "http://10.0.0.5/banking/credential/unlock",
        "http://amazon-support-suspend.ml/verify/login",
        "http://bit.ly/urgent-account-verify-password",
        "http://chase.com.security-check-login.cf/update",
        "http://xn--pple-43d.xyz/login/password/confirm",
        "http://wellsfargo-verify-account.gq/signin/auth",
        "http://netflix-billing-update-urgent.click/login",
        "http://203.0.113.5/webscr/paypal/confirm@auth",
    ]
    for u in legit_urls:
        rows.append(f"{u},0")
    for u in phish_urls:
        rows.append(f"{u},1")
    csv_path.write_text("\n".join(rows), encoding="utf-8")

    model_file = tmp_path / "rf_test.joblib"
    meta_file = tmp_path / "rf_test_meta.json"
    meta = train_random_forest(
        dataset_path=str(csv_path),
        model_output_path=str(model_file),
        meta_output_path=str(meta_file),
        n_estimators=25,
    )
    assert model_file.is_file()
    assert meta_file.is_file()
    assert meta["samples_used"] == 24

    ml = MLPhishingDetector(str(model_file), str(meta_file))
    assert ml.is_available is True

    engine = PhishingDetectionEngine(model_path=str(model_file), meta_path=str(meta_file))
    assert engine.ml_available is True
    assert engine.active_mode == "Machine Learning (Random Forest)"
    result = engine.scan_url("http://192.168.1.99/paypal/login/verify")
    assert result["detection_mode"] == "Machine Learning (Random Forest)"
    assert 0 <= result["risk_score"] <= 100
    debug = result["model_debug"]
    assert debug["feature_columns"] == meta["feature_columns"]
    assert len(debug["feature_vector"]) == len(meta["feature_columns"])
    assert debug["input_dtype"] == "float32"
    assert sum(debug["tree_vote_distribution"].values()) == 25

    evaluated = evaluate_existing_model(
        dataset_path=str(csv_path),
        model_path=str(model_file),
        meta_path=str(meta_file),
    )
    assert evaluated["split_strategy"] == "stratified_group_kfold"
    assert evaluated["test_domains"] > 0
    assert "false_positive_rate" in evaluated

    extracted = extract_url_features("https://www.example.org/")
    del extracted[meta["feature_columns"][0]]
    with pytest.raises(ValueError, match="missing model inputs"):
        ml.predict(extracted)


def test_ml_training_with_inverted_labels_and_excluded_features(tmp_path):
    """Verify invert_labels and exclude_features work cleanly together."""
    csv_path = tmp_path / "inverted_train.csv"
    rows = ["URL,label"]
    # Source dataset convention: 1 = legitimate, 0 = phishing
    for i in range(12):
        rows.append(f"https://www.example{i}.org,1")
        rows.append(f"http://192.168.1.{i + 1}/paypal/login/verify.tk,0")
    csv_path.write_text("\n".join(rows), encoding="utf-8")

    model_file = tmp_path / "rf_inv.joblib"
    meta_file = tmp_path / "rf_inv_meta.json"
    meta = train_random_forest(
        dataset_path=str(csv_path),
        model_output_path=str(model_file),
        meta_output_path=str(meta_file),
        url_col="URL",
        label_col="label",
        invert_labels=True,
        exclude_features=["url_length", "uses_https"],
        n_estimators=20,
    )
    assert meta["inverted_source_labels"] is True
    assert "url_length" not in meta["feature_columns"]
    assert "uses_https" not in meta["feature_columns"]
    assert meta["split_strategy"] == "stratified_group_kfold"
    assert meta["train_domains"] > 0
    assert meta["test_domains"] > 0

    engine = PhishingDetectionEngine(model_path=str(model_file), meta_path=str(meta_file))
    assert engine.ml_available is True
    legit_res = engine.scan_url("https://www.wikipedia.org/wiki/Security")
    phish_res = engine.scan_url("http://192.168.1.50/paypal/login/verify.tk")
    assert phish_res["risk_score"] > legit_res["risk_score"]


def test_sensitive_url_parameter_redaction():
    raw = "https://user:SuperSecretPass@meet.example.com/room?pwd=MeetingPassword99&token=eyJabc123&topic=etp"
    redacted = redact_sensitive_url_params(raw)
    assert "SuperSecretPass" not in redacted
    assert "MeetingPassword99" not in redacted
    assert "eyJabc123" not in redacted
    assert "topic=etp" in redacted
    assert "[REDACTED]" in redacted
