"""Integration tests for Flask pages and JSON REST API endpoints."""

import pytest

from app import create_app


@pytest.fixture()
def client(tmp_path):
    app = create_app({
        "TESTING": True,
        "DATABASE_PATH": str(tmp_path / "routes_test.db"),
        "MODEL_PATH": str(tmp_path / "missing_model.joblib"),
        "MODEL_META_PATH": str(tmp_path / "missing_meta.json"),
    })
    with app.test_client() as test_client:
        yield test_client


def test_pages_load_successfully(client):
    home = client.get("/")
    assert home.status_code == 200
    assert b"Stay Safe. Detect Phishing Before It" in home.data
    assert b"Rule-based Fallback" in home.data

    history = client.get("/history")
    assert history.status_code == 200
    assert b"Scan History" in history.data

    about = client.get("/about")
    assert about.status_code == 200
    assert b"AI-Based Phishing Website Detection and URL Security Analyzer" in about.data

    perf = client.get("/performance")
    assert perf.status_code == 200
    assert b"Random Forest Model Performance Dashboard" in perf.data


def test_scan_validation_and_ssrf_errors(client):
    empty_res = client.post("/api/scan", json={"url": "   "})
    assert empty_res.status_code == 400
    assert "error" in empty_res.get_json()

    invalid_res = client.post("/api/scan", json={"url": "javascript:alert(1)"})
    assert invalid_res.status_code == 400
    assert "error" in invalid_res.get_json()

    malformed_res = client.post("/api/scan", json={"url": "not a valid url"})
    assert malformed_res.status_code == 400
    assert "error" in malformed_res.get_json()

    ssrf_local = client.post("/api/scan", json={"url": "http://127.0.0.1:5000/admin"})
    assert ssrf_local.status_code == 400
    assert "error" in ssrf_local.get_json()

    file_scheme = client.post("/api/scan", json={"url": "file:///etc/passwd"})
    assert file_scheme.status_code == 400
    assert "error" in file_scheme.get_json()

    long_url = client.post("/api/scan", json={"url": "https://example.com/" + ("a" * 2100)})
    assert long_url.status_code == 400
    assert "error" in long_url.get_json()

    non_string = client.post("/api/scan", json={"url": 12345})
    assert non_string.status_code == 400
    assert "error" in non_string.get_json()

    bad_method = client.get("/api/scan")
    assert bad_method.status_code == 405
    assert "error" in bad_method.get_json()

    sensitive_scan = client.post(
        "/api/scan",
        json={"url": "https://example.com/join?pwd=TopSecretMeeting123&token=SecretTok999"},
    )
    assert sensitive_scan.status_code == 200
    s_body = sensitive_scan.get_json()
    assert "TopSecretMeeting123" not in s_body["submitted_url"]
    assert "SecretTok999" not in s_body["submitted_url"]
    assert "[REDACTED]" in s_body["submitted_url"]


def test_full_scan_history_stats_and_delete_flow(client):
    # Initial stats are zero
    stats_init = client.get("/api/stats").get_json()
    assert stats_init["total_scans"] == 0
    assert stats_init["detection_mode"] == "Rule-based Fallback"
    assert stats_init["ml_available"] is False

    # 1. Scan legitimate-looking URL
    r1 = client.post("/api/scan", json={"url": "https://www.python.org/downloads/"})
    assert r1.status_code == 200
    d1 = r1.get_json()
    assert d1["classification"] == "Legitimate-looking"
    assert d1["risk_level"] == "Low"
    assert d1["detection_mode"] == "Rule-based Fallback"
    assert d1["stats"]["total_scans"] == 1

    # 2. Scan suspicious/phishing URL
    r2 = client.post(
        "/api/scan",
        json={"url": "http://192.168.1.50/paypal/login/verify@confirm.tk"},
    )
    assert r2.status_code == 200
    d2 = r2.get_json()
    assert d2["classification"] == "Potentially Phishing"
    assert d2["risk_level"] == "High"
    assert d2["risk_score"] >= 60
    assert d2["stats"]["total_scans"] == 2
    assert d2["stats"]["phishing_count"] == 1

    # 3. Query history with search and filter
    hist_all = client.get("/api/history").get_json()
    assert hist_all["count"] == 2

    hist_search = client.get("/api/history?search=python.org").get_json()
    assert hist_search["count"] == 1
    assert hist_search["scans"][0]["id"] == d1["scan_id"]

    hist_filter = client.get("/api/history?result=Potentially+Phishing").get_json()
    assert hist_filter["count"] == 1
    assert hist_filter["scans"][0]["id"] == d2["scan_id"]

    # 3b. Scan detail and PDF report generation
    detail_resp = client.get(f"/api/history/{d2['scan_id']}")
    assert detail_resp.status_code == 200
    detail_json = detail_resp.get_json()
    assert detail_json["features"]["has_ip_address"] is True
    assert detail_json["features"]["has_at_symbol"] is True

    pdf_resp = client.get(f"/api/report/{d2['scan_id']}/pdf")
    assert pdf_resp.status_code == 200
    assert pdf_resp.mimetype == "application/pdf"
    assert pdf_resp.data.startswith(b"%PDF-")

    pdf_missing = client.get("/api/report/99999/pdf")
    assert pdf_missing.status_code == 404

    # 4. Delete one record
    del_one = client.delete(f"/api/history/{d1['scan_id']}")
    assert del_one.status_code == 200
    assert del_one.get_json()["stats"]["total_scans"] == 1

    del_missing = client.delete("/api/history/99999")
    assert del_missing.status_code == 404

    # 5. Clear remaining history
    del_all = client.delete("/api/history")
    assert del_all.status_code == 200
    assert del_all.get_json()["deleted_count"] == 1
    assert del_all.get_json()["stats"]["total_scans"] == 0


def test_real_trained_model_endpoints_and_urls(tmp_path):
    """Verify the real trained Random Forest model, /performance, and Task 8 test URLs."""
    app = create_app({
        "TESTING": True,
        "DATABASE_PATH": str(tmp_path / "ml_routes.db"),
    })
    with app.test_client() as ml_client:
        perf_api = ml_client.get("/api/performance")
        assert perf_api.status_code == 200
        perf_data = perf_api.get_json()
        assert perf_data["ml_available"] is True
        assert perf_data["detection_mode"] == "Machine Learning (Random Forest)"
        assert perf_data["performance"]["confusion_matrix"]["tn"] > 0
        assert perf_data["performance"]["confusion_matrix"]["tp"] > 0

        # Verify model feature vector alignment matches trained RandomForest n_features_in_
        engine = ml_client.application.extensions["detection_engine"]
        assert len(engine.ml_detector.get_active_feature_columns()) == engine.ml_detector.model.n_features_in_
        assert "false_positive_rate" in perf_data["performance"]
        assert "false_negative_rate" in perf_data["performance"]

        perf_page = ml_client.get("/performance")
        assert perf_page.status_code == 200
        assert b"Confusion Matrix" in perf_page.data
        assert b"False Positive Rate (FPR)" in perf_page.data
        expected_acc = f"{perf_data['performance']['accuracy'] * 100:.2f}%".encode()
        assert expected_acc in perf_page.data

        for url in (
            "https://www.truecaller.com/link-checker-tool",
            "https://www.google.com/search?q=phishguard",
            "https://www.wikipedia.org/wiki/Cybersecurity",
            "https://www.microsoft.com/en-us",
            "http://192.168.1.50/paypal/login/verify@confirm.tk",
            "http://secure-paypal-verify-login.example.xyz/account/update?session=1",
        ):
            resp = ml_client.post("/api/scan", json={"url": url})
            assert resp.status_code == 200
            body = resp.get_json()
            assert body["detection_mode"] == "Machine Learning (Random Forest)"
            assert isinstance(body["rf_phishing_probability"], float)
            assert len(body["model_feature_columns"]) == engine.ml_detector.model.n_features_in_
            assert body["model_debug"]["feature_columns"] == body["model_feature_columns"]
            assert len(body["model_debug"]["feature_vector"]) == engine.ml_detector.model.n_features_in_
            assert sum(body["model_debug"]["tree_vote_distribution"].values()) == engine.ml_detector.model.n_estimators
            pdf_res = ml_client.get(f"/api/report/{body['scan_id']}/pdf")
            assert pdf_res.status_code == 200
            assert pdf_res.data.startswith(b"%PDF-")


def test_scan_history_persists_across_app_restart(tmp_path):
    """Verify scan records and stats remain available after restarting the Flask app."""
    db_file = str(tmp_path / "restart_persist.db")

    app1 = create_app({"TESTING": True, "DATABASE_PATH": db_file})
    with app1.test_client() as c1:
        res = c1.post("/api/scan", json={"url": "https://www.wikipedia.org/wiki/Python"})
        assert res.status_code == 200
        saved_id = res.get_json()["scan_id"]

    # Simulate application restart with a brand-new create_app instance
    app2 = create_app({"TESTING": True, "DATABASE_PATH": db_file})
    with app2.test_client() as c2:
        stats = c2.get("/api/stats").get_json()
        assert stats["total_scans"] == 1
        hist = c2.get("/api/history").get_json()
        assert hist["count"] == 1
        assert hist["scans"][0]["id"] == saved_id
        detail = c2.get(f"/api/history/{saved_id}")
        assert detail.status_code == 200
        assert detail.get_json()["submitted_url"] == "https://www.wikipedia.org/wiki/Python"
