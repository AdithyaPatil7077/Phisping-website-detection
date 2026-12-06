"""Unit tests for SQLite database operations, search/filter/sort, stats, and SQLi safety."""

from database import (
    clear_history,
    delete_scan,
    get_history,
    get_scan_by_id,
    get_stats,
    init_db,
    insert_scan,
)


def _sample_scan(url: str, classification: str, score: int, level: str) -> dict:
    return {
        "submitted_url": url,
        "normalized_url": url,
        "classification": classification,
        "risk_score": score,
        "risk_level": level,
        "detection_mode": "Rule-based Fallback",
        "suspicious_features": [],
        "explanation": "Test explanation",
        "recommendations": ["Stay cautious"],
    }


def test_database_crud_search_filter_sort_and_stats(tmp_path):
    db_file = str(tmp_path / "test_phishguard.db")
    init_db(db_file)

    s1 = insert_scan(_sample_scan("https://example.org", "Legitimate-looking", 0, "Low"), db_file)
    s2 = insert_scan(_sample_scan("http://bit.ly/promo", "Suspicious", 32, "Medium"), db_file)
    s3 = insert_scan(_sample_scan("http://192.168.0.1/login/verify@bad.tk", "Potentially Phishing", 85, "High"), db_file)

    assert s1["id"] < s2["id"] < s3["id"]
    assert get_scan_by_id(s2["id"], db_file)["submitted_url"] == "http://bit.ly/promo"

    stats = get_stats(db_file)
    assert stats["total_scans"] == 3
    assert stats["legitimate_count"] == 1
    assert stats["suspicious_count"] == 1
    assert stats["phishing_count"] == 1
    assert stats["high_risk_count"] == 1
    assert len(stats["recent_activity"]) == 3

    # Search, filter, sort
    desc_all = get_history(sort_order="desc", db_path=db_file)
    assert [r["id"] for r in desc_all] == [s3["id"], s2["id"], s1["id"]]

    asc_all = get_history(sort_order="asc", db_path=db_file)
    assert [r["id"] for r in asc_all] == [s1["id"], s2["id"], s3["id"]]

    filtered = get_history(result_filter="Suspicious", db_path=db_file)
    assert len(filtered) == 1
    assert filtered[0]["id"] == s2["id"]

    searched = get_history(search="192.168", db_path=db_file)
    assert len(searched) == 1
    assert searched[0]["id"] == s3["id"]

    # SQL injection attempt in search input must be safely parameterized
    sqli_attempt = get_history(search="'; DROP TABLE scan_history; --", db_path=db_file)
    assert sqli_attempt == []
    assert get_stats(db_file)["total_scans"] == 3

    # Delete individual record
    assert delete_scan(s2["id"], db_file) is True
    assert delete_scan(999999, db_file) is False
    assert get_stats(db_file)["total_scans"] == 2

    # Clear all history
    cleared_count = clear_history(db_file)
    assert cleared_count == 2
    assert get_stats(db_file)["total_scans"] == 0
