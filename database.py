"""SQLite database layer for PhishGuard scan history and live statistics.

All SQL statements use parameterized queries to prevent SQL injection.
"""

import json
import os
import sqlite3
from datetime import datetime, timezone
from typing import Optional

from config import Config


VALID_CLASSIFICATIONS = frozenset({
    "Legitimate-looking",
    "Suspicious",
    "Potentially Phishing",
})


def get_connection(db_path: Optional[str] = None) -> sqlite3.Connection:
    """Open a SQLite connection with row dictionary access enabled."""
    target_path = db_path or Config.DATABASE_PATH
    parent_dir = os.path.dirname(os.path.abspath(target_path))
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)
    conn = sqlite3.connect(target_path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: Optional[str] = None) -> None:
    """Create the scan_history table, migrate missing columns, and create indexes."""
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                submitted_url TEXT NOT NULL,
                normalized_url TEXT NOT NULL,
                classification TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                risk_level TEXT NOT NULL,
                detection_mode TEXT NOT NULL,
                suspicious_features TEXT NOT NULL,
                features TEXT NOT NULL DEFAULT '{}',
                explanation TEXT NOT NULL,
                recommendations TEXT NOT NULL,
                scanned_at TEXT NOT NULL
            )
            """
        )
        existing_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(scan_history)").fetchall()
        }
        if "features" not in existing_cols:
            conn.execute(
                "ALTER TABLE scan_history ADD COLUMN features TEXT NOT NULL DEFAULT '{}'"
            )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scan_history_scanned_at ON scan_history(scanned_at)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scan_history_classification ON scan_history(classification)"
        )
        conn.commit()


def _row_to_dict(row: sqlite3.Row) -> dict:
    """Convert a SQLite row into a JSON-serializable dictionary."""
    try:
        suspicious_features = json.loads(row["suspicious_features"])
    except (TypeError, json.JSONDecodeError):
        suspicious_features = []

    try:
        recommendations = json.loads(row["recommendations"])
    except (TypeError, json.JSONDecodeError):
        recommendations = []

    try:
        features = json.loads(row["features"]) if "features" in row.keys() else {}
    except (TypeError, json.JSONDecodeError):
        features = {}

    return {
        "id": row["id"],
        "submitted_url": row["submitted_url"],
        "normalized_url": row["normalized_url"],
        "classification": row["classification"],
        "risk_score": row["risk_score"],
        "risk_level": row["risk_level"],
        "detection_mode": row["detection_mode"],
        "suspicious_features": suspicious_features,
        "features": features if isinstance(features, dict) else {},
        "explanation": row["explanation"],
        "recommendations": recommendations,
        "scanned_at": row["scanned_at"],
    }


def insert_scan(scan_result: dict, db_path: Optional[str] = None) -> dict:
    """Persist a completed URL scan result and return the stored record."""
    scanned_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    with get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            INSERT INTO scan_history (
                submitted_url,
                normalized_url,
                classification,
                risk_score,
                risk_level,
                detection_mode,
                suspicious_features,
                features,
                explanation,
                recommendations,
                scanned_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_result["submitted_url"],
                scan_result["normalized_url"],
                scan_result["classification"],
                int(scan_result["risk_score"]),
                scan_result["risk_level"],
                scan_result["detection_mode"],
                json.dumps(scan_result.get("suspicious_features", [])),
                json.dumps(scan_result.get("features", {})),
                scan_result.get("explanation", ""),
                json.dumps(scan_result.get("recommendations", [])),
                scanned_at,
            ),
        )
        conn.commit()
        scan_id = cursor.lastrowid
        row = conn.execute(
            "SELECT * FROM scan_history WHERE id = ?",
            (scan_id,),
        ).fetchone()
    return _row_to_dict(row)


def get_history(
    search: str = "",
    result_filter: str = "",
    sort_order: str = "desc",
    limit: Optional[int] = None,
    db_path: Optional[str] = None,
) -> list[dict]:
    """Query scan history with optional URL search, classification filter, and sort order."""
    query = "SELECT * FROM scan_history WHERE 1=1"
    params: list = []

    clean_search = (search or "").strip()
    if clean_search:
        escaped = clean_search.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        like_pattern = f"%{escaped}%"
        query += " AND (submitted_url LIKE ? ESCAPE '\\' OR normalized_url LIKE ? ESCAPE '\\')"
        params.extend([like_pattern, like_pattern])

    clean_filter = (result_filter or "").strip()
    if clean_filter and clean_filter.lower() != "all":
        query += " AND classification = ?"
        params.append(clean_filter)

    order_dir = "ASC" if (sort_order or "").lower() == "asc" else "DESC"
    query += f" ORDER BY id {order_dir}"

    if limit is not None and int(limit) > 0:
        query += " LIMIT ?"
        params.append(int(limit))

    with get_connection(db_path) as conn:
        rows = conn.execute(query, params).fetchall()
    return [_row_to_dict(row) for row in rows]


def get_scan_by_id(scan_id: int, db_path: Optional[str] = None) -> Optional[dict]:
    """Fetch a single scan record by ID, or None if not found."""
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT * FROM scan_history WHERE id = ?",
            (int(scan_id),),
        ).fetchone()
    return _row_to_dict(row) if row else None


def delete_scan(scan_id: int, db_path: Optional[str] = None) -> bool:
    """Delete a single scan record by ID. Returns True if a row was deleted."""
    with get_connection(db_path) as conn:
        cursor = conn.execute(
            "DELETE FROM scan_history WHERE id = ?",
            (int(scan_id),),
        )
        conn.commit()
        return cursor.rowcount > 0


def clear_history(db_path: Optional[str] = None) -> int:
    """Delete all scan history records and return the number of deleted rows."""
    with get_connection(db_path) as conn:
        cursor = conn.execute("DELETE FROM scan_history")
        conn.commit()
        return cursor.rowcount


def get_stats(db_path: Optional[str] = None) -> dict:
    """Compute live dashboard statistics directly from the SQLite database."""
    with get_connection(db_path) as conn:
        summary = conn.execute(
            """
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(CASE WHEN classification = 'Legitimate-looking' THEN 1 ELSE 0 END), 0) AS legitimate_count,
                COALESCE(SUM(CASE WHEN classification = 'Suspicious' THEN 1 ELSE 0 END), 0) AS suspicious_count,
                COALESCE(SUM(CASE WHEN classification = 'Potentially Phishing' THEN 1 ELSE 0 END), 0) AS phishing_count,
                COALESCE(SUM(CASE WHEN risk_level = 'High' THEN 1 ELSE 0 END), 0) AS high_risk_count,
                COALESCE(SUM(CASE WHEN risk_level = 'Medium' THEN 1 ELSE 0 END), 0) AS medium_risk_count,
                COALESCE(SUM(CASE WHEN risk_level = 'Low' THEN 1 ELSE 0 END), 0) AS low_risk_count,
                COALESCE(AVG(risk_score), 0) AS average_risk_score
            FROM scan_history
            """
        ).fetchone()

        recent_rows = conn.execute(
            """
            SELECT id, submitted_url, classification, risk_score, risk_level, detection_mode, scanned_at
            FROM scan_history
            ORDER BY id DESC
            LIMIT 5
            """
        ).fetchall()

    return {
        "total_scans": int(summary["total_scans"]),
        "legitimate_count": int(summary["legitimate_count"]),
        "suspicious_count": int(summary["suspicious_count"]),
        "phishing_count": int(summary["phishing_count"]),
        "high_risk_count": int(summary["high_risk_count"]),
        "medium_risk_count": int(summary["medium_risk_count"]),
        "low_risk_count": int(summary["low_risk_count"]),
        "average_risk_score": round(float(summary["average_risk_score"]), 1)
        if summary["total_scans"] > 0
        else 0.0,
        "recent_activity": [dict(row) for row in recent_rows],
    }
