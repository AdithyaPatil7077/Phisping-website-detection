"""Flask web application and REST API for PhishGuard."""

import os
from typing import Optional

from flask import Flask, jsonify, render_template, request, send_file

from config import Config
from database import (
    clear_history,
    delete_scan,
    get_history,
    get_scan_by_id,
    get_stats,
    init_db,
    insert_scan,
)
from detector import PhishingDetectionEngine, URLValidationError
from pdf_report import generate_scan_pdf


def create_app(test_config: Optional[dict] = None) -> Flask:
    """Application factory creating and configuring the PhishGuard Flask app."""
    app = Flask(__name__)
    app.config.from_object(Config)

    if test_config:
        app.config.update(test_config)

    db_path = app.config["DATABASE_PATH"]
    model_path = app.config["MODEL_PATH"]
    meta_path = app.config.get("MODEL_META_PATH", Config.MODEL_META_PATH)

    init_db(db_path)
    engine = PhishingDetectionEngine(model_path=model_path, meta_path=meta_path)
    app.extensions["detection_engine"] = engine

    @app.context_processor
    def inject_globals() -> dict:
        return {
            "app_name": app.config.get("APP_NAME", "PhishGuard"),
            "active_mode": engine.active_mode,
            "ml_available": engine.ml_available,
        }

    @app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        return response

    # --- Web Page Routes ---

    @app.get("/")
    def index():
        stats = get_stats(db_path)
        return render_template("index.html", stats=stats, active_page="home")

    @app.get("/history")
    def history_page():
        stats = get_stats(db_path)
        scans = get_history(sort_order="desc", db_path=db_path)
        return render_template(
            "history.html",
            stats=stats,
            scans=scans,
            active_page="history",
        )

    @app.get("/performance")
    def performance_page():
        perf = engine.ml_detector.get_performance_summary()
        return render_template(
            "performance.html",
            perf=perf,
            active_page="performance",
        )

    @app.get("/about")
    def about_page():
        return render_template("about.html", active_page="about")

    # --- REST API Routes ---

    @app.get("/api/health")
    def api_health():
        return jsonify({
            "status": "ok",
            "app": app.config.get("APP_NAME", "PhishGuard"),
            "detection_mode": engine.active_mode,
            "ml_available": engine.ml_available,
        }), 200

    @app.post("/api/scan")
    def api_scan():
        payload = request.get_json(silent=True)
        if payload is None:
            raw_url = request.form.get("url", "")
        elif isinstance(payload, dict):
            raw_url = payload.get("url", "")
        else:
            return jsonify({"error": "Invalid JSON request body."}), 400

        if not isinstance(raw_url, str) or not raw_url.strip():
            return jsonify({"error": "Please enter a website URL before scanning."}), 400

        try:
            analysis = engine.scan_url(raw_url)
        except URLValidationError as exc:
            return jsonify({"error": str(exc)}), 400

        saved = insert_scan(analysis, db_path=db_path)
        stats = get_stats(db_path=db_path)

        return jsonify({
            "scan_id": saved["id"],
            "submitted_url": saved["submitted_url"],
            "normalized_url": saved["normalized_url"],
            "classification": saved["classification"],
            "risk_score": saved["risk_score"],
            "rf_phishing_probability": analysis.get("rf_phishing_probability"),
            "score_label": analysis["score_label"],
            "risk_level": saved["risk_level"],
            "detection_mode": saved["detection_mode"],
            "ml_available": analysis["ml_available"],
            "suspicious_features": saved["suspicious_features"],
            "features": analysis["features"],
            "model_feature_columns": analysis.get("model_feature_columns", []),
            "model_debug": analysis.get("model_debug"),
            "explanation": saved["explanation"],
            "recommendations": saved["recommendations"],
            "scanned_at": saved["scanned_at"],
            "stats": stats,
        }), 200

    @app.get("/api/history")
    def api_get_history():
        search = request.args.get("search", "")
        result_filter = request.args.get("result", "") or request.args.get("classification", "")
        sort_order = request.args.get("sort", "desc")
        scans = get_history(
            search=search,
            result_filter=result_filter,
            sort_order=sort_order,
            db_path=db_path,
        )
        return jsonify({"scans": scans, "count": len(scans)}), 200

    @app.get("/api/history/<int:scan_id>")
    def api_get_scan_detail(scan_id: int):
        scan = get_scan_by_id(scan_id, db_path=db_path)
        if not scan:
            return jsonify({"error": f"Scan record #{scan_id} not found."}), 404
        return jsonify(scan), 200

    @app.get("/api/report/<int:scan_id>/pdf")
    def api_download_pdf_report(scan_id: int):
        scan = get_scan_by_id(scan_id, db_path=db_path)
        if not scan:
            return jsonify({"error": f"Scan record #{scan_id} not found."}), 404
        pdf_buffer = generate_scan_pdf(scan)
        return send_file(
            pdf_buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=f"phishguard_report_{scan_id}.pdf",
        )

    @app.get("/api/performance")
    def api_performance():
        perf = engine.ml_detector.get_performance_summary()
        return jsonify({
            "ml_available": engine.ml_available,
            "detection_mode": engine.active_mode,
            "performance": perf,
        }), 200

    @app.delete("/api/history/<int:scan_id>")
    def api_delete_scan(scan_id: int):
        deleted = delete_scan(scan_id, db_path=db_path)
        if not deleted:
            return jsonify({"error": f"Scan record #{scan_id} not found."}), 404
        stats = get_stats(db_path=db_path)
        return jsonify({
            "deleted": True,
            "scan_id": scan_id,
            "stats": stats,
        }), 200

    @app.delete("/api/history")
    def api_clear_history():
        deleted_count = clear_history(db_path=db_path)
        stats = get_stats(db_path=db_path)
        return jsonify({
            "cleared": True,
            "deleted_count": deleted_count,
            "stats": stats,
        }), 200

    @app.get("/api/stats")
    def api_stats():
        stats = get_stats(db_path=db_path)
        stats["detection_mode"] = engine.active_mode
        stats["ml_available"] = engine.ml_available
        return jsonify(stats), 200

    # --- Error Handlers ---

    @app.errorhandler(404)
    def handle_404(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "Requested API endpoint was not found."}), 404
        return render_template("about.html", active_page="", error_message="Page not found (404)."), 404

    @app.errorhandler(405)
    def handle_405(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "HTTP method not allowed on this endpoint."}), 405
        return "Method Not Allowed", 405

    @app.errorhandler(500)
    def handle_500(error):
        if request.path.startswith("/api/"):
            return jsonify({"error": "An unexpected internal server error occurred."}), 500
        return "Internal Server Error", 500

    return app


app = create_app()


if __name__ == "__main__":
    host = os.environ.get("PHISHGUARD_HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", os.environ.get("PHISHGUARD_PORT", "5000")))
    debug = os.environ.get("PHISHGUARD_DEBUG", "false").lower() == "true"
    app.run(host=host, port=port, debug=debug)
