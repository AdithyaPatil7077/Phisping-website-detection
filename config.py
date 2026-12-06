"""Application configuration for PhishGuard."""

import os


BASE_DIR = os.path.abspath(os.path.dirname(__file__))


class Config:
    """Central configuration settings for PhishGuard."""

    APP_NAME = "PhishGuard"
    APP_TITLE = "PhishGuard – AI-Based Phishing Website Detection and URL Security Analyzer"
    SECRET_KEY = os.environ.get("PHISHGUARD_SECRET_KEY", "phishguard-dev-secret-key-change-in-prod")

    DATABASE_DIR = os.path.join(BASE_DIR, "database")
    DATABASE_PATH = os.environ.get(
        "PHISHGUARD_DB_PATH",
        os.path.join(DATABASE_DIR, "phishing_scans.db"),
    )

    MODELS_DIR = os.path.join(BASE_DIR, "models")
    MODEL_PATH = os.environ.get(
        "PHISHGUARD_MODEL_PATH",
        os.path.join(MODELS_DIR, "phishing_rf_model.joblib"),
    )
    MODEL_META_PATH = os.environ.get(
        "PHISHGUARD_MODEL_META_PATH",
        os.path.join(MODELS_DIR, "model_metadata.json"),
    )

    MAX_URL_LENGTH = 2048
