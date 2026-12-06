"""Machine Learning phishing detector using a trained Scikit-learn Random Forest model.

When no genuine trained model file exists in models/, this module cleanly reports
that ML mode is unavailable so the application falls back to rule-based detection.
"""

import json
import os
from typing import Optional

import joblib
import numpy as np

from detector.feature_extractor import FEATURE_COLUMNS
from detector.rule_detector import (
    build_recommendations,
    classify_score,
    collect_suspicious_indicators,
)


class MLPhishingDetector:
    """Loads a saved Random Forest model and scores URL feature vectors."""

    def __init__(self, model_path: str, meta_path: Optional[str] = None) -> None:
        self.model_path = model_path
        self.meta_path = meta_path
        self.model = None
        self.metadata: dict = {}
        self.load_error: Optional[str] = None
        self.load_model()

    def load_model(self) -> bool:
        """Attempt to load the trained Random Forest model from disk."""
        self.model = None
        self.metadata = {}
        self.load_error = None

        if not self.model_path or not os.path.isfile(self.model_path):
            return False

        try:
            model = joblib.load(self.model_path)
            metadata = {}
            if self.meta_path and os.path.isfile(self.meta_path):
                with open(self.meta_path, "r", encoding="utf-8") as fh:
                    metadata = json.load(fh)

            feature_columns = metadata.get("feature_columns")
            if feature_columns is None:
                if getattr(model, "n_features_in_", None) != len(FEATURE_COLUMNS):
                    raise ValueError(
                        "Model metadata must specify feature_columns for a non-default feature schema."
                    )
                feature_columns = list(FEATURE_COLUMNS)

            if (
                not isinstance(feature_columns, list)
                or not feature_columns
                or len(feature_columns) != len(set(feature_columns))
                or any(col not in FEATURE_COLUMNS for col in feature_columns)
            ):
                raise ValueError("Model metadata contains an invalid feature_columns schema.")
            if getattr(model, "n_features_in_", len(feature_columns)) != len(feature_columns):
                raise ValueError(
                    "Model metadata feature count does not match the saved model input width."
                )
            model_feature_names = getattr(model, "feature_names_in_", None)
            if model_feature_names is not None and list(model_feature_names) != feature_columns:
                raise ValueError(
                    "Model metadata feature order does not match the saved model feature names."
                )

            self.model = model
            self.metadata = {**metadata, "feature_columns": feature_columns}
            return True
        except Exception as exc:  # pragma: no cover - defensive guard for corrupt files
            self.model = None
            self.load_error = str(exc)
            return False

    @property
    def is_available(self) -> bool:
        """Return True only when a trained model is loaded and ready."""
        return self.model is not None

    def get_active_feature_columns(self) -> list[str]:
        """Return the exact feature column names and order expected by the loaded model."""
        return list(self.metadata["feature_columns"])

    def get_performance_summary(self) -> dict:
        """Return saved evaluation metadata for the loaded model."""
        return dict(self.metadata)

    def predict(self, features: dict) -> dict:
        """Predict phishing risk using the loaded Random Forest classifier."""
        if not self.is_available:
            raise RuntimeError("Trained ML model is not loaded.")

        active_columns = self.get_active_feature_columns()
        missing_columns = [col for col in active_columns if col not in features]
        if missing_columns:
            raise ValueError(
                "URL feature extraction is missing model inputs: "
                + ", ".join(missing_columns)
            )

        input_values = [int(features[col]) for col in active_columns]
        vector = np.asarray([input_values], dtype=np.float32)
        classes = list(getattr(self.model, "classes_", [0, 1]))
        if 1 not in classes:
            raise ValueError("Loaded model does not contain the phishing class (1).")

        if hasattr(self.model, "predict_proba"):
            probabilities = self.model.predict_proba(vector)[0]
            phishing_idx = classes.index(1)
            phishing_prob = float(probabilities[phishing_idx])
            predicted_class = int(classes[int(np.argmax(probabilities))])
            probability_by_class = {
                str(int(class_label)): float(probability)
                for class_label, probability in zip(classes, probabilities)
            }
        else:
            probability_by_class = {}
            predicted_class = int(self.model.predict(vector)[0])
            phishing_prob = 0.85 if predicted_class == 1 else 0.15
        estimators = getattr(self.model, "estimators_", [])
        tree_votes: dict[str, int] = {}
        if estimators:
            votes = [int(estimator.predict(vector)[0]) for estimator in estimators]
            tree_votes = {
                str(class_label): votes.count(int(class_label))
                for class_label in classes
            }
        model_debug = {
            "feature_columns": active_columns,
            "feature_vector": input_values,
            "input_dtype": str(vector.dtype),
            "predicted_class": predicted_class,
            "model_classes": [int(class_label) for class_label in classes],
            "predict_proba": probability_by_class,
            "tree_vote_distribution": tree_votes,
        }

        raw_risk_score = max(0, min(100, int(round(phishing_prob * 100))))

        # Guard against uncalibrated single-signal spikes (e.g. a lone login/signin keyword
        # on an otherwise clean domain with zero structural phishing indicators).
        has_high_risk_signal = any(
            bool(features.get(flag))
            for flag in (
                "has_ip_address",
                "has_at_symbol",
                "brand_in_subdomain_or_hyphen",
                "has_punycode",
                "has_high_risk_tld",
                "is_shortened_url",
                "has_non_standard_port",
            )
        )
        non_www_subs = int(features.get("non_www_subdomains", features.get("num_subdomains", 0)))
        has_multi_structural_signals = (
            int(features.get("domain_hyphens", 0)) >= 2
            or non_www_subs >= 2
            or int(features.get("domain_digit_count", 0)) >= 3
            or (int(features.get("suspicious_keyword_count", 0)) >= 2 and non_www_subs >= 1)
            or (int(features.get("suspicious_keyword_count", 0)) >= 1 and int(features.get("domain_hyphens", 0)) >= 1)
        )

        risk_score = raw_risk_score
        score_moderated = False
        if raw_risk_score >= 60 and not has_high_risk_signal and not has_multi_structural_signals:
            risk_score = min(raw_risk_score, 50)
            score_moderated = True

        classification, risk_level = classify_score(risk_score)
        indicators, _ = collect_suspicious_indicators(features)
        recommendations = build_recommendations(classification, features)

        dataset_note = self.metadata.get("dataset_name", "a labelled phishing dataset")
        vote_pct = round(phishing_prob * 100, 1)
        explanation = (
            f"Random Forest phishing-class vote: {vote_pct}% (uncalibrated ensemble tree fraction), "
            f"mapped to Risk Score {risk_score}/100 ({classification} / {risk_level} risk) using {dataset_note}. "
        )
        if score_moderated:
            explanation += (
                "Risk Score was moderated into the Suspicious range because no corroborating high-risk "
                "domain indicators were found beyond a single mild structural cue. "
            )
        if indicators:
            top_names = ", ".join(item["feature"] for item in indicators[:3])
            explanation += f"Notable suspicious URL characteristics observed: {top_names}. "
        else:
            observed = [
                f"{col}={int(features[col])}"
                for col in active_columns
                if int(features[col]) > 0
            ][:4]
            if observed:
                explanation += (
                    f"Decision was derived from extracted structural features ({', '.join(observed)}). "
                )
        explanation += (
            "Important: The Random Forest class vote is an uncalibrated statistical score, not a guaranteed "
            "probability of phishing. Classifiers can make mistakes, and no automated tool guarantees 100% safety."
        )

        return {
            "classification": classification,
            "risk_score": risk_score,
            "rf_phishing_probability": round(phishing_prob, 4),
            "score_label": "ML Risk Score (RF Vote)",
            "risk_level": risk_level,
            "detection_mode": "Machine Learning (Random Forest)",
            "ml_available": True,
            "model_feature_columns": active_columns,
            "model_debug": model_debug,
            "suspicious_features": indicators,
            "explanation": explanation,
            "recommendations": recommendations,
        }
