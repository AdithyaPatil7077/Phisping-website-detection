"""Training pipeline for PhishGuard's Random Forest URL phishing classifier.

Usage:
    python -m detector.train_model --dataset path/to/phishing_dataset.csv

The CSV dataset must contain:
- A URL column (named 'url', 'URL', 'domain', or configurable via --url-col)
- A label column (named 'label', 'Label', 'status', 'result', or configurable via --label-col)
  where phishing/malicious URLs map to 1 and legitimate/benign URLs map to 0.
"""

import argparse
import json
import os
from datetime import datetime, timezone

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold, train_test_split

from config import Config
from detector.feature_extractor import (
    FEATURE_COLUMNS,
    URLValidationError,
    extract_url_features,
)


PHISHING_LABELS = {"1", "phishing", "bad", "malicious", "spam", "true", "yes"}
LEGITIMATE_LABELS = {"0", "legitimate", "benign", "good", "safe", "false", "no"}


def normalize_label(raw_label) -> int:
    """Convert common dataset label representations into binary 0 (legitimate) or 1 (phishing)."""
    text = str(raw_label).strip().lower()
    if text in PHISHING_LABELS:
        return 1
    if text in LEGITIMATE_LABELS:
        return 0
    try:
        numeric = int(float(text))
        if numeric in (0, 1):
            return numeric
    except ValueError:
        pass
    raise ValueError(f"Unrecognized dataset label: {raw_label!r}")


def _resolve_column(df: pd.DataFrame, requested: str | None, candidates: tuple[str, ...], kind: str) -> str:
    """Locate the URL or label column in a DataFrame."""
    if requested:
        if requested in df.columns:
            return requested
        raise ValueError(f"Specified {kind} column '{requested}' not found in dataset.")

    lower_map = {col.lower(): col for col in df.columns}
    for cand in candidates:
        if cand in lower_map:
            return lower_map[cand]
    raise ValueError(
        f"Could not automatically detect a {kind} column. Available columns: {list(df.columns)}"
    )


def _prepare_dataset(
    df: pd.DataFrame,
    url_col: str,
    label_col: str,
    active_columns: list[str],
    invert_labels: bool,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, int]:
    """Extract the shared URL feature schema, labels, and registrable-domain groups."""
    feature_rows: list[list[int]] = []
    labels: list[int] = []
    groups: list[str] = []
    skipped = 0

    for raw_url, raw_label in zip(df[url_col].tolist(), df[label_col].tolist()):
        try:
            label = normalize_label(raw_label)
            if invert_labels:
                label = 1 - label
            extracted = extract_url_features(str(raw_url))
            # Strict indexing keeps schema mistakes visible instead of silently
            # manufacturing zero-valued model inputs.
            feature_rows.append([int(extracted[col]) for col in active_columns])
            labels.append(label)
            groups.append(extracted["registrable_domain"])
        except (URLValidationError, ValueError):
            skipped += 1

    if len(feature_rows) < 20:
        raise ValueError(
            f"Too few valid rows ({len(feature_rows)}) after feature extraction to train a model."
        )

    X = np.asarray(feature_rows, dtype=np.float32)
    y = np.asarray(labels, dtype=np.int32)
    group_ids = np.asarray(groups, dtype=object)
    if len(np.unique(y)) < 2:
        raise ValueError("Dataset must contain both legitimate (0) and phishing (1) samples.")
    return X, y, group_ids, skipped


def _grouped_holdout_indices(
    X: np.ndarray,
    y: np.ndarray,
    groups: np.ndarray,
    test_size: float,
    random_state: int,
    n_splits: int | None = None,
) -> tuple[np.ndarray, np.ndarray, int]:
    """Create a deterministic stratified holdout with no registrable-domain overlap."""
    if not 0 < test_size < 0.5:
        raise ValueError("test_size must be greater than 0 and less than 0.5.")

    # StratifiedGroupKFold uses one fold as the holdout; choose the number of
    # folds nearest the requested test fraction (the default 0.2 uses five).
    n_splits = n_splits or max(2, int(round(1 / test_size)))
    if len(np.unique(groups)) < n_splits:
        raise ValueError(
            f"At least {n_splits} unique registrable domains are required for this holdout."
        )

    splitter = StratifiedGroupKFold(
        n_splits=n_splits,
        shuffle=True,
        random_state=random_state,
    )
    train_indices, test_indices = next(splitter.split(X, y, groups))
    if set(groups[train_indices]) & set(groups[test_indices]):
        raise RuntimeError("Grouped holdout unexpectedly contains overlapping registrable domains.")
    if len(np.unique(y[train_indices])) < 2 or len(np.unique(y[test_indices])) < 2:
        raise ValueError("Grouped holdout must contain both classes in train and test partitions.")
    return train_indices, test_indices, n_splits


def train_random_forest(
    dataset_path: str,
    model_output_path: str = Config.MODEL_PATH,
    meta_output_path: str = Config.MODEL_META_PATH,
    url_col: str | None = None,
    label_col: str | None = None,
    invert_labels: bool = False,
    exclude_features: list[str] | None = None,
    n_estimators: int = 150,
    test_size: float = 0.2,
    random_state: int = 42,
) -> dict:
    """Train a RandomForestClassifier on a labelled URL CSV dataset and save the model."""
    if not os.path.isfile(dataset_path):
        raise FileNotFoundError(f"Dataset file not found: {dataset_path}")

    excluded = set(exclude_features or [])
    unknown_exclusions = excluded - set(FEATURE_COLUMNS)
    if unknown_exclusions:
        raise ValueError(f"Unknown feature exclusion(s): {sorted(unknown_exclusions)}")
    active_columns = [col for col in FEATURE_COLUMNS if col not in excluded]
    if not active_columns:
        raise ValueError("At least one feature column must remain after exclusions.")

    df = pd.read_csv(dataset_path)
    if df.empty:
        raise ValueError("Dataset CSV is empty.")

    resolved_url_col = _resolve_column(df, url_col, ("url", "urls", "domain", "link"), "URL")
    resolved_label_col = _resolve_column(
        df, label_col, ("label", "labels", "status", "result", "class", "target", "type"), "label"
    )

    X, y, groups, skipped = _prepare_dataset(
        df,
        resolved_url_col,
        resolved_label_col,
        active_columns,
        invert_labels,
    )
    train_indices, test_indices, n_splits = _grouped_holdout_indices(
        X, y, groups, test_size, random_state
    )
    X_train, X_test = X[train_indices], X[test_indices]
    y_train, y_test = y[train_indices], y[test_indices]

    clf = RandomForestClassifier(
        n_estimators=n_estimators,
        max_depth=24,
        min_samples_split=4,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=random_state,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    accuracy = float(accuracy_score(y_test, y_pred))
    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0][0]), int(cm[0][1]), int(cm[1][0]), int(cm[1][1])
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    precision = float(precision_score(y_test, y_pred, zero_division=0))
    recall = float(recall_score(y_test, y_pred, zero_division=0))
    f1 = float(f1_score(y_test, y_pred, zero_division=0))

    roc_auc = None
    if len(np.unique(y_test)) == 2 and hasattr(clf, "predict_proba"):
        y_prob = clf.predict_proba(X_test)[:, 1]
        roc_auc = float(roc_auc_score(y_test, y_prob))

    report = classification_report(y_test, y_pred, output_dict=True, zero_division=0)
    importances = {
        col: round(float(val), 6)
        for col, val in zip(active_columns, getattr(clf, "feature_importances_", []))
    }

    os.makedirs(os.path.dirname(os.path.abspath(model_output_path)), exist_ok=True)
    joblib.dump(clf, model_output_path, compress=3)

    metadata = {
        "model_type": "RandomForestClassifier",
        "dataset_name": os.path.basename(dataset_path),
        "samples_used": int(len(y)),
        "samples_skipped": int(skipped),
        "train_samples": int(len(y_train)),
        "test_samples": int(len(y_test)),
        "split_strategy": "stratified_group_kfold",
        "split_group": "registrable_domain",
        "split_n_splits": int(n_splits),
        "split_fold_index": 0,
        "split_test_fraction": round(float(len(y_test) / len(y)), 6),
        "split_random_state": int(random_state),
        "train_domains": int(len(np.unique(groups[train_indices]))),
        "test_domains": int(len(np.unique(groups[test_indices]))),
        "inverted_source_labels": bool(invert_labels),
        "source_label_mapping": (
            {"0": "Phishing (1)", "1": "Legitimate (0)"}
            if invert_labels
            else {"0": "Legitimate (0)", "1": "Phishing (1)"}
        ),
        "class_mapping": {"0": "Legitimate", "1": "Phishing"},
        "excluded_features": sorted(excluded),
        "feature_columns": active_columns,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "confusion_matrix": {
            "labels": ["Legitimate (0)", "Phishing (1)"],
            "matrix": [[tn, fp], [fn, tp]],
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
        "feature_importances": importances,
        "trained_at_utc": datetime.now(timezone.utc).isoformat(),
        "classification_report": report,
    }
    if meta_output_path:
        os.makedirs(os.path.dirname(os.path.abspath(meta_output_path)), exist_ok=True)
        with open(meta_output_path, "w", encoding="utf-8") as fh:
            json.dump(metadata, fh, indent=2)

    return metadata


def evaluate_existing_model(
    dataset_path: str,
    model_path: str = Config.MODEL_PATH,
    meta_path: str = Config.MODEL_META_PATH,
    url_col: str | None = None,
    label_col: str | None = None,
    invert_labels: bool = False,
    exclude_features: list[str] | None = None,
    test_size: float = 0.2,
    random_state: int = 42,
) -> dict:
    """Evaluate an already-saved Random Forest model on the separate held-out test split."""
    if not os.path.isfile(model_path):
        raise FileNotFoundError(f"Saved model not found: {model_path}")
    if not os.path.isfile(dataset_path):
        raise FileNotFoundError(f"Dataset file not found: {dataset_path}")

    existing_meta = {}
    if meta_path and os.path.isfile(meta_path):
        with open(meta_path, "r", encoding="utf-8") as fh:
            existing_meta = json.load(fh)

    excluded = set(exclude_features or existing_meta.get("excluded_features", []))
    active_columns = existing_meta.get(
        "feature_columns", [col for col in FEATURE_COLUMNS if col not in excluded]
    )
    use_invert = invert_labels or bool(existing_meta.get("inverted_source_labels", False))

    df = pd.read_csv(dataset_path)
    resolved_url_col = _resolve_column(df, url_col, ("url", "urls", "domain", "link"), "URL")
    resolved_label_col = _resolve_column(
        df, label_col, ("label", "labels", "status", "result", "class", "target", "type"), "label"
    )

    X, y, groups, skipped = _prepare_dataset(
        df,
        resolved_url_col,
        resolved_label_col,
        active_columns,
        use_invert,
    )
    clf = joblib.load(model_path)

    if existing_meta.get("split_strategy") == "stratified_group_kfold":
        train_indices, test_indices, n_splits = _grouped_holdout_indices(
            X,
            y,
            groups,
            test_size,
            int(existing_meta.get("split_random_state", random_state)),
            int(existing_meta.get("split_n_splits", 0)) or None,
        )
        split_details = {
            "split_strategy": "stratified_group_kfold",
            "split_group": "registrable_domain",
            "split_n_splits": int(n_splits),
            "split_fold_index": 0,
            "split_test_fraction": round(float(len(test_indices) / len(y)), 6),
            "split_random_state": int(existing_meta.get("split_random_state", random_state)),
            "train_domains": int(len(np.unique(groups[train_indices]))),
            "test_domains": int(len(np.unique(groups[test_indices]))),
        }
    else:
        # Keep legacy saved models evaluable with the row-level split used at training.
        stratify_arg = y if min(np.bincount(y)) >= 2 else None
        train_indices, test_indices = train_test_split(
            np.arange(len(y)),
            test_size=test_size,
            random_state=random_state,
            stratify=stratify_arg,
        )
        split_details = {"split_strategy": "stratified_random_row_split"}

    X_train, X_test = X[train_indices], X[test_indices]
    y_test = y[test_indices]
    y_pred = clf.predict(X_test)
    accuracy = float(accuracy_score(y_test, y_pred))
    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])
    tn, fp, fn, tp = int(cm[0][0]), int(cm[0][1]), int(cm[1][0]), int(cm[1][1])
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    precision = float(precision_score(y_test, y_pred, zero_division=0))
    recall = float(recall_score(y_test, y_pred, zero_division=0))
    f1 = float(f1_score(y_test, y_pred, zero_division=0))

    roc_auc = None
    if len(np.unique(y_test)) == 2 and hasattr(clf, "predict_proba"):
        y_prob = clf.predict_proba(X_test)[:, 1]
        roc_auc = float(roc_auc_score(y_test, y_prob))

    report = classification_report(y_test, y_pred, output_dict=True, zero_division=0)
    importances = {
        col: round(float(val), 6)
        for col, val in zip(active_columns, getattr(clf, "feature_importances_", []))
    }

    updated_meta = {
        **existing_meta,
        "model_type": type(clf).__name__,
        "dataset_name": os.path.basename(dataset_path),
        "samples_used": int(len(y)),
        "samples_skipped": int(skipped),
        "train_samples": int(len(X_train)),
        "test_samples": int(len(y_test)),
        **split_details,
        "inverted_source_labels": bool(use_invert),
        "source_label_mapping": (
            {"0": "Phishing (1)", "1": "Legitimate (0)"}
            if use_invert
            else {"0": "Legitimate (0)", "1": "Phishing (1)"}
        ),
        "class_mapping": {"0": "Legitimate", "1": "Phishing"},
        "excluded_features": sorted(excluded),
        "feature_columns": active_columns,
        "accuracy": round(accuracy, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "roc_auc": round(roc_auc, 4) if roc_auc is not None else None,
        "false_positive_rate": round(fpr, 4),
        "false_negative_rate": round(fnr, 4),
        "confusion_matrix": {
            "labels": ["Legitimate (0)", "Phishing (1)"],
            "matrix": [[tn, fp], [fn, tp]],
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        },
        "feature_importances": importances,
        "evaluated_at_utc": datetime.now(timezone.utc).isoformat(),
        "classification_report": report,
    }
    if meta_path:
        with open(meta_path, "w", encoding="utf-8") as fh:
            json.dump(updated_meta, fh, indent=2)

    return updated_meta


def main() -> None:
    """CLI entrypoint for training the Random Forest phishing detection model."""
    parser = argparse.ArgumentParser(
        description="Train the PhishGuard Random Forest classifier from a labelled URL CSV."
    )
    parser.add_argument("--dataset", required=True, help="Path to labelled CSV dataset.")
    parser.add_argument("--url-col", default=None, help="Column name containing URLs.")
    parser.add_argument("--label-col", default=None, help="Column name containing labels.")
    parser.add_argument(
        "--invert-labels",
        action="store_true",
        help="Invert 0/1 labels (use when source dataset has 1=legitimate and 0=phishing, e.g. PhiUSIIL).",
    )
    parser.add_argument(
        "--exclude-features",
        nargs="*",
        default=[],
        help="Optional feature names to exclude (e.g. url_length uses_https to avoid dataset path/HTTPS bias).",
    )
    parser.add_argument("--output", default=Config.MODEL_PATH, help="Output .joblib model path.")
    parser.add_argument("--meta", default=Config.MODEL_META_PATH, help="Output metadata JSON path.")
    parser.add_argument("--trees", type=int, default=150, help="Number of trees in Random Forest.")
    args = parser.parse_args()

    meta = train_random_forest(
        dataset_path=args.dataset,
        model_output_path=args.output,
        meta_output_path=args.meta,
        url_col=args.url_col,
        label_col=args.label_col,
        invert_labels=args.invert_labels,
        exclude_features=args.exclude_features,
        n_estimators=args.trees,
    )
    print(f"Model saved to: {args.output}")
    print(f"Samples used: {meta['samples_used']} (skipped: {meta['samples_skipped']})")
    print(f"Test Accuracy: {meta['accuracy']:.4f}")
    print(f"Precision: {meta['precision']:.4f} | Recall: {meta['recall']:.4f} | F1: {meta['f1_score']:.4f}")
    print(f"FPR: {meta['false_positive_rate']:.4f} | FNR: {meta['false_negative_rate']:.4f}")
    if meta["roc_auc"] is not None:
        print(f"ROC-AUC: {meta['roc_auc']:.4f}")


if __name__ == "__main__":
    main()
