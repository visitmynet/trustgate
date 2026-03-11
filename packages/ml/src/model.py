"""
XGBoost trust classifier + ONNX export.

Training:
  python -m src.model --train --data data/sessions.jsonl --out models/

Inference:
  Used by api.py via loaded ONNX model (zero sklearn dependency at inference time).
"""

from __future__ import annotations
import argparse
import json
import os
import numpy as np
from pathlib import Path
from dataclasses import dataclass
from typing import Optional

try:
    import xgboost as xgb
    from sklearn.model_selection import train_test_split
    from sklearn.metrics import classification_report, roc_auc_score
    TRAIN_DEPS = True
except ImportError:
    TRAIN_DEPS = False

try:
    import onnxruntime as ort
    ONNX_AVAILABLE = True
except ImportError:
    ONNX_AVAILABLE = False

from .features import (
    BehavioralSignals, SessionMeta, extract_features_batch,
    FEATURE_NAMES,
)


# ─── Label Schema ─────────────────────────────────────────────────────────────

# Binary label: 1 = legitimate (human / verified AI), 0 = malicious bot
LABEL_LEGITIMATE = 1
LABEL_MALICIOUS  = 0

# Trust score → binary label threshold
TRUST_THRESHOLD = 0.5


# ─── Synthetic Training Data Generator ────────────────────────────────────────

def generate_synthetic_data(n_per_class: int = 5000) -> tuple[np.ndarray, np.ndarray]:
    """
    Generate synthetic training data matching the four adversary classes.
    Used for demonstration and initial training before real labelled data exists.

    Returns:
        X: (N, 9) feature matrix
        y: (N,) binary labels
    """
    rng = np.random.default_rng(42)

    samples_X, samples_y = [], []

    # ── Human sessions (label = 1) ────────────────────────────────────────────
    for _ in range(n_per_class):
        s = BehavioralSignals(
            scroll_entropy_bits=rng.normal(3.8, 0.5),
            mouse_jerk_mean=rng.normal(400, 150),
            mouse_accel_variance=rng.normal(8000, 3000),
            keystroke_cv=rng.normal(0.55, 0.15),
            request_iat_cv=rng.normal(0.7, 0.25),
            endpoint_diversity=rng.normal(6, 2),
            dwell_ms=rng.normal(180000, 60000),
            has_solved_pow=False,
        )
        m = SessionMeta(session_age_sec=rng.uniform(60, 3600), reputation_score=rng.uniform(0.6, 1.0))
        samples_X.append(extract_features(s, m))
        samples_y.append(LABEL_LEGITIMATE)

    # ── A0: naive HTTP bots (label = 0) ──────────────────────────────────────
    for _ in range(n_per_class // 4):
        s = BehavioralSignals(
            scroll_entropy_bits=0.0,
            mouse_jerk_mean=0.0,
            mouse_accel_variance=0.0,
            keystroke_cv=0.0,
            request_iat_cv=rng.uniform(0.0, 0.05),
            endpoint_diversity=rng.uniform(1, 3),
            dwell_ms=0.0,
            has_solved_pow=False,
        )
        m = SessionMeta(session_age_sec=rng.uniform(0, 30), reputation_score=0.5)
        samples_X.append(extract_features(s, m))
        samples_y.append(LABEL_MALICIOUS)

    # ── A1: headless browser bots (label = 0) ────────────────────────────────
    for _ in range(n_per_class // 4):
        s = BehavioralSignals(
            scroll_entropy_bits=rng.uniform(0.0, 0.5),
            mouse_jerk_mean=rng.choice([0.0, rng.uniform(2000, 5000)]),
            mouse_accel_variance=rng.uniform(0, 1000),
            keystroke_cv=rng.uniform(0.0, 0.05),
            request_iat_cv=rng.uniform(0.0, 0.1),
            endpoint_diversity=rng.uniform(1, 4),
            dwell_ms=rng.uniform(0, 5000),
            has_solved_pow=False,
        )
        m = SessionMeta(session_age_sec=rng.uniform(0, 120), reputation_score=rng.uniform(0.3, 0.5))
        samples_X.append(extract_features(s, m))
        samples_y.append(LABEL_MALICIOUS)

    # ── A2: fingerprint-spoofed bots (label = 0) ─────────────────────────────
    for _ in range(n_per_class // 4):
        s = BehavioralSignals(
            scroll_entropy_bits=rng.normal(2.0, 0.8),
            mouse_jerk_mean=rng.normal(1500, 500),   # too high (jitter injection)
            mouse_accel_variance=rng.normal(3000, 1000),
            keystroke_cv=rng.normal(0.1, 0.05),
            request_iat_cv=rng.normal(0.2, 0.1),
            endpoint_diversity=rng.uniform(2, 6),
            dwell_ms=rng.normal(30000, 10000),
            has_solved_pow=rng.choice([True, False]),
        )
        m = SessionMeta(session_age_sec=rng.uniform(30, 600), reputation_score=rng.uniform(0.4, 0.6))
        samples_X.append(extract_features(s, m))
        samples_y.append(LABEL_MALICIOUS)

    # ── A3: human-in-the-loop (hard negatives, label = 0 but near-human) ────
    for _ in range(n_per_class // 4):
        s = BehavioralSignals(
            scroll_entropy_bits=rng.normal(3.5, 0.8),
            mouse_jerk_mean=rng.normal(350, 200),
            mouse_accel_variance=rng.normal(7000, 3000),
            keystroke_cv=rng.normal(0.5, 0.2),
            request_iat_cv=rng.normal(0.6, 0.3),
            endpoint_diversity=rng.uniform(4, 9),
            dwell_ms=rng.normal(120000, 50000),
            has_solved_pow=True,
        )
        m = SessionMeta(session_age_sec=rng.uniform(300, 3600), reputation_score=rng.uniform(0.5, 0.75))
        samples_X.append(extract_features(s, m))
        samples_y.append(LABEL_MALICIOUS)  # Still malicious intent

    X = np.stack(samples_X)
    y = np.array(samples_y, dtype=np.int32)
    return X, y


def extract_features(s: BehavioralSignals, m: SessionMeta) -> np.ndarray:
    from .features import extract_features as _extract
    return _extract(s, m)


# ─── Training ─────────────────────────────────────────────────────────────────

def train(data_path: Optional[str] = None, output_dir: str = "models") -> dict:
    """
    Train XGBoost classifier on labelled session data (or synthetic data).

    Args:
        data_path: Path to JSONL file with labelled sessions. If None, use synthetic data.
        output_dir: Directory to save model files.

    Returns:
        Dict with evaluation metrics.
    """
    if not TRAIN_DEPS:
        raise ImportError("Training requires: pip install xgboost scikit-learn skl2onnx")

    Path(output_dir).mkdir(parents=True, exist_ok=True)

    # Load or generate data
    if data_path and os.path.exists(data_path):
        X, y = load_jsonl_data(data_path)
        print(f"Loaded {len(y)} sessions from {data_path}")
    else:
        print("No data path provided — generating synthetic training data...")
        X, y = generate_synthetic_data(n_per_class=5000)
        print(f"Generated {len(y)} synthetic sessions ({y.sum()} legitimate, {(y==0).sum()} malicious)")

    # Train/test split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y,
    )

    # XGBoost classifier
    model = xgb.XGBClassifier(
        n_estimators=200,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.8,
        colsample_bytree=0.8,
        use_label_encoder=False,
        eval_metric='logloss',
        random_state=42,
        n_jobs=-1,
    )
    model.fit(
        X_train, y_train,
        eval_set=[(X_test, y_test)],
        verbose=False,
    )

    # Evaluate
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]

    print("\n── Evaluation ──────────────────────────────────────")
    print(classification_report(y_test, y_pred, target_names=["malicious", "legitimate"]))
    auc = roc_auc_score(y_test, y_prob)
    print(f"ROC-AUC: {auc:.4f}")

    # Feature importance
    print("\n── Feature Importances ─────────────────────────────")
    for name, imp in sorted(
        zip(FEATURE_NAMES, model.feature_importances_),
        key=lambda x: -x[1],
    ):
        bar = "█" * int(imp * 40)
        print(f"  {name:<28} {imp:.4f}  {bar}")

    # Save ONNX model (zero sklearn/xgboost dependency at inference time)
    try:
        from skl2onnx import convert_sklearn
        from skl2onnx.common.data_types import FloatTensorType
        import onnx

        initial_type = [("float_input", FloatTensorType([None, len(FEATURE_NAMES)]))]
        onnx_model = convert_sklearn(model, initial_types=initial_type, target_opset=17)
        onnx_path = os.path.join(output_dir, "trustgate_scorer.onnx")
        with open(onnx_path, "wb") as f:
            f.write(onnx_model.SerializeToString())
        print(f"\nONNX model saved → {onnx_path}")
    except Exception as e:
        print(f"\nONNX export failed (optional): {e}")
        onnx_path = None

    # Also save as XGBoost JSON (fallback)
    xgb_path = os.path.join(output_dir, "trustgate_scorer.json")
    model.save_model(xgb_path)
    print(f"XGBoost model saved → {xgb_path}")

    return {
        "auc": auc,
        "n_train": len(y_train),
        "n_test": len(y_test),
        "onnx_path": onnx_path,
        "xgb_path": xgb_path,
    }


def load_jsonl_data(path: str) -> tuple[np.ndarray, np.ndarray]:
    """Load labelled session data from JSONL file."""
    X_rows, y_rows = [], []
    with open(path) as f:
        for line in f:
            row = json.loads(line)
            s = BehavioralSignals(**row["signals"])
            m = SessionMeta(**row["meta"])
            X_rows.append(extract_features(s, m))
            y_rows.append(int(row["label"]))
    return np.stack(X_rows), np.array(y_rows, dtype=np.int32)


# ─── CLI ──────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="TrustGate ML scorer")
    parser.add_argument("--train", action="store_true")
    parser.add_argument("--data", default=None)
    parser.add_argument("--out", default="models")
    args = parser.parse_args()

    if args.train:
        metrics = train(args.data, args.out)
        print(f"\nDone. ROC-AUC = {metrics['auc']:.4f}")
