"""
Feature extraction pipeline — mirrors the TypeScript implementation exactly.
Must stay in sync with packages/core/src/trust/features.ts.
"""

from __future__ import annotations
import numpy as np
from dataclasses import dataclass
from typing import Optional


# ─── Raw Signal Schema ────────────────────────────────────────────────────────

@dataclass
class BehavioralSignals:
    scroll_entropy_bits: float
    mouse_jerk_mean: float
    mouse_accel_variance: float
    keystroke_cv: float
    request_iat_cv: float
    endpoint_diversity: float
    dwell_ms: float
    has_solved_pow: bool


@dataclass
class SessionMeta:
    session_age_sec: float
    reputation_score: float


# ─── Normalization Bounds (must match TypeScript BOUNDS) ─────────────────────

BOUNDS = {
    "scroll_entropy_bits": (0.0, 5.0),
    "mouse_jerk_mean":     (0.0, 2000.0),
    "mouse_accel_variance":(0.0, 50000.0),
    "keystroke_cv":        (0.0, 2.0),
    "request_iat_cv":      (0.0, 2.0),
    "endpoint_diversity":  (0.0, 10.0),
    "session_age_sec":     (0.0, 3600.0),
}

FEATURE_NAMES = [
    "f_scroll_entropy",
    "f_mouse_jerk",
    "f_mouse_accel",
    "f_keystroke_cv",
    "f_request_iat_cv",
    "f_endpoint_diversity",
    "f_session_age",
    "f_pow_history",
    "f_tls_consistency",
]


def _clamp_normalize(value: float, lo: float, hi: float) -> float:
    clamped = max(lo, min(hi, value))
    if hi == lo:
        return 0.5
    return (clamped - lo) / (hi - lo)


def _gaussian_likelihood(value: float, mean: float, sigma: float) -> float:
    """
    Bell-curve score: 1.0 at mean, drops toward 0 at tails.
    Matches TypeScript gaussianLikelihood().
    """
    z = (value - mean) / sigma
    pdf = np.exp(-0.5 * z * z)
    return float(np.clip(pdf * 0.95, 0.0, 1.0))


def extract_features(signals: BehavioralSignals, meta: SessionMeta) -> np.ndarray:
    """
    Extract normalized feature vector (9 dimensions, all in [0, 1]).
    Order must match FEATURE_NAMES.
    """
    features = [
        _clamp_normalize(signals.scroll_entropy_bits, *BOUNDS["scroll_entropy_bits"]),
        _gaussian_likelihood(signals.mouse_jerk_mean, mean=400, sigma=300),
        _gaussian_likelihood(signals.mouse_accel_variance, mean=8000, sigma=6000),
        _gaussian_likelihood(signals.keystroke_cv, mean=0.55, sigma=0.25),
        _clamp_normalize(min(signals.request_iat_cv, 2.0), *BOUNDS["request_iat_cv"]),
        _clamp_normalize(signals.endpoint_diversity, *BOUNDS["endpoint_diversity"]),
        _clamp_normalize(meta.session_age_sec, *BOUNDS["session_age_sec"]),
        0.9 if signals.has_solved_pow else 0.2,
        meta.reputation_score,
    ]
    return np.array(features, dtype=np.float32)


def extract_features_batch(
    signals_list: list[BehavioralSignals],
    meta_list: list[SessionMeta],
) -> np.ndarray:
    """Extract features for a batch of sessions. Returns (N, 9) array."""
    return np.stack([
        extract_features(s, m)
        for s, m in zip(signals_list, meta_list)
    ])
