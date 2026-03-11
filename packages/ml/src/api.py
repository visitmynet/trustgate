"""
TrustGate ML Scoring Service — FastAPI

Runs as a sidecar service alongside the main TrustGate server.
The Node.js server calls this via HTTP when ML scoring is enabled.

Endpoints:
  POST /score          — score a single session
  POST /score/batch    — score multiple sessions (up to 256)
  GET  /health         — liveness check
  GET  /model/info     — model metadata

Start:
  uvicorn src.api:app --host 0.0.0.0 --port 8181

Docker:
  docker run -p 8181:8181 -v ./models:/app/models trustgate/ml
"""

from __future__ import annotations
import os
import time
import logging
from pathlib import Path
from typing import Optional
from contextlib import asynccontextmanager

import numpy as np
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field, field_validator

from .features import BehavioralSignals, SessionMeta, extract_features, extract_features_batch

logger = logging.getLogger("trustgate.ml")

# ─── Model Loading ─────────────────────────────────────────────────────────────

MODEL_PATH = os.environ.get("TG_MODEL_PATH", "models/trustgate_scorer.onnx")
XGB_MODEL_PATH = os.environ.get("TG_XGB_MODEL_PATH", "models/trustgate_scorer.json")

_ort_session = None
_xgb_model = None
_model_loaded_at = None


def load_model() -> str:
    """Load ONNX model (preferred) or XGBoost fallback. Returns model type string."""
    global _ort_session, _xgb_model, _model_loaded_at

    if Path(MODEL_PATH).exists():
        try:
            import onnxruntime as ort
            _ort_session = ort.InferenceSession(
                MODEL_PATH,
                providers=["CPUExecutionProvider"],
            )
            _model_loaded_at = time.time()
            logger.info(f"ONNX model loaded from {MODEL_PATH}")
            return "onnx"
        except ImportError:
            logger.warning("onnxruntime not installed — falling back to XGBoost")

    if Path(XGB_MODEL_PATH).exists():
        try:
            import xgboost as xgb
            _xgb_model = xgb.XGBClassifier()
            _xgb_model.load_model(XGB_MODEL_PATH)
            _model_loaded_at = time.time()
            logger.info(f"XGBoost model loaded from {XGB_MODEL_PATH}")
            return "xgboost"
        except ImportError:
            pass

    logger.warning("No trained model found — using heuristic scorer")
    return "heuristic"


def predict_proba(X: np.ndarray) -> np.ndarray:
    """
    Returns probability of LEGITIMATE class for each row in X.
    Shape: (N,) — values in [0, 1].
    """
    if _ort_session is not None:
        outputs = _ort_session.run(None, {"float_input": X.astype(np.float32)})
        # ONNX classifier returns [labels, probabilities_dict]
        # We want P(legitimate=1)
        proba = outputs[1]  # shape (N,) or dict
        if isinstance(proba, list):
            return np.array([p[1] for p in proba], dtype=np.float32)
        return proba[:, 1].astype(np.float32)

    if _xgb_model is not None:
        return _xgb_model.predict_proba(X)[:, 1].astype(np.float32)

    # Heuristic: weighted mean of features (mirrors TypeScript scorer)
    from .features import FEATURE_NAMES
    WEIGHTS = [0.18, 0.12, 0.10, 0.10, 0.15, 0.12, 0.10, 0.08, 0.05]
    weighted = X @ np.array(WEIGHTS, dtype=np.float32)
    # sigmoid with scale = 6
    return (1 / (1 + np.exp(-6 * (weighted - 0.5)))).astype(np.float32)


# ─── Lifespan ─────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    model_type = load_model()
    app.state.model_type = model_type
    logger.info(f"TrustGate ML service ready (model={model_type})")
    yield
    logger.info("TrustGate ML service shutting down")


# ─── App ──────────────────────────────────────────────────────────────────────

app = FastAPI(
    title="TrustGate ML Scoring Service",
    description="Behavioral trust scoring for web sessions",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:*"],
    allow_methods=["POST", "GET"],
    allow_headers=["*"],
)

# ─── Request/Response Models ───────────────────────────────────────────────────

class SignalsPayload(BaseModel):
    scroll_entropy_bits: float = Field(ge=0, le=10)
    mouse_jerk_mean: float = Field(ge=0)
    mouse_accel_variance: float = Field(ge=0)
    keystroke_cv: float = Field(ge=0, le=5)
    request_iat_cv: float = Field(ge=0, le=5)
    endpoint_diversity: float = Field(ge=0)
    dwell_ms: float = Field(ge=0)
    has_solved_pow: bool = False


class MetaPayload(BaseModel):
    session_age_sec: float = Field(ge=0)
    reputation_score: float = Field(ge=0, le=1)


class ScoreRequest(BaseModel):
    session_id: str
    signals: SignalsPayload
    meta: MetaPayload
    cluster_penalty: float = Field(default=0.0, ge=0, le=3.0)


class ScoreResponse(BaseModel):
    session_id: str
    trust_score: float
    ml_score: float           # raw ML output (P(legitimate))
    cluster_adjusted_score: float
    tier: str                 # blocked | suspicious | partial | trusted
    latency_ms: float


class BatchScoreRequest(BaseModel):
    sessions: list[ScoreRequest] = Field(max_length=256)


class BatchScoreResponse(BaseModel):
    results: list[ScoreResponse]
    total_latency_ms: float


# ─── Endpoints ─────────────────────────────────────────────────────────────────

@app.get("/health")
def health():
    return {
        "status": "ok",
        "model_type": getattr(app.state, "model_type", "unknown"),
        "model_loaded_at": _model_loaded_at,
    }


@app.get("/model/info")
def model_info():
    return {
        "model_type": getattr(app.state, "model_type", "unknown"),
        "feature_names": [
            "f_scroll_entropy", "f_mouse_jerk", "f_mouse_accel",
            "f_keystroke_cv", "f_request_iat_cv", "f_endpoint_diversity",
            "f_session_age", "f_pow_history", "f_tls_consistency",
        ],
        "thresholds": {
            "deny": 0.20, "pow": 0.45, "partial": 0.65, "full": 0.80,
        },
    }


@app.post("/score", response_model=ScoreResponse)
def score_session(req: ScoreRequest) -> ScoreResponse:
    t0 = time.perf_counter()

    signals = BehavioralSignals(
        scroll_entropy_bits=req.signals.scroll_entropy_bits,
        mouse_jerk_mean=req.signals.mouse_jerk_mean,
        mouse_accel_variance=req.signals.mouse_accel_variance,
        keystroke_cv=req.signals.keystroke_cv,
        request_iat_cv=req.signals.request_iat_cv,
        endpoint_diversity=req.signals.endpoint_diversity,
        dwell_ms=req.signals.dwell_ms,
        has_solved_pow=req.signals.has_solved_pow,
    )
    meta = SessionMeta(
        session_age_sec=req.meta.session_age_sec,
        reputation_score=req.meta.reputation_score,
    )

    X = extract_features(signals, meta).reshape(1, -1)
    ml_score = float(predict_proba(X)[0])

    # Cluster penalty adjustment (logistic space)
    adjusted = _apply_cluster_penalty(ml_score, req.cluster_penalty)

    latency_ms = (time.perf_counter() - t0) * 1000

    return ScoreResponse(
        session_id=req.session_id,
        trust_score=adjusted,
        ml_score=ml_score,
        cluster_adjusted_score=adjusted,
        tier=_trust_tier(adjusted),
        latency_ms=round(latency_ms, 3),
    )


@app.post("/score/batch", response_model=BatchScoreResponse)
def score_batch(req: BatchScoreRequest) -> BatchScoreResponse:
    if not req.sessions:
        return BatchScoreResponse(results=[], total_latency_ms=0)

    t0 = time.perf_counter()

    signals_list = [
        BehavioralSignals(**s.signals.model_dump()) for s in req.sessions
    ]
    meta_list = [
        SessionMeta(**s.meta.model_dump()) for s in req.sessions
    ]

    X = extract_features_batch(signals_list, meta_list)
    ml_scores = predict_proba(X)

    results = []
    for i, session in enumerate(req.sessions):
        ml = float(ml_scores[i])
        adjusted = _apply_cluster_penalty(ml, session.cluster_penalty)
        results.append(ScoreResponse(
            session_id=session.session_id,
            trust_score=adjusted,
            ml_score=ml,
            cluster_adjusted_score=adjusted,
            tier=_trust_tier(adjusted),
            latency_ms=0,  # populated in total
        ))

    total_ms = (time.perf_counter() - t0) * 1000
    return BatchScoreResponse(results=results, total_latency_ms=round(total_ms, 3))


# ─── Helpers ──────────────────────────────────────────────────────────────────

def _apply_cluster_penalty(score: float, penalty: float) -> float:
    """Apply cluster suspicion penalty in logistic space."""
    logit = np.log(score / (1 - score + 1e-9))
    adjusted_logit = logit - penalty
    adjusted = float(1 / (1 + np.exp(-adjusted_logit)))
    return round(float(np.clip(adjusted, 0.0, 1.0)), 6)


def _trust_tier(score: float) -> str:
    if score < 0.20: return "blocked"
    if score < 0.45: return "suspicious"
    if score < 0.80: return "partial"
    return "trusted"
