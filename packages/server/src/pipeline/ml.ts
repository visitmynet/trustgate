/**
 * ML scoring sidecar integration.
 *
 * Calls the @trustgate/ml FastAPI service (packages/ml) for higher-accuracy
 * trust scoring. Always falls back to the weighted-sum scorer on timeout or error
 * — TrustGate NEVER breaks because the ML service is unavailable.
 *
 * Deploy the ML service as a localhost sidecar:
 *   cd packages/ml && uvicorn src.api:app --host 127.0.0.1 --port 8181
 *
 * Configure in trustgate() options:
 *   mlServiceUrl: 'http://127.0.0.1:8181'
 *   mlBlendWeight: 0.6   // 60% ML, 40% weighted-sum (default)
 */

import type { BehavioralSignals, SessionState, FeatureVector } from '@trustgate/core'

const ML_TIMEOUT_MS = 50  // hard 50ms timeout — must not slow the pipeline

export interface MlScoreResult {
  /** Blended trust score: mlBlendWeight*mlScore + (1-mlBlendWeight)*weightedSum */
  readonly blendedScore: number
  /** Raw ML model output (P(legitimate)) — for debug info */
  readonly mlScore: number
  /** True if ML service responded in time, false if we fell back */
  readonly usedMl: boolean
}

/**
 * Call the ML scoring sidecar and blend with the weighted-sum score.
 *
 * @param mlServiceUrl   Base URL of the ML service (e.g. 'http://127.0.0.1:8181')
 * @param signals        Raw behavioral signals for the session
 * @param session        Current session state (for meta fields)
 * @param clusterPenalty Combined cluster + fingerprint penalty
 * @param weightedSum    Score already computed by the weighted-sum scorer
 * @param blendWeight    How much weight to give the ML score (0–1, default 0.6)
 */
export async function callMlScorer(
  mlServiceUrl: string,
  signals: BehavioralSignals,
  session: SessionState,
  clusterPenalty: number,
  weightedSum: number,
  blendWeight = 0.6,
): Promise<MlScoreResult> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), ML_TIMEOUT_MS)

  try {
    const body = {
      session_id: session.sessionId,
      signals: {
        scroll_entropy_bits: signals.scrollEntropyBits,
        mouse_jerk_mean:     signals.mouseJerkMean,
        mouse_accel_variance: signals.mouseAccelVariance,
        keystroke_cv:        signals.keystrokeCv,
        request_iat_cv:      signals.requestIatCv,
        endpoint_diversity:  signals.endpointDiversity,
        dwell_ms:            signals.dwellMs,
        has_solved_pow:      signals.hasSolvedPow,
      },
      meta: {
        session_age_sec:  (Date.now() - session.createdAt) / 1000,
        reputation_score: session.reputation.score,
      },
      cluster_penalty: clusterPenalty,
    }

    const response = await fetch(`${mlServiceUrl}/score`, {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify(body),
      signal:  controller.signal,
    })

    if (!response.ok) {
      return fallback(weightedSum)
    }

    const data = await response.json() as { trust_score: number }
    if (typeof data.trust_score !== 'number') {
      return fallback(weightedSum)
    }

    const mlScore      = Math.max(0, Math.min(1, data.trust_score))
    const blendedScore = Math.max(0, Math.min(1,
      blendWeight * mlScore + (1 - blendWeight) * weightedSum,
    ))

    return { blendedScore, mlScore, usedMl: true }

  } catch {
    // Timeout (AbortError), network error, JSON parse error — all fall back silently
    return fallback(weightedSum)
  } finally {
    clearTimeout(timer)
  }
}

function fallback(weightedSum: number): MlScoreResult {
  return { blendedScore: weightedSum, mlScore: weightedSum, usedMl: false }
}
