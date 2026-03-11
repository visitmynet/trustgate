import type { BehavioralSignals, FeatureVector, SessionState } from '../types/index.js'

// ─── Normalization Bounds ──────────────────────────────────────────────────────
// All raw signals → [0, 1] via min-max normalization with empirically chosen bounds.
// Values outside bounds are clamped.

const BOUNDS = {
  scrollEntropyBits: { min: 0, max: 5.0 },    // max possible ≈ 5 bits for uniform
  mouseJerkMean: { min: 0, max: 2000 },        // px/s³, bots ≈ 0 or very high
  mouseAccelVariance: { min: 0, max: 50000 },
  keystrokeCv: { min: 0, max: 2.0 },           // CV: humans 0.3–0.8, bots 0 or >1
  requestIatCv: { min: 0, max: 2.0 },          // bots have near-0 CV (burst/periodic)
  endpointDiversity: { min: 0, max: 10 },      // unique endpoint types per session
  sessionAgeSec: { min: 0, max: 3600 },        // 0 → new session, 3600 → 1 hour old
}

function clampNormalize(value: number, min: number, max: number): number {
  const clamped = Math.max(min, Math.min(max, value))
  if (max === min) return 0.5
  return (clamped - min) / (max - min)
}

// ─── Feature Extraction ────────────────────────────────────────────────────────

/**
 * Extract a normalized [0, 1] feature vector from behavioral signals + session state.
 *
 * Convention: higher feature value = more human-like / more trusted.
 */
export function extractFeatures(
  signals: BehavioralSignals,
  session: Pick<SessionState, 'createdAt' | 'reputation'>,
): FeatureVector {
  const sessionAgeSec = (Date.now() - session.createdAt) / 1000

  return {
    // Scroll entropy: high → human-like irregular scrolling
    f_scrollEntropy: clampNormalize(signals.scrollEntropyBits, BOUNDS.scrollEntropyBits.min, BOUNDS.scrollEntropyBits.max),

    // Mouse jerk: moderate → human. Near-0 → bot (no mouse or linear moves). Very high → random jitter bot.
    // Shape it: bots peak at 0 or >1500, humans peak at 200-800
    f_mouseJerk: gaussianLikelihood(signals.mouseJerkMean, 400, 300),

    // Mouse acceleration variance: moderate → human.
    f_mouseAccel: gaussianLikelihood(signals.mouseAccelVariance, 8000, 6000),

    // Keystroke CV: moderate → human (0.3–0.8). Near-0 → scripted. >1.5 → random.
    f_keystrokeCv: gaussianLikelihood(signals.keystrokeCv, 0.55, 0.25),

    // Request inter-arrival CV: moderate → human. Near-0 → burst bot.
    f_requestIatCv: clampNormalize(Math.min(signals.requestIatCv, 2.0), 0, 2.0),

    // Endpoint diversity: higher → better (task-oriented navigation)
    f_endpointDiversity: clampNormalize(signals.endpointDiversity, BOUNDS.endpointDiversity.min, BOUNDS.endpointDiversity.max),

    // Session age: older → more trusted (new rotating sessions = suspicious)
    f_sessionAge: clampNormalize(sessionAgeSec, BOUNDS.sessionAgeSec.min, BOUNDS.sessionAgeSec.max),

    // PoW history: binary bonus for having previously solved a challenge
    f_powHistory: signals.hasSolvedPow ? 0.9 : 0.2,

    // TLS consistency: derived from fingerprint stability (0 = inconsistent, 1 = stable)
    f_tlsConsistency: session.reputation.score,
  }
}

// ─── Gaussian Likelihood ───────────────────────────────────────────────────────

/**
 * Return a [0, 1] score based on how close `value` is to a human-typical `mean`.
 * Uses a Gaussian bell curve centred at `mean` with spread `sigma`.
 * Peak (at mean) returns ~0.95, tails approach 0.
 */
function gaussianLikelihood(value: number, mean: number, sigma: number): number {
  const z = (value - mean) / sigma
  const pdf = Math.exp(-0.5 * z * z)
  // Scale so peak ≈ 0.95, not 1.0 (leave headroom)
  return Math.max(0, Math.min(1, pdf * 0.95))
}
