import type {
  FeatureVector,
  TrustScore,
  TrustThresholds,
  Decision,
} from '../types/index.js'
import { FEATURE_WEIGHTS, DEFAULT_TRUST_THRESHOLDS } from '../types/index.js'

// ─── Logistic Function ─────────────────────────────────────────────────────────

/** σ(x) = 1 / (1 + e^{-x}) */
function sigmoid(x: number): number {
  return 1 / (1 + Math.exp(-x))
}

// ─── Trust Computation ─────────────────────────────────────────────────────────

/**
 * Compute trust score T ∈ [0, 1]:
 *   T = σ(Σ wᵢfᵢ - C_cluster)
 *
 * The logistic function maps a weighted feature sum to a probability-like score.
 * C_cluster is a penalty for belonging to a suspicious cluster (≥ 0).
 *
 * The raw dot product is centred: a "neutral" agent (all features at 0.5)
 * should produce T ≈ 0.5, so we subtract 0.5 from each feature before weighting,
 * then scale so the range feels natural.
 */
export function computeTrustScore(
  features: FeatureVector,
  clusterPenalty: number = 0,
): TrustScore {
  // Weighted sum over mean-centred features
  let weightedSum = 0
  for (const [key, weight] of Object.entries(FEATURE_WEIGHTS) as [keyof FeatureVector, number][]) {
    // Centre: (f - 0.5) so neutral → 0, good → positive, bad → negative
    weightedSum += weight * (features[key] - 0.5)
  }

  // Scale factor: tuned so that a "very good" session (all features=1) gives T≈0.95
  // and a "very bad" session (all features=0) gives T≈0.05
  const SCALE = 6.0
  const raw = SCALE * weightedSum - clusterPenalty

  const score = sigmoid(raw)

  // Clamp to avoid floating-point edge cases
  return Math.max(0, Math.min(1, score)) as TrustScore
}

// ─── Decision Engine ───────────────────────────────────────────────────────────

export function makeDecision(
  trustScore: TrustScore,
  hasTokens: boolean,
  thresholds: TrustThresholds = DEFAULT_TRUST_THRESHOLDS,
): Decision {
  if (trustScore < thresholds.deny) return 'DENY'
  if (!hasTokens) return 'RATE_LIMITED'
  if (trustScore < thresholds.partial) return 'REQUIRE_POW'
  if (trustScore < thresholds.full) return 'ALLOW_PARTIAL'
  return 'ALLOW_FULL'
}

// ─── Trust Utilities ───────────────────────────────────────────────────────────

/** Human-readable trust tier for logging/dashboards. */
export function trustTier(score: TrustScore): 'blocked' | 'suspicious' | 'partial' | 'trusted' {
  if (score < DEFAULT_TRUST_THRESHOLDS.deny) return 'blocked'
  if (score < DEFAULT_TRUST_THRESHOLDS.pow) return 'suspicious'
  if (score < DEFAULT_TRUST_THRESHOLDS.full) return 'partial'
  return 'trusted'
}

/**
 * Reputation update: exponential moving average.
 *   R_t = λ·R_{t-1} + (1-λ)·C_t
 *
 * @param prevReputation  Previous reputation score R_{t-1}
 * @param complianceScore Current compliance event score C_t ∈ [0, 1]
 * @param lambda          Decay factor (default 0.85)
 */
export function updateReputation(
  prevReputation: number,
  complianceScore: number,
  lambda = 0.85,
): number {
  const next = lambda * prevReputation + (1 - lambda) * complianceScore
  return Math.max(0, Math.min(1, next))
}
