import type {
  TokenBucketState,
  RateLimitConfig,
  TrustScore,
} from '../types/index.js'
import { DEFAULT_RATE_LIMIT_CONFIG, DEFAULT_TRUST_THRESHOLDS } from '../types/index.js'

// ─── Token Bucket ──────────────────────────────────────────────────────────────

/**
 * Token bucket rate limiter with trust-scaled refill rate.
 *
 * refillRate = baseRefill × f(T)
 *
 * where f(T) is a smooth trust multiplier:
 *   f(0.0) ≈ 0.05  (near-blocked: very slow)
 *   f(0.5) ≈ 0.5   (neutral)
 *   f(1.0) = 1.0   (fully trusted: full speed)
 */
export function trustScaledRefillRate(
  trustScore: TrustScore,
  config: RateLimitConfig = DEFAULT_RATE_LIMIT_CONFIG,
): number {
  // Smooth sigmoid-like multiplier: steep around the partial threshold
  const t = trustScore
  const multiplier = Math.max(0.05, Math.min(1.0, t * t * (3 - 2 * t)))  // smoothstep
  return config.untrustedRefillRate + multiplier * (config.trustedRefillRate - config.untrustedRefillRate)
}

/**
 * Refill the bucket based on elapsed time.
 * Returns a new bucket state (immutable update).
 */
export function refillBucket(
  bucket: TokenBucketState,
  trustScore: TrustScore,
  now: number = Date.now(),
  config: RateLimitConfig = DEFAULT_RATE_LIMIT_CONFIG,
): TokenBucketState {
  const elapsedSec = Math.max(0, (now - bucket.lastRefillAt) / 1000)
  const refillRate = trustScaledRefillRate(trustScore, config)
  const newTokens = Math.min(bucket.capacity, bucket.tokens + elapsedSec * refillRate)

  return {
    ...bucket,
    tokens: newTokens,
    lastRefillAt: now,
  }
}

/**
 * Attempt to consume tokens from the bucket.
 * Returns { allowed, remaining } — mutates the bucket in-place.
 */
export function consumeTokens(
  bucket: TokenBucketState,
  cost: number,
): { allowed: boolean; remaining: number } {
  if (bucket.tokens >= cost) {
    ;(bucket as { tokens: number }).tokens -= cost
    return { allowed: true, remaining: bucket.tokens }
  }
  return { allowed: false, remaining: bucket.tokens }
}

/**
 * Create an initial token bucket for a new session.
 */
export function createBucket(
  trustScore: TrustScore,
  config: RateLimitConfig = DEFAULT_RATE_LIMIT_CONFIG,
): TokenBucketState {
  const capacity = trustScore >= DEFAULT_TRUST_THRESHOLDS.full
    ? config.trustedCapacity
    : config.untrustedCapacity

  return {
    tokens: capacity * 0.5,  // start at 50% capacity (new session)
    capacity,
    refillRate: trustScaledRefillRate(trustScore, config),
    lastRefillAt: Date.now(),
  }
}
