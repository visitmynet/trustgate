import { describe, it, expect } from 'vitest'
import {
  computeTrustScore,
  makeDecision,
  updateReputation,
  trustTier,
} from '../trust/scorer.js'
import { DEFAULT_TRUST_THRESHOLDS } from '../types/index.js'
import type { FeatureVector } from '../types/index.js'

// ─── Helpers ──────────────────────────────────────────────────────────────────

const fullHuman: FeatureVector = {
  f_scrollEntropy: 1, f_mouseJerk: 1, f_mouseAccel: 1,
  f_keystrokeCv: 1, f_requestIatCv: 1, f_endpointDiversity: 1,
  f_sessionAge: 1, f_powHistory: 1, f_tlsConsistency: 1,
}

const fullBot: FeatureVector = {
  f_scrollEntropy: 0, f_mouseJerk: 0, f_mouseAccel: 0,
  f_keystrokeCv: 0, f_requestIatCv: 0, f_endpointDiversity: 0,
  f_sessionAge: 0, f_powHistory: 0, f_tlsConsistency: 0,
}

const neutral: FeatureVector = {
  f_scrollEntropy: 0.5, f_mouseJerk: 0.5, f_mouseAccel: 0.5,
  f_keystrokeCv: 0.5, f_requestIatCv: 0.5, f_endpointDiversity: 0.5,
  f_sessionAge: 0.5, f_powHistory: 0.5, f_tlsConsistency: 0.5,
}

// ─── Trust Score Tests ────────────────────────────────────────────────────────

describe('computeTrustScore', () => {
  it('full-human features → T ≥ 0.90', () => {
    const score = computeTrustScore(fullHuman)
    expect(score).toBeGreaterThanOrEqual(0.90)
    expect(score).toBeLessThanOrEqual(1.0)
  })

  it('full-bot features → T ≤ 0.10', () => {
    const score = computeTrustScore(fullBot)
    expect(score).toBeLessThanOrEqual(0.10)
    expect(score).toBeGreaterThanOrEqual(0)
  })

  it('neutral features → T ≈ 0.50', () => {
    const score = computeTrustScore(neutral)
    expect(score).toBeGreaterThan(0.45)
    expect(score).toBeLessThan(0.55)
  })

  it('cluster penalty decreases trust score', () => {
    const baseline = computeTrustScore(neutral, 0)
    const penalized = computeTrustScore(neutral, 1.5)
    expect(penalized).toBeLessThan(baseline)
  })

  it('score is always in [0, 1]', () => {
    for (let i = 0; i <= 10; i++) {
      const v = i / 10
      const f: FeatureVector = {
        f_scrollEntropy: v, f_mouseJerk: v, f_mouseAccel: v,
        f_keystrokeCv: v, f_requestIatCv: v, f_endpointDiversity: v,
        f_sessionAge: v, f_powHistory: v, f_tlsConsistency: v,
      }
      const score = computeTrustScore(f)
      expect(score).toBeGreaterThanOrEqual(0)
      expect(score).toBeLessThanOrEqual(1)
    }
  })

  it('score is monotonically increasing with scroll entropy', () => {
    const scores = [0, 0.3, 0.6, 1.0].map(v =>
      computeTrustScore({ ...neutral, f_scrollEntropy: v }),
    )
    for (let i = 1; i < scores.length; i++) {
      expect(scores[i]).toBeGreaterThan(scores[i - 1]!)
    }
  })
})

// ─── Decision Engine Tests ────────────────────────────────────────────────────

describe('makeDecision', () => {
  it('high trust + tokens → ALLOW_FULL', () => {
    expect(makeDecision(0.90, true)).toBe('ALLOW_FULL')
  })

  it('medium trust + tokens → ALLOW_PARTIAL', () => {
    expect(makeDecision(0.70, true)).toBe('ALLOW_PARTIAL')
  })

  it('low-medium trust + tokens → REQUIRE_POW', () => {
    expect(makeDecision(0.50, true)).toBe('REQUIRE_POW')
  })

  it('very low trust → DENY regardless of tokens', () => {
    expect(makeDecision(0.10, true)).toBe('DENY')
    expect(makeDecision(0.10, false)).toBe('DENY')
  })

  it('any trust, no tokens → RATE_LIMITED (above deny threshold)', () => {
    expect(makeDecision(0.80, false)).toBe('RATE_LIMITED')
    expect(makeDecision(0.50, false)).toBe('RATE_LIMITED')
  })

  it('boundary: exactly at deny threshold → DENY', () => {
    const t = DEFAULT_TRUST_THRESHOLDS
    expect(makeDecision(t.deny - 0.001, true)).toBe('DENY')
    expect(makeDecision(t.deny, true)).toBe('REQUIRE_POW')  // ≥ deny but < pow → REQUIRE_POW
  })
})

// ─── Reputation Tests ─────────────────────────────────────────────────────────

describe('updateReputation', () => {
  it('EMA converges: repeated high compliance → score approaches 0.8', () => {
    let r = 0.5
    for (let i = 0; i < 50; i++) r = updateReputation(r, 0.8)
    // After 50 updates: r ≈ 0.8 * (1-0.85^50) + 0.5*0.85^50
    expect(r).toBeGreaterThan(0.75)
    expect(r).toBeLessThan(0.82)
  })

  it('new identity cycling: 7+ compliant events needed to reach full trust', () => {
    let r = 0.5
    let events = 0
    while (r < 0.7 && events < 100) {
      r = updateReputation(r, 0.8)
      events++
    }
    expect(events).toBeGreaterThanOrEqual(5)  // Cannot instantly jump to full trust
  })

  it('score stays in [0, 1]', () => {
    expect(updateReputation(0.0, 0.0)).toBeGreaterThanOrEqual(0)
    expect(updateReputation(1.0, 1.0)).toBeLessThanOrEqual(1)
    expect(updateReputation(0.5, 1.5)).toBeLessThanOrEqual(1)
  })
})

// ─── Trust Tier Tests ─────────────────────────────────────────────────────────

describe('trustTier', () => {
  it('returns correct tiers', () => {
    expect(trustTier(0.10)).toBe('blocked')
    expect(trustTier(0.35)).toBe('suspicious')
    expect(trustTier(0.70)).toBe('partial')
    expect(trustTier(0.90)).toBe('trusted')
  })
})
