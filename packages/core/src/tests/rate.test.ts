import { describe, it, expect } from 'vitest'
import {
  createBucket,
  refillBucket,
  consumeTokens,
  trustScaledRefillRate,
} from '../rate/bucket.js'
import { DEFAULT_RATE_LIMIT_CONFIG } from '../types/index.js'

describe('trustScaledRefillRate', () => {
  it('T=0 → near-minimum refill rate (floor due to min-multiplier guard)', () => {
    const rate = trustScaledRefillRate(0)
    // smoothstep(0)=0 but Math.max(0.05,0)=0.05, so rate = 0.2 + 0.05*(2.0-0.2) = 0.29
    expect(rate).toBeCloseTo(0.29, 1)
    // Must still be less than the fully-trusted rate
    expect(rate).toBeLessThan(DEFAULT_RATE_LIMIT_CONFIG.trustedRefillRate)
  })

  it('T=1 → maximum refill rate', () => {
    const rate = trustScaledRefillRate(1)
    expect(rate).toBeCloseTo(DEFAULT_RATE_LIMIT_CONFIG.trustedRefillRate, 1)
  })

  it('T=0.5 → intermediate rate', () => {
    const rate = trustScaledRefillRate(0.5)
    expect(rate).toBeGreaterThan(DEFAULT_RATE_LIMIT_CONFIG.untrustedRefillRate)
    expect(rate).toBeLessThan(DEFAULT_RATE_LIMIT_CONFIG.trustedRefillRate)
  })

  it('monotonically increasing with trust score', () => {
    const rates = [0, 0.25, 0.5, 0.75, 1.0].map(t => trustScaledRefillRate(t))
    for (let i = 1; i < rates.length; i++) {
      expect(rates[i]).toBeGreaterThanOrEqual(rates[i - 1]!)
    }
  })
})

describe('createBucket', () => {
  it('trusted session → higher capacity', () => {
    const trusted = createBucket(0.90)
    const untrusted = createBucket(0.10)
    expect(trusted.capacity).toBeGreaterThan(untrusted.capacity)
  })

  it('new bucket starts at 50% capacity', () => {
    const bucket = createBucket(0.80)
    expect(bucket.tokens).toBe(bucket.capacity * 0.5)
  })
})

describe('refillBucket', () => {
  it('tokens increase over time', () => {
    const bucket = createBucket(0.80)
    const before = bucket.tokens
    // Simulate 10 seconds passing
    const refilled = refillBucket(bucket, 0.80, Date.now() + 10_000)
    expect(refilled.tokens).toBeGreaterThan(before)
  })

  it('tokens never exceed capacity', () => {
    const bucket = createBucket(0.80)
    // Simulate 1 hour passing — should cap at capacity
    const refilled = refillBucket(bucket, 0.80, Date.now() + 3_600_000)
    expect(refilled.tokens).toBeLessThanOrEqual(refilled.capacity)
  })

  it('no refill for zero elapsed time', () => {
    const now = Date.now()
    const bucket = { ...createBucket(0.80), lastRefillAt: now }
    const refilled = refillBucket(bucket, 0.80, now)
    expect(refilled.tokens).toBeCloseTo(bucket.tokens, 5)
  })
})

describe('consumeTokens', () => {
  it('sufficient tokens → allowed, tokens decrease', () => {
    const bucket = { ...createBucket(0.80), tokens: 20 }
    const { allowed, remaining } = consumeTokens(bucket, 5)
    expect(allowed).toBe(true)
    expect(remaining).toBe(15)
  })

  it('insufficient tokens → denied, tokens unchanged', () => {
    const bucket = { ...createBucket(0.10), tokens: 2 }
    const { allowed, remaining } = consumeTokens(bucket, 5)
    expect(allowed).toBe(false)
    expect(remaining).toBe(2)
  })

  it('exactly enough tokens → allowed, remaining = 0', () => {
    const bucket = { ...createBucket(0.80), tokens: 5 }
    const { allowed, remaining } = consumeTokens(bucket, 5)
    expect(allowed).toBe(true)
    expect(remaining).toBe(0)
  })
})
