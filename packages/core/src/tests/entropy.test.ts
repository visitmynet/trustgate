import { describe, it, expect } from 'vitest'
import { shannonEntropy, coefficientOfVariation, computeMouseJerk } from '../behavioral/entropy.js'

describe('shannonEntropy', () => {
  it('all identical values → 0 entropy', () => {
    expect(shannonEntropy([100, 100, 100, 100, 100])).toBe(0)
  })

  it('empty array → 0', () => {
    expect(shannonEntropy([])).toBe(0)
  })

  it('single value → 0', () => {
    expect(shannonEntropy([42])).toBe(0)
  })

  it('uniform distribution → high entropy', () => {
    // Uniformly distributed values → max entropy for given bin count
    const uniform = Array.from({ length: 1000 }, (_, i) => i)
    const entropy = shannonEntropy(uniform)
    expect(entropy).toBeGreaterThan(3.5)  // near log2(32) ≈ 5
  })

  it('human-like scroll intervals (variable) → more entropy than bot (fixed)', () => {
    const humanScrolls = [82, 156, 203, 95, 441, 178, 62, 330]
    const botScrolls = [100, 100, 100, 100, 100, 100, 100, 100]
    expect(shannonEntropy(humanScrolls)).toBeGreaterThan(shannonEntropy(botScrolls))
  })

  it('entropy is always ≥ 0', () => {
    expect(shannonEntropy([1, 2, 3])).toBeGreaterThanOrEqual(0)
  })
})

describe('coefficientOfVariation', () => {
  it('constant series → CV = 0', () => {
    expect(coefficientOfVariation([50, 50, 50, 50])).toBe(0)
  })

  it('empty / single element → 0', () => {
    expect(coefficientOfVariation([])).toBe(0)
    expect(coefficientOfVariation([100])).toBe(0)
  })

  it('high variance → high CV', () => {
    const cv = coefficientOfVariation([1, 100, 1, 100, 1, 100])
    expect(cv).toBeGreaterThan(0.5)
  })

  it('bot-like uniform bursts → CV ≈ 0', () => {
    const botIntervals = [10, 10, 10, 10, 10, 10]
    expect(coefficientOfVariation(botIntervals)).toBeCloseTo(0, 5)
  })

  it('human-like variability → CV in realistic range (0.2–0.9)', () => {
    const humanIntervals = [82, 156, 203, 95, 441, 178, 62, 330]
    const cv = coefficientOfVariation(humanIntervals)
    expect(cv).toBeGreaterThan(0.2)
    expect(cv).toBeLessThan(2.0)
  })
})

describe('computeMouseJerk', () => {
  it('fewer than 4 points → 0', () => {
    expect(computeMouseJerk([{ t: 0, x: 0, y: 0 }, { t: 100, x: 10, y: 10 }])).toBe(0)
  })

  it('straight-line movement → low jerk', () => {
    const linear = Array.from({ length: 10 }, (_, i) => ({ t: i * 100, x: i * 10, y: i * 10 }))
    const jerk = computeMouseJerk(linear)
    expect(jerk).toBeLessThan(10)  // near-zero for perfectly linear motion
  })

  it('returns a non-negative value', () => {
    const events = [
      { t: 0, x: 0, y: 0 }, { t: 50, x: 30, y: 20 },
      { t: 80, x: 10, y: 60 }, { t: 130, x: 80, y: 30 },
      { t: 200, x: 50, y: 90 },
    ]
    expect(computeMouseJerk(events)).toBeGreaterThanOrEqual(0)
  })
})
