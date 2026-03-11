import { describe, it, expect } from 'vitest'
import {
  generateChallenge,
  verifySolution,
  solveChallengeSynchronous,
  computeDifficulty,
} from '../pow/challenge.js'

describe('computeDifficulty', () => {
  it('high trust → lower difficulty', () => {
    const dHigh = computeDifficulty(0.90)
    const dLow = computeDifficulty(0.10)
    expect(dLow).toBeGreaterThan(dHigh)
  })

  it('difficulty is always in [10, 22]', () => {
    for (const t of [0, 0.1, 0.3, 0.5, 0.7, 0.9, 1.0]) {
      const d = computeDifficulty(t)
      expect(d).toBeGreaterThanOrEqual(10)
      expect(d).toBeLessThanOrEqual(22)
    }
  })

  it('T=0 → max difficulty 22', () => {
    expect(computeDifficulty(0)).toBe(22)
  })

  it('T=1 → min difficulty 10', () => {
    expect(computeDifficulty(1)).toBe(10)
  })
})

describe('generateChallenge + verifySolution', () => {
  it('valid solution is accepted', () => {
    // Use low difficulty (high trust) for fast test
    const challenge = generateChallenge(0.99)  // D = 10
    expect(challenge.targetLeadingZeros).toBe(10)
    expect(challenge.algorithm).toBe('sha256')
    expect(challenge.challengeId).toBeTruthy()
    expect(challenge.nonce).toBeTruthy()

    const solution = solveChallengeSynchronous(challenge)
    const result = verifySolution(challenge, solution)
    expect(result.valid).toBe(true)
  })

  it('wrong answer is rejected', () => {
    const challenge = generateChallenge(0.99)
    const result = verifySolution(challenge, {
      challengeId: challenge.challengeId,
      nonce: challenge.nonce,
      answer: 'definitely_wrong',
      computeTimeMs: 0,
    })
    expect(result.valid).toBe(false)
    expect(result.reason).toContain('insufficient_work')
  })

  it('wrong challengeId is rejected', () => {
    const challenge = generateChallenge(0.99)
    const solution = solveChallengeSynchronous(challenge)
    const result = verifySolution(challenge, { ...solution, challengeId: 'wrong_id' })
    expect(result.valid).toBe(false)
    expect(result.reason).toBe('challenge_id_mismatch')
  })

  it('expired challenge is rejected', () => {
    const challenge = generateChallenge(0.99)
    const expiredChallenge = { ...challenge, expiresAt: Date.now() - 1000 }
    const solution = solveChallengeSynchronous(challenge)
    const result = verifySolution(expiredChallenge, solution)
    expect(result.valid).toBe(false)
    expect(result.reason).toBe('challenge_expired')
  })
})

describe('solveChallengeSynchronous', () => {
  it('solve returns a valid solution', () => {
    const challenge = generateChallenge(0.99)  // D=10 → ~1K hashes, fast
    const solution = solveChallengeSynchronous(challenge)
    expect(solution.answer).toBeTruthy()
    expect(solution.challengeId).toBe(challenge.challengeId)
    expect(solution.computeTimeMs).toBeGreaterThanOrEqual(0)
  })
})
