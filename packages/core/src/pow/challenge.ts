import { sha256 } from '@noble/hashes/sha256'
import { bytesToHex, randomBytes } from '@noble/hashes/utils'
import type { PowChallenge, PowSolution, TrustScore } from '../types/index.js'

// ─── Difficulty Scaling ────────────────────────────────────────────────────────

/**
 * Map trust score → PoW difficulty (leading zero bits).
 *
 * D = D₀ + floor(k × (1 - T) × S_max)
 *
 * Intuition:
 *   T = 0.44 (just below pow threshold) → D ≈ 12 bits → ~4096 expected hashes → ~5ms
 *   T = 0.20 (suspicious) → D ≈ 18 bits → ~260K expected hashes → ~300ms
 *   T ≈ 0.00 (fully malicious) → D ≈ 22 bits → ~4M expected hashes → ~5s
 *
 * This makes mass extraction economically painful without blocking legitimate
 * low-trust users (new sessions) too aggressively.
 */
export function computeDifficulty(trustScore: TrustScore): number {
  const D0 = 10          // minimum bits (1024 expected hashes, ~1ms)
  const D_MAX = 22       // maximum bits (~5s on a modern CPU)
  const suspicion = 1 - trustScore
  return Math.min(D_MAX, D0 + Math.floor(12 * suspicion))
}

// ─── Challenge Generation ──────────────────────────────────────────────────────

export function generateChallenge(trustScore: TrustScore): PowChallenge {
  const difficulty = computeDifficulty(trustScore)
  const nonce = bytesToHex(randomBytes(16))
  const challengeId = bytesToHex(randomBytes(8))
  const now = Date.now()

  return {
    challengeId,
    nonce,
    targetLeadingZeros: difficulty,
    algorithm: 'sha256',
    issuedAt: now,
    expiresAt: now + 5 * 60 * 1000,  // 5 minutes
  }
}

// ─── Solution Verification ─────────────────────────────────────────────────────

/**
 * Verify a PoW solution on the server.
 *
 * Client must find `answer` such that:
 *   SHA256(`${challengeId}:${nonce}:${answer}`) starts with D leading zero bits.
 */
export function verifySolution(
  challenge: PowChallenge,
  solution: PowSolution,
): { valid: boolean; reason?: string } {
  if (solution.challengeId !== challenge.challengeId) {
    return { valid: false, reason: 'challenge_id_mismatch' }
  }

  if (Date.now() > challenge.expiresAt) {
    return { valid: false, reason: 'challenge_expired' }
  }

  const message = `${challenge.challengeId}:${challenge.nonce}:${solution.answer}`
  const hashBytes = sha256(new TextEncoder().encode(message))
  const hashHex = bytesToHex(hashBytes)

  // Check leading zero bits
  const leadingZeroBits = countLeadingZeroBits(hashBytes)
  if (leadingZeroBits < challenge.targetLeadingZeros) {
    return {
      valid: false,
      reason: `insufficient_work:got=${leadingZeroBits},need=${challenge.targetLeadingZeros},hash=${hashHex.slice(0, 16)}`,
    }
  }

  return { valid: true }
}

// ─── Bit Utilities ─────────────────────────────────────────────────────────────

function countLeadingZeroBits(bytes: Uint8Array): number {
  let count = 0
  for (const byte of bytes) {
    if (byte === 0) {
      count += 8
    } else {
      // Count leading zeros in this byte
      count += Math.clz32(byte) - 24
      break
    }
  }
  return count
}

// ─── Client-side Solver (used in both browser and Node environments) ───────────

/**
 * Solve a PoW challenge by brute force.
 * Returns the solution string (decimal counter as hex).
 *
 * In the browser, this runs in a Web Worker.
 * On the server (testing), it runs synchronously.
 */
export function solveChallengeSynchronous(challenge: PowChallenge): PowSolution {
  const start = Date.now()
  const encoder = new TextEncoder()
  let counter = 0

  while (true) {
    const answer = counter.toString(16)
    const message = `${challenge.challengeId}:${challenge.nonce}:${answer}`
    const hashBytes = sha256(encoder.encode(message))

    if (countLeadingZeroBits(hashBytes) >= challenge.targetLeadingZeros) {
      return {
        challengeId: challenge.challengeId,
        nonce: challenge.nonce,
        answer,
        computeTimeMs: Date.now() - start,
      }
    }

    counter++
    if (counter > 100_000_000) throw new Error('pow_solver_overflow')
  }
}
