/**
 * Client-side PoW solver running in a Web Worker.
 *
 * Why Worker? Solving runs on a background thread — the UI stays responsive.
 * The worker posts progress updates so the UI can show a spinner.
 */

export interface PowChallenge {
  challengeId: string
  nonce: string
  targetLeadingZeros: number
  algorithm: 'sha256'
  issuedAt: number
  expiresAt: number
}

export interface PowSolution {
  challengeId: string
  nonce: string
  answer: string
  computeTimeMs: number
}

// ─── SHA-256 in browser (WebCrypto) ───────────────────────────────────────────

async function sha256hex(message: string): Promise<string> {
  const encoded = new TextEncoder().encode(message)
  const buffer = await crypto.subtle.digest('SHA-256', encoded)
  return Array.from(new Uint8Array(buffer))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('')
}

function countLeadingZeroBits(hex: string): number {
  let count = 0
  for (let i = 0; i < hex.length; i += 2) {
    const byte = parseInt(hex.slice(i, i + 2), 16)
    if (byte === 0) {
      count += 8
    } else {
      count += Math.clz32(byte) - 24
      break
    }
  }
  return count
}

// ─── Main Solver ───────────────────────────────────────────────────────────────

/**
 * Solve a PoW challenge.
 *
 * Reports progress via onProgress(attemptCount) every 10K iterations.
 * Resolves with the solution or rejects if the challenge expires.
 */
export async function solveChallenge(
  challenge: PowChallenge,
  onProgress?: (attempts: number) => void,
): Promise<PowSolution> {
  const start = Date.now()
  let counter = 0

  while (true) {
    // Check expiry
    if (Date.now() > challenge.expiresAt) {
      throw new Error('pow_challenge_expired')
    }

    const answer = counter.toString(16)
    const message = `${challenge.challengeId}:${challenge.nonce}:${answer}`
    const hash = await sha256hex(message)

    if (countLeadingZeroBits(hash) >= challenge.targetLeadingZeros) {
      return {
        challengeId: challenge.challengeId,
        nonce: challenge.nonce,
        answer,
        computeTimeMs: Date.now() - start,
      }
    }

    counter++

    // Yield to event loop every 10K iterations to avoid UI freeze
    if (counter % 10_000 === 0) {
      onProgress?.(counter)
      await new Promise(resolve => setTimeout(resolve, 0))
    }

    if (counter > 100_000_000) {
      throw new Error('pow_solver_overflow: difficulty too high')
    }
  }
}

// ─── Worker Entry Point ────────────────────────────────────────────────────────

/**
 * When this module is loaded as a Web Worker (via new Worker(import.meta.url)),
 * listen for challenge messages and post solution back.
 */
// Auto-register as Web Worker message handler when loaded as a Worker.
// Detection: window is not defined but self is (Worker scope).
declare const window: unknown
if (typeof window === 'undefined' && typeof self !== 'undefined') {
  ;(self as unknown as DedicatedWorkerGlobalScope).addEventListener(
    'message',
    async (event: MessageEvent<PowChallenge>) => {
      const workerSelf = self as unknown as DedicatedWorkerGlobalScope
      try {
        const solution = await solveChallenge(event.data, (attempts) => {
          workerSelf.postMessage({ type: 'progress', attempts })
        })
        workerSelf.postMessage({ type: 'solution', solution })
      } catch (err) {
        workerSelf.postMessage({ type: 'error', message: String(err) })
      }
    },
  )
}
