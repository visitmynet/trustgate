import { randomBytes } from '@noble/hashes/utils'
import { bytesToB64url } from './ed25519.js'

/**
 * Nonce store interface.
 * Implementations: in-memory (tests), Redis (production).
 */
export interface NonceStore {
  /** Returns true if nonce was new (not seen before). False = replay. */
  consume(nonce: string, ttlMs: number): Promise<boolean>
}

/** Generate a cryptographically random nonce. */
export function generateNonce(byteLength = 16): string {
  return bytesToB64url(randomBytes(byteLength))
}

/**
 * In-memory nonce store — for testing and single-instance deployments.
 * For production multi-instance deployments, use RedisNonceStore.
 */
export class InMemoryNonceStore implements NonceStore {
  private readonly seen = new Map<string, number>()  // nonce → expiresAt

  async consume(nonce: string, ttlMs: number): Promise<boolean> {
    this.evict()
    if (this.seen.has(nonce)) return false
    this.seen.set(nonce, Date.now() + ttlMs)
    return true
  }

  /** Evict expired nonces to prevent unbounded growth. */
  private evict(): void {
    const now = Date.now()
    for (const [nonce, expiresAt] of this.seen) {
      if (expiresAt < now) this.seen.delete(nonce)
    }
  }
}
