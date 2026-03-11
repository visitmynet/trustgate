/**
 * In-process session TTL cache.
 *
 * Eliminates ~80% of Redis session GETs at steady-state traffic.
 * Safe because the two security-critical per-request operations
 * (nonce SET NX, bucket Lua consume) are NEVER cached — they always
 * go to Redis directly.
 *
 * Trade-off: stale reads up to `ttlMs` (default 5s).
 *   - Worst case for trust scoring: slightly stale behavioral signals
 *     for 5 seconds when another process updates the session.
 *   - Acceptable for single-process deployments (most self-hosted use cases).
 *   - Multi-process: each process has its own cache; sessions converge
 *     within 5s. Rate limiting is never affected (bucket is Redis-atomic).
 *
 * Eviction: when the map hits `maxSize`, the oldest inserted entry is evicted
 * (Map preserves insertion order). Simple, zero-allocation, O(1) eviction.
 */

import type { SessionState } from '@trustgate/core'

const DEFAULT_TTL_MS  = 5_000   // 5 seconds
const DEFAULT_MAX_SIZE = 2_000  // max cached sessions

interface CacheEntry {
  session:   SessionState
  expiresAt: number
}

export class SessionCache {
  private readonly cache = new Map<string, CacheEntry>()

  constructor(
    private readonly ttlMs   = DEFAULT_TTL_MS,
    private readonly maxSize = DEFAULT_MAX_SIZE,
  ) {}

  get(sessionId: string): SessionState | null {
    const entry = this.cache.get(sessionId)
    if (!entry) return null

    if (Date.now() > entry.expiresAt) {
      this.cache.delete(sessionId)
      return null
    }

    return entry.session
  }

  set(sessionId: string, session: SessionState): void {
    // Evict oldest entry when at capacity (Map preserves insertion order)
    if (this.cache.size >= this.maxSize && !this.cache.has(sessionId)) {
      const oldestKey = this.cache.keys().next().value
      if (oldestKey !== undefined) this.cache.delete(oldestKey)
    }

    this.cache.set(sessionId, {
      session,
      expiresAt: Date.now() + this.ttlMs,
    })
  }

  invalidate(sessionId: string): void {
    this.cache.delete(sessionId)
  }

  /** Current number of cached entries. For metrics/debugging. */
  get size(): number {
    return this.cache.size
  }
}
