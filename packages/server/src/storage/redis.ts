/**
 * Redis storage adapter.
 *
 * Stores:
 * - Sessions           tg:session:<id>              TTL 24h (sliding)
 * - Token buckets      tg:bucket:<id>               TTL 24h (separate key — atomic via Lua)
 * - Nonces             tg:nonce:<nonce>             TTL ~30s
 * - Cluster sizes      tg:cluster:<sk>:<id>:{size,birth}  TTL 1h
 * - Cluster trust EMA  tg:ctrust:<sk>:<id>          TTL 7d
 * - PoW challenges     tg:pow:<challengeId>         TTL = challenge expiry
 * - Site key registry  tg:sitekey:<sk>
 * - Metrics            tg:metrics:<sk>:<hourBucket> TTL 48h
 * - Federation counts  tg:fed:count:<ipk>:<hour>    TTL 2h
 */

import Redis from 'ioredis'
import type {
  SessionState,
  TokenBucketState,
  PowChallenge,
  RateLimitConfig,
  ClusterId,
  SessionId,
  SiteKey,
  TrustScore,
} from '@trustgate/core'
import type { NonceStore } from '@trustgate/core'

const SESSION_TTL_SECONDS   = 24 * 60 * 60  // 24 hours
const CLUSTER_TTL_SECONDS   = 60 * 60       // 1 hour
const BEHAV_RATE_TTL_SECONDS = 5            // min seconds between behavioral batch updates per session

// ─── Redis Timeout Wrapper ─────────────────────────────────────────────────────
//
// Wraps a Redis operation with a hard timeout. If Redis is slow (high latency,
// not down), we don't hang the request indefinitely — we resolve to `fallback`.
//
// Use only for operations where the fallback is safe:
//   - Session GET → fallback null → create new session (under-trusts for one request)
//   - Bucket consume → handled separately (fails with found=false → hasTokens=true)
//
// Do NOT apply to nonce check (security-critical — must hard-fail on timeout)
// or to fire-and-forget writes (they don't block the response path).

export function withRedisTimeout<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      console.warn(`[TrustGate] Redis timeout after ${ms}ms — using fallback`)
      resolve(fallback)
    }, ms)
    promise.then(
      (v) => { clearTimeout(timer); resolve(v) },
      ()  => { clearTimeout(timer); resolve(fallback) },
    )
  })
}

// ─── Atomic Token Bucket (Lua) ─────────────────────────────────────────────────
//
// Stored as a Redis Hash at tg:bucket:<sessionId>:
//   tokens       float string — current token count
//   capacity     float string — max tokens
//   lastRefillAt int string   — unix ms of last refill
//
// The Lua script atomically:
//   1. HMGET tokens/capacity/lastRefillAt
//   2. Refill based on elapsed time + trust score (smoothstep multiplier)
//   3. Attempt to consume `cost` tokens
//   4. HMSET the updated state back
//   5. Return [allowed(0|1), remaining(float), found(0|1)]
//
// This eliminates the read-modify-write race condition when concurrent requests
// arrive for the same session.

const LUA_CONSUME_BUCKET = `
local key       = KEYS[1]
local cost      = tonumber(ARGV[1])
local trust     = tonumber(ARGV[2])
local now       = tonumber(ARGV[3])
local uRefill   = tonumber(ARGV[4])
local tRefill   = tonumber(ARGV[5])
local ttl       = tonumber(ARGV[6])

local data = redis.call('HMGET', key, 'tokens', 'capacity', 'lastRefillAt')
local tokens     = tonumber(data[1])
local capacity   = tonumber(data[2])
local lastRefill = tonumber(data[3])

if not tokens then
  return {0, 0, 0}
end

-- Smoothstep trust multiplier: f(0)≈0.05, f(0.5)≈0.5, f(1)=1.0
local t    = trust
local mult = math.max(0.05, math.min(1.0, t * t * (3 - 2 * t)))
local rate = uRefill + mult * (tRefill - uRefill)

-- Refill based on elapsed time
local elapsed = math.max(0, (now - lastRefill) / 1000)
tokens = math.min(capacity, tokens + elapsed * rate)

-- Consume
local allowed   = 0
local remaining = tokens
if tokens >= cost then
  tokens    = tokens - cost
  remaining = tokens
  allowed   = 1
end

redis.call('HMSET', key, 'tokens', tokens, 'lastRefillAt', now)
redis.call('EXPIRE', key, ttl)

return {allowed, remaining, 1}
`

export class RedisStore implements NonceStore {
  constructor(private readonly redis: Redis) {}

  // ─── Nonce Store (implements NonceStore interface) ──────────────────────────

  async consume(nonce: string, ttlMs: number): Promise<boolean> {
    const key = `tg:nonce:${nonce}`
    const ttlSec = Math.ceil(ttlMs / 1000)
    // SET key 1 NX EX ttl — atomic: returns 'OK' if new, null if exists
    const result = await this.redis.set(key, '1', 'EX', ttlSec, 'NX')
    return result === 'OK'
  }

  // ─── Token Bucket (separate key, atomic via Lua) ────────────────────────────

  /**
   * Initialise a new token bucket for a session.
   * Called once on session creation. Never call this to update an existing bucket
   * — use consumeBucket for all subsequent operations.
   */
  async initBucket(sessionId: SessionId, bucket: TokenBucketState): Promise<void> {
    const key = `tg:bucket:${sessionId}`
    await this.redis.pipeline()
      .hmset(key, {
        tokens:      bucket.tokens.toString(),
        capacity:    bucket.capacity.toString(),
        lastRefillAt: bucket.lastRefillAt.toString(),
      })
      .expire(key, SESSION_TTL_SECONDS)
      .exec()
  }

  /**
   * Atomically refill and consume tokens from a session's bucket.
   *
   * Returns:
   *   found=false  — bucket not yet initialised (new session race)
   *   allowed=true — tokens available, cost consumed
   *   allowed=false — insufficient tokens (rate limited)
   */
  async consumeBucket(
    sessionId: SessionId,
    cost: number,
    trustScore: TrustScore,
    now: number,
    config: RateLimitConfig,
  ): Promise<{ allowed: boolean; remaining: number; found: boolean }> {
    const key = `tg:bucket:${sessionId}`
    const result = await this.redis.eval(
      LUA_CONSUME_BUCKET,
      1,
      key,
      cost.toString(),
      trustScore.toString(),
      now.toString(),
      config.untrustedRefillRate.toString(),
      config.trustedRefillRate.toString(),
      SESSION_TTL_SECONDS.toString(),
    ) as [number, number, number]
    return {
      allowed:   result[0] === 1,
      remaining: result[1] ?? 0,
      found:     result[2] === 1,
    }
  }

  /** Read the current bucket state (non-mutating). Used by dashboard. */
  async getBucketState(sessionId: SessionId): Promise<TokenBucketState | null> {
    const key = `tg:bucket:${sessionId}`
    const data = await this.redis.hmget(key, 'tokens', 'capacity', 'lastRefillAt')
    if (!data[0]) return null
    return {
      tokens:      parseFloat(data[0]),
      capacity:    parseFloat(data[1] ?? '20'),
      refillRate:  0,  // computed dynamically from trust score
      lastRefillAt: parseInt(data[2] ?? '0', 10),
    }
  }

  // ─── Session Management ─────────────────────────────────────────────────────

  async getSession(sessionId: SessionId): Promise<SessionState | null> {
    const key = `tg:session:${sessionId}`
    const raw = await this.redis.get(key)
    if (!raw) return null
    try {
      return JSON.parse(raw) as SessionState
    } catch {
      return null
    }
  }

  async setSession(session: SessionState): Promise<void> {
    const key = `tg:session:${session.sessionId}`
    await this.redis.setex(key, SESSION_TTL_SECONDS, JSON.stringify(session))
  }

  async touchSession(sessionId: SessionId): Promise<void> {
    const key = `tg:session:${sessionId}`
    await this.redis.expire(key, SESSION_TTL_SECONDS)
  }

  // ─── Cluster Tracking ───────────────────────────────────────────────────────

  /** Increment the cluster size counter and return the new size. */
  async incrementCluster(
    clusterId: ClusterId,
    siteKey: SiteKey,
  ): Promise<{ size: number; ageSeconds: number }> {
    const sizeKey = `tg:cluster:${siteKey}:${clusterId}:size`
    const birthKey = `tg:cluster:${siteKey}:${clusterId}:birth`

    const pipeline = this.redis.pipeline()
    pipeline.incr(sizeKey)
    pipeline.expire(sizeKey, CLUSTER_TTL_SECONDS)
    pipeline.setnx(birthKey, Date.now().toString())
    pipeline.expire(birthKey, CLUSTER_TTL_SECONDS)
    pipeline.get(birthKey)

    const results = await pipeline.exec()
    const size = (results?.[0]?.[1] as number) ?? 1
    const birthRaw = (results?.[4]?.[1] as string | null)
    const birth = birthRaw ? parseInt(birthRaw, 10) : Date.now()
    const ageSeconds = (Date.now() - birth) / 1000

    return { size, ageSeconds }
  }

  /**
   * Read cluster size and age without incrementing.
   * Used by the behavioral batch handler to get the current cluster state
   * without double-counting the session.
   */
  async getClusterState(
    clusterId: ClusterId,
    siteKey: SiteKey,
  ): Promise<{ size: number; ageSeconds: number }> {
    const sizeKey  = `tg:cluster:${siteKey}:${clusterId}:size`
    const birthKey = `tg:cluster:${siteKey}:${clusterId}:birth`
    const [sizeRaw, birthRaw] = await this.redis.mget(sizeKey, birthKey)
    const size       = sizeRaw  ? parseInt(sizeRaw, 10)  : 0
    const birth      = birthRaw ? parseInt(birthRaw, 10) : Date.now()
    return { size, ageSeconds: (Date.now() - birth) / 1000 }
  }

  /**
   * Increment all band cluster counters in a SINGLE Redis pipeline round-trip.
   *
   * Replaces 4 separate `incrementCluster` calls (4 round-trips) with one
   * batched pipeline (20 commands, 1 round-trip). At 1K RPS this saves ~3
   * Redis round-trips per request — the dominant Redis cost in the pipeline.
   */
  async incrementBandClusters(
    bandIds: readonly string[],
    siteKey: SiteKey,
  ): Promise<Array<{ size: number; ageSeconds: number }>> {
    const now = Date.now()
    const pipeline = this.redis.pipeline()

    for (const id of bandIds) {
      const sizeKey  = `tg:cluster:${siteKey}:${id}:size`
      const birthKey = `tg:cluster:${siteKey}:${id}:birth`
      pipeline.incr(sizeKey)
      pipeline.expire(sizeKey, CLUSTER_TTL_SECONDS)
      pipeline.setnx(birthKey, now.toString())
      pipeline.expire(birthKey, CLUSTER_TTL_SECONDS)
      pipeline.get(birthKey)
    }

    const results = await pipeline.exec()
    const STRIDE  = 5  // 5 commands per band

    return bandIds.map((_, i) => {
      const base     = i * STRIDE
      const size     = (results?.[base]?.[1]    as number)      ?? 1
      const birthRaw = (results?.[base + 4]?.[1] as string | null)
      const birth    = birthRaw ? parseInt(birthRaw, 10) : now
      return { size, ageSeconds: (now - birth) / 1000 }
    })
  }

  /**
   * Read band cluster sizes and ages without incrementing.
   * Used for existing sessions — one cluster slot per unique identity.
   */
  async getBandClusters(
    bandIds: readonly string[],
    siteKey: SiteKey,
  ): Promise<Array<{ size: number; ageSeconds: number }>> {
    const now = Date.now()
    const pipeline = this.redis.pipeline()

    for (const id of bandIds) {
      const sizeKey  = `tg:cluster:${siteKey}:${id}:size`
      const birthKey = `tg:cluster:${siteKey}:${id}:birth`
      pipeline.get(sizeKey)
      pipeline.get(birthKey)
    }

    const results = await pipeline.exec()

    return bandIds.map((_, i) => {
      const base     = i * 2
      const sizeRaw  = results?.[base]?.[1]     as string | null
      const birthRaw = results?.[base + 1]?.[1] as string | null
      const size     = sizeRaw  ? parseInt(sizeRaw, 10)  : 0
      const birth    = birthRaw ? parseInt(birthRaw, 10) : now
      return { size, ageSeconds: (now - birth) / 1000 }
    })
  }

  /**
   * Mark a session as having solved a PoW challenge.
   * Called fire-and-forget from the middleware after a valid PoW solution.
   * Updates `signals.hasSolvedPow = true` in both Redis and the session cache.
   *
   * Effect: the `f_powHistory` feature (weight 0.08) increases from 0.2 → 0.9
   * on the next trust score computation, rewarding sessions that proved work.
   */
  async markPowSolved(sessionId: SessionId): Promise<void> {
    const session = await this.getSession(sessionId)
    if (!session) return
    if (session.signals.hasSolvedPow) return  // already set, skip write

    await this.setSession({
      ...session,
      signals: { ...session.signals, hasSolvedPow: true },
    })
  }

  /**
   * Rate-limit behavioral batch updates per session.
   *
   * Uses SET NX with a short TTL to enforce a minimum interval between
   * behavioral batch accepts per session. Prevents a valid client (or attacker
   * with a valid key) from spamming updates faster than the intended 8s cycle.
   *
   * Returns true (allowed) if the session has not submitted a batch in the
   * last `minIntervalSec` seconds.
   */
  async checkBehavioralRateLimit(sessionId: SessionId): Promise<boolean> {
    const key    = `tg:behav:rate:${sessionId}`
    const result = await this.redis.set(key, '1', 'EX', BEHAV_RATE_TTL_SECONDS, 'NX')
    return result === 'OK'
  }

  // ─── Federation Voucher Rate Limiting ────────────────────────────────────────

  /**
   * Check and increment the per-issuer voucher acceptance counter.
   *
   * Uses hourly buckets to limit how many vouchers we accept from any single
   * federated partner per hour. Protects against a compromised Site A issuing
   * an unlimited flood of vouchers to gain trusted cold-start on Site B.
   *
   * Returns true if the voucher is within limits and should be accepted.
   */
  async checkFederationVoucherRateLimit(
    issuerPublicKey: string,
    limitPerHour: number,
  ): Promise<boolean> {
    const hourBucket = Math.floor(Date.now() / (60 * 60 * 1000))
    const key = `tg:fed:count:${issuerPublicKey}:${hourBucket}`
    const pipeline = this.redis.pipeline()
    pipeline.incr(key)
    pipeline.expire(key, 2 * 60 * 60)  // keep 2 hours
    const results = await pipeline.exec()
    const count = (results?.[0]?.[1] as number) ?? 0
    return count <= limitPerHour
  }

  // ─── PoW Challenge Storage ──────────────────────────────────────────────────

  async storePowChallenge(challenge: PowChallenge): Promise<void> {
    const key = `tg:pow:${challenge.challengeId}`
    const ttl = Math.ceil((challenge.expiresAt - Date.now()) / 1000)
    await this.redis.setex(key, ttl, JSON.stringify(challenge))
  }

  async getPowChallenge(challengeId: string): Promise<PowChallenge | null> {
    const key = `tg:pow:${challengeId}`
    const raw = await this.redis.get(key)
    if (!raw) return null
    try {
      return JSON.parse(raw) as PowChallenge
    } catch {
      return null
    }
  }

  async consumePowChallenge(challengeId: string): Promise<PowChallenge | null> {
    const key = `tg:pow:${challengeId}`
    const raw = await this.redis.getdel(key)
    if (!raw) return null
    try {
      return JSON.parse(raw) as PowChallenge
    } catch {
      return null
    }
  }

  // ─── Cluster Trust Stats (for cold-start bootstrap) ─────────────────────────

  /**
   * Record a trust score observation into the cluster's running average.
   * Uses an exponential moving average stored as two fields:
   *   tg:ctrust:<siteKey>:<clusterId> → { avg: number, n: number }
   *
   * Called after every session trust score computation.
   */
  async updateClusterTrustAvg(
    clusterId: ClusterId,
    siteKey: SiteKey,
    trustScore: TrustScore,
  ): Promise<void> {
    const key = `tg:ctrust:${siteKey}:${clusterId}`
    // Atomic: read → compute EMA → write using a Lua script to avoid race
    const LAMBDA = 0.9  // slow decay — cluster trust changes gradually
    const script = `
      local key  = KEYS[1]
      local score = tonumber(ARGV[1])
      local lam   = tonumber(ARGV[2])
      local ttl   = tonumber(ARGV[3])
      local cur   = redis.call('HGETALL', key)
      local avg, n
      if #cur == 0 then
        avg = score
        n   = 1
      else
        local map = {}
        for i = 1, #cur, 2 do map[cur[i]] = cur[i+1] end
        avg = lam * tonumber(map['avg'] or score) + (1 - lam) * score
        n   = tonumber(map['n'] or 0) + 1
      end
      redis.call('HMSET', key, 'avg', avg, 'n', n)
      redis.call('EXPIRE', key, ttl)
      return avg
    `
    await this.redis.eval(
      script,
      1,
      key,
      trustScore.toString(),
      LAMBDA.toString(),
      (7 * 24 * 3600).toString(),  // keep 7 days
    )
  }

  /**
   * Get the cluster's historical average trust score.
   * Returns null if the cluster has no history.
   * Used to bootstrap new session trust on cold start.
   */
  async getClusterTrustAvg(
    clusterId: ClusterId,
    siteKey: SiteKey,
  ): Promise<{ avg: number; sampleCount: number } | null> {
    const key = `tg:ctrust:${siteKey}:${clusterId}`
    const data = await this.redis.hgetall(key)
    if (!data['avg']) return null
    return {
      avg: parseFloat(data['avg']!),
      sampleCount: parseInt(data['n'] ?? '0', 10),
    }
  }

  // ─── Site Key Registry ──────────────────────────────────────────────────────

  async verifySiteKey(siteKey: SiteKey): Promise<boolean> {
    const key = `tg:sitekey:${siteKey}`
    const exists = await this.redis.exists(key)
    return exists === 1
  }

  async registerSiteKey(siteKey: SiteKey, metadata: Record<string, string>): Promise<void> {
    const key = `tg:sitekey:${siteKey}`
    await this.redis.hset(key, metadata)
  }

  // ─── Metrics (for dashboard) ────────────────────────────────────────────────

  async recordDecision(
    siteKey: SiteKey,
    decision: string,
    trustScore: TrustScore,
  ): Promise<void> {
    const hourBucket = Math.floor(Date.now() / (60 * 60 * 1000))
    const key = `tg:metrics:${siteKey}:${hourBucket}`

    await this.redis.pipeline()
      .hincrby(key, `decision:${decision}`, 1)
      .hincrby(key, 'total', 1)
      .hincrbyfloat(key, 'trustScoreSum', trustScore)
      .expire(key, 48 * 60 * 60)  // keep 48 hours of hourly buckets
      .exec()
  }

  async getMetrics(siteKey: SiteKey, hoursBack = 24): Promise<MetricsBucket[]> {
    const now = Math.floor(Date.now() / (60 * 60 * 1000))
    const keys = Array.from({ length: hoursBack }, (_, i) => ({
      hourBucket: now - i,
      key: `tg:metrics:${siteKey}:${now - i}`,
    }))

    const buckets: MetricsBucket[] = []
    for (const { hourBucket, key } of keys) {
      const data = await this.redis.hgetall(key)
      if (Object.keys(data).length > 0) {
        buckets.push({
          hourBucket,
          total: parseInt(data['total'] ?? '0', 10),
          trustScoreAvg: parseFloat(data['trustScoreSum'] ?? '0') / Math.max(1, parseInt(data['total'] ?? '1', 10)),
          decisions: {
            ALLOW_FULL: parseInt(data['decision:ALLOW_FULL'] ?? '0', 10),
            ALLOW_PARTIAL: parseInt(data['decision:ALLOW_PARTIAL'] ?? '0', 10),
            REQUIRE_POW: parseInt(data['decision:REQUIRE_POW'] ?? '0', 10),
            RATE_LIMITED: parseInt(data['decision:RATE_LIMITED'] ?? '0', 10),
            DENY: parseInt(data['decision:DENY'] ?? '0', 10),
          },
        })
      }
    }
    return buckets
  }
}

export interface MetricsBucket {
  hourBucket: number
  total: number
  trustScoreAvg: number
  decisions: {
    ALLOW_FULL: number
    ALLOW_PARTIAL: number
    REQUIRE_POW: number
    RATE_LIMITED: number
    DENY: number
  }
}

export function createRedisStore(redisUrl: string): RedisStore {
  const redis = new Redis(redisUrl, {
    maxRetriesPerRequest: 3,
    lazyConnect: false,
    enableReadyCheck: true,
  })

  redis.on('error', (err) => {
    console.error('[TrustGate] Redis error:', err.message)
  })

  return new RedisStore(redis)
}
