/**
 * TrustGate Next.js Middleware
 *
 * Usage (middleware.ts in project root):
 *
 *   import { createNextMiddleware } from '@trustgate/server/next'
 *   export const middleware = createNextMiddleware({
 *     siteKey: process.env.TG_SITE_KEY!,
 *     redisUrl: process.env.REDIS_URL!,
 *   })
 *   export const config = { matcher: ['/((?!_next|favicon).*)'] }
 */

import type { NextRequest } from 'next/server'
import { NextResponse } from 'next/server'
import type { TrustGateConfig, RequestContext } from '@trustgate/core'
import {
  verifyRequestSignature,
  deriveSessionId,
  computeClusterId,
  computeClusterPenalty,
  extractFeatures,
  computeTrustScore,
  makeDecision,
  generateChallenge,
  createBucket,
  refillBucket,
  consumeTokens,
  updateReputation,
  DEFAULT_TRUST_THRESHOLDS,
  DEFAULT_RATE_LIMIT_CONFIG,
  type BehavioralSignals,
  type ReputationState,
  type SessionState,
  type PipelineResult,
} from '@trustgate/core'
import { createRedisStore } from '../storage/redis.js'

export interface TrustGateNextOptions extends TrustGateConfig {
  redisUrl: string
  /** Paths to exclude from TrustGate (e.g. static assets, _next). */
  exclude?: readonly string[]
}

// ─── Middleware Factory ────────────────────────────────────────────────────────

export function createNextMiddleware(options: TrustGateNextOptions) {
  const store = createRedisStore(options.redisUrl)
  const thresholds = { ...DEFAULT_TRUST_THRESHOLDS, ...options.thresholds }
  const rateLimitConfig = { ...DEFAULT_RATE_LIMIT_CONFIG, ...options.rateLimiting }

  const excluded = [
    '/_next', '/favicon', '/robots.txt', '/sitemap.xml',
    ...(options.exclude ?? []),
  ]

  return async function trustgateMiddleware(request: NextRequest): Promise<NextResponse> {
    const { pathname } = request.nextUrl

    // Skip excluded paths
    if (excluded.some(p => pathname.startsWith(p))) {
      return NextResponse.next()
    }

    const publicKey = request.headers.get('x-tg-public-key')
    const signature = request.headers.get('x-tg-signature')
    const nonce = request.headers.get('x-tg-nonce')
    const timestampStr = request.headers.get('x-tg-timestamp')

    // No TrustGate headers → pass through at minimum trust
    if (!publicKey || !signature || !nonce || !timestampStr) {
      const response = NextResponse.next({
        request: {
          headers: new Headers({
            ...Object.fromEntries(request.headers.entries()),
            'x-tg-trust-score': '0.10',
            'x-tg-decision': 'ALLOW_PARTIAL',
          }),
        },
      })
      response.headers.set('X-TG-Trust-Score', '0.10')
      response.headers.set('X-TG-Decision', 'ALLOW_PARTIAL')
      return response
    }

    // Reject malformed timestamp before any crypto work
    const timestampMs = parseInt(timestampStr, 10)
    if (isNaN(timestampMs)) {
      return new NextResponse(JSON.stringify({ error: 'invalid_timestamp' }), {
        status: 400,
        headers: { 'Content-Type': 'application/json' },
      })
    }

    // Verify signature
    const sigResult = verifyRequestSignature(
      { publicKey, nonce, timestampMs, siteKey: options.siteKey, path: pathname },
      signature,
      { maxAgeMs: 30_000 },
    )

    if (!sigResult.valid) {
      return new NextResponse(JSON.stringify({ error: 'access_denied' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' },
      })
    }

    // Nonce check
    const nonceOk = await store.consume(nonce, 30_000)
    if (!nonceOk) {
      return new NextResponse(JSON.stringify({ error: 'replay_detected' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' },
      })
    }

    // Session
    const sessionId = deriveSessionId(publicKey, options.siteKey)
    let session = await store.getSession(sessionId)
    const defaultReputation: ReputationState = { score: 0.5, sampleCount: 0, lastEventAt: Date.now() }

    if (!session) {
      const initialTrust = 0.4
      session = {
        sessionId,
        siteKey: options.siteKey,
        publicKey,
        clusterId: null,
        createdAt: Date.now(),
        lastSeenAt: Date.now(),
        requestCount: 0,
        trustScore: initialTrust,
        tokenBucket: createBucket(initialTrust, rateLimitConfig),
        reputation: defaultReputation,
        signals: {},
      }
    }

    // Cluster
    const clusterId = computeClusterId(buildFingerprint(
      request.headers.get('user-agent') ?? '',
      request.headers.get('accept-language'),
    ))
    const { size, ageSeconds } = await store.incrementCluster(clusterId, options.siteKey)
    const clusterPenalty = computeClusterPenalty(size, ageSeconds)

    // Trust score
    const signals: BehavioralSignals = {
      scrollEntropyBits: 0, mouseJerkMean: 0, mouseAccelVariance: 0,
      keystrokeCv: 0, requestIatCv: 0, endpointDiversity: 0,
      dwellMs: 0, hasSolvedPow: false, ...session.signals,
    }
    const features = extractFeatures(signals, { createdAt: session.createdAt, reputation: session.reputation })
    const trustScore = computeTrustScore(features, clusterPenalty)

    // Token bucket
    const isHighValue = (options.highValuePaths ?? []).some(p => pathname.startsWith(p))
    const cost = isHighValue ? rateLimitConfig.highValueCost : rateLimitConfig.standardCost
    const refreshed = refillBucket(session.tokenBucket, trustScore, Date.now(), rateLimitConfig)
    const { allowed, remaining } = consumeTokens(refreshed, cost)

    // Decision
    const decision = makeDecision(trustScore, allowed, thresholds)

    // PoW challenge
    let powChallenge = null
    if (decision === 'REQUIRE_POW') {
      // Check if request carries a PoW solution
      const challengeId = request.headers.get('x-tg-pow-challenge-id')
      const answer = request.headers.get('x-tg-pow-answer')
      const powNonce = request.headers.get('x-tg-pow-nonce')

      if (challengeId && answer && powNonce) {
        const challenge = await store.consumePowChallenge(challengeId)
        if (challenge) {
          const { verifySolution } = await import('@trustgate/core')
          const ok = verifySolution(challenge, { challengeId, nonce: powNonce, answer, computeTimeMs: 0 })
          if (ok.valid) {
            // PoW solved — allow through
            const response = NextResponse.next()
            response.headers.set('X-TG-Trust-Score', trustScore.toFixed(4))
            response.headers.set('X-TG-Decision', 'ALLOW_PARTIAL')
            return response
          }
        }
      }

      powChallenge = generateChallenge(trustScore)
      await store.storePowChallenge(powChallenge)
      return new NextResponse(JSON.stringify(powChallenge), {
        status: 402,
        headers: { 'Content-Type': 'application/json', 'X-TG-Trust-Score': trustScore.toFixed(4) },
      })
    }

    if (decision === 'RATE_LIMITED') {
      return new NextResponse(JSON.stringify({ error: 'rate_limited' }), {
        status: 429,
        headers: {
          'Content-Type': 'application/json',
          'Retry-After': '60',
          'X-TG-Trust-Score': trustScore.toFixed(4),
        },
      })
    }

    if (decision === 'DENY') {
      return new NextResponse(JSON.stringify({ error: 'access_denied' }), {
        status: 403,
        headers: { 'Content-Type': 'application/json' },
      })
    }

    // Persist session
    const updatedReputation: ReputationState = {
      score: updateReputation(session.reputation.score, trustScore > 0.5 ? 0.8 : 0.3),
      sampleCount: session.reputation.sampleCount + 1,
      lastEventAt: Date.now(),
    }
    await store.setSession({
      ...session, clusterId, lastSeenAt: Date.now(),
      requestCount: session.requestCount + 1,
      trustScore, tokenBucket: { ...refreshed, tokens: remaining },
      reputation: updatedReputation,
    })
    await store.recordDecision(options.siteKey, decision, trustScore)

    // Allow — forward trust context as request headers so server components
    // and route handlers can call resolveNextContentTier() without extra
    // Redis lookups.
    const response = NextResponse.next({
      request: {
        headers: new Headers({
          ...Object.fromEntries(request.headers.entries()),
          'x-tg-trust-score': trustScore.toFixed(4),
          'x-tg-session-id': sessionId,
          'x-tg-decision': decision,
        }),
      },
    })
    // Also set as response headers for observability / CDN edge logging
    response.headers.set('X-TG-Trust-Score', trustScore.toFixed(4))
    response.headers.set('X-TG-Session-Id', sessionId)
    response.headers.set('X-TG-Decision', decision)
    return response
  }
}

function fnv1a(s: string): string {
  // Cap at 512 chars — prevents DoS via giant User-Agent headers
  const str = s.length > 512 ? s.slice(0, 512) : s
  let h = 0x811c9dc5
  for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0 }
  return h.toString(16)
}

function buildFingerprint(
  ua: string,
  lang: string | null,
): import('@trustgate/core').FingerprintVector {
  return {
    uaHash: fnv1a(ua),
    ja3Hash: null,
    screenBucket: '0x0',
    tzOffset: 0,
    langBucket: lang?.slice(0, 5) ?? 'unknown',
    webglHash: null,
    colorDepth: 24,
  }
}
