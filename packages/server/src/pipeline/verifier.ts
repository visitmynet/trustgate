/**
 * Core request verification pipeline.
 *
 * Given a raw HTTP request context, runs all trust layers in sequence:
 *
 * Layer 0:  Verified bot check (Googlebot, GPTBot, ClaudeBot, etc.) → fast exit
 * Layer 1:  Signature verification (Ed25519, configurable window + clock skew)
 * Layer 2:  Nonce replay detection (Redis SET NX)
 * Layer 3:  Session load / create
 * Layer 4:  Cold-start bootstrap (cluster trust inheritance + federation voucher)
 * Layer 5:  Fingerprint entropy analysis (anti-detect browser detection)
 * Layer 6:  LSH band cluster detection — 4 independent bands, max penalty
 * Layer 7:  Feature extraction + trust scoring (weighted-sum, optional ML blend)
 * Layer 8:  Atomic token bucket consume (Redis Lua — no race conditions)
 * Layer 9:  Decision + PoW challenge issuance
 * Layer 10: Federation voucher issuance (if eligible)
 * Layer 11: Async persistence (session + cluster trust + metrics — off critical path)
 *
 * Critical-path Redis ops: 2 (nonce SET NX, bucket consume Lua)
 * Session GET is served from the in-process TTL cache when available.
 * All writes are fire-and-forget after the decision is formed.
 */

import {
  verifyRequestSignature,
  deriveSessionId,
  computeBandClusterId,
  computeClusterPenalty,
  extractFeatures,
  computeTrustScore,
  makeDecision,
  generateChallenge,
  createBucket,
  DEFAULT_TRUST_THRESHOLDS,
  DEFAULT_RATE_LIMIT_CONFIG,
  type RequestContext,
  type SessionState,
  type PipelineResult,
  type TrustGateConfig,
  type ReputationState,
  type BehavioralSignals,
  updateReputation,
} from '@trustgate/core'
import { detectVerifiedBot, analyzeFingerprintEntropy, fingerprintSuspicionPenalty }
                                      from '@trustgate/core'
import type { RedisStore }            from '../storage/redis.js'
import { withRedisTimeout }           from '../storage/redis.js'
import { verifyTrustVoucher, issueTrustVoucher }
                                      from '../federation/voucher.js'
import type { FederationConfig }      from '../federation/voucher.js'
import { callMlScorer }               from './ml.js'
import { SessionCache }               from '../storage/session-cache.js'

// Module-level session cache — shared across all requests in this process.
// TTL 5s, max 2000 entries. Safe because nonce + bucket are always Redis-live.
const sessionCache = new SessionCache()

/**
 * Invalidate a session from the in-process cache.
 * Call this after any out-of-band write (e.g. markPowSolved) so the next
 * request in this process fetches the fresh session from Redis.
 */
export function invalidateSessionCache(sessionId: string): void {
  sessionCache.invalidate(sessionId)
}

// ─── Extended pipeline context ────────────────────────────────────────────────

export interface ExtendedRequestContext extends RequestContext {
  /** Raw User-Agent string for verified bot detection. */
  userAgent?: string
  /** Inbound federation voucher from X-TG-Trust-Voucher header (if present). */
  federationVoucher?: string
}

export interface ExtendedPipelineResult extends PipelineResult {
  /** Set when this request was from a verified bot (Googlebot, GPTBot, etc.). */
  verifiedBot?: { name: string; org: string; trustBand: 'FULL' | 'PARTIAL' }
  /** Fingerprint suspicion score for the dashboard. */
  fingerprintSuspicion?: number
  /** Set when a federation voucher was accepted and contributed to cold-start trust. */
  federationVoucherIssuer?: string
  /** Outbound voucher to send in X-TG-Trust-Voucher response header. */
  outboundVoucher?: string
  /** Whether the ML sidecar was used for this request's trust score. */
  mlUsed?: boolean
}

// ─── Pipeline ─────────────────────────────────────────────────────────────────

export async function runPipeline(
  ctx: ExtendedRequestContext,
  store: RedisStore,
  config: TrustGateConfig & { federation?: FederationConfig },
): Promise<ExtendedPipelineResult> {
  const thresholds      = { ...DEFAULT_TRUST_THRESHOLDS, ...config.thresholds }
  const rateLimitConfig = { ...DEFAULT_RATE_LIMIT_CONFIG, ...config.rateLimiting }

  // ── Layer 0: Verified bot fast-path ──────────────────────────────────────────
  // Known good crawlers (Googlebot, GPTBot, ClaudeBot, etc.) bypass the pipeline.
  const botCheck = detectVerifiedBot(ctx.userAgent, config.verifiedBots ?? {})
  if (botCheck.isVerifiedBot) {
    const decision: PipelineResult['decision'] =
      botCheck.trustBand === 'FULL' ? 'ALLOW_FULL' : 'ALLOW_PARTIAL'
    // Fire-and-forget: record for dashboard visibility
    store.recordDecision(ctx.siteKey, decision, botCheck.trustBand === 'FULL' ? 1.0 : 0.70)
      .catch(() => {})
    return {
      decision,
      trustScore:      botCheck.trustBand === 'FULL' ? 1.0 : 0.70,
      sessionId:       '',
      clusterId:       null,
      powChallenge:    null,
      remainingTokens: 999,
      verifiedBot: {
        name:      botCheck.bot.name,
        org:       botCheck.bot.org,
        trustBand: botCheck.trustBand,
      },
    }
  }

  // ── Layer 1: Signature verification ──────────────────────────────────────────
  const sigResult = verifyRequestSignature(
    {
      publicKey:   ctx.publicKey,
      nonce:       ctx.nonce,
      timestampMs: ctx.timestampMs,
      siteKey:     ctx.siteKey,
      path:        ctx.path,
    },
    ctx.signature,
    {
      maxAgeMs:             config.signatureMaxAgeMs      ?? 30_000,
      clockSkewToleranceMs: config.clockSkewToleranceMs   ?? 5_000,
    },
  )

  if (!sigResult.valid) {
    store.recordDecision(ctx.siteKey, 'DENY', 0).catch(() => {})
    return deny(ctx, `signature_invalid:${sigResult.reason}`)
  }

  // ── Layer 2: Nonce replay detection ──────────────────────────────────────────
  const maxAgeMs = config.signatureMaxAgeMs ?? 30_000
  const nonceOk  = await store.consume(ctx.nonce, maxAgeMs)
  if (!nonceOk) {
    store.recordDecision(ctx.siteKey, 'DENY', 0).catch(() => {})
    return deny(ctx, 'nonce_replay')
  }

  // ── Layer 3: Session load / create ───────────────────────────────────────────
  const sessionId    = deriveSessionId(ctx.publicKey, ctx.siteKey)
  const redisTimeoutMs = config.redisTimeoutMs ?? 100

  // Try in-process cache first (eliminates Redis GET on ~80% of requests)
  let session        = sessionCache.get(sessionId)
  if (!session) {
    // Cache miss — fetch from Redis with timeout (slow Redis must not stall requests)
    session = await withRedisTimeout(store.getSession(sessionId), redisTimeoutMs, null)
    if (session) sessionCache.set(sessionId, session)
  }
  const isNewSession = !session

  // ── Layer 4: Cold-start bootstrap ────────────────────────────────────────────
  // New sessions start at 0.4 (neutral) but can be improved by two signals:
  //   A. Cluster trust history — if this fingerprint cluster has a good track record
  //   B. Federation voucher   — if a trusted partner site vouches for this agent

  let coldStartPrior   = 0.40   // baseline for new sessions
  let federationIssuer: string | undefined

  if (isNewSession) {
    // BUG FIX: use band 0 cluster ID (same key space as trust avg storage)
    // The full computeClusterId hash was a different key namespace — always missed.
    const primaryClusterId = computeBandClusterId(ctx.fingerprint, 0)
    const clusterStats     = await store.getClusterTrustAvg(primaryClusterId, ctx.siteKey)

    if (clusterStats && clusterStats.sampleCount >= 5) {
      // Dampen by 0.80: inherit 80% of the cluster's reputation
      const clusterPrior = clusterStats.avg * 0.80
      coldStartPrior     = Math.max(coldStartPrior, clusterPrior)
    }

    // Federation voucher bootstrap
    if (ctx.federationVoucher && config.federation?.trustedSites?.length) {
      const voucherResult = await verifyTrustVoucher(
        ctx.federationVoucher,
        ctx.publicKey,
        config.federation.trustedSites,
        store,
        config.federation.voucherMaxPerIssuerPerHour ?? 500,
      )
      if (voucherResult.valid) {
        coldStartPrior  = Math.max(coldStartPrior, voucherResult.effectiveTrustScore)
        federationIssuer = voucherResult.issuerName
      }
    }
  }

  if (!session) {
    const defaultReputation: ReputationState = {
      score:        coldStartPrior,
      sampleCount:  0,
      lastEventAt:  Date.now(),
    }
    const newBucket = createBucket(coldStartPrior, rateLimitConfig)
    session = {
      sessionId,
      siteKey:      ctx.siteKey,
      publicKey:    ctx.publicKey,
      clusterId:    null,
      createdAt:    Date.now(),
      lastSeenAt:   Date.now(),
      requestCount: 0,
      trustScore:   coldStartPrior,
      tokenBucket:  newBucket,   // stored on session for dashboard reads
      reputation:   defaultReputation,
      signals:      {},
    }
    // Initialise the separate atomic bucket key
    await store.initBucket(sessionId, newBucket)
  }

  // ── Layer 5: Fingerprint entropy analysis ─────────────────────────────────────
  // Detect anti-detect browsers (Multilogin, GoLogin, Kameleo) that strip or
  // randomise fingerprint fields.
  const { suspicionScore, reasons: entropyReasons } = analyzeFingerprintEntropy(ctx.fingerprint)
  const fingerprintPenalty = fingerprintSuspicionPenalty(suspicionScore)

  // ── Layer 6: LSH band cluster detection ──────────────────────────────────────
  // Compute 4 independent band cluster IDs. Increment each in a single pipeline
  // to keep Redis round-trips to one. Take the maximum penalty across all bands.
  //
  // Why 4 bands?
  //   - Band 0: TLS + UA       — catches bot farms sharing TLS stack
  //   - Band 1: display        — catches headless browsers with identical viewport
  //   - Band 2: locale         — catches bots sharing timezone/language config
  //   - Band 3: GPU            — catches bots sharing WebGL renderer
  //
  // An attacker rotating IPs still shares at least one band → correctly penalised.
  // A corporate NAT with diverse user-agents → bands mostly differ → low penalty.

  const BANDS   = [0, 1, 2, 3] as const
  const bandIds = BANDS.map(b => computeBandClusterId(ctx.fingerprint, b))

  // Only increment cluster counters for NEW sessions — one slot per unique agent identity.
  // This is the correct semantic: we count distinct fingerprint-sharing identities, not
  // requests. A single user browsing for an hour should occupy exactly 1 cluster slot,
  // not one slot per request. A bot farm creating N fresh keypairs still increments N times.
  const bandResults = isNewSession
    ? await store.incrementBandClusters(bandIds, ctx.siteKey)
    : await store.getBandClusters(bandIds, ctx.siteKey)

  const clusterPenalty = Math.max(
    ...bandResults.map(r => computeClusterPenalty(r.size, r.ageSeconds)),
  )
  // Primary cluster ID: band 0 (TLS + UA) — most discriminating
  const clusterId = bandIds[0]!

  // Combined penalty
  const totalPenalty = clusterPenalty + fingerprintPenalty

  // ── Layer 7: Feature extraction + trust scoring ───────────────────────────────
  const mergedSignals: BehavioralSignals = {
    scrollEntropyBits:  0,
    mouseJerkMean:      0,
    mouseAccelVariance: 0,
    keystrokeCv:        0,
    requestIatCv:       0,
    endpointDiversity:  0,
    dwellMs:            0,
    hasSolvedPow:       false,
    ...session.signals,
  }

  const features       = extractFeatures(mergedSignals, {
    createdAt:  session.createdAt,
    reputation: session.reputation,
  })
  const weightedSum    = computeTrustScore(features, totalPenalty)

  let trustScore       = weightedSum
  let mlUsed           = false

  if (config.mlServiceUrl) {
    const mlResult = await callMlScorer(
      config.mlServiceUrl,
      mergedSignals,
      session,
      totalPenalty,
      weightedSum,
      config.mlBlendWeight ?? 0.6,
    )
    trustScore = mlResult.blendedScore as typeof trustScore
    mlUsed     = mlResult.usedMl
  }

  // ── Layer 8: Atomic token bucket consume ──────────────────────────────────────
  // Redis Lua script: refill + consume in a single atomic operation.
  // No application-level read-modify-write race condition.
  const requestCost = ctx.isHighValueEndpoint
    ? rateLimitConfig.highValueCost
    : rateLimitConfig.standardCost

  const bucketResult = await store.consumeBucket(
    sessionId,
    requestCost,
    trustScore,
    Date.now(),
    rateLimitConfig,
  )

  // Handle edge case: bucket key missing (race between session create and first request)
  const hasTokens = bucketResult.found ? bucketResult.allowed : true
  const remaining = bucketResult.found ? bucketResult.remaining : rateLimitConfig.untrustedCapacity

  // ── Layer 9: Decision ─────────────────────────────────────────────────────────
  const decision = makeDecision(trustScore, hasTokens, thresholds)

  // ── Layer 10: PoW challenge issuance ──────────────────────────────────────────
  let powChallenge = null
  if (decision === 'REQUIRE_POW') {
    powChallenge = generateChallenge(trustScore)
    await store.storePowChallenge(powChallenge)
  }

  // ── Layer 11: Federation voucher issuance ─────────────────────────────────────
  let outboundVoucher: string | undefined
  if (
    config.federation?.signingPrivateKey &&
    (decision === 'ALLOW_FULL' || decision === 'ALLOW_PARTIAL')
  ) {
    const voucher = await issueTrustVoucher({
      sessionPublicKey: ctx.publicKey,
      trustScore,
      siteKey:     config.siteKey,
      federation:  config.federation,
    })
    if (voucher) outboundVoucher = voucher
  }

  // ── Async: persist session + cluster trust + metrics ──────────────────────────
  // These writes are NOT on the critical path — response is already formed.
  // Fire-and-forget after decision. Errors are logged but never thrown.
  const updatedReputation: ReputationState = {
    score:       updateReputation(session.reputation.score, trustScore > 0.5 ? 0.8 : 0.3),
    sampleCount: session.reputation.sampleCount + 1,
    lastEventAt: Date.now(),
  }

  const updatedSession: SessionState = {
    ...session,
    clusterId,
    lastSeenAt:   Date.now(),
    requestCount: session.requestCount + 1,
    trustScore,
    // tokenBucket on session is a snapshot for dashboard reads — not used for rate limiting
    tokenBucket: { ...session.tokenBucket, tokens: remaining, lastRefillAt: Date.now() },
    reputation:  updatedReputation,
  }

  // Update in-process cache immediately so the next request in this process
  // sees the fresh session without waiting for the Redis write to complete.
  sessionCache.set(sessionId, updatedSession)

  // All Redis writes fire-and-forget — never block the response
  Promise.all([
    store.setSession(updatedSession),
    store.recordDecision(ctx.siteKey, decision, trustScore),
    // Update trust avg for all 4 band cluster IDs
    ...bandIds.map(id => store.updateClusterTrustAvg(id, ctx.siteKey, trustScore)),
  ]).catch(err => {
    console.error('[TrustGate] Async session persist failed:', err)
  })

  const result: ExtendedPipelineResult = {
    decision,
    trustScore,
    sessionId,
    clusterId,
    powChallenge,
    remainingTokens: remaining,
    fingerprintSuspicion: suspicionScore,
    mlUsed,
    ...(federationIssuer ? { federationVoucherIssuer: federationIssuer } : {}),
    ...(outboundVoucher  ? { outboundVoucher }                           : {}),
    ...(config.debug
      ? {
          debugInfo: {
            features,
            clusterPenalty,
            fingerprintPenalty,
            totalPenalty,
            entropyReasons,
            coldStartPrior,
            bandIds,
            requestCost,
            mlUsed,
          },
        }
      : {}),
  }

  return result
}

function deny(ctx: RequestContext, reason: string): ExtendedPipelineResult {
  return {
    decision:        'DENY',
    trustScore:      0,
    sessionId:       '',
    clusterId:       null,
    powChallenge:    null,
    remainingTokens: 0,
    debugInfo:       { reason },
  }
}
