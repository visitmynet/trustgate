/**
 * Behavioral batch endpoint handler.
 *
 * Processes periodic behavioral signal batches sent by the client SDK.
 * Updates session trust score with new behavioral evidence.
 *
 * Security:
 *   Every batch MUST be signed with the session's Ed25519 private key.
 *   The server verifies the signature before touching any session state.
 *   Without this check, any attacker observing a public key in request headers
 *   could POST fabricated signals to inflate a session's trust score.
 *
 * Canonical message signed by client:
 *   behavioral:<sessionPublicKey>:<siteKey>:<timestamp>
 */

import type { Request, Response } from 'express'
import type { BehavioralSignals, TrustGateConfig } from '@trustgate/core'
import {
  deriveSessionId,
  extractFeatures,
  computeTrustScore,
  computeClusterPenalty,
  updateReputation,
  verifySignature,
} from '@trustgate/core'
import type { RedisStore } from '../storage/redis.js'

interface BehavioralPayload {
  sessionPublicKey: string
  siteKey: string
  timestamp: number
  windowMs: number
  signals: BehavioralSignals
  /** Ed25519 signature over "behavioral:<sessionPublicKey>:<siteKey>:<timestamp>" */
  signature: string
}

export async function handleBehavioralBatch(
  req: Request,
  res: Response,
  store: RedisStore,
  config: TrustGateConfig,
): Promise<void> {
  // Only accept POST
  if (req.method !== 'POST') {
    res.status(405).json({ error: 'method_not_allowed' })
    return
  }

  let payload: BehavioralPayload
  try {
    payload = req.body as BehavioralPayload
  } catch {
    res.status(400).json({ error: 'invalid_json' })
    return
  }

  // Validate required fields (including signature)
  if (
    !payload.sessionPublicKey ||
    !payload.siteKey           ||
    !payload.signals           ||
    !payload.signature         ||
    typeof payload.timestamp !== 'number'
  ) {
    res.status(400).json({ error: 'missing_fields' })
    return
  }

  // Reject batches for wrong site key
  if (payload.siteKey !== config.siteKey) {
    res.status(403).json({ error: 'site_key_mismatch' })
    return
  }

  // ── Signature verification ───────────────────────────────────────────────────
  // The client signs: "behavioral:<sessionPublicKey>:<siteKey>:<timestamp>"
  // using the same Ed25519 key that signs requests.
  // This proves the batch originated from the key holder — not a third-party.
  const maxAgeMs       = config.signatureMaxAgeMs     ?? 30_000
  const skewTolerance  = config.clockSkewToleranceMs  ?? 5_000
  const batchAge       = Date.now() - payload.timestamp

  if (batchAge < -skewTolerance || batchAge > maxAgeMs) {
    res.status(400).json({ error: 'batch_timestamp_stale' })
    return
  }

  const canonicalMessage = `behavioral:${payload.sessionPublicKey}:${payload.siteKey}:${payload.timestamp}`
  const sigValid = verifySignature(canonicalMessage, payload.signature, payload.sessionPublicKey)

  if (!sigValid) {
    res.status(403).json({ error: 'signature_invalid' })
    return
  }

  // ── Per-session rate limit ───────────────────────────────────────────────────
  // Prevents a valid client (or attacker with a valid key) from spamming the
  // endpoint faster than the intended 8s flush interval.
  // SET NX with 5s TTL: reject if a batch was already accepted in the last 5s.
  const sessionId    = deriveSessionId(payload.sessionPublicKey, config.siteKey)
  const withinLimit  = await store.checkBehavioralRateLimit(sessionId)
  if (!withinLimit) {
    // Respond 204 anyway (not 429) — the client doesn't need to know it was dropped.
    // Silently dropping is better than giving bots a signal to tune their cadence.
    res.status(204).end()
    return
  }

  // Respond immediately — the rest is async background work
  // Client doesn't need the result; this is fire-and-forget from its perspective
  res.status(204).end()

  // ── Async session update (off the response path) ─────────────────────────────
  updateSessionAsync(payload, store, config, sessionId).catch(err => {
    console.error('[TrustGate] Behavioral batch update failed:', err)
  })
}

async function updateSessionAsync(
  payload: BehavioralPayload,
  store: RedisStore,
  config: TrustGateConfig,
  sessionId: string,
): Promise<void> {
  const session = await store.getSession(sessionId)

  if (!session) {
    // Session not found — client sent signals before any request, ignore
    return
  }

  // Merge new signals with existing
  const merged: BehavioralSignals = {
    scrollEntropyBits:  Math.max(session.signals.scrollEntropyBits  ?? 0, payload.signals.scrollEntropyBits),
    mouseJerkMean:      payload.signals.mouseJerkMean,
    mouseAccelVariance: payload.signals.mouseAccelVariance,
    keystrokeCv:        payload.signals.keystrokeCv,
    requestIatCv:       payload.signals.requestIatCv,
    endpointDiversity:  Math.max(session.signals.endpointDiversity  ?? 0, payload.signals.endpointDiversity),
    dwellMs:            (session.signals.dwellMs ?? 0) + payload.signals.dwellMs,
    hasSolvedPow:       (session.signals.hasSolvedPow ?? false) || payload.signals.hasSolvedPow,
  }

  // Get actual cluster state for penalty computation.
  // Use band 0 (TLS + UA) as the primary cluster — same as the main pipeline.
  let clusterPenalty = 0
  if (session.clusterId) {
    const clusterState = await store.getClusterState(session.clusterId, config.siteKey)
    clusterPenalty = computeClusterPenalty(clusterState.size, clusterState.ageSeconds)
  }

  // Recompute trust score with updated signals
  const features = extractFeatures(merged, {
    createdAt:  session.createdAt,
    reputation: session.reputation,
  })

  const newTrustScore  = computeTrustScore(features, clusterPenalty)
  const newReputation  = {
    score:       updateReputation(session.reputation.score, newTrustScore),
    sampleCount: session.reputation.sampleCount + 1,
    lastEventAt: Date.now(),
  }

  await store.setSession({
    ...session,
    signals:     merged,
    trustScore:  newTrustScore,
    reputation:  newReputation,
    lastSeenAt:  Date.now(),
  })
}
