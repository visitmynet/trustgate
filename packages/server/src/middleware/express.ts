/**
 * Express middleware for TrustGate.
 *
 * Usage:
 *   import { trustgate } from '@trustgate/server/express'
 *
 *   app.use(trustgate({
 *     siteKey: process.env.TG_SITE_KEY,
 *     redisUrl: process.env.REDIS_URL,
 *   }))
 */

import type { Request, Response, NextFunction, Router, Express } from 'express'
import type { TrustGateConfig, RequestContext, PipelineResult } from '@trustgate/core'
import { createRedisStore } from '../storage/redis.js'
import { runPipeline, invalidateSessionCache } from '../pipeline/verifier.js'
import { handleBehavioralBatch } from '../pipeline/behavioral.js'
import { serveDashboard } from '../dashboard/serve.js'
import type { RedisStore } from '../storage/redis.js'

// ─── Options ──────────────────────────────────────────────────────────────────

export interface TrustGateExpressOptions extends TrustGateConfig {
  redisUrl: string
  apiPath?: string
  dashboard?: {
    enabled?: boolean
    path?: string
    auth?: { user: string; pass: string }
  }
  /** Called after every pipeline decision — useful for custom logging. */
  onDecision?: (result: PipelineResult, req: Request) => void
  /**
   * Cross-site federation config. When provided, TrustGate will:
   *   - Issue signed trust vouchers to high-trust agents (returned in X-TG-Trust-Voucher header)
   *   - Accept and verify incoming vouchers from configured trusted partner sites
   */
  federation?: import('../federation/voucher.js').FederationConfig
}

// ─── Augment Express Request ──────────────────────────────────────────────────

declare global {
  namespace Express {
    interface Request {
      trustgate?: PipelineResult
    }
  }
}

// ─── Middleware Factory ────────────────────────────────────────────────────────

export function trustgate(options: TrustGateExpressOptions) {
  const store = createRedisStore(options.redisUrl)
  const dashboardPath = options.dashboard?.path ?? '/trustgate'
  const dashboardEnabled = options.dashboard?.enabled !== false

  return async function trustgateMiddleware(
    req: Request,
    res: Response,
    next: NextFunction,
  ): Promise<void> {
    try {
      // ── Serve dashboard ──────────────────────────────────────────────────────
      if (dashboardEnabled && req.path.startsWith(dashboardPath)) {
        await serveDashboard(req, res, store, options)
        return
      }

      // ── Handle behavioral batch endpoint ────────────────────────────────────
      if (req.path === `${options.apiPath ?? '/api/trustgate'}/behavioral`) {
        await handleBehavioralBatch(req, res, store, options)
        return
      }

      // ── Extract request context from headers ─────────────────────────────────
      const publicKey         = req.headers['x-tg-public-key'] as string | undefined
      const signature         = req.headers['x-tg-signature'] as string | undefined
      const nonce             = req.headers['x-tg-nonce'] as string | undefined
      const timestampStr      = req.headers['x-tg-timestamp'] as string | undefined
      const siteKeyHeader     = req.headers['x-tg-site-key'] as string | undefined
      const federationVoucher = req.headers['x-tg-trust-voucher'] as string | undefined

      // Missing headers → treat as unsigned (non-TrustGate) client
      if (!publicKey || !signature || !nonce || !timestampStr) {
        req.trustgate = buildUnsignedResult()
        res.setHeader('X-TG-Trust-Score', '0.1')
        // Record unsigned traffic so the dashboard shows all requests, not just SDK-signed ones
        store.recordDecision(options.siteKey, 'ALLOW_PARTIAL', 0.1).catch(() => {})
        next()
        return
      }

      // Validate site key matches config
      if (siteKeyHeader && siteKeyHeader !== options.siteKey) {
        res.status(403).json({ error: 'invalid_site_key' })
        return
      }

      // ── Build pipeline context ───────────────────────────────────────────────
      const timestampMs = parseInt(timestampStr, 10)
      if (isNaN(timestampMs)) {
        res.status(400).json({ error: 'invalid_timestamp' })
        return
      }

      const ctx = {
        sessionId: '',
        siteKey: options.siteKey,
        publicKey,
        signature,
        nonce,
        timestampMs,
        fingerprint: extractFingerprint(req),
        path: req.path,
        isHighValueEndpoint: isHighValue(req.path, options.highValuePaths ?? []),
        ...(req.headers['user-agent'] ? { userAgent: req.headers['user-agent'] } : {}),
        ...(federationVoucher         ? { federationVoucher }                    : {}),
      }

      // ── Run the full trust pipeline ──────────────────────────────────────────
      const result = await runPipeline(ctx, store, options)
      req.trustgate = result

      options.onDecision?.(result, req)

      // ── Apply decision headers ───────────────────────────────────────────────
      res.setHeader('X-TG-Trust-Score',  result.trustScore.toFixed(4))
      res.setHeader('X-TG-Session-Id',   result.sessionId)
      res.setHeader('X-TG-Decision',     result.decision)
      // Server timestamp — lets clients detect and compensate for clock drift
      res.setHeader('X-TG-Server-Time',  Date.now().toString())

      // Forward outbound federation voucher to client (they store it in IndexedDB)
      if (result.outboundVoucher) {
        res.setHeader('X-TG-Trust-Voucher', result.outboundVoucher)
      }
      // Expose verified bot name for observability
      if (result.verifiedBot) {
        res.setHeader('X-TG-Verified-Bot', result.verifiedBot.name)
      }

      switch (result.decision) {
        case 'ALLOW_FULL':
        case 'ALLOW_PARTIAL':
          next()
          return

        case 'REQUIRE_POW': {
          // Check if the request already carries a PoW solution
          const powSolution = extractPowSolution(req)
          if (powSolution) {
            const challenge = await store.consumePowChallenge(powSolution.challengeId)
            if (challenge) {
              const { verifySolution } = await import('@trustgate/core')
              const verif = verifySolution(challenge, powSolution)
              if (verif.valid) {
                // BUG FIX: persist hasSolvedPow = true so f_powHistory (weight 0.08)
                // gives the session the human-proved trust bonus on future requests.
                // Also invalidate the in-process cache so the next request sees
                // the updated session immediately.
                invalidateSessionCache(result.sessionId)
                store.markPowSolved(result.sessionId).catch(() => {})
                next()
                return
              }
            }
          }
          // Issue challenge
          res.status(402).json(result.powChallenge)
          return
        }

        case 'RATE_LIMITED':
          res.status(429)
            .setHeader('Retry-After', '60')
            .json({ error: 'rate_limited', remainingTokens: result.remainingTokens })
          return

        case 'DENY':
          res.status(403).json({ error: 'access_denied' })
          return
      }

    } catch (err) {
      // TrustGate must never break the app — fail open
      console.error('[TrustGate] Pipeline error:', err)
      next()
    }
  }
}

// ─── Helpers ──────────────────────────────────────────────────────────────────

function extractFingerprint(req: Request) {
  const fp: import('@trustgate/core').FingerprintVector = {
    uaHash: hashString(req.headers['user-agent'] ?? ''),
    ja3Hash: (req.headers['x-ja3'] as string | undefined) ?? null,
    screenBucket: '0x0',
    tzOffset: 0,
    langBucket: (req.headers['accept-language'] as string | undefined)?.slice(0, 5) ?? 'unknown',
    webglHash: null,
    colorDepth: 24,
  }
  return fp
}

function extractPowSolution(req: Request) {
  const challengeId = req.headers['x-tg-pow-challenge-id'] as string | undefined
  const answer = req.headers['x-tg-pow-answer'] as string | undefined
  const nonce = req.headers['x-tg-pow-nonce'] as string | undefined
  if (!challengeId || !answer || !nonce) return null
  return { challengeId, answer, nonce, computeTimeMs: 0 }
}

function isHighValue(path: string, highValuePaths: readonly string[]): boolean {
  return highValuePaths.some(p => path.startsWith(p))
}

function buildUnsignedResult(): PipelineResult {
  return {
    decision: 'ALLOW_PARTIAL',
    trustScore: 0.1,
    sessionId: '',
    clusterId: null,
    powChallenge: null,
    remainingTokens: 0,
  }
}

function hashString(s: string): string {
  // Cap at 512 chars — prevents DoS via giant User-Agent headers
  const str = s.length > 512 ? s.slice(0, 512) : s
  let h = 0x811c9dc5
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i)
    h = Math.imul(h, 0x01000193) >>> 0
  }
  return h.toString(16)
}
