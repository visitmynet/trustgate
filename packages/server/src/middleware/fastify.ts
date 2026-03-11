/**
 * TrustGate Fastify Plugin
 *
 * Usage:
 *   import fastify from 'fastify'
 *   import { trustgatePlugin } from '@trustgate/server/fastify'
 *
 *   const app = fastify()
 *   await app.register(trustgatePlugin, {
 *     siteKey: process.env.TG_SITE_KEY!,
 *     redisUrl: process.env.REDIS_URL!,
 *   })
 */

import type { FastifyInstance, FastifyRequest, FastifyReply, FastifyPluginAsync } from 'fastify'
import fp from 'fastify-plugin'
import type { TrustGateConfig, PipelineResult } from '@trustgate/core'
import { createRedisStore } from '../storage/redis.js'
import { runPipeline } from '../pipeline/verifier.js'
import { handleBehavioralBatch } from '../pipeline/behavioral.js'
import { serveDashboard } from '../dashboard/serve.js'
import type { RedisStore } from '../storage/redis.js'

// ─── Augment Fastify types ─────────────────────────────────────────────────────

declare module 'fastify' {
  interface FastifyRequest {
    trustgate?: PipelineResult
  }
}

// ─── Options ──────────────────────────────────────────────────────────────────

export interface TrustGateFastifyOptions extends TrustGateConfig {
  redisUrl: string
  apiPath?: string
  dashboard?: {
    enabled?: boolean
    path?: string
    auth?: { user: string; pass: string }
  }
  onDecision?: (result: PipelineResult, req: FastifyRequest) => void
}

// ─── Plugin ───────────────────────────────────────────────────────────────────

const trustgatePluginFn: FastifyPluginAsync<TrustGateFastifyOptions> = async (
  fastify: FastifyInstance,
  options: TrustGateFastifyOptions,
) => {
  const store = createRedisStore(options.redisUrl)
  const apiPath = options.apiPath ?? '/api/trustgate'
  const dashPath = options.dashboard?.path ?? '/trustgate'
  const dashEnabled = options.dashboard?.enabled !== false

  // ── Dashboard route ─────────────────────────────────────────────────────────
  if (dashEnabled) {
    fastify.get(`${dashPath}*`, async (req: FastifyRequest, reply: FastifyReply) => {
      // Adapt Fastify req/reply to Express-like interface for serveDashboard
      const expressLike = adaptRequest(req)
      const expressReply = adaptReply(reply)
      await serveDashboard(expressLike as never, expressReply as never, store, options as never)
    })
  }

  // ── Behavioral endpoint ──────────────────────────────────────────────────────
  fastify.post(`${apiPath}/behavioral`, async (req: FastifyRequest, reply: FastifyReply) => {
    const expressLike = adaptRequest(req)
    const expressReply = adaptReply(reply)
    await handleBehavioralBatch(expressLike as never, expressReply as never, store, options)
  })

  // ── Main trust gate hook (runs on every request) ─────────────────────────────
  fastify.addHook('preHandler', async (req: FastifyRequest, reply: FastifyReply) => {
    // Skip dashboard and behavioral routes (already handled above)
    if (req.url.startsWith(dashPath) || req.url.startsWith(apiPath)) return

    const publicKey = req.headers['x-tg-public-key'] as string | undefined
    const signature = req.headers['x-tg-signature'] as string | undefined
    const nonce = req.headers['x-tg-nonce'] as string | undefined
    const timestampStr = req.headers['x-tg-timestamp'] as string | undefined

    if (!publicKey || !signature || !nonce || !timestampStr) {
      req.trustgate = buildUnsignedResult()
      reply.header('X-TG-Trust-Score', '0.10')
      return
    }

    try {
      const timestampMs = parseInt(timestampStr, 10)
      if (isNaN(timestampMs)) {
        await reply.status(400).send({ error: 'invalid_timestamp' })
        return reply
      }

      const ctx = {
        sessionId: '',
        siteKey: options.siteKey,
        publicKey,
        signature,
        nonce,
        timestampMs,
        fingerprint: {
          uaHash: fnv1a(req.headers['user-agent'] ?? ''),
          langBucket: (req.headers['accept-language'] as string | undefined)?.slice(0, 5) ?? 'unknown',
          ja3Hash: null, screenBucket: '0x0', tzOffset: 0, webglHash: null, colorDepth: 24,
        },
        path: req.url.split('?')[0]!,
        isHighValueEndpoint: (options.highValuePaths ?? []).some(p => req.url.startsWith(p)),
      }

      const result = await runPipeline(ctx, store, options)
      req.trustgate = result
      options.onDecision?.(result, req)

      reply.header('X-TG-Trust-Score', result.trustScore.toFixed(4))
      reply.header('X-TG-Decision', result.decision)

      switch (result.decision) {
        case 'ALLOW_FULL':
        case 'ALLOW_PARTIAL':
          return  // proceed

        case 'REQUIRE_POW': {
          // Check if solution is already present
          const cid = req.headers['x-tg-pow-challenge-id'] as string | undefined
          const ans = req.headers['x-tg-pow-answer'] as string | undefined
          const pn = req.headers['x-tg-pow-nonce'] as string | undefined
          if (cid && ans && pn) {
            const challenge = await store.consumePowChallenge(cid)
            if (challenge) {
              const { verifySolution } = await import('@trustgate/core')
              const ok = verifySolution(challenge, { challengeId: cid, nonce: pn, answer: ans, computeTimeMs: 0 })
              if (ok.valid) return
            }
          }
          await reply.status(402).send(result.powChallenge)
          return reply
        }

        case 'RATE_LIMITED':
          await reply.status(429).header('Retry-After', '60').send({ error: 'rate_limited' })
          return reply

        case 'DENY':
          await reply.status(403).send({ error: 'access_denied' })
          return reply
      }
    } catch (err) {
      fastify.log.error({ err }, '[TrustGate] Pipeline error')
      // fail open
    }
  })
}

export const trustgatePlugin = fp(trustgatePluginFn, {
  fastify: '>=4.0.0',
  name: 'trustgate',
})

// ─── Helpers ──────────────────────────────────────────────────────────────────

function buildUnsignedResult(): PipelineResult {
  return { decision: 'ALLOW_PARTIAL', trustScore: 0.1, sessionId: '', clusterId: null, powChallenge: null, remainingTokens: 0 }
}

function fnv1a(s: string): string {
  // Cap at 512 chars — prevents DoS via giant User-Agent headers
  const str = s.length > 512 ? s.slice(0, 512) : s
  let h = 0x811c9dc5
  for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193) >>> 0 }
  return h.toString(16)
}

// Thin adapters to reuse Express-oriented serveDashboard + handleBehavioralBatch
function adaptRequest(req: FastifyRequest) {
  const url = req.url ?? '/'
  const qIdx = url.indexOf('?')
  return {
    method: req.method,
    path: qIdx >= 0 ? url.slice(0, qIdx) : url,
    headers: req.headers,
    query: req.query ?? {},
    body: req.body,
    trustgate: req.trustgate,
    url,
  }
}

function adaptReply(reply: FastifyReply) {
  return {
    status: (code: number) => { reply.status(code); return adaptReply(reply) },
    json: (data: unknown) => reply.send(data),
    send: (data: unknown) => reply.send(data),
    setHeader: (k: string, v: string) => { reply.header(k, v); return adaptReply(reply) },
    end: () => reply.send(''),
  }
}
