/**
 * TrustGate content gating for Fastify.
 *
 * Usage:
 *   fastify.get('/article/:id',
 *     {
 *       preHandler: [
 *         contentGateHook({
 *           tiers: [
 *             { key: 'full',    minScore: 0.65 },
 *             { key: 'preview', minScore: 0.40 },
 *             { key: 'teaser',  minScore: 0.00 },
 *           ],
 *         }),
 *       ],
 *     },
 *     async (request, reply) => {
 *       const tier = request.contentTier!.key   // 'full' | 'preview' | 'teaser'
 *       reply.send(sliceArticle(article, tier))
 *     },
 *   )
 */

import type { FastifyRequest, FastifyReply, preHandlerHookHandler } from 'fastify'
import type { PipelineResult } from '@trustgate/core'
import { resolveContentTier } from './gate.js'
import type { ContentTierDef, ContentGateOptions, ResolvedContentTier } from './gate.js'

// ─── Augment Fastify Request ──────────────────────────────────────────────────

declare module 'fastify' {
  interface FastifyRequest {
    /** TrustGate pipeline result, set by trustgatePlugin. */
    trustgate?: PipelineResult
    /**
     * Content tier resolved by contentGateHook().
     * Present only when the hook is registered for the route.
     */
    contentTier?: ResolvedContentTier
  }
}

// ─── Re-export shared types ───────────────────────────────────────────────────

export type { ContentTierDef, ContentGateOptions, ResolvedContentTier }

// ─── Fastify preHandler Hook Factory ─────────────────────────────────────────

/**
 * Returns a Fastify `preHandler` hook that resolves a content tier from the
 * TrustGate pipeline result and attaches it to `request.contentTier`.
 *
 * **Requires `trustgatePlugin` to be registered first.**
 *
 * @example
 * fastify.get('/article/:id',
 *   {
 *     preHandler: [
 *       contentGateHook({
 *         tiers: [
 *           { key: 'full',    minScore: 0.65 },
 *           { key: 'preview', minScore: 0.40 },
 *           { key: 'teaser',  minScore: 0.00 },
 *         ],
 *       }),
 *     ],
 *   },
 *   async (request, reply) => {
 *     const tier = request.contentTier!
 *     reply.send(sliceArticle(article, tier.key))
 *   },
 * )
 */
export function contentGateHook<K extends string>(
  options: ContentGateOptions<K>,
): preHandlerHookHandler {
  const { tiers, onMissingPipeline = 'lowest', onDeny } = options

  if (tiers.length === 0) {
    throw new Error('[TrustGate] contentGateHook: tiers must not be empty')
  }

  const sorted = [...tiers].sort((a, b) => b.minScore - a.minScore)
  const lowestTier = sorted[sorted.length - 1]!

  async function deny(
    reply: FastifyReply,
    trustScore: number,
  ): Promise<void> {
    await reply.status(403).send({ error: 'access_denied', trustScore })
  }

  return async function contentGatePreHandler(
    request: FastifyRequest,
    reply: FastifyReply,
  ): Promise<void> {
    const pipeline = request.trustgate

    // ── TrustGate plugin not registered ─────────────────────────────────────
    if (!pipeline) {
      if (onMissingPipeline === 'error') {
        await reply.status(500).send({
          error: 'misconfiguration',
          detail: 'contentGateHook() must be used after trustgatePlugin is registered',
        })
        return
      }
      request.contentTier = {
        key: lowestTier.key as K,
        minScore: lowestTier.minScore,
        trustScore: 0,
        isFull: sorted.length === 1,
        isLowest: true,
      }
      return
    }

    // ── Hard DENY ────────────────────────────────────────────────────────────
    if (pipeline.decision === 'DENY') {
      if (onDeny) {
        // onDeny not supported in Fastify hook — caller must use custom preHandler
        await deny(reply, pipeline.trustScore)
      } else {
        await deny(reply, pipeline.trustScore)
      }
      return
    }

    // ── Resolve tier ─────────────────────────────────────────────────────────
    const resolved = resolveContentTier<K>(pipeline.trustScore, tiers)
    if (!resolved) {
      await deny(reply, pipeline.trustScore)
      return
    }

    request.contentTier = resolved as ResolvedContentTier
  }
}
