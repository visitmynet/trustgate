/**
 * TrustGate content gating for Next.js App Router.
 *
 * Next.js middleware runs at the Edge and cannot attach data to the request
 * object for route handlers. Instead, TrustGate middleware forwards the trust
 * score as a request header (`x-tg-trust-score`) so server components and
 * API routes can resolve a content tier from it.
 *
 * Setup — forward headers in middleware.ts:
 *   import { createNextMiddleware } from '@trustgate/server/next'
 *   export const middleware = createNextMiddleware({ ... })
 *
 * Usage in a Server Component or Route Handler:
 *   import { headers } from 'next/headers'
 *   import { resolveNextContentTier } from '@trustgate/server/content/next'
 *
 *   export default async function ArticlePage() {
 *     const tier = resolveNextContentTier(await headers(), [
 *       { key: 'full',    minScore: 0.65 },
 *       { key: 'preview', minScore: 0.40 },
 *       { key: 'teaser',  minScore: 0.00 },
 *     ])
 *     const article = await db.getArticle(id)
 *     return <Article content={article[tier?.key ?? 'teaser']} />
 *   }
 *
 * Usage in a Route Handler (app/api/article/route.ts):
 *   import { NextRequest } from 'next/server'
 *   import { resolveNextContentTier } from '@trustgate/server/content/next'
 *
 *   export async function GET(request: NextRequest) {
 *     const tier = resolveNextContentTier(request.headers, [
 *       { key: 'full',    minScore: 0.65 },
 *       { key: 'preview', minScore: 0.40 },
 *       { key: 'teaser',  minScore: 0.00 },
 *     ])
 *     ...
 *   }
 */

import { resolveContentTier } from './gate.js'
import type { ContentTierDef, ResolvedContentTier } from './gate.js'

export type { ContentTierDef, ResolvedContentTier }

// ─── Header name TrustGate middleware writes ──────────────────────────────────

const TRUST_SCORE_HEADER = 'x-tg-trust-score'
const DECISION_HEADER    = 'x-tg-decision'

// ─── Headers interface (compatible with Next.js Headers and ReadonlyHeaders) ──

/** Minimal headers interface — compatible with NextRequest.headers, Headers, and next/headers. */
export interface TrustGateHeaders {
  get(name: string): string | null
}

// ─── Resolver ─────────────────────────────────────────────────────────────────

/**
 * Resolve a content tier from Next.js request/response headers.
 *
 * Reads the `x-tg-trust-score` header set by TrustGate middleware and maps
 * it to a site-defined tier. Works in Server Components (`await headers()`),
 * Route Handlers (`request.headers`), and Server Actions.
 *
 * @param headers - The headers object from `next/headers` or `NextRequest`.
 * @param tiers   - Tier definitions (same format as Express contentGate).
 * @returns The matched tier, or null if score is missing / below all thresholds.
 *
 * @example
 * // Server Component
 * import { headers } from 'next/headers'
 * const tier = resolveNextContentTier(await headers(), [
 *   { key: 'full',    minScore: 0.65 },
 *   { key: 'preview', minScore: 0.40 },
 *   { key: 'teaser',  minScore: 0.00 },
 * ])
 * const key = tier?.key ?? 'teaser'
 */
export function resolveNextContentTier<K extends string>(
  headers: TrustGateHeaders,
  tiers: readonly ContentTierDef<K>[],
): ResolvedContentTier<K> | null {
  const raw = headers.get(TRUST_SCORE_HEADER)
  if (!raw) return null

  const trustScore = parseFloat(raw)
  if (Number.isNaN(trustScore)) return null

  // If decision is DENY, never grant a tier regardless of score
  const decision = headers.get(DECISION_HEADER)
  if (decision === 'DENY') return null

  return resolveContentTier(trustScore, tiers)
}

/**
 * Extract the raw trust score from headers, or return a default.
 * Use when you need the score directly without tier resolution.
 *
 * @example
 * const score = getTrustScore(request.headers)  // e.g. 0.72
 */
export function getTrustScore(headers: TrustGateHeaders, defaultScore = 0): number {
  const raw = headers.get(TRUST_SCORE_HEADER)
  if (!raw) return defaultScore
  const parsed = parseFloat(raw)
  return Number.isNaN(parsed) ? defaultScore : parsed
}

/**
 * Enforce a minimum tier in a Next.js handler by returning an appropriate
 * Response when the content tier is below the required threshold.
 *
 * @example
 * export async function GET(request: NextRequest) {
 *   const tier = requireNextTier(request.headers, 'full', [
 *     { key: 'full',    minScore: 0.65 },
 *     { key: 'preview', minScore: 0.40 },
 *     { key: 'teaser',  minScore: 0.00 },
 *   ])
 *   if (tier instanceof Response) return tier   // 403
 *   // tier.key === 'full'
 * }
 */
export function requireNextTier<K extends string>(
  headers: TrustGateHeaders,
  requiredKey: K,
  tiers: readonly ContentTierDef<K>[],
): ResolvedContentTier<K> | Response {
  const tier = resolveNextContentTier(headers, tiers)
  if (!tier) {
    return new Response(
      JSON.stringify({ error: 'access_denied' }),
      { status: 403, headers: { 'Content-Type': 'application/json' } },
    )
  }

  const sorted = [...tiers].sort((a, b) => b.minScore - a.minScore)
  const requiredDef = sorted.find(t => t.key === requiredKey)
  if (!requiredDef) {
    throw new Error(`[TrustGate] requireNextTier: unknown tier key "${requiredKey}"`)
  }

  if (tier.trustScore < requiredDef.minScore) {
    return new Response(
      JSON.stringify({ error: 'access_denied', trustScore: tier.trustScore }),
      { status: 403, headers: { 'Content-Type': 'application/json' } },
    )
  }

  return tier
}
