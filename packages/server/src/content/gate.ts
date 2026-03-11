/**
 * Content gating middleware and utilities for TrustGate.
 *
 * Enables progressive content disclosure based on trust score — high-trust
 * agents receive full content; low-trust agents receive degraded or teaser-only
 * responses. Site owners define tier names and thresholds to match their domain.
 *
 * Framework-agnostic core:
 *   resolveContentTier(score, tiers) → use anywhere
 *
 * Express middleware:
 *   app.get('/article/:id',
 *     trustgate(opts),
 *     contentGate({
 *       tiers: [
 *         { key: 'full',    minScore: 0.65 },
 *         { key: 'preview', minScore: 0.40 },
 *         { key: 'teaser',  minScore: 0.00 },
 *       ],
 *     }),
 *     (req, res) => {
 *       const tier = req.contentTier!   // 'full' | 'preview' | 'teaser'
 *       res.json(article[tier])
 *     },
 *   )
 */

import type { Request, Response, NextFunction } from 'express'

// ─── Types ────────────────────────────────────────────────────────────────────

/**
 * A single tier definition in the content gate.
 * Tiers are evaluated from highest to lowest minScore; first match wins.
 */
export interface ContentTierDef<K extends string = string> {
  /** Site-defined key returned to your route handler. */
  readonly key: K
  /**
   * Minimum trust score (inclusive) required to unlock this tier.
   * Range: [0, 1]. Use 0 for the catch-all / lowest tier.
   */
  readonly minScore: number
}

export interface ContentGateOptions<K extends string = string> {
  /**
   * Ordered list of tiers. Will be sorted descending by minScore automatically,
   * so definition order does not matter.
   *
   * Must include at least one tier. To serve content to all non-DENY requests,
   * add a catch-all tier with minScore: 0.
   *
   * @example
   * tiers: [
   *   { key: 'full',    minScore: 0.65 },
   *   { key: 'preview', minScore: 0.40 },
   *   { key: 'teaser',  minScore: 0.00 },
   * ]
   */
  readonly tiers: readonly ContentTierDef<K>[]

  /**
   * Behaviour when `req.trustgate` is absent (trustgate() middleware not
   * registered upstream of contentGate()).
   *
   * - 'lowest' (default): fall back to the lowest-minScore tier with score 0.
   * - 'error': respond 500 with a misconfiguration message.
   */
  readonly onMissingPipeline?: 'lowest' | 'error'

  /**
   * Custom handler invoked when:
   *   - The pipeline decision is DENY, or
   *   - The trust score is below all defined tier thresholds.
   *
   * Default: 403 JSON { error: 'access_denied', trustScore }
   */
  readonly onDeny?: (req: Request, res: Response) => void
}

/** Resolved content tier attached to `req.contentTier` by the middleware. */
export interface ResolvedContentTier<K extends string = string> {
  /** The matched tier key as defined by the site owner. */
  readonly key: K
  /** The minScore threshold of the matched tier. */
  readonly minScore: number
  /** The request's actual trust score. */
  readonly trustScore: number
  /** True when the highest-priority (highest minScore) tier was assigned. */
  readonly isFull: boolean
  /** True when the lowest-priority (lowest minScore) tier was assigned. */
  readonly isLowest: boolean
}

// ─── Augment Express Request ──────────────────────────────────────────────────

declare global {
  namespace Express {
    interface Request {
      /**
       * Content tier resolved by contentGate() middleware.
       * Present only when contentGate() is registered for the route.
       */
      contentTier?: ResolvedContentTier
    }
  }
}

// ─── Pure Resolver ────────────────────────────────────────────────────────────

/**
 * Resolve the content tier for a given trust score.
 *
 * Framework-agnostic — call this anywhere you have a trust score:
 * serverless functions, background workers, API routes, etc.
 *
 * Tiers are evaluated highest-to-lowest; the first tier whose minScore
 * is <= trustScore is returned.
 *
 * @returns The matched tier, or null if trustScore is below all thresholds.
 *
 * @example
 * const tier = resolveContentTier(0.72, [
 *   { key: 'full',    minScore: 0.65 },
 *   { key: 'preview', minScore: 0.40 },
 *   { key: 'teaser',  minScore: 0.00 },
 * ])
 * // → { key: 'full', minScore: 0.65, trustScore: 0.72, isFull: true, isLowest: false }
 */
export function resolveContentTier<K extends string>(
  trustScore: number,
  tiers: readonly ContentTierDef<K>[],
): ResolvedContentTier<K> | null {
  if (tiers.length === 0) return null

  const sorted = [...tiers].sort((a, b) => b.minScore - a.minScore)
  const matched = sorted.find(t => trustScore >= t.minScore)
  if (!matched) return null

  return {
    key: matched.key,
    minScore: matched.minScore,
    trustScore,
    isFull: matched === sorted[0],
    isLowest: matched === sorted[sorted.length - 1],
  }
}

// ─── Express Middleware Factory ───────────────────────────────────────────────

/**
 * Express middleware that resolves a content tier from the TrustGate pipeline
 * result and attaches it to `req.contentTier`.
 *
 * **Must be mounted AFTER `trustgate()` middleware.**
 *
 * @example
 * app.get('/article/:id',
 *   trustgate(opts),
 *   contentGate({
 *     tiers: [
 *       { key: 'full',    minScore: 0.65 },
 *       { key: 'preview', minScore: 0.40 },
 *       { key: 'teaser',  minScore: 0.00 },
 *     ],
 *   }),
 *   async (req, res) => {
 *     const article = await db.getArticle(req.params.id)
 *     const tier    = req.contentTier!.key   // 'full' | 'preview' | 'teaser'
 *     res.json(sliceArticle(article, tier))
 *   },
 * )
 */
export function contentGate<K extends string>(
  options: ContentGateOptions<K>,
) {
  const { tiers, onMissingPipeline = 'lowest', onDeny } = options

  if (tiers.length === 0) {
    throw new Error('[TrustGate] contentGate: tiers must not be empty')
  }

  const sorted = [...tiers].sort((a, b) => b.minScore - a.minScore)
  const lowestTier = sorted[sorted.length - 1]!

  function deny(req: Request, res: Response, trustScore: number): void {
    if (onDeny) {
      onDeny(req, res)
    } else {
      res.status(403).json({ error: 'access_denied', trustScore })
    }
  }

  return function contentGateMiddleware(
    req: Request,
    res: Response,
    next: NextFunction,
  ): void {
    const pipeline = req.trustgate

    // ── TrustGate pipeline not found ────────────────────────────────────────
    if (!pipeline) {
      if (onMissingPipeline === 'error') {
        res.status(500).json({
          error: 'misconfiguration',
          detail: 'contentGate() must be mounted after trustgate() middleware',
        })
        return
      }
      // Fall back to lowest tier — fail open, never crash the app
      req.contentTier = {
        key: lowestTier.key as K,
        minScore: lowestTier.minScore,
        trustScore: 0,
        isFull: sorted.length === 1,
        isLowest: true,
      }
      next()
      return
    }

    // ── Hard DENY from pipeline → no tier regardless of thresholds ───────────
    if (pipeline.decision === 'DENY') {
      deny(req, res, pipeline.trustScore)
      return
    }

    // ── Resolve tier from live trust score ───────────────────────────────────
    const resolved = resolveContentTier<K>(pipeline.trustScore, tiers)
    if (!resolved) {
      // Score is below all thresholds — treat as deny
      deny(req, res, pipeline.trustScore)
      return
    }

    req.contentTier = resolved as ResolvedContentTier
    next()
  }
}
