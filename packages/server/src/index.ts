export { trustgate } from './middleware/express.js'
export type { TrustGateExpressOptions } from './middleware/express.js'
export { createRedisStore } from './storage/redis.js'
export { runPipeline } from './pipeline/verifier.js'

// ─── Federation ──────────────────────────────────────────────────────────────

export {
  issueTrustVoucher,
  verifyTrustVoucher,
} from './federation/voucher.js'
export type {
  FederationConfig,
  FederatedSite,
  VoucherPayload,
  SignedVoucher,
  VerifiedVoucher,
} from './federation/voucher.js'

// ─── Content Gating ───────────────────────────────────────────────────────────

/** Framework-agnostic: resolve a content tier from a trust score. */
export { resolveContentTier, contentGate } from './content/gate.js'
export type {
  ContentTierDef,
  ContentGateOptions,
  ResolvedContentTier,
} from './content/gate.js'

/** Fastify: preHandler hook for content gating. */
export { contentGateHook } from './content/fastify.js'

/** Next.js App Router: resolve content tier from forwarded headers. */
export {
  resolveNextContentTier,
  getTrustScore,
  requireNextTier,
} from './content/next.js'
export type { TrustGateHeaders } from './content/next.js'
