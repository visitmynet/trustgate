// ─── Agent Identity ────────────────────────────────────────────────────────────

/** Ephemeral Ed25519 public key, base64url-encoded. Rotates every 24h. */
export type PublicKeyB64 = string

/** Unique session ID derived from public key + site key + timestamp epoch. */
export type SessionId = string

/** Cluster ID assigned by LSH fingerprint grouping. */
export type ClusterId = string

/** Site key issued when embedding TrustGate on a website. */
export type SiteKey = string

// ─── Trust Score ───────────────────────────────────────────────────────────────

/**
 * Continuous trust score in [0, 1].
 * T = σ(Σ wᵢfᵢ - C_cluster)
 * where σ is the logistic function.
 */
export type TrustScore = number

/** Thresholds that govern content unlock decisions. */
export interface TrustThresholds {
  /** Below this → deny / serve degraded response. Default: 0.20 */
  readonly deny: number
  /** Below this → require PoW before proceeding. Default: 0.45 */
  readonly pow: number
  /** Below this → tier-1 content only (no full unlock). Default: 0.65 */
  readonly partial: number
  /** Above this → full unlock + fast refill. Default: 0.80 */
  readonly full: number
}

export const DEFAULT_TRUST_THRESHOLDS: TrustThresholds = {
  deny: 0.20,
  pow: 0.45,
  partial: 0.65,
  full: 0.80,
}

// ─── Behavioral Signals ────────────────────────────────────────────────────────

/**
 * Behavioral signal batch sent from client to server every 5–10 seconds.
 * Signed by the client's ephemeral key to prevent tampering.
 */
export interface BehavioralBatch {
  readonly sessionId: SessionId
  readonly timestamp: number          // unix ms
  readonly windowMs: number           // duration this batch covers
  readonly signals: BehavioralSignals
  readonly signature: string          // Ed25519 sig over canonical JSON
}

export interface BehavioralSignals {
  /** Scroll: entropy of inter-event deltas. High entropy = human-like. */
  readonly scrollEntropyBits: number
  /** Mouse: mean absolute jerk (3rd derivative of position). */
  readonly mouseJerkMean: number
  /** Mouse: variance of acceleration magnitudes. */
  readonly mouseAccelVariance: number
  /** Keyboard: inter-keystroke timing coefficient of variation. */
  readonly keystrokeCv: number
  /** Request: coefficient of variation of inter-arrival times. */
  readonly requestIatCv: number
  /** Navigation: number of unique endpoint types visited this window. */
  readonly endpointDiversity: number
  /** Dwell: total ms of active viewport focus. */
  readonly dwellMs: number
  /** Whether the session has ever solved a PoW challenge. */
  readonly hasSolvedPow: boolean
}

// ─── Feature Vector ────────────────────────────────────────────────────────────

/**
 * Normalized feature vector used for trust computation and ML scoring.
 * Each value is in [0, 1].
 */
export interface FeatureVector {
  readonly f_scrollEntropy: number    // weight: 0.18
  readonly f_mouseJerk: number        // weight: 0.12
  readonly f_mouseAccel: number       // weight: 0.10
  readonly f_keystrokeCv: number      // weight: 0.10
  readonly f_requestIatCv: number     // weight: 0.15
  readonly f_endpointDiversity: number // weight: 0.12
  readonly f_sessionAge: number       // weight: 0.10 (older = more trusted)
  readonly f_powHistory: number       // weight: 0.08 (has solved PoW = +trust)
  readonly f_tlsConsistency: number   // weight: 0.05
}

export const FEATURE_WEIGHTS: Readonly<Record<keyof FeatureVector, number>> = {
  f_scrollEntropy: 0.18,
  f_mouseJerk: 0.12,
  f_mouseAccel: 0.10,
  f_keystrokeCv: 0.10,
  f_requestIatCv: 0.15,
  f_endpointDiversity: 0.12,
  f_sessionAge: 0.10,
  f_powHistory: 0.08,
  f_tlsConsistency: 0.05,
}

// ─── Session State ─────────────────────────────────────────────────────────────

/** Full session state stored in Redis. */
export interface SessionState {
  readonly sessionId: SessionId
  readonly siteKey: SiteKey
  readonly publicKey: PublicKeyB64
  readonly clusterId: ClusterId | null
  readonly createdAt: number       // unix ms
  readonly lastSeenAt: number      // unix ms
  readonly requestCount: number
  readonly trustScore: TrustScore
  readonly tokenBucket: TokenBucketState
  readonly reputation: ReputationState
  readonly signals: Partial<BehavioralSignals>
}

// ─── Rate Limiting ─────────────────────────────────────────────────────────────

export interface TokenBucketState {
  /** Current token count. */
  tokens: number
  /** Max tokens (capacity). */
  capacity: number
  /** Tokens added per second. Scales with trust score. */
  refillRate: number
  /** Last refill timestamp (unix ms). */
  lastRefillAt: number
}

export interface RateLimitConfig {
  /** Capacity for fully-trusted sessions. */
  readonly trustedCapacity: number
  /** Capacity for untrusted/new sessions. */
  readonly untrustedCapacity: number
  /** Base refill rate (tokens/sec) for trusted sessions. */
  readonly trustedRefillRate: number
  /** Base refill rate (tokens/sec) for untrusted sessions. */
  readonly untrustedRefillRate: number
  /** Token cost per standard request. */
  readonly standardCost: number
  /** Token cost for high-value endpoints (e.g. full article). */
  readonly highValueCost: number
}

export const DEFAULT_RATE_LIMIT_CONFIG: RateLimitConfig = {
  trustedCapacity: 120,
  untrustedCapacity: 20,
  trustedRefillRate: 2.0,
  untrustedRefillRate: 0.2,
  standardCost: 1,
  highValueCost: 5,
}

// ─── Reputation ────────────────────────────────────────────────────────────────

/**
 * Long-term reputation stored in SQLite/PostgreSQL.
 * R_t = λ·R_{t-1} + (1-λ)·C_t
 */
export interface ReputationState {
  /** Exponentially smoothed reputation score in [0, 1]. */
  score: number
  /** Number of requests that contributed. */
  sampleCount: number
  /** Last compliance event timestamp (unix ms). */
  lastEventAt: number
}

export const REPUTATION_DECAY_FACTOR = 0.85   // λ

// ─── Proof of Work ─────────────────────────────────────────────────────────────

export interface PowChallenge {
  readonly challengeId: string
  readonly nonce: string           // random 16-byte hex
  readonly targetLeadingZeros: number  // difficulty D: find hash with D leading zero bits
  readonly algorithm: 'sha256'
  readonly issuedAt: number        // unix ms
  readonly expiresAt: number       // unix ms (typically +5 minutes)
}

export interface PowSolution {
  readonly challengeId: string
  readonly nonce: string
  readonly answer: string          // hex string of the preimage that satisfies target
  readonly computeTimeMs: number   // client reports solve time (informational)
}

// ─── Fingerprint & Clustering ──────────────────────────────────────────────────

export interface FingerprintVector {
  readonly ja3Hash: string | null   // TLS fingerprint
  readonly uaHash: string           // hashed user-agent
  readonly screenBucket: string     // bucketed screen dimensions
  readonly tzOffset: number
  readonly langBucket: string       // top 2 browser languages
  readonly webglHash: string | null // lightweight WebGL renderer hash
  readonly colorDepth: number
}

// ─── Request Context ───────────────────────────────────────────────────────────

/** Enriched request context passed through the middleware pipeline. */
export interface RequestContext {
  readonly sessionId: SessionId
  readonly siteKey: SiteKey
  readonly publicKey: PublicKeyB64
  readonly signature: string
  readonly nonce: string
  readonly timestampMs: number
  readonly fingerprint: Partial<FingerprintVector>
  readonly path: string
  readonly isHighValueEndpoint: boolean
}

// ─── Pipeline Decision ─────────────────────────────────────────────────────────

export type Decision =
  | 'ALLOW_FULL'       // T >= thresholds.full
  | 'ALLOW_PARTIAL'    // thresholds.partial <= T < thresholds.full
  | 'REQUIRE_POW'      // thresholds.pow <= T < thresholds.partial
  | 'RATE_LIMITED'     // out of tokens
  | 'DENY'             // T < thresholds.deny or signature invalid

export interface PipelineResult {
  readonly decision: Decision
  readonly trustScore: TrustScore
  readonly sessionId: SessionId
  readonly clusterId: ClusterId | null
  readonly powChallenge: PowChallenge | null   // set when decision === 'REQUIRE_POW'
  readonly remainingTokens: number
  readonly debugInfo?: Record<string, unknown>  // only populated in debug mode
}

// ─── TrustGate Config ──────────────────────────────────────────────────────────

export interface TrustGateConfig {
  readonly siteKey: SiteKey
  readonly thresholds?: Partial<TrustThresholds>
  readonly rateLimiting?: Partial<RateLimitConfig>
  readonly debug?: boolean
  readonly highValuePaths?: readonly string[]  // paths that cost more tokens

  /**
   * Verified bot allowlist — pre-trust known crawlers (Google, OpenAI, etc.)
   * so they bypass the trust pipeline entirely.
   * Default: enabled with built-in bot definitions.
   */
  readonly verifiedBots?: VerifiedBotsConfig

  /**
   * Maximum age (ms) of a signed request before it is rejected.
   * Default: 30_000 (30 seconds).
   */
  readonly signatureMaxAgeMs?: number

  /**
   * How far ahead of the server's clock a client's timestamp may be (ms).
   * Protects mobile users on networks with clock skew without rejecting valid requests.
   * Default: 5_000 (5 seconds).
   */
  readonly clockSkewToleranceMs?: number

  /**
   * URL of the optional ML scoring sidecar (e.g. 'http://localhost:8181').
   * When set, the pipeline blends the ML model's trust score with the
   * weighted-sum scorer. Falls back to weighted-sum on timeout/error.
   * See packages/ml for setup instructions.
   */
  readonly mlServiceUrl?: string

  /**
   * Weight given to the ML model's score when blending with the weighted-sum scorer.
   * Range: 0–1. Default: 0.6 (60% ML, 40% weighted-sum).
   * Only relevant when mlServiceUrl is set.
   */
  readonly mlBlendWeight?: number

  /**
   * Hard timeout (ms) on Redis session GET operations.
   * If Redis is slow (high latency, not down), this prevents it from stalling
   * every request. On timeout, the pipeline creates a fresh cold-start session
   * for that request (under-trusts once) rather than hanging indefinitely.
   * Default: 100ms.
   */
  readonly redisTimeoutMs?: number
}

/**
 * Configuration for the verified bot allowlist.
 * Defined here (in core types) so TrustGateConfig can reference it without
 * a circular import back into trust/verified-bots.ts.
 */
export interface VerifiedBotsConfig {
  /** Enable verified bot detection. Default: true. */
  readonly enabled?: boolean
  /**
   * Additional custom bot definitions appended to the built-in list.
   * Full VerifiedBotDef shape is in @trustgate/core/trust/verified-bots.
   */
  readonly custom?: readonly {
    name: string
    org: string
    uaPatterns: readonly string[]
    trustBand: 'FULL' | 'PARTIAL'
    ipRangeUrl?: string
  }[]
  /** Override trust band per bot name. 'DENY' blocks the bot entirely. */
  readonly overrides?: Readonly<Record<string, 'FULL' | 'PARTIAL' | 'DENY'>>
}
