/**
 * TrustGate Federation — Cross-site trust vouchers.
 *
 * An agent that has earned high trust on site A can carry a signed voucher
 * to site B. Site B verifies the signature using site A's published public key
 * and uses the voucher as a cold-start prior — the agent doesn't need to
 * re-prove itself from scratch.
 *
 * This is a voluntary, opt-in trust federation. No central authority.
 * No data leaves any site unless the site owner explicitly enables it.
 *
 * ─── Protocol ────────────────────────────────────────────────────────────────
 *
 *   1. Site A generates a signing keypair:
 *        npx @trustgate/server generate-key --with-signing-key
 *
 *   2. Site A publishes its public key:
 *        - At /.well-known/trustgate.json (auto-served if configured)
 *        - OR manually shared with federation partner sites
 *
 *   3. When an agent's trust on site A reaches federation threshold (default 0.75):
 *        Site A issues a signed TrustVoucher to the agent.
 *        The agent's browser SDK stores it in IndexedDB.
 *
 *   4. When that agent visits site B:
 *        Client sends voucher in X-TG-Trust-Voucher header.
 *        Site B verifies the Ed25519 signature against site A's public key.
 *        If valid, site B bootstraps trust from the voucher score.
 *
 * ─── Voucher Format ──────────────────────────────────────────────────────────
 *
 *   base64url(JSON payload) + "." + base64url(Ed25519 signature)
 *
 *   Payload:
 *   {
 *     sub:  string,     // agent's session public key (b64url)
 *     iss:  string,     // issuing site key (tg_live_xxx)
 *     ipk:  string,     // issuing site's Ed25519 public key (b64url)
 *     tbs:  number,     // trust band score (0–1) at time of issuance
 *     iat:  number,     // issued-at unix ms
 *     exp:  number,     // expiry unix ms
 *   }
 *
 * ─── Security Properties ─────────────────────────────────────────────────────
 *
 *   - Tamper-proof: Ed25519 signature over entire payload
 *   - Replay-limited: expiry timestamp + session public key binding
 *   - Non-transferable: voucher is bound to the agent's session public key;
 *     another agent presenting this voucher will have a different public key
 *     in their TrustGate headers → binding mismatch → rejected
 *   - Privacy-preserving: voucher contains no PII, just a trust band score
 *     and the agent's own public key (which they already present on every req)
 */

import { signChallenge, verifySignature } from '@trustgate/core'
import type { RedisStore } from '../storage/redis.js'

// ─── Types ────────────────────────────────────────────────────────────────────

export interface VoucherPayload {
  /** Agent's session public key (b64url) — binds voucher to this agent. */
  readonly sub: string
  /** Issuing site key (tg_live_xxx). */
  readonly iss: string
  /** Issuing site's Ed25519 public key (b64url) — for signature verification. */
  readonly ipk: string
  /** Trust band score ∈ [0, 1] at time of issuance. */
  readonly tbs: number
  /** Issued-at timestamp (unix ms). */
  readonly iat: number
  /** Expiry timestamp (unix ms). */
  readonly exp: number
}

/** A signed trust voucher — issued by one site, verified by another. */
export type SignedVoucher = string  // base64url(payload) + "." + base64url(sig)

export interface VerifiedVoucher {
  readonly valid: true
  readonly payload: VoucherPayload
  /** Effective trust score after applying the receiving site's discount factor. */
  readonly effectiveTrustScore: number
  /** Name of the trusted site that issued this voucher. */
  readonly issuerName: string
}

export interface InvalidVoucher {
  readonly valid: false
  readonly reason: string
}

export type VoucherVerificationResult = VerifiedVoucher | InvalidVoucher

// ─── Federation Config ────────────────────────────────────────────────────────

export interface FederatedSite {
  /** Human-readable name (for logging and dashboard). */
  readonly name: string
  /** The site's Ed25519 public key (b64url). Share this with partners. */
  readonly publicKey: string
  /**
   * Trust discount ∈ (0, 1] applied to the voucher's trust score.
   * Prevents blind full-trust from untested partners.
   * Default: 0.70 — agent gets 70% of the score they earned on the partner site.
   */
  readonly trustDiscount?: number
}

export interface FederationConfig {
  /**
   * This site's Ed25519 private key (b64url) for signing outbound vouchers.
   * Generate with: npx @trustgate/server generate-key --with-signing-key
   *
   * Keep this secret. Only the server needs it.
   */
  readonly signingPrivateKey: string

  /**
   * This site's Ed25519 public key (b64url).
   * Publish this at /.well-known/trustgate.json or share directly with partners.
   */
  readonly signingPublicKey: string

  /**
   * Minimum trust score required before issuing a voucher to an agent.
   * Default: 0.75
   */
  readonly voucherMinScore?: number

  /**
   * Voucher time-to-live in seconds.
   * Default: 86400 (24 hours)
   */
  readonly voucherTtlSeconds?: number

  /**
   * List of federated partner sites whose vouchers this site will accept.
   * Leave empty or omit to not accept any incoming vouchers.
   */
  readonly trustedSites?: readonly FederatedSite[]

  /**
   * Maximum number of vouchers to accept from any single issuer per hour.
   * Protects against a compromised partner site flooding us with vouchers.
   * Default: 500
   */
  readonly voucherMaxPerIssuerPerHour?: number
}

// ─── Issuance ─────────────────────────────────────────────────────────────────

/**
 * Issue a signed trust voucher for an agent session.
 *
 * Call this after a session reaches `voucherMinScore`.
 * Return the voucher to the client in the `X-TG-Trust-Voucher` response header.
 *
 * @example
 * const voucher = await issueTrustVoucher({
 *   sessionPublicKey: req.trustgate.sessionId,
 *   trustScore: req.trustgate.trustScore,
 *   siteKey: opts.siteKey,
 *   federation: opts.federation,
 * })
 * if (voucher) res.setHeader('X-TG-Trust-Voucher', voucher)
 */
export async function issueTrustVoucher(params: {
  sessionPublicKey: string
  trustScore: number
  siteKey: string
  federation: FederationConfig
}): Promise<SignedVoucher | null> {
  const { sessionPublicKey, trustScore, siteKey, federation } = params
  const minScore = federation.voucherMinScore ?? 0.75
  const ttl      = (federation.voucherTtlSeconds ?? 86_400) * 1000

  if (trustScore < minScore) return null

  const now: number = Date.now()
  const payload: VoucherPayload = {
    sub: sessionPublicKey,
    iss: siteKey,
    ipk: federation.signingPublicKey,
    tbs: parseFloat(trustScore.toFixed(4)),
    iat: now,
    exp: now + ttl,
  }

  const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url')
  const sigB64     = signChallenge(payloadB64, federation.signingPrivateKey)

  return `${payloadB64}.${sigB64}`
}

// ─── Verification ─────────────────────────────────────────────────────────────

/**
 * Verify an inbound trust voucher from a federated partner site.
 *
 * Called in the pipeline when `X-TG-Trust-Voucher` header is present.
 *
 * Checks:
 *   1. Structural validity (parseable)
 *   2. Expiry
 *   3. Session public key binding (voucher.sub must match current request's public key)
 *   4. Issuer is in the configured trusted sites list
 *   5. Ed25519 signature is valid
 *
 * @param voucher          The raw header value from X-TG-Trust-Voucher
 * @param sessionPublicKey The agent's current request public key (from X-TG-Public-Key)
 * @param trustedSites     Configured list of trusted federated partners
 */
export async function verifyTrustVoucher(
  voucher: string,
  sessionPublicKey: string,
  trustedSites: readonly FederatedSite[],
  store: RedisStore,
  limitPerHour = 500,
): Promise<VoucherVerificationResult> {
  // ── 1. Parse ──────────────────────────────────────────────────────────────
  const parts = voucher.split('.')
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { valid: false, reason: 'malformed_voucher' }
  }

  let payload: VoucherPayload
  try {
    payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8')) as VoucherPayload
  } catch {
    return { valid: false, reason: 'invalid_payload_json' }
  }

  // ── 2. Expiry ─────────────────────────────────────────────────────────────
  if (!payload.exp || Date.now() > payload.exp) {
    return { valid: false, reason: 'voucher_expired' }
  }

  // ── 3. Session binding ────────────────────────────────────────────────────
  // Voucher is bound to the agent's public key.
  // If someone else presents it, their X-TG-Public-Key won't match.
  if (payload.sub !== sessionPublicKey) {
    return { valid: false, reason: 'session_binding_mismatch' }
  }

  // ── 4. Issuer trust lookup ────────────────────────────────────────────────
  const issuerSite = trustedSites.find(s => s.publicKey === payload.ipk)
  if (!issuerSite) {
    return { valid: false, reason: 'issuer_not_trusted' }
  }

  // ── 5. Ed25519 signature verification ────────────────────────────────────
  const sigValid = verifySignature(parts[0], parts[1], payload.ipk)
  if (!sigValid) return { valid: false, reason: 'signature_invalid' }

  // ── 6. Per-issuer rate limit ──────────────────────────────────────────────
  // A compromised Site A could issue an unlimited flood of vouchers.
  // We cap acceptance at `limitPerHour` per issuer public key per hour.
  const withinLimit = await store.checkFederationVoucherRateLimit(payload.ipk, limitPerHour)
  if (!withinLimit) {
    return { valid: false, reason: 'issuer_rate_limit_exceeded' }
  }

  // ── 7. Apply discount ─────────────────────────────────────────────────────
  // Cap effective score at 0.70 regardless of configured discount —
  // federation trust should never grant immediate full access.
  const discount            = Math.min(issuerSite.trustDiscount ?? 0.70, 0.70)
  const effectiveTrustScore = parseFloat((payload.tbs * discount).toFixed(4))

  return {
    valid: true,
    payload,
    effectiveTrustScore,
    issuerName: issuerSite.name,
  }
}
