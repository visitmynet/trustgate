/**
 * Fingerprint entropy analysis — anti-detect browser detection.
 *
 * Anti-detect browsers (Multilogin, GoLogin, Kameleo) replace real fingerprints
 * with plausible-looking values, but the randomization itself has tells:
 *
 *   1. Critical fields (WebGL, JA3) missing — stripped by headless/server bots
 *   2. Everything at safe defaults — anti-detect browser's shipped profile
 *   3. Implausible combinations — e.g. modern UA + null WebGL in a real browser
 *
 * The suspicion score feeds into the trust pipeline as a penalty and
 * determines whether a session is routed to PoW earlier.
 *
 * Sources:
 *   - github.com/niespodd/browser-fingerprinting (anti-detect analysis)
 *   - FPMON (2023): fingerprint anti-detection behavioural tells
 */

import type { FingerprintVector } from '../types/index.js'

// ─── Types ────────────────────────────────────────────────────────────────────

export interface FingerprintEntropyResult {
  /**
   * Suspicion score ∈ [0, 1].
   * 0 = looks like a real browser.
   * 1 = strong anti-detect / headless signals.
   */
  readonly suspicionScore: number
  /** Machine-readable reason codes for logging and dashboard display. */
  readonly reasons: readonly string[]
}

// ─── Common defaults that anti-detect browsers ship as "safe" profiles ─────────

const ANTIDETECT_DEFAULT_SCREENS = new Set(['0x0', 'null', ''])
const ANTIDETECT_DEFAULT_LANGS   = new Set(['en-US', 'en', 'unknown', ''])

// ─── Analysis ────────────────────────────────────────────────────────────────

/**
 * Analyse a fingerprint vector for signs of anti-detect browser usage.
 *
 * @example
 * const { suspicionScore, reasons } = analyzeFingerprintEntropy(fp)
 * // suspicionScore 0.65 → 'has_ja3_missing_webgl', 'all_fields_at_defaults'
 */
export function analyzeFingerprintEntropy(
  fp: Partial<FingerprintVector>,
): FingerprintEntropyResult {
  const reasons: string[] = []
  let suspicion = 0

  const hasJa3    = fp.ja3Hash != null
  const hasWebgl  = fp.webglHash != null
  const hasUa     = fp.uaHash != null && fp.uaHash !== ''

  // ── 1. Missing critical fields ───────────────────────────────────────────────
  // Real browsers almost always expose JA3 and WebGL.
  // Both missing → server-side scraper or hard-stripped headless browser.
  if (!hasJa3 && !hasWebgl) {
    suspicion += 0.30
    reasons.push('missing_ja3_and_webgl')
  } else if (!hasJa3) {
    suspicion += 0.10
    reasons.push('missing_ja3')
  } else if (!hasWebgl) {
    suspicion += 0.10
    reasons.push('missing_webgl')
  }

  // ── 2. Implausible combination ───────────────────────────────────────────────
  // Has a TLS fingerprint (real TCP connection) but no WebGL renderer.
  // In a genuine browser this combination is near-impossible.
  if (hasJa3 && !hasWebgl && hasUa) {
    suspicion += 0.15
    reasons.push('has_ja3_missing_webgl')
  }

  // ── 3. Anti-detect "safe default" profile detection ──────────────────────────
  // Thousands of anti-detect browser users share identical default profiles.
  // Individually each value looks plausible; together they are a fingerprint.
  const isDefaultScreen  = ANTIDETECT_DEFAULT_SCREENS.has(fp.screenBucket ?? '')
  const isDefaultLang    = ANTIDETECT_DEFAULT_LANGS.has(fp.langBucket ?? '')
  const isDefaultTz      = fp.tzOffset === 0 || fp.tzOffset == null
  const isDefaultColor   = fp.colorDepth === 24 || fp.colorDepth == null

  const defaultFieldCount = [isDefaultScreen, isDefaultLang, isDefaultTz, isDefaultColor]
    .filter(Boolean).length

  if (defaultFieldCount === 4) {
    // Every readable field is at its "safe default" — classic anti-detect profile
    suspicion += 0.30
    reasons.push('all_fields_at_defaults')
  } else if (defaultFieldCount === 3) {
    suspicion += 0.12
    reasons.push('most_fields_at_defaults')
  }

  // ── 4. Screen bucket sanity ──────────────────────────────────────────────────
  // Screen bucket "0x0" means the server-side code never received a real value.
  // This happens with CLI scrapers, non-browser fetches, and some headless setups.
  if (isDefaultScreen) {
    suspicion += 0.10
    reasons.push('default_screen_bucket')
  }

  return {
    suspicionScore: Math.min(1, suspicion),
    reasons,
  }
}

/**
 * Convert fingerprint suspicion score to a trust penalty.
 *
 * Penalty is scaled so that:
 *   suspicion 0.0 → penalty 0.0 (no impact)
 *   suspicion 0.5 → penalty 0.5
 *   suspicion 1.0 → penalty 1.2 (enough to push most sessions to PoW/DENY)
 *
 * Applied additively with cluster penalty in the trust formula.
 */
export function fingerprintSuspicionPenalty(suspicionScore: number): number {
  return suspicionScore * 1.2
}
