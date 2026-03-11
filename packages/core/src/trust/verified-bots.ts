/**
 * Verified bot detection — pre-trust allowlist for known good crawlers.
 *
 * Well-known, policy-respecting crawlers (Googlebot, GPTBot, ClaudeBot, etc.)
 * are granted immediate trust and bypass the full pipeline. This prevents
 * legitimate indexing and AI partners from hitting PoW or rate limits.
 *
 * Detection is UA-pattern based (zero I/O, sub-microsecond).
 * IP range verification is NOT done here — it requires DNS round-trips.
 * If you need IP verification, use `verifiedBots.requireIpVerification: true`
 * and implement a DNS pre-filter at your load balancer.
 *
 * Impersonation note:
 *   Faking a bot UA to bypass TrustGate is auditable and legally risky for
 *   the attacker. Real scrapers avoid impersonating major crawlers for this
 *   reason. Accept this as a reasonable trade-off.
 *
 * Sources:
 *   - developers.google.com/search/docs/crawling-indexing/verifying-googlebot
 *   - platform.openai.com/docs/gptbot
 *   - docs.anthropic.com/en/api/ip-addresses
 */

import type { VerifiedBotsConfig } from '../types/index.js'

// ─── Bot Definitions ──────────────────────────────────────────────────────────

export interface VerifiedBotDef {
  /** Display name for dashboard and logging. */
  readonly name: string
  /** Owning organization. */
  readonly org: string
  /** User-Agent substrings — ANY match → verified. Case-sensitive. */
  readonly uaPatterns: readonly string[]
  /** Published IP range reference URL (for manual verification docs). */
  readonly ipRangeUrl?: string
  /**
   * Default trust band when verified.
   * 'FULL'    → ALLOW_FULL — recommended for search engines
   * 'PARTIAL' → ALLOW_PARTIAL — recommended for AI training crawlers
   */
  readonly trustBand: 'FULL' | 'PARTIAL'
}

const BUILT_IN_BOTS: readonly VerifiedBotDef[] = [
  // ── Search Engines ───────────────────────────────────────────────────────────
  {
    name: 'Googlebot',
    org: 'Google',
    uaPatterns: ['Googlebot/', 'Google-InspectionTool', 'Googlebot-Mobile'],
    ipRangeUrl: 'https://developers.google.com/search/apis/ipranges/googlebot.json',
    trustBand: 'FULL',
  },
  {
    name: 'Googlebot-Image',
    org: 'Google',
    uaPatterns: ['Googlebot-Image/', 'Googlebot-Video/', 'Google-Read-Aloud'],
    trustBand: 'FULL',
  },
  {
    name: 'Bingbot',
    org: 'Microsoft',
    uaPatterns: ['bingbot/', 'BingPreview/'],
    ipRangeUrl: 'https://www.bing.com/toolbox/bingbot.json',
    trustBand: 'FULL',
  },
  {
    name: 'DuckDuckBot',
    org: 'DuckDuckGo',
    uaPatterns: ['DuckDuckBot/'],
    trustBand: 'FULL',
  },
  {
    name: 'Yahoo-Slurp',
    org: 'Yahoo',
    uaPatterns: ['Yahoo! Slurp'],
    trustBand: 'FULL',
  },
  {
    name: 'Yandexbot',
    org: 'Yandex',
    uaPatterns: ['YandexBot/', 'YandexImages/'],
    trustBand: 'FULL',
  },
  {
    name: 'Applebot',
    org: 'Apple',
    uaPatterns: ['Applebot/'],
    ipRangeUrl: 'https://support.apple.com/en-us/111900',
    trustBand: 'FULL',
  },

  // ── AI Crawlers ───────────────────────────────────────────────────────────────
  {
    name: 'GPTBot',
    org: 'OpenAI',
    uaPatterns: ['GPTBot/'],
    ipRangeUrl: 'https://openai.com/gptbot-ranges.txt',
    trustBand: 'PARTIAL',   // AI training — partial by default, site can override to FULL
  },
  {
    name: 'ChatGPT-User',
    org: 'OpenAI',
    uaPatterns: ['ChatGPT-User/'],
    trustBand: 'PARTIAL',
  },
  {
    name: 'ClaudeBot',
    org: 'Anthropic',
    uaPatterns: ['ClaudeBot/', 'Claude-Web/'],
    ipRangeUrl: 'https://docs.anthropic.com/en/api/ip-addresses',
    trustBand: 'PARTIAL',
  },
  {
    name: 'PerplexityBot',
    org: 'Perplexity AI',
    uaPatterns: ['PerplexityBot/'],
    trustBand: 'PARTIAL',
  },
  {
    name: 'Amazonbot',
    org: 'Amazon',
    uaPatterns: ['Amazonbot/'],
    trustBand: 'PARTIAL',
  },
  {
    name: 'FacebookBot',
    org: 'Meta',
    uaPatterns: ['facebookexternalhit/', 'FacebookBot/'],
    trustBand: 'FULL',
  },
  {
    name: 'Twitterbot',
    org: 'X (Twitter)',
    uaPatterns: ['Twitterbot/'],
    trustBand: 'FULL',
  },
  {
    name: 'LinkedInBot',
    org: 'LinkedIn',
    uaPatterns: ['LinkedInBot/'],
    trustBand: 'FULL',
  },

  // ── Uptime / Monitoring ───────────────────────────────────────────────────────
  {
    name: 'UptimeRobot',
    org: 'UptimeRobot',
    uaPatterns: ['UptimeRobot/'],
    trustBand: 'FULL',
  },
]

// ─── Config ───────────────────────────────────────────────────────────────────
// VerifiedBotsConfig is defined in ../types/index.ts to avoid circular imports.
// Re-export it here so callers can import from a single location.
export type { VerifiedBotsConfig } from '../types/index.js'

// ─── Result Types ─────────────────────────────────────────────────────────────

export interface VerifiedBotMatch {
  readonly isVerifiedBot: true
  readonly bot: VerifiedBotDef
  /** Effective trust band after applying any configured overrides. */
  readonly trustBand: 'FULL' | 'PARTIAL'
}

export interface NotVerifiedBot {
  readonly isVerifiedBot: false
}

export type BotDetectionResult = VerifiedBotMatch | NotVerifiedBot

// ─── Detection ────────────────────────────────────────────────────────────────

/**
 * Detect whether a User-Agent string belongs to a known, trusted crawler.
 *
 * O(n) over the bot list but the list is small (~20 entries) and checked
 * on every request — no I/O, no async, safe to call inline.
 *
 * @example
 * const result = detectVerifiedBot('Googlebot/2.1 (+http://www.google.com/bot.html)')
 * if (result.isVerifiedBot) {
 *   // result.bot.name   → 'Googlebot'
 *   // result.trustBand  → 'FULL'
 * }
 */
export function detectVerifiedBot(
  userAgent: string | null | undefined,
  config: VerifiedBotsConfig = {},
): BotDetectionResult {
  if (config.enabled === false) return { isVerifiedBot: false }
  if (!userAgent)               return { isVerifiedBot: false }

  const allBots = config.custom
    ? [...BUILT_IN_BOTS, ...config.custom]
    : BUILT_IN_BOTS

  for (const bot of allBots) {
    if (!bot.uaPatterns.some(p => userAgent.includes(p))) continue

    const override = config.overrides?.[bot.name]
    if (override === 'DENY') return { isVerifiedBot: false }

    const trustBand = (override ?? bot.trustBand) as 'FULL' | 'PARTIAL'
    return { isVerifiedBot: true, bot, trustBand }
  }

  return { isVerifiedBot: false }
}

/** Return all built-in bot definitions (for dashboard display / docs). */
export function getBuiltInBots(): readonly VerifiedBotDef[] {
  return BUILT_IN_BOTS
}
