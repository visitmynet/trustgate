#!/usr/bin/env node
/**
 * TrustGate Site Key Generator
 *
 * Generates a cryptographically secure site key and (optionally) registers
 * it in Redis so your server accepts it immediately.
 *
 * Usage:
 *   npx @trustgate/server generate-key
 *   npx @trustgate/server generate-key --redis redis://localhost:6379
 *   npx @trustgate/server generate-key --redis $REDIS_URL --label "my-blog"
 */

import { randomBytes } from 'node:crypto'
import { createRedisStore } from '../storage/redis.js'

// ─── CLI argument parsing ─────────────────────────────────────────────────────

const args = process.argv.slice(2)

function getFlag(flag: string): string | null {
  const idx = args.indexOf(flag)
  return idx !== -1 && args[idx + 1] ? args[idx + 1]! : null
}

const redisUrl  = getFlag('--redis') ?? process.env['REDIS_URL'] ?? null
const label     = getFlag('--label') ?? getFlag('--name') ?? 'default'
const helpFlag  = args.includes('--help') || args.includes('-h')

// ─── Help ─────────────────────────────────────────────────────────────────────

if (helpFlag) {
  console.log(`
TrustGate Site Key Generator
─────────────────────────────
Generates a cryptographically secure site key for your TrustGate installation.

Usage:
  npx @trustgate/server generate-key [options]

Options:
  --redis <url>    Redis connection URL (default: REDIS_URL env var)
                   When provided, registers the key in Redis automatically.
  --label <name>   Human-readable label stored with the key (default: "default")
  --help, -h       Show this help message

Examples:
  # Generate key and print env snippet (no Redis needed)
  npx @trustgate/server generate-key

  # Generate + register in Redis immediately
  npx @trustgate/server generate-key --redis redis://localhost:6379

  # With Upstash
  npx @trustgate/server generate-key --redis rediss://user:pass@host.upstash.io:6380

  # With label
  npx @trustgate/server generate-key --redis \$REDIS_URL --label my-blog
`)
  process.exit(0)
}

// ─── Key generation ───────────────────────────────────────────────────────────

function generateSiteKey(): string {
  return 'tg_live_' + randomBytes(20).toString('hex')
}

// ─── Output formatting ────────────────────────────────────────────────────────

const RESET  = '\x1b[0m'
const BOLD   = '\x1b[1m'
const DIM    = '\x1b[2m'
const GREEN  = '\x1b[32m'
const CYAN   = '\x1b[36m'
const YELLOW = '\x1b[33m'
const RED    = '\x1b[31m'

function box(lines: string[]): void {
  const width = Math.max(...lines.map(l => stripAnsi(l).length)) + 4
  const top    = '┌' + '─'.repeat(width - 2) + '┐'
  const bottom = '└' + '─'.repeat(width - 2) + '┘'
  console.log(top)
  for (const line of lines) {
    const pad = width - 2 - stripAnsi(line).length
    console.log('│ ' + line + ' '.repeat(pad - 1) + ' │')
  }
  console.log(bottom)
}

function stripAnsi(s: string): string {
  // eslint-disable-next-line no-control-regex
  return s.replace(/\x1b\[[0-9;]*m/g, '')
}

// ─── Main ─────────────────────────────────────────────────────────────────────

async function main(): Promise<void> {
  const siteKey   = generateSiteKey()
  const createdAt = new Date().toISOString()

  console.log('')
  console.log(`${BOLD}${CYAN}  TrustGate Key Generator${RESET}`)
  console.log(`${DIM}  ─────────────────────────────────────${RESET}`)
  console.log('')

  // ── Optionally register in Redis ─────────────────────────────────────────────
  if (redisUrl) {
    process.stdout.write(`  Connecting to Redis... `)
    let store: ReturnType<typeof createRedisStore> | null = null
    try {
      store = createRedisStore(redisUrl)
      await store.registerSiteKey(siteKey, {
        label,
        createdAt,
        createdBy: 'cli:generate-key',
      })
      console.log(`${GREEN}✓${RESET}`)
      console.log(`  Registered ${BOLD}${label}${RESET} in Redis`)
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err)
      console.log(`${RED}✗${RESET}`)
      console.error(`\n  ${RED}Failed to connect to Redis:${RESET} ${message}`)
      console.error(`  ${DIM}Key generated but NOT registered. Start Redis and re-run, or add it manually.${RESET}\n`)
      // Still print the key — don't leave user empty-handed
    } finally {
      // Disconnect cleanly so process can exit
      try {
        // @ts-expect-error — accessing internal ioredis client
        await store?.redis?.quit()
      } catch { /* ignore */ }
    }
  } else {
    console.log(`  ${YELLOW}ℹ${RESET}  No --redis URL provided. Key generated but not registered.`)
    console.log(`  ${DIM}Re-run with --redis <url> to register it automatically.${RESET}`)
  }

  // ── Print the key ─────────────────────────────────────────────────────────────
  console.log('')
  box([
    `${BOLD}${GREEN}Your site key${RESET}`,
    '',
    `${BOLD}${CYAN}${siteKey}${RESET}`,
    '',
    `${DIM}Created: ${createdAt}${RESET}`,
    ...(label !== 'default' ? [`${DIM}Label:   ${label}${RESET}`] : []),
  ])

  // ── Print .env snippet ────────────────────────────────────────────────────────
  console.log('')
  console.log(`  ${BOLD}Add to your .env file:${RESET}`)
  console.log('')
  console.log(`  ${DIM}# .env${RESET}`)
  console.log(`  ${GREEN}TG_SITE_KEY${RESET}=${CYAN}${siteKey}${RESET}`)
  if (!redisUrl) {
    console.log(`  ${GREEN}REDIS_URL${RESET}=${CYAN}redis://localhost:6379${RESET}`)
  }
  console.log('')
  console.log(`  ${BOLD}Add to your HTML:${RESET}`)
  console.log('')
  console.log(`  ${DIM}<script${RESET}`)
  console.log(`    ${DIM}src="https://cdn.jsdelivr.net/npm/@trustgate/client/dist/auto.min.js"${RESET}`)
  console.log(`    ${GREEN}data-site-key${RESET}="${CYAN}${siteKey}${RESET}"`)
  console.log(`    ${DIM}data-api="/api/trustgate"${RESET}`)
  console.log(`  ${DIM}></script>${RESET}`)
  console.log('')
  console.log(`  ${DIM}Keep this key secret — treat it like a password.${RESET}`)
  console.log('')
}

main().catch((err: unknown) => {
  const message = err instanceof Error ? err.message : String(err)
  console.error(`\n${RED}Unexpected error:${RESET} ${message}\n`)
  process.exit(1)
})
