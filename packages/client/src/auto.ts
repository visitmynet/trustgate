/**
 * TrustGate Auto-Init Script
 *
 * This is what runs when a website adds:
 *   <script src="tg.min.js"
 *     data-site-key="tg_live_xxx"
 *     data-api="/api/trustgate"
 *   ></script>
 *
 * It:
 * 1. Reads config from data attributes on the <script> tag
 * 2. Loads/generates an ephemeral Ed25519 identity (IndexedDB)
 * 3. Starts behavioral signal collection
 * 4. Patches window.fetch to sign requests + handle PoW challenges
 * 5. Sends behavioral batches to the API every 8 seconds
 */

import { loadOrCreateIdentity, signBehavioralBatch } from './identity/keys.js'
import { BehavioralCollector } from './behavioral/collector.js'
import { installFetchInterceptor } from './intercept/fetch.js'

interface TrustGateConfig {
  siteKey: string
  apiPath: string
  debug: boolean
}

function readConfig(): TrustGateConfig | null {
  // Find our own <script> tag by looking for data-site-key
  const scripts = document.querySelectorAll<HTMLScriptElement>('script[data-site-key]')
  if (scripts.length === 0) {
    console.warn('[TrustGate] No script tag with data-site-key found.')
    return null
  }

  const script = scripts[scripts.length - 1]!  // use last one if multiple
  const siteKey = script.getAttribute('data-site-key')

  if (!siteKey) {
    console.warn('[TrustGate] data-site-key is empty.')
    return null
  }

  return {
    siteKey,
    apiPath: script.getAttribute('data-api') ?? '/api/trustgate',
    debug: script.getAttribute('data-debug') === 'true',
  }
}

async function init(): Promise<void> {
  const config = readConfig()
  if (!config) return

  const log = config.debug
    ? (...args: unknown[]) => console.log('[TrustGate]', ...args)
    : () => {}

  try {
    // 1. Load or generate ephemeral identity
    const identity = await loadOrCreateIdentity()
    log('Identity loaded, pubkey:', identity.publicKeyB64.slice(0, 16) + '...')

    // 2. Start behavioral signal collection
    const collector = new BehavioralCollector()
    log('Behavioral collector started')

    // 3. Install fetch interceptor
    installFetchInterceptor({
      siteKey: config.siteKey,
      apiPath: config.apiPath,
      identity,
      collector,
      onTrustScore: (score) => log('Trust score:', score.toFixed(3)),
      onChallengeStart: () => log('PoW challenge started...'),
      onChallengeEnd: () => log('PoW challenge complete'),
    })
    log('Fetch interceptor installed')

    // 4. Start behavioral batch flush loop (every 8 seconds)
    startBatchFlush(config, identity, collector, log)

  } catch (err) {
    // TrustGate failing must NEVER break the host website
    console.error('[TrustGate] Init failed (non-fatal):', err)
  }
}

function startBatchFlush(
  config: TrustGateConfig,
  identity: Awaited<ReturnType<typeof loadOrCreateIdentity>>,
  collector: BehavioralCollector,
  log: (...args: unknown[]) => void,
): void {
  const FLUSH_INTERVAL_MS = 8_000

  const flush = async () => {
    try {
      const windowMs  = FLUSH_INTERVAL_MS
      const signals   = collector.computeBatch(windowMs)
      const timestamp = Date.now()

      // Sign the batch to prove it originates from the key holder.
      // Prevents third parties from injecting fabricated signals for any session.
      const signature = await signBehavioralBatch(
        identity.privateKey,
        identity.publicKeyB64,
        config.siteKey,
        timestamp,
      )

      const payload = {
        sessionPublicKey: identity.publicKeyB64,
        siteKey:   config.siteKey,
        timestamp,
        windowMs,
        signals,
        signature,
      }

      // Use native fetch (bypasses our interceptor since it's to the API path)
      const response = await fetch(`${config.apiPath}/behavioral`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
        keepalive: true,  // works even if page is unloading
      })

      if (!response.ok) {
        log('Behavioral flush failed:', response.status)
      }
    } catch {
      // Network errors are non-fatal — silently skip
    }
  }

  // Flush immediately after a short delay (let user interact first)
  setTimeout(flush, 3_000)

  // Then on interval
  setInterval(flush, FLUSH_INTERVAL_MS)

  // Final flush on page unload (best-effort)
  window.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') flush()
  })
}

// Auto-initialize when DOM is ready
if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', init)
} else {
  void init()
}

// Export for manual usage (when imported as ESM module)
export { init as initTrustGate }
