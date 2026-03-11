/**
 * Fetch/XHR interceptor.
 *
 * Automatically attaches TrustGate authentication headers to all requests
 * going to the same origin (or whitelisted origins).
 * Handles PoW challenges transparently — if the server returns 402 + challenge,
 * we solve it in the background and retry the request.
 */

import type { Identity } from '../identity/keys.js'
import { signRequest, generateNonce } from '../identity/keys.js'
import type { BehavioralCollector } from '../behavioral/collector.js'
import { solveChallenge, type PowChallenge } from '../pow/solver.js'

export interface InterceptorOptions {
  siteKey: string
  apiPath: string          // e.g. '/api/trustgate'
  identity: Identity
  collector: BehavioralCollector
  onTrustScore?: (score: number) => void
  onChallengeStart?: () => void
  onChallengeEnd?: () => void
}

// ─── Headers ───────────────────────────────────────────────────────────────────

async function buildAuthHeaders(
  opts: InterceptorOptions,
  path: string,
): Promise<Record<string, string>> {
  const nonce = generateNonce()
  const now = Date.now()
  const sig = await signRequest(
    opts.identity.privateKey,
    opts.siteKey,
    path,
    nonce,
    now,
  )

  return {
    'X-TG-Public-Key': opts.identity.publicKeyB64,
    'X-TG-Signature': sig,
    'X-TG-Nonce': nonce,
    'X-TG-Timestamp': now.toString(),
    'X-TG-Site-Key': opts.siteKey,
  }
}

// ─── Fetch Interceptor ─────────────────────────────────────────────────────────

export function installFetchInterceptor(opts: InterceptorOptions): () => void {
  const originalFetch = window.fetch.bind(window)

  async function interceptedFetch(
    input: RequestInfo | URL,
    init?: RequestInit,
  ): Promise<Response> {
    // Determine if this request goes to the same origin
    const url = input instanceof Request ? input.url : input.toString()
    const isSameOrigin = isSameOriginUrl(url)

    // Record for behavioral analysis
    if (isSameOrigin) {
      opts.collector.recordRequest(url)
    }

    // Skip TrustGate API requests (don't intercept our own calls)
    const path = getPath(url)
    if (path.startsWith(opts.apiPath) || !isSameOrigin) {
      return originalFetch(input, init)
    }

    // Build signed headers
    const authHeaders = await buildAuthHeaders(opts, path)
    const mergedInit: RequestInit = {
      ...init,
      headers: {
        ...(init?.headers instanceof Headers
          ? Object.fromEntries(init.headers.entries())
          : (init?.headers as Record<string, string> | undefined) ?? {}),
        ...authHeaders,
      },
    }

    // First attempt
    let response = await originalFetch(input, mergedInit)

    // Handle PoW challenge (HTTP 402)
    if (response.status === 402) {
      response = await handlePowChallenge(response, opts, input, mergedInit, originalFetch)
    }

    // Extract trust score from response header for UI feedback
    const ts = response.headers.get('X-TG-Trust-Score')
    if (ts) opts.onTrustScore?.(parseFloat(ts))

    return response
  }

  ;(window as Window & { fetch: typeof fetch }).fetch = interceptedFetch

  // Return cleanup function
  return () => {
    ;(window as Window & { fetch: typeof fetch }).fetch = originalFetch
  }
}

async function handlePowChallenge(
  response: Response,
  opts: InterceptorOptions,
  originalInput: RequestInfo | URL,
  originalInit: RequestInit,
  fetchFn: typeof fetch,
): Promise<Response> {
  let challenge: PowChallenge
  try {
    challenge = (await response.json()) as PowChallenge
  } catch {
    return response  // Malformed challenge — return original 402
  }

  opts.onChallengeStart?.()

  try {
    const solution = await solveChallenge(challenge)

    // Retry with PoW solution headers
    const retryInit: RequestInit = {
      ...originalInit,
      headers: {
        ...(originalInit.headers as Record<string, string>),
        'X-TG-Pow-Challenge-Id': solution.challengeId,
        'X-TG-Pow-Answer': solution.answer,
        'X-TG-Pow-Nonce': solution.nonce,
      },
    }

    const retried = await fetchFn(originalInput, retryInit)
    opts.onChallengeEnd?.()
    return retried

  } catch (err) {
    opts.onChallengeEnd?.()
    return response  // Fall back to original 402 if solver fails
  }
}

// ─── URL Utilities ─────────────────────────────────────────────────────────────

function isSameOriginUrl(url: string): boolean {
  try {
    const parsed = new URL(url, location.origin)
    return parsed.origin === location.origin
  } catch {
    return true  // relative URL → same origin
  }
}

function getPath(url: string): string {
  try {
    return new URL(url, location.origin).pathname
  } catch {
    return url
  }
}
