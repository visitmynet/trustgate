import * as ed from '@noble/ed25519'
import { sha256 } from '@noble/hashes/sha256'
import { sha512 } from '@noble/hashes/sha512'
import { bytesToHex } from '@noble/hashes/utils'
import type { PublicKeyB64, SessionId, SiteKey } from '../types/index.js'

// @noble/ed25519 v2 requires a SHA-512 implementation in non-browser envs
ed.etc.sha512Sync = (...m) => sha512(ed.etc.concatBytes(...m))

// ─── Key Utilities ─────────────────────────────────────────────────────────────

export function bytesToB64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url')
}

export function b64urlToBytes(b64: string): Uint8Array {
  return new Uint8Array(Buffer.from(b64, 'base64url'))
}

// ─── Session ID Derivation ─────────────────────────────────────────────────────

/**
 * Derive a stable, collision-resistant session ID from public key + site key.
 *
 * Uses SHA-256 truncated to 128 bits (32 hex chars).
 * Session rotation happens naturally when the client generates a new key pair
 * (every 24h in IndexedDB) — no server-side epoch arithmetic, no thundering
 * herd at midnight UTC, and no 32-bit collision risk at scale.
 */
export function deriveSessionId(
  publicKey: PublicKeyB64,
  siteKey: SiteKey,
): SessionId {
  const raw = `${publicKey}:${siteKey}`
  const hash = sha256(new TextEncoder().encode(raw))
  // First 16 bytes (128 bits) → 32 hex chars — collision probability negligible
  return `tg_${bytesToHex(hash.slice(0, 16))}`
}

// ─── Signature Verification ────────────────────────────────────────────────────

export interface SignedPayload {
  readonly publicKey: PublicKeyB64
  readonly nonce: string
  readonly timestampMs: number
  readonly siteKey: SiteKey
  readonly path: string
}

/**
 * Verify an Ed25519 signature over a canonical request payload.
 *
 * Canonical message = `${siteKey}:${path}:${nonce}:${timestampMs}`
 * Prevents replay attacks via nonce + timestamp window check.
 */
export function verifyRequestSignature(
  payload: SignedPayload,
  signatureB64: string,
  options: { maxAgeMs?: number; clockSkewToleranceMs?: number } = {},
): { valid: boolean; reason?: string } {
  const maxAge = options.maxAgeMs ?? 30_000          // 30 seconds default
  const skewTolerance = options.clockSkewToleranceMs ?? 5_000  // 5s grace for clients ahead of server

  // 1. Timestamp freshness check
  // Allow small negative age (client clock slightly ahead of server — common on mobile/NTP drift)
  const age = Date.now() - payload.timestampMs
  if (age < -skewTolerance || age > maxAge) {
    return { valid: false, reason: `timestamp_stale:age=${age}ms` }
  }

  // 2. Reconstruct canonical message
  const message = canonicalMessage(payload)
  const msgBytes = new TextEncoder().encode(message)

  // 3. Ed25519 signature verification
  try {
    const pubKeyBytes = b64urlToBytes(payload.publicKey)
    const sigBytes = b64urlToBytes(signatureB64)
    const valid = ed.verify(sigBytes, msgBytes, pubKeyBytes)
    return valid ? { valid: true } : { valid: false, reason: 'signature_invalid' }
  } catch {
    return { valid: false, reason: 'signature_malformed' }
  }
}

export function canonicalMessage(p: SignedPayload): string {
  return `${p.siteKey}:${p.path}:${p.nonce}:${p.timestampMs}`
}

// ─── Server-side Key Pair (for signing challenges) ─────────────────────────────

export interface ServerKeyPair {
  publicKey: PublicKeyB64
  privateKey: PublicKeyB64
}

/** Generate a fresh Ed25519 key pair for the server (used to sign PoW challenges). */
export function generateServerKeyPair(): ServerKeyPair {
  const privBytes = ed.utils.randomPrivateKey()
  const pubBytes = ed.getPublicKey(privBytes)
  return {
    privateKey: bytesToB64url(privBytes),
    publicKey: bytesToB64url(pubBytes),
  }
}

export function signChallenge(message: string, privateKeyB64: PublicKeyB64): string {
  const privBytes = b64urlToBytes(privateKeyB64)
  const msgBytes = new TextEncoder().encode(message)
  const sigBytes = ed.sign(msgBytes, privBytes)
  return bytesToB64url(sigBytes)
}

/**
 * Generic Ed25519 signature verification.
 * Verifies that `signatureB64` is a valid signature of `message` under `publicKeyB64`.
 *
 * Used by the federation voucher verifier in @trustgate/server.
 */
export function verifySignature(
  message: string,
  signatureB64: string,
  publicKeyB64: string,
): boolean {
  try {
    const msgBytes = new TextEncoder().encode(message)
    const sigBytes = b64urlToBytes(signatureB64)
    const pubBytes = b64urlToBytes(publicKeyB64)
    return ed.verify(sigBytes, msgBytes, pubBytes)
  } catch {
    return false
  }
}
