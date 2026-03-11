import { describe, it, expect } from 'vitest'
import * as ed from '@noble/ed25519'
import { sha512 } from '@noble/hashes/sha512'
import {
  verifyRequestSignature,
  canonicalMessage,
  deriveSessionId,
  generateServerKeyPair,
  signChallenge,
  bytesToB64url,
  b64urlToBytes,
} from '../crypto/ed25519.js'

// Setup sha512 for noble/ed25519
ed.etc.sha512Sync = (...m) => sha512(ed.etc.concatBytes(...m))

// ─── Key Utilities ─────────────────────────────────────────────────────────────

describe('bytesToB64url / b64urlToBytes roundtrip', () => {
  it('round-trips correctly', () => {
    const original = new Uint8Array([0x01, 0xFF, 0x80, 0x42, 0x00])
    const encoded = bytesToB64url(original)
    const decoded = b64urlToBytes(encoded)
    expect(decoded).toEqual(original)
  })

  it('uses url-safe characters (no + or /)', () => {
    for (let i = 0; i < 100; i++) {
      const bytes = new Uint8Array(32).map(() => Math.floor(Math.random() * 256))
      const encoded = bytesToB64url(bytes)
      expect(encoded).not.toContain('+')
      expect(encoded).not.toContain('/')
      expect(encoded).not.toContain('=')
    }
  })
})

// ─── Session ID ────────────────────────────────────────────────────────────────

describe('deriveSessionId', () => {
  it('is deterministic for same inputs', () => {
    const id1 = deriveSessionId('pubkey_abc', 'site_xyz')
    const id2 = deriveSessionId('pubkey_abc', 'site_xyz')
    expect(id1).toBe(id2)
  })

  it('differs for different public keys', () => {
    const id1 = deriveSessionId('pubkey_abc', 'site_xyz')
    const id2 = deriveSessionId('pubkey_def', 'site_xyz')
    expect(id1).not.toBe(id2)
  })

  it('differs for different site keys', () => {
    const id1 = deriveSessionId('pubkey_abc', 'site_1')
    const id2 = deriveSessionId('pubkey_abc', 'site_2')
    expect(id1).not.toBe(id2)
  })

  it('starts with tg_', () => {
    expect(deriveSessionId('pk', 'sk')).toMatch(/^tg_/)
  })
})

// ─── Signature Verification ────────────────────────────────────────────────────

describe('verifyRequestSignature', () => {
  it('accepts valid signature', async () => {
    // Generate keypair
    const privKey = ed.utils.randomPrivateKey()
    const pubKey = ed.getPublicKey(privKey)
    const pubKeyB64 = bytesToB64url(pubKey)

    const payload = {
      publicKey: pubKeyB64,
      nonce: 'test_nonce_123',
      timestampMs: Date.now(),
      siteKey: 'tg_test',
      path: '/api/articles',
    }
    const msg = canonicalMessage(payload)
    const sigBytes = ed.sign(new TextEncoder().encode(msg), privKey)
    const signature = bytesToB64url(sigBytes)

    const result = verifyRequestSignature(payload, signature)
    expect(result.valid).toBe(true)
  })

  it('rejects tampered signature', async () => {
    const privKey = ed.utils.randomPrivateKey()
    const pubKey = ed.getPublicKey(privKey)
    const pubKeyB64 = bytesToB64url(pubKey)

    const payload = {
      publicKey: pubKeyB64,
      nonce: 'nonce_xyz',
      timestampMs: Date.now(),
      siteKey: 'tg_test',
      path: '/api/articles',
    }
    const msg = canonicalMessage(payload)
    const sigBytes = ed.sign(new TextEncoder().encode(msg), privKey)
    // Corrupt last byte
    sigBytes[sigBytes.length - 1]! ^= 0xFF
    const signature = bytesToB64url(sigBytes)

    const result = verifyRequestSignature(payload, signature)
    expect(result.valid).toBe(false)
  })

  it('rejects stale timestamp', async () => {
    const privKey = ed.utils.randomPrivateKey()
    const pubKey = ed.getPublicKey(privKey)
    const pubKeyB64 = bytesToB64url(pubKey)

    const payload = {
      publicKey: pubKeyB64,
      nonce: 'nonce_stale',
      timestampMs: Date.now() - 60_000,  // 60s ago — stale
      siteKey: 'tg_test',
      path: '/api/articles',
    }
    const msg = canonicalMessage(payload)
    const sigBytes = ed.sign(new TextEncoder().encode(msg), privKey)
    const signature = bytesToB64url(sigBytes)

    const result = verifyRequestSignature(payload, signature, { maxAgeMs: 30_000 })
    expect(result.valid).toBe(false)
    expect(result.reason).toContain('timestamp_stale')
  })

  it('rejects malformed signature', () => {
    const result = verifyRequestSignature(
      { publicKey: 'pk', nonce: 'n', timestampMs: Date.now(), siteKey: 'sk', path: '/' },
      'not_a_real_signature',
    )
    expect(result.valid).toBe(false)
  })
})

// ─── Server Key Pair ───────────────────────────────────────────────────────────

describe('generateServerKeyPair / signChallenge', () => {
  it('generates a valid keypair', () => {
    const kp = generateServerKeyPair()
    expect(kp.publicKey).toBeTruthy()
    expect(kp.privateKey).toBeTruthy()
    expect(kp.publicKey).not.toBe(kp.privateKey)
  })

  it('signs and verifies a challenge message', () => {
    const kp = generateServerKeyPair()
    const message = 'challenge:abc123:1709000000'
    const sig = signChallenge(message, kp.privateKey)

    const msgBytes = new TextEncoder().encode(message)
    const sigBytes = b64urlToBytes(sig)
    const pubBytes = b64urlToBytes(kp.publicKey)
    const valid = ed.verify(sigBytes, msgBytes, pubBytes)
    expect(valid).toBe(true)
  })
})
