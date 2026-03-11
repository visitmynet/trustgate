/**
 * Ephemeral Ed25519 identity for the browser.
 *
 * Keys are generated once and stored in IndexedDB (persists across page loads).
 * They rotate automatically every 24 hours (new key derived on load if expired).
 * The private key NEVER leaves the browser.
 *
 * Why IndexedDB? Unlike cookies/sessionStorage, IndexedDB:
 * - Persists across tabs (same origin)
 * - Is not sent in HTTP headers (never accidentally leaked)
 * - Cannot be accessed by curl/simple HTTP clients → proves JS execution
 */

const DB_NAME = 'trustgate'
const DB_VERSION = 1
const STORE_NAME = 'identity'
const KEY_TTL_MS = 24 * 60 * 60 * 1000  // 24 hours

export interface StoredIdentity {
  publicKeyJwk: JsonWebKey
  privateKeyJwk: JsonWebKey
  createdAt: number
  expiresAt: number
}

export interface Identity {
  publicKeyB64: string
  privateKey: CryptoKey
  createdAt: number
}

// ─── IndexedDB Helpers ─────────────────────────────────────────────────────────

function openDb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB_NAME, DB_VERSION)
    req.onupgradeneeded = () => {
      req.result.createObjectStore(STORE_NAME)
    }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
}

async function dbGet<T>(db: IDBDatabase, key: string): Promise<T | undefined> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readonly')
    const req = tx.objectStore(STORE_NAME).get(key)
    req.onsuccess = () => resolve(req.result as T | undefined)
    req.onerror = () => reject(req.error)
  })
}

async function dbSet(db: IDBDatabase, key: string, value: unknown): Promise<void> {
  return new Promise((resolve, reject) => {
    const tx = db.transaction(STORE_NAME, 'readwrite')
    const req = tx.objectStore(STORE_NAME).put(value, key)
    req.onsuccess = () => resolve()
    req.onerror = () => reject(req.error)
  })
}

// ─── Key Generation ────────────────────────────────────────────────────────────

async function generateKeyPair(): Promise<{ pub: CryptoKey; priv: CryptoKey }> {
  const pair = await crypto.subtle.generateKey(
    { name: 'Ed25519' },
    true,    // exportable (for storage in IndexedDB)
    ['sign', 'verify'],
  )
  return { pub: pair.publicKey, priv: pair.privateKey }
}

function arrayBufferToB64url(buf: ArrayBuffer): string {
  const bytes = new Uint8Array(buf)
  let binary = ''
  for (const b of bytes) binary += String.fromCharCode(b)
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '')
}

async function exportPublicKeyB64(key: CryptoKey): Promise<string> {
  const raw = await crypto.subtle.exportKey('raw', key)
  return arrayBufferToB64url(raw)
}

// ─── Load or Generate Identity ─────────────────────────────────────────────────

/**
 * Load a valid identity from IndexedDB, or generate a fresh one.
 * Rotates automatically when the TTL expires.
 */
export async function loadOrCreateIdentity(): Promise<Identity> {
  const db = await openDb()
  const stored = await dbGet<StoredIdentity>(db, 'current')

  // If we have a valid, non-expired identity, use it
  if (stored && Date.now() < stored.expiresAt) {
    const privateKey = await crypto.subtle.importKey(
      'jwk',
      stored.privateKeyJwk,
      { name: 'Ed25519' },
      false,
      ['sign'],
    )
    const publicKey = await crypto.subtle.importKey(
      'jwk',
      stored.publicKeyJwk,
      { name: 'Ed25519' },
      true,
      ['verify'],
    )
    return {
      publicKeyB64: await exportPublicKeyB64(publicKey),
      privateKey,
      createdAt: stored.createdAt,
    }
  }

  // Generate fresh key pair
  const { pub, priv } = await generateKeyPair()
  const pubJwk = await crypto.subtle.exportKey('jwk', pub)
  const privJwk = await crypto.subtle.exportKey('jwk', priv)
  const now = Date.now()

  const toStore: StoredIdentity = {
    publicKeyJwk: pubJwk,
    privateKeyJwk: privJwk,
    createdAt: now,
    expiresAt: now + KEY_TTL_MS,
  }

  await dbSet(db, 'current', toStore)

  return {
    publicKeyB64: await exportPublicKeyB64(pub),
    privateKey: priv,
    createdAt: now,
  }
}

// ─── Request Signing ───────────────────────────────────────────────────────────

/** Sign a canonical request message with the ephemeral private key. */
export async function signRequest(
  privateKey: CryptoKey,
  siteKey: string,
  path: string,
  nonce: string,
  timestampMs: number,
): Promise<string> {
  const message = `${siteKey}:${path}:${nonce}:${timestampMs}`
  const encoded = new TextEncoder().encode(message)
  const sigBuffer = await crypto.subtle.sign('Ed25519', privateKey, encoded)
  return arrayBufferToB64url(sigBuffer)
}

/** Generate a cryptographically random nonce. */
export function generateNonce(): string {
  const bytes = new Uint8Array(16)
  crypto.getRandomValues(bytes)
  return arrayBufferToB64url(bytes.buffer)
}

/**
 * Sign a behavioral batch payload.
 *
 * Canonical message: "behavioral:<sessionPublicKey>:<siteKey>:<timestamp>"
 *
 * The server verifies this signature before accepting the batch, preventing
 * third parties from fabricating behavioral signals for sessions they don't own.
 */
export async function signBehavioralBatch(
  privateKey: CryptoKey,
  sessionPublicKey: string,
  siteKey: string,
  timestamp: number,
): Promise<string> {
  const message = `behavioral:${sessionPublicKey}:${siteKey}:${timestamp}`
  const encoded = new TextEncoder().encode(message)
  const sigBuffer = await crypto.subtle.sign('Ed25519', privateKey, encoded)
  return arrayBufferToB64url(sigBuffer)
}
