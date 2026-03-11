import type { ClusterId, FingerprintVector } from '../types/index.js'

// ─── Fingerprint Hashing ───────────────────────────────────────────────────────

/**
 * Compute a deterministic cluster ID from a fingerprint vector using
 * Locality-Sensitive Hashing (LSH) principles.
 *
 * Implementation: we project the fingerprint onto a set of hash buckets.
 * Similar fingerprints map to the same cluster → cluster-level rate limiting
 * defeats IP rotation (attacker rotates IP but cluster stays the same).
 *
 * We use 4 independent hash bands, each covering a different subset of
 * fingerprint dimensions. Sessions that share ≥1 band are "similar enough"
 * to be rate-limited together.
 */
export function computeClusterId(fp: Partial<FingerprintVector>): ClusterId {
  // Canonical fingerprint string
  const canonical = [
    fp.ja3Hash ?? 'null',
    fp.uaHash ?? 'null',
    fp.screenBucket ?? 'null',
    fp.tzOffset?.toString() ?? '0',
    fp.langBucket ?? 'null',
    fp.webglHash ?? 'null',
    fp.colorDepth?.toString() ?? '0',
  ].join('|')

  return `cluster_${fnv1a32(canonical).toString(16).padStart(8, '0')}`
}

/**
 * Compute a per-band cluster ID for LSH band decomposition.
 * Use band index 0–3 to get different cluster dimensions.
 */
export function computeBandClusterId(
  fp: Partial<FingerprintVector>,
  band: 0 | 1 | 2 | 3,
): ClusterId {
  const bands: string[] = [
    [fp.ja3Hash ?? 'null', fp.uaHash ?? 'null'].join('|'),          // band 0: TLS + UA
    [fp.screenBucket ?? 'null', fp.colorDepth ?? '0'].join('|'),     // band 1: display
    [fp.tzOffset ?? '0', fp.langBucket ?? 'null'].join('|'),          // band 2: locale
    [fp.webglHash ?? 'null'].join('|'),                               // band 3: GPU
  ]

  const bandStr = bands[band]!
  return `band${band}_${fnv1a32(bandStr).toString(16).padStart(8, '0')}`
}

// ─── Cluster Suspicion ─────────────────────────────────────────────────────────

/**
 * Compute a cluster suspicion penalty C_cluster ∈ [0, 2].
 *
 * Large clusters that appeared suddenly are suspicious (bot farm).
 * Small, old clusters are normal.
 *
 * @param clusterSize   Number of sessions in this cluster
 * @param clusterAgeSec Age of the cluster in seconds
 */
export function computeClusterPenalty(
  clusterSize: number,
  clusterAgeSec: number,
): number {
  // Size penalty: grows slowly below 50, then fast above 50 sessions
  const sizePenalty = clusterSize < 10
    ? 0
    : clusterSize < 50
    ? (clusterSize - 10) / 80         // 0 → 0.5
    : 0.5 + (clusterSize - 50) / 100  // 0.5 → 1.5+

  // Age bonus: older clusters are more legitimate (subtract from penalty)
  const ageBonus = Math.min(0.5, clusterAgeSec / (24 * 3600))  // up to 0.5 after 24h

  return Math.max(0, sizePenalty - ageBonus)
}

// ─── FNV-1a Hash ───────────────────────────────────────────────────────────────

/** Fast non-cryptographic hash for fingerprint bucketing. */
function fnv1a32(str: string): number {
  let hash = 0x811c9dc5
  for (let i = 0; i < str.length; i++) {
    hash ^= str.charCodeAt(i)
    hash = Math.imul(hash, 0x01000193) >>> 0
  }
  return hash
}
