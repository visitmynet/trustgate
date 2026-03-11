import { describe, it, expect } from 'vitest'
import { computeClusterId, computeBandClusterId, computeClusterPenalty } from '../cluster/lsh.js'
import type { FingerprintVector } from '../types/index.js'

const fp1: FingerprintVector = {
  ja3Hash: 'abc123', uaHash: 'ua_chrome_win', screenBucket: '1920x1080',
  tzOffset: -300, langBucket: 'en-US', webglHash: 'nvidia_rtx', colorDepth: 24,
}

const fp2: FingerprintVector = {
  ja3Hash: 'abc123', uaHash: 'ua_chrome_win', screenBucket: '1920x1080',
  tzOffset: -300, langBucket: 'en-US', webglHash: 'nvidia_rtx', colorDepth: 24,
}

const fpDifferent: FingerprintVector = {
  ja3Hash: 'zzz999', uaHash: 'ua_firefox_linux', screenBucket: '1366x768',
  tzOffset: 0, langBucket: 'de-DE', webglHash: 'intel_uhd', colorDepth: 24,
}

describe('computeClusterId', () => {
  it('identical fingerprints → same cluster', () => {
    expect(computeClusterId(fp1)).toBe(computeClusterId(fp2))
  })

  it('different fingerprints → different clusters', () => {
    expect(computeClusterId(fp1)).not.toBe(computeClusterId(fpDifferent))
  })

  it('is deterministic', () => {
    const id1 = computeClusterId(fp1)
    const id2 = computeClusterId(fp1)
    expect(id1).toBe(id2)
  })

  it('starts with cluster_', () => {
    expect(computeClusterId(fp1)).toMatch(/^cluster_/)
  })

  it('handles partial fingerprints', () => {
    const partial = { uaHash: 'some_ua' }
    const id = computeClusterId(partial)
    expect(id).toBeTruthy()
    expect(id).toMatch(/^cluster_/)
  })
})

describe('computeBandClusterId', () => {
  it('band 0 groups by TLS+UA', () => {
    // Same TLS + UA, different GPU → same band-0 cluster
    const fpA = { ...fp1, webglHash: 'gpu_a' }
    const fpB = { ...fp1, webglHash: 'gpu_b' }
    expect(computeBandClusterId(fpA, 0)).toBe(computeBandClusterId(fpB, 0))
  })

  it('different bands give different IDs for same fingerprint', () => {
    const ids = new Set([0, 1, 2, 3].map(b => computeBandClusterId(fp1, b as 0 | 1 | 2 | 3)))
    // All 4 bands should produce distinct cluster IDs
    expect(ids.size).toBe(4)
  })
})

describe('computeClusterPenalty', () => {
  it('small cluster → no penalty', () => {
    expect(computeClusterPenalty(5, 3600)).toBe(0)
  })

  it('large new cluster → high penalty', () => {
    const penalty = computeClusterPenalty(200, 60)  // 200 sessions, 1 min old
    expect(penalty).toBeGreaterThan(0.5)
  })

  it('large old cluster → lower penalty (age bonus)', () => {
    const newPenalty = computeClusterPenalty(100, 60)
    const oldPenalty = computeClusterPenalty(100, 86400)  // 24h old
    expect(oldPenalty).toBeLessThan(newPenalty)
  })

  it('penalty is never negative', () => {
    for (const [size, age] of [[0, 0], [5, 100], [1000, 100000]]) {
      expect(computeClusterPenalty(size!, age!)).toBeGreaterThanOrEqual(0)
    }
  })
})
