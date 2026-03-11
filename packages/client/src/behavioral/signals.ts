/** Re-export entropy utilities for use in the browser. */

export interface ComputedSignals {
  scrollEntropyBits: number
  mouseJerkMean: number
  mouseAccelVariance: number
  keystrokeCv: number
  requestIatCv: number
  endpointDiversity: number
  dwellMs: number
  hasSolvedPow: boolean
}

export function shannonEntropy(values: readonly number[]): number {
  if (values.length < 2) return 0
  const BINS = 16
  const min = Math.min(...values)
  const max = Math.max(...values)
  if (max === min) return 0
  const bucketSize = (max - min) / BINS
  const counts = new Array<number>(BINS).fill(0)
  for (const v of values) {
    const idx = Math.min(BINS - 1, Math.floor((v - min) / bucketSize))
    counts[idx]!++
  }
  let entropy = 0
  const n = values.length
  for (const count of counts) {
    if (count === 0) continue
    const p = count / n
    entropy -= p * Math.log2(p)
  }
  return entropy
}

export function coefficientOfVariation(values: readonly number[]): number {
  if (values.length < 2) return 0
  const mean = values.reduce((a, b) => a + b, 0) / values.length
  if (mean === 0) return 0
  const variance = values.reduce((acc, v) => acc + (v - mean) ** 2, 0) / values.length
  return Math.sqrt(variance) / mean
}

export function computeMouseJerk(
  events: ReadonlyArray<{ t: number; x: number; y: number }>,
): number {
  if (events.length < 4) return 0
  const jerks: number[] = []
  for (let i = 3; i < events.length; i++) {
    const e0 = events[i - 3]!
    const e1 = events[i - 2]!
    const e2 = events[i - 1]!
    const e3 = events[i]!
    const dt1 = (e1.t - e0.t) / 1000 || 0.001
    const dt2 = (e2.t - e1.t) / 1000 || 0.001
    const dt3 = (e3.t - e2.t) / 1000 || 0.001
    const vx1 = (e1.x - e0.x) / dt1, vy1 = (e1.y - e0.y) / dt1
    const vx2 = (e2.x - e1.x) / dt2, vy2 = (e2.y - e1.y) / dt2
    const vx3 = (e3.x - e2.x) / dt3, vy3 = (e3.y - e2.y) / dt3
    const ax1 = (vx2 - vx1) / dt2, ay1 = (vy2 - vy1) / dt2
    const ax2 = (vx3 - vx2) / dt3, ay2 = (vy3 - vy2) / dt3
    const jx = (ax2 - ax1) / dt3, jy = (ay2 - ay1) / dt3
    jerks.push(Math.sqrt(jx * jx + jy * jy))
  }
  if (jerks.length === 0) return 0
  return jerks.reduce((a, b) => a + b, 0) / jerks.length
}
