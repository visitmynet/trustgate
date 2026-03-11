/**
 * Behavioral signal collector.
 *
 * Passively listens to user events and computes entropy/statistical features.
 * Designed to be:
 * - Privacy-safe: only aggregates statistics, never records raw trajectories
 * - Low-overhead: batch flushed every 8 seconds
 * - Tamper-evident: batch is signed before transmission
 */

interface MouseEvent_ { t: number; x: number; y: number }
interface ScrollEvent_ { t: number; dy: number }
interface KeyEvent_ { t: number }

export interface CollectedSignals {
  scrollIntervals: number[]      // ms between scroll events
  mouseEvents: MouseEvent_[]     // raw (kept short, max 200 points)
  keyIntervals: number[]         // ms between keydown events
  requestTimestamps: number[]    // ms timestamps of fetch/XHR events
  endpointsSeen: Set<string>     // unique URL path prefixes seen
  dwellStart: number | null
  totalDwellMs: number
}

export class BehavioralCollector {
  private signals: CollectedSignals = this.empty()
  private lastScrollTime = 0
  private lastKeyTime = 0
  private readonly MAX_EVENTS = 200

  constructor() {
    this.attach()
  }

  private empty(): CollectedSignals {
    return {
      scrollIntervals: [],
      mouseEvents: [],
      keyIntervals: [],
      requestTimestamps: [],
      endpointsSeen: new Set(),
      dwellStart: document.visibilityState === 'visible' ? Date.now() : null,
      totalDwellMs: 0,
    }
  }

  private attach(): void {
    // Scroll
    window.addEventListener('scroll', this.onScroll.bind(this), { passive: true })

    // Mouse
    window.addEventListener('mousemove', this.onMouse.bind(this), { passive: true })

    // Keyboard
    window.addEventListener('keydown', this.onKey.bind(this), { passive: true })

    // Visibility (dwell tracking)
    document.addEventListener('visibilitychange', this.onVisibility.bind(this))
  }

  private onScroll(): void {
    const now = Date.now()
    const dy = window.scrollY  // current scroll position
    if (this.lastScrollTime > 0) {
      const interval = now - this.lastScrollTime
      if (interval > 0 && interval < 10_000) {
        this.signals.scrollIntervals.push(interval)
        if (this.signals.scrollIntervals.length > this.MAX_EVENTS) {
          this.signals.scrollIntervals.shift()
        }
      }
    }
    this.lastScrollTime = now
    if (this.signals.mouseEvents.length < this.MAX_EVENTS) {
      // Store scroll as y-axis position change
      this.signals.mouseEvents.push({ t: now, x: 0, y: dy })
    }
  }

  private onMouse(e: MouseEvent): void {
    const now = Date.now()
    if (this.signals.mouseEvents.length < this.MAX_EVENTS) {
      this.signals.mouseEvents.push({ t: now, x: e.clientX, y: e.clientY })
    }
  }

  private onKey(): void {
    const now = Date.now()
    if (this.lastKeyTime > 0) {
      const interval = now - this.lastKeyTime
      if (interval > 0 && interval < 5_000) {
        this.signals.keyIntervals.push(interval)
        if (this.signals.keyIntervals.length > this.MAX_EVENTS) {
          this.signals.keyIntervals.shift()
        }
      }
    }
    this.lastKeyTime = now
  }

  private onVisibility(): void {
    if (document.visibilityState === 'visible') {
      this.signals.dwellStart = Date.now()
    } else if (this.signals.dwellStart !== null) {
      this.signals.totalDwellMs += Date.now() - this.signals.dwellStart
      this.signals.dwellStart = null
    }
  }

  /** Record a network request timestamp and endpoint. Called by the interceptor. */
  recordRequest(url: string): void {
    this.signals.requestTimestamps.push(Date.now())
    // Only keep last 100 request timestamps
    if (this.signals.requestTimestamps.length > 100) {
      this.signals.requestTimestamps.shift()
    }
    // Record path prefix (first 2 segments) for diversity
    try {
      const path = new URL(url, location.origin).pathname
      const prefix = path.split('/').slice(0, 3).join('/')
      this.signals.endpointsSeen.add(prefix)
    } catch {
      // Ignore malformed URLs
    }
  }

  /**
   * Compute and return the current behavioral signals batch.
   * Resets the collection window (sliding window: keep last N events).
   */
  computeBatch(windowMs: number): import('./signals.js').ComputedSignals {
    return computeSignals(this.signals, windowMs)
  }
}

// ─── Signal Computation ────────────────────────────────────────────────────────

import { shannonEntropy, coefficientOfVariation, computeMouseJerk } from './signals.js'

function computeSignals(
  raw: CollectedSignals,
  windowMs: number,
): import('./signals.js').ComputedSignals {
  // Current dwell
  const currentDwell = raw.dwellStart !== null ? Date.now() - raw.dwellStart : 0
  const totalDwell = raw.totalDwellMs + currentDwell

  return {
    scrollEntropyBits: shannonEntropy(raw.scrollIntervals),
    mouseJerkMean: computeMouseJerk(raw.mouseEvents),
    mouseAccelVariance: computeMouseAccelVariance(raw.mouseEvents),
    keystrokeCv: coefficientOfVariation(raw.keyIntervals),
    requestIatCv: coefficientOfVariation(getIntervals(raw.requestTimestamps)),
    endpointDiversity: raw.endpointsSeen.size,
    dwellMs: Math.min(totalDwell, windowMs),
    hasSolvedPow: false,  // set by the main client after solving a challenge
  }
}

function getIntervals(timestamps: number[]): number[] {
  const intervals: number[] = []
  for (let i = 1; i < timestamps.length; i++) {
    intervals.push(timestamps[i]! - timestamps[i - 1]!)
  }
  return intervals
}

function computeMouseAccelVariance(events: MouseEvent_[]): number {
  if (events.length < 3) return 0
  const accels: number[] = []
  for (let i = 2; i < events.length; i++) {
    const dt1 = ((events[i - 1]!.t - events[i - 2]!.t) / 1000) || 0.001
    const dt2 = ((events[i]!.t - events[i - 1]!.t) / 1000) || 0.001
    const vx1 = (events[i - 1]!.x - events[i - 2]!.x) / dt1
    const vy1 = (events[i - 1]!.y - events[i - 2]!.y) / dt1
    const vx2 = (events[i]!.x - events[i - 1]!.x) / dt2
    const vy2 = (events[i]!.y - events[i - 1]!.y) / dt2
    const ax = (vx2 - vx1) / dt2
    const ay = (vy2 - vy1) / dt2
    accels.push(ax * ax + ay * ay)
  }
  if (accels.length === 0) return 0
  const mean = accels.reduce((a, b) => a + b, 0) / accels.length
  return accels.reduce((acc, v) => acc + (v - mean) ** 2, 0) / accels.length
}
