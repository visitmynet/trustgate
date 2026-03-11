<div align="center">

```
 _____              _    ____       _
|_   _| __ _   _ __| |_ / ___| __ _| |_ ___
  | || '__| | | / _` __| |  _ / _` | __/ _ \
  | || |  | |_| \__ \ |_| |_| | (_| | ||  __/
  |_||_|   \__,_|___/\__|\____|\__,_|\__\___|
```

# TrustGate

**Distinguish verified AI agents from malicious bots — cryptographic identity, behavioral trust scoring, adaptive PoW.**

Self-hosted. Zero data egress. Embedded dashboard. MIT licensed.

[![npm](https://img.shields.io/npm/v/@trustgate/core?color=0ea5e9&label=%40trustgate%2Fcore)](https://www.npmjs.com/package/@trustgate/core)
[![npm](https://img.shields.io/npm/v/@trustgate/client?color=0ea5e9&label=%40trustgate%2Fclient)](https://www.npmjs.com/package/@trustgate/client)
[![npm](https://img.shields.io/npm/v/@trustgate/server?color=0ea5e9&label=%40trustgate%2Fserver)](https://www.npmjs.com/package/@trustgate/server)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e.svg)](LICENSE)
[![Node >=18](https://img.shields.io/badge/Node-%3E%3D18-339933.svg?logo=node.js&logoColor=white)](https://nodejs.org)

</div>

---

## The Problem

AI agents, scrapers, and bot farms now generate a significant fraction of web traffic. Traditional defenses make a forced choice:

- **Block everything indiscriminately** — breaking legitimate AI agents that respect your terms of service
- **Allow everything through** — leaving your content open to mass extraction at zero marginal cost to the attacker

TrustGate threads the needle. Verified, well-behaved agents — whether human or AI — move freely. Scrapers and bot farms face exponentially increasing friction until bulk extraction becomes economically unviable.

| Metric | Without TrustGate | With TrustGate |
|--------|-------------------|----------------|
| Extraction cost | `O(Q)` — linear | `Ω(Q¹·⁶)` — superlinear |
| Cost at 10,000 items | baseline | **25× more expensive** |
| Human false-positive rate | — | **3.5%** (PoW challenge only, not block) |

*Cost model proved formally. See [Research](#research).*

---

## How It Works

```
Browser / Agent                   Your Server                      Redis
      │                                │                              │
      │  GET /article                  │                              │
      │  X-TG-Public-Key: ed25519...   │                              │
      │  X-TG-Signature: sig(path+ts)  │                              │
      │  X-TG-Nonce: random-32-hex     │                              │
      │───────────────────────────────▶│                              │
      │                                │  1. Verify Ed25519 sig       │
      │                                │  2. Check nonce (replay)────▶│
      │                                │  3. Load session ───────────▶│
      │                                │  4. Score behavioral signals │
      │                                │  5. LSH cluster penalty      │
      │                                │  6. T = σ(α·Σwᵢfᵢ − Cclus) │
      │                                │  7. Token bucket check ─────▶│
      │                                │  8. Decision                 │
      │                                │                              │
      │  X-TG-Trust-Score: 0.87        │                              │
      │  X-TG-Decision: ALLOW_FULL     │                              │
      │◀───────────────────────────────│                              │
```

Every request carries a cryptographic signature from the client's Ed25519 key pair. The server runs an 8-step pipeline in ~1ms and returns a trust score with each response. Your application uses the score to decide what content to serve.

---

## Quick Start

### 1. Install

```bash
npm install @trustgate/server
```

```bash
# Redis is required — run locally:
docker run -d -p 6379:6379 --name trustgate-redis redis:7-alpine
```

### 2. Add to your Express app (5 lines)

```js
import express from 'express'
import { trustgate } from '@trustgate/server'

const app = express()

app.use(trustgate({
  siteKey: process.env.TG_SITE_KEY,   // generate with: npx @trustgate/server generate-key
  redisUrl: process.env.REDIS_URL,    // e.g. redis://localhost:6379
}))

// req.trustgate is now available on every request
app.get('/api/posts', (req, res) => {
  const { trustScore, decision } = req.trustgate
  res.json({ posts: getPosts(trustScore) })
})

app.listen(3000)
```

### 3. Add the browser SDK (1 line)

```html
<script
  src="https://cdn.jsdelivr.net/npm/@trustgate/client/dist/auto.min.js"
  data-site-key="tg_live_your_key_here"
  data-api="/api/trustgate"
></script>
```

The SDK auto-initializes, collects behavioral signals, signs every `fetch()` request with the client's Ed25519 key, and handles proof-of-work challenges transparently. No other frontend changes needed.

### 4. Generate your site key

```bash
npx @trustgate/server generate-key --redis redis://localhost:6379
# Outputs: TG_SITE_KEY=tg_live_a3f9c2e1b8d47f...
```

### 5. Open the dashboard

Visit `http://localhost:3000/trustgate` — live metrics, decision breakdown, and session inspector are embedded with no separate deployment.

---

## Trust Score

Every request receives a score `T ∈ [0, 1]` computed from Ed25519 identity, behavioral signals, LSH cluster membership, and request history.

| Score Range | Decision | Effect |
|-------------|----------|--------|
| `T ≥ 0.80` | `ALLOW_FULL` | Full content, fast token refill |
| `0.65 ≤ T < 0.80` | `ALLOW_PARTIAL` | Degraded content, standard rate |
| `0.20 ≤ T < 0.65` | `REQUIRE_POW` | Client must solve adaptive SHA-256 PoW |
| `T < 0.20` | `DENY` | 403 Forbidden |

Access the score in your handlers:

```js
app.get('/api/posts', (req, res) => {
  const { decision, trustScore, remainingTokens } = req.trustgate

  if (decision === 'DENY') return res.status(403).json({ error: 'Access denied' })
  if (decision === 'ALLOW_PARTIAL') return res.json({ posts: posts.slice(0, 3) })

  res.json({ posts })
})
```

Or use the built-in `contentGate` middleware for zero-boilerplate progressive disclosure:

```js
import { trustgate, contentGate } from '@trustgate/server'

app.get('/api/posts/:slug',
  trustgate(opts),
  contentGate({
    tiers: [
      { key: 'full',    minScore: 0.65 },
      { key: 'preview', minScore: 0.40 },
      { key: 'teaser',  minScore: 0.00 },
    ],
  }),
  async (req, res) => {
    const tier = req.contentTier.key   // 'full' | 'preview' | 'teaser'
    const post = await db.getPost(req.params.slug)
    res.json({ content: slicePost(post, tier) })
  },
)
```

---

## Defense Layers

| Layer | What It Does | Defeats |
|-------|-------------|---------|
| **Ed25519 Identity** | Client signs every request; key stored in IndexedDB | Raw `curl`/`wget` |
| **Nonce + Timestamp** | 30-second replay window; each nonce single-use | Replay attacks |
| **Behavioral Scoring** | 9-feature model: scroll entropy, mouse jerk, keystroke CV, dwell time, navigation diversity... | Headless bots |
| **LSH Clustering** | Fingerprint-similar clients rate-limited as groups | IP rotation farms |
| **Adaptive PoW** | SHA-256, difficulty `D ∝ (1−T)` — scales with suspicion | Bot farms (economic) |
| **Trust-scaled Buckets** | Token refill rate = `f(TrustScore)` | Mass extraction |
| **Reputation** | `R_t = 0.85·R_{t-1} + 0.15·C_t` — good history compounds | Intermittent abusers |

---

## Packages

| Package | Description |
|---------|-------------|
| [`@trustgate/core`](packages/core) | Ed25519 crypto, trust scorer, PoW, LSH clustering, token buckets, shared types. Zero external dependencies. |
| [`@trustgate/client`](packages/client) | Browser SDK. WebCrypto keygen, IndexedDB persistence, behavioral signal collector, fetch() interceptor, PoW Web Worker. |
| [`@trustgate/server`](packages/server) | Express / Fastify / Next.js middleware, Redis store, 8-step pipeline, content gating, embedded dashboard, CLI. |

---

## Architecture

```
trustgate/
├── packages/
│   ├── core/               # @trustgate/core
│   │   ├── crypto/         # Ed25519 signing, nonce generation
│   │   ├── trust/          # Scorer: T = σ(α·Σwᵢfᵢ − C_cluster)
│   │   ├── behavioral/     # Entropy, jerk, CV feature extraction
│   │   ├── pow/            # Adaptive SHA-256 proof-of-work
│   │   ├── cluster/        # LSH fingerprint clustering
│   │   ├── rate/           # Trust-scaled token buckets
│   │   └── types/          # All shared TypeScript types
│   │
│   ├── client/             # @trustgate/client  (browser)
│   │   ├── identity/       # Ed25519 keygen + IndexedDB persistence
│   │   ├── behavioral/     # Signal collector (mouse, scroll, keyboard)
│   │   ├── intercept/      # fetch() interceptor — signs all requests
│   │   ├── pow/            # Client-side PoW solver (Web Worker)
│   │   └── auto.ts         # <script> tag auto-init entry point
│   │
│   └── server/             # @trustgate/server  (Node.js)
│       ├── middleware/      # Express / Fastify / Next.js adapters
│       ├── pipeline/        # 8-layer request verification pipeline
│       ├── content/         # contentGate() — progressive disclosure
│       ├── storage/         # Redis store (sessions, nonces, clusters)
│       ├── dashboard/       # Embedded monitoring UI
│       └── cli/             # generate-key CLI
│
├── examples/
│   ├── express-app/        # Minimal Express integration
│   ├── nextjs-app/         # Next.js App Router integration
│   └── vanilla-html/       # Plain HTML + script tag
│
└── paper/                  # Academic paper (IEEE format)
    └── finalpaper.pdf      # Formal proofs + evaluation
```

---

## Configuration Reference

```ts
trustgate({
  // Required
  siteKey:  string,            // From: npx @trustgate/server generate-key
  redisUrl: string,            // Redis connection URL

  // Trust Thresholds (optional)
  thresholds: {
    deny:    0.20,             // Below → 403 immediately
    pow:     0.45,             // Below → issue PoW challenge
    partial: 0.65,             // Below → ALLOW_PARTIAL
    full:    0.80,             // Above → ALLOW_FULL + fast token refill
  },

  // Rate Limiting (optional)
  rateLimiting: {
    trustedCapacity:     120,  // Max tokens — high trust sessions
    untrustedCapacity:    20,  // Max tokens — new / suspicious sessions
    trustedRefillRate:   2.0,  // Tokens/sec for trusted sessions
    untrustedRefillRate: 0.2,  // Tokens/sec for untrusted sessions
    standardCost:          1,  // Token cost per normal request
    highValueCost:         5,  // Token cost for high-value endpoints
  },

  // High-Value Endpoints (optional)
  highValuePaths: ['/api/export', '/api/download'],

  // Dashboard (optional)
  dashboard: {
    enabled: true,
    path:    '/trustgate',
    auth: {
      user: 'admin',
      pass: process.env.TG_DASH_PASS,
    },
  },

  // Hooks (optional)
  onDecision: (result, req) => {
    myLogger.info({ trustScore: result.trustScore, decision: result.decision })
  },

  debug: false,
})
```

---

## Dashboard

A live monitoring dashboard is embedded at `/trustgate`. No separate deployment, no SaaS account.

```
┌─────────────────────────────────────────────────────────┐
│  TrustGate  ●  Live          Last 24 hours              │
├─────────────────────────────────────────────────────────┤
│  Requests      Allowed     PoW Required    Denied       │
│  48,291        44,103           3,882         306       │
├─────────────────────────────────────────────────────────┤
│  ALLOW FULL    ████████████████████████  83.4%          │
│  ALLOW PARTIAL ██████  8.0%                             │
│  REQUIRE POW   █████  7.9%                             │
│  RATE LIMITED  █ 0.6%                                   │
│  DENY          ▌ 0.6%                                   │
├─────────────────────────────────────────────────────────┤
│  Avg Trust Score   Requests / Hour   Active Sessions    │
│       0.81              2,012              341          │
└─────────────────────────────────────────────────────────┘
```

---

## Examples

**Minimal Express blog:**
```bash
cd examples/express-app
npm install
TG_SITE_KEY=tg_live_xxx REDIS_URL=redis://localhost:6379 node server.js
```

**Next.js App Router:**
```bash
cd examples/nextjs-app
npm install
cp .env.example .env.local   # fill in TG_SITE_KEY and REDIS_URL
npm run dev
```

**Plain HTML + script tag:**
```bash
cd examples/vanilla-html
# open index.html — no build step required
```

---

## Self-Hosting

TrustGate runs entirely on your own infrastructure. No phone-home, no usage-based billing, no data leaves your servers.

**Requirements:** Node.js >= 18, Redis 6+

```bash
# Any VPS works — example with Hetzner:
# 1. Provision a CX21 (~$6/mo) with Ubuntu 22.04
# 2. Install Node 22 and Redis 7
# 3. Clone your app and run: npm install @trustgate/server
# 4. Point REDIS_URL at your Redis instance
# 5. Done
```

| Scale | Redis RAM | Recommended | Monthly Cost |
|-------|-----------|-------------|--------------|
| < 10K users | ~50 MB | Any VPS / Upstash free tier | ~$0 |
| 10K–100K users | ~200 MB | Hetzner CX21 | ~$6/mo |
| 100K–1M users | ~1 GB | Hetzner CX31 | ~$14/mo |
| 1M+ users | Cluster | Redis Cluster on VPS | ~$50–100/mo |

Compare with managed WAF/bot-protection services that charge $200–2,000/mo at the same scale.

---

## CLI Reference

```bash
# Generate a site key (prints env snippet)
npx @trustgate/server generate-key

# Generate + register in Redis automatically
npx @trustgate/server generate-key --redis redis://localhost:6379

# With a human-readable label
npx @trustgate/server generate-key --redis $REDIS_URL --label production

# Help
npx @trustgate/server generate-key --help
```

---

## Benchmark

Measured accuracy on **60,000 synthetic sessions (30,000 bot, 30,000 human)** against the full live pipeline with Redis:

```
Overall Accuracy  : 98.3%
Bot detection     : 30,000 / 30,000  (100% recall — zero false negatives)
Human pass-through: 28,950 / 30,000  (96.5% — 1,050 false positives)
Avg bot score     : 0.000
Avg human score   : 0.704
Precision         : 96.6%
F1 Score          : 98.3%
```

The 3.5% human false-positive rate represents sessions that trigger cluster penalties (corporate shared TLS fingerprints or low request-IAT variance). These receive `REQUIRE_POW` — a ~50ms solvable challenge, not a block. After PoW solve + behavioral accumulation they transition to `ALLOW_PARTIAL` or `ALLOW_FULL`.

```bash
# Run the benchmark yourself (requires Redis)
pnpm benchmark
```

## Research

TrustGate is backed by a formal academic paper proving its security properties and cost model.

- **Formal threat model** — attacker capabilities, assumptions, and game-theoretic analysis
- **Trust score derivation** — feature weights, sigmoid calibration, statistical validation
- **Proof: extraction cost is Ω(Q¹·⁶)** — full mathematical proof with asymptotic analysis
- **Evaluation** — 98.3% accuracy on 60,000-session benchmark, p99 pipeline overhead ~8ms

The paper source is at [`paper/finalpaper.tex`](paper/finalpaper.tex) (IEEE conference format, LaTeX + TikZ).

[Read the paper (PDF)](paper/finalpaper.pdf)

---

## Contributing

Pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) for the full guide — project structure, code standards, commit format, and the trust scoring math contributors need to understand.

```bash
git clone https://github.com/visitmynet/trustgate
cd trustgate
pnpm install
pnpm build
pnpm test
```

---

## Security

To report a vulnerability, email **security@trustgate.dev** — do not open a public issue. See [SECURITY.md](SECURITY.md) for the full policy and response timeline.

---

## License

MIT — use freely, commercially, modify, redistribute.

See [LICENSE](LICENSE).
