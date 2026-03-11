# Contributing to TrustGate

Thank you for your interest in contributing to TrustGate. This document explains how the codebase is structured, what our standards are, and how to submit changes.

---

## Project Structure

TrustGate is a pnpm monorepo with three publishable packages:

```
trustgate/
├── packages/
│   ├── core/               # @trustgate/core
│   │   ├── crypto/         # Ed25519 signing, nonce generation
│   │   ├── trust/          # Scorer: T = σ(α·Σwᵢfᵢ − C_cluster)
│   │   ├── behavioral/     # Feature extraction (entropy, jerk, CV)
│   │   ├── pow/            # Adaptive SHA-256 proof-of-work
│   │   ├── cluster/        # LSH fingerprint clustering
│   │   ├── rate/           # Trust-scaled token buckets
│   │   └── types/          # All shared TypeScript types
│   │
│   ├── client/             # @trustgate/client  (browser SDK)
│   │   ├── identity/       # Ed25519 keygen + IndexedDB persistence
│   │   ├── behavioral/     # Signal collector (mouse, scroll, keyboard)
│   │   ├── intercept/      # fetch() interceptor — signs all requests
│   │   ├── pow/            # Client-side PoW solver (Web Worker)
│   │   └── auto.ts         # <script> tag auto-init entry point
│   │
│   └── server/             # @trustgate/server  (Node.js middleware)
│       ├── middleware/      # Express / Fastify / Next.js adapters
│       ├── pipeline/        # 9-layer request verification pipeline
│       ├── content/         # contentGate() — progressive disclosure
│       ├── storage/         # Redis store (sessions, nonces, clusters)
│       ├── dashboard/       # Embedded monitoring UI
│       └── cli/             # generate-key CLI
│
├── examples/
│   ├── express-app/
│   ├── nextjs-app/
│   └── vanilla-html/
│
└── paper/                  # Academic paper (formal proofs)
```

**Dependency graph:** `@trustgate/core` has zero external dependencies. Both `@trustgate/client` and `@trustgate/server` depend on `@trustgate/core`. Never create circular dependencies across packages.

---

## Development Setup

### Prerequisites

- **Node.js** >= 18 (22 recommended)
- **pnpm** >= 10
- **Redis** 6+ (for server tests — `docker run -d -p 6379:6379 redis:7-alpine`)

### Getting Started

```bash
# 1. Clone
git clone https://github.com/your-org/trustgate
cd trustgate

# 2. Install all workspace dependencies
pnpm install

# 3. Build all packages (order: core → client, server)
pnpm build

# 4. Run all tests
pnpm test

# 5. Typecheck all packages
pnpm typecheck
```

### Working on a Specific Package

```bash
# Watch mode for a package
pnpm --filter @trustgate/server dev
pnpm --filter @trustgate/core dev

# Run tests for one package only
pnpm --filter @trustgate/core test
pnpm --filter @trustgate/server test

# Typecheck one package
pnpm --filter @trustgate/client typecheck
```

---

## Code Standards

### TypeScript — Strict Mode, Always

All packages use `"strict": true` in TypeScript. Every contribution must conform.

- **No `any`** — use `unknown` and narrow at the call site
- **No non-null assertions** (`!`) unless you have a comment explaining why it is safe
- **Explicit return types** on all exported functions
- **No implicit `void` promises** — every async call must be awaited or explicitly `.catch()`'d

```typescript
// BAD
function score(features: any): any {
  return features.map(f => f * 2)
}

// GOOD
function score(features: number[]): number[] {
  return features.map(f => f * 2)
}
```

### Error Handling — Every Call, Every Time

- Wrap every Redis call in try/catch; fail open (do not block legitimate users if Redis is unavailable)
- Surface human-readable error messages; never leak internal stack traces to the HTTP response
- Use the `TrustGateError` class defined in `@trustgate/core/types` for typed errors

```typescript
// BAD
const session = await redis.get(key)

// GOOD
let session: SessionData | null
try {
  session = await redis.get(key)
} catch (err) {
  logger.error({ err, key }, 'Redis session fetch failed — failing open')
  session = null
}
```

### No Magic Numbers

All threshold constants (trust score cutoffs, difficulty bounds, sigmoid alpha, etc.) live in `packages/core/src/types/constants.ts`. Reference the constants; do not inline numeric literals.

---

## Understanding the Trust Scoring Math

Before contributing to any of the scoring, behavioral, or PoW subsystems, read this section.

### Trust Score Formula

```
T = σ( α · Σ wᵢ(fᵢ − 0.5) − C_cluster )
```

| Symbol | Meaning |
|--------|---------|
| `σ` | Sigmoid function: `σ(x) = 1 / (1 + e^−x)` |
| `α` | Sensitivity constant = 6.0 (calibrated so mid-certainty signals move T by ~0.2) |
| `fᵢ` | Feature score in [0, 1] (1 = human-like, 0 = bot-like) |
| `wᵢ` | Feature weight (must sum to 1.0) |
| `C_cluster` | LSH cluster penalty applied when many similar fingerprints share a session group |

A score of 0.5 on a feature is neutral; above 0.5 raises trust, below 0.5 lowers it. The cluster penalty `C_cluster` shifts the entire sum left, lowering trust for any client that belongs to a suspicious group even if its individual signals look benign.

### Reputation Decay

```
R_t = λ · R_{t-1} + (1 − λ) · C_t
```

`λ = 0.85` gives a half-life of about 4.3 sessions. `C_t` is the current session's final trust score. Reputation is stored per public key in Redis with a 90-day TTL.

### Adaptive PoW Difficulty

```
D = D₀ + floor( k · (1 − T) · D_max )
```

`D₀ = 12` (minimum leading zero bits), `D_max = 8` (maximum additional bits), `k = 1.0`. At T = 0 the client must find a SHA-256 hash with 20 leading zero bits (~1M hashes, ~300ms). At T = 0.9 only 12 bits are required (~4K hashes, ~1ms).

### What This Means for Contributors

- Do **not** change `α`, feature weights, or `λ` without a corresponding change to the academic paper (`paper/main.tex`) and a quantitative justification in the PR description
- Any new behavioral feature must be normalized to [0, 1] before being added to the feature vector
- The feature weights array in `packages/core/src/trust/scorer.ts` must always sum exactly to 1.0 (enforced by a unit test)

---

## PR Process

1. **Fork** the repository and create a branch from `main`
2. Branch names: `feat/<short-description>`, `fix/<short-description>`, `docs/<short-description>`
3. Write your code following the standards above
4. Add or update unit tests (see Testing section below)
5. Run `pnpm build && pnpm test && pnpm typecheck` — all must pass locally
6. Open a PR against `main`; fill in the PR template completely
7. A maintainer will review within 5 business days
8. Address review comments; once approved, a maintainer will merge

---

## Commit Message Format

We follow [Conventional Commits](https://www.conventionalcommits.org/):

```
<type>(<scope>): <short summary>

[optional body — explain WHY, not WHAT]

[optional footer: Closes #123]
```

**Types:**

| Type | When to Use |
|------|-------------|
| `feat` | New feature or capability |
| `fix` | Bug fix |
| `docs` | Documentation changes only |
| `chore` | Build scripts, CI, dependency updates |
| `test` | Adding or updating tests |
| `refactor` | Code restructuring with no behavior change |
| `perf` | Performance improvement |

**Examples:**

```
feat(server): add Fastify plugin adapter

fix(core): clamp cluster penalty to [0, 1] to prevent negative trust scores

docs(readme): add Next.js App Router content gating example

chore(ci): pin Node to 22.x in GitHub Actions

test(core): add property-based tests for sigmoid monotonicity
```

---

## Testing Requirements

- **New trust scoring logic** → unit tests in `packages/core/src/trust/__tests__/`
- **New middleware behavior** → integration tests in `packages/server/src/__tests__/` using an in-memory Redis mock (`ioredis-mock`)
- **New behavioral features** → unit tests confirming output is in [0, 1] for all valid inputs
- **Edge cases** → test with empty signal arrays, single-sample sessions, and saturated feature values

Run the full suite before pushing:

```bash
pnpm test            # all packages
pnpm --filter @trustgate/core test --coverage   # with coverage report
```

Minimum coverage thresholds (enforced in CI):
- `packages/core`: 80% line coverage
- `packages/server`: 70% line coverage

---

## Code of Conduct

Be respectful, constructive, and professional. Contributions of all kinds are welcome — bug reports, documentation improvements, new behavioral features, and performance optimizations.

---

## Questions?

Open a [GitHub Discussion](https://github.com/your-org/trustgate/discussions) for design questions or open a draft PR to get early feedback on large changes.
