# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.1.x   | Yes       |

Older versions receive no security patches. Always run the latest release.

---

## Reporting a Vulnerability

**Do NOT open a public GitHub issue for security vulnerabilities.**

Email **security@trustgate.dev** with:

1. A clear description of the vulnerability
2. Steps to reproduce (include minimal code or curl commands)
3. The version(s) affected
4. Your assessment of impact and exploitability
5. Your contact information (for follow-up questions)

Encrypt sensitive reports with our PGP key if needed (key available on request).

### Response Timeline

| Milestone | Target |
|-----------|--------|
| Acknowledgement | Within 48 hours |
| Initial triage / severity assessment | Within 5 business days |
| Patch for critical vulnerabilities | Within 14 days |
| Patch for high/medium vulnerabilities | Within 30 days |
| Public disclosure (coordinated) | After patch is released |

We follow responsible disclosure. We will coordinate with you on the timing of public disclosure and credit you in the release notes unless you prefer anonymity.

---

## In-Scope Vulnerabilities

The following vulnerability classes are in scope and considered high priority:

### Signature Verification Bypass
Any technique that allows a client to make requests appear signed by a valid Ed25519 key without possessing the corresponding private key. This would allow impersonation of trusted agents.

### Nonce Replay Bypass
Any technique that allows a previously-used nonce to be accepted within the 30-second replay window, or that circumvents the Redis-backed nonce deduplication store.

### Redis Injection
Any input that reaches a Redis command without sanitization, potentially allowing a client to read or write arbitrary keys in the Redis instance backing TrustGate.

### Cluster Penalty Bypass
Any technique that allows a client operating in a bot farm (sharing a behavioral fingerprint with many other sessions) to avoid the LSH cluster penalty, thereby maintaining an artificially high trust score despite being part of a coordinated group.

### Trust Score Manipulation
Any mechanism by which a client can inflate its computed trust score beyond what its actual behavioral signals justify, other than by genuinely exhibiting human-like behavior.

### Dashboard Authentication Bypass
Any technique that allows access to the `/trustgate` dashboard without valid credentials when `dashboard.auth` is configured.

---

## Out of Scope

The following are **not** considered security vulnerabilities for this project:

- **Denial-of-service via legitimate traffic** — TrustGate is not a DDoS mitigation layer; use a CDN or upstream load balancer for volumetric attacks
- **Rate limiting edge cases** — off-by-one token bucket behavior under normal traffic is a correctness issue, not a security issue
- **PoW solve time variation** — the PoW system is intentionally probabilistic; variance in solve time is expected
- **Behavioral signal spoofing requiring physical hardware access** — if an attacker controls the user's input device, TrustGate cannot distinguish this
- **Vulnerabilities in Redis itself** — report those to the Redis project
- **Issues requiring the attacker to already have the site key** — the site key is a secret; protecting it is the operator's responsibility

---

## Security Design Notes

For contributors and security researchers, the key security assumptions of TrustGate are:

1. **Ed25519 private keys are generated client-side and never transmitted** — the server only sees public keys and signatures
2. **Redis is trusted infrastructure** — TrustGate does not attempt to protect against a compromised Redis instance
3. **The site key (`tg_live_...`) is a shared secret** — treat it like an API key; rotate it if compromised via `npx @trustgate/server generate-key`
4. **LSH buckets are probabilistic** — there is an intentional false-positive rate for cluster grouping; this is documented in the paper

---

## Credits

Security researchers who responsibly disclose valid vulnerabilities will be credited in the release changelog (with permission).
