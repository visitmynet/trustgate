---
name: Bug Report
about: Report a reproducible bug in TrustGate
title: "[bug] "
labels: bug
assignees: ''
---

## Describe the Bug

A clear and concise description of what the bug is.

## To Reproduce

Steps to reproduce the behavior:

1. Configure TrustGate with `...`
2. Send a request with `...`
3. Observe `...`

Include a minimal code snippet if possible:

```typescript
import { trustgate } from '@trustgate/server'

app.use(trustgate({
  siteKey: 'tg_live_...',
  redisUrl: 'redis://localhost:6379',
}))
```

## Expected Behavior

A clear and concise description of what you expected to happen.

## Actual Behavior

What actually happened. Include error messages, stack traces, and HTTP response bodies where relevant.

```
Error: ...
    at ...
```

## Environment

| Field | Value |
|-------|-------|
| TrustGate version | e.g. `@trustgate/server@0.1.2` |
| Node.js version | e.g. `22.3.0` |
| Redis version | e.g. `7.2.4` |
| Framework | e.g. Express 4.18, Fastify 4.x, Next.js 14 |
| OS | e.g. Ubuntu 22.04, macOS 14 |

## Additional Context

Any other context about the problem — browser console output (for client-side bugs), Redis logs, or anything else that might be relevant.
