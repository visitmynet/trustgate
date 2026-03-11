---
name: Feature Request
about: Suggest a new capability or improvement for TrustGate
title: "[feat] "
labels: enhancement
assignees: ''
---

## Is Your Feature Request Related to a Problem?

A clear description of the problem you're facing. For example: "It's impossible to integrate TrustGate with Hono because..." or "I have no way to customize the PoW difficulty curve without..."

## Describe the Solution You'd Like

A clear and concise description of what you want to happen. If you have a specific API in mind, sketch it out:

```typescript
// Example proposed API
trustgate({
  siteKey: process.env.TG_SITE_KEY,
  redisUrl: process.env.REDIS_URL,
  // new option you're proposing:
  customFeatureWeights: {
    scrollEntropy: 0.20,
    mouseJerk: 0.15,
    // ...
  },
})
```

## Alternatives Considered

Describe any alternative solutions or workarounds you've considered, and why they fall short.

## Impact on the Trust Model

If this change would affect the trust scoring math (feature weights, thresholds, PoW difficulty), explain how and why the change maintains or improves the security properties of TrustGate. Refer to the paper (`paper/main.pdf`) if relevant.

## Additional Context

Add any other context, links, or screenshots about the feature request here. If this is motivated by a real-world deployment, describing the scale and traffic pattern helps us prioritize.
