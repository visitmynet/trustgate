## What Does This PR Do?

<!-- A concise description of the change and the motivation behind it. -->

## Related Issue

Closes #

## Testing Done

<!-- Describe how you tested this change. Include the commands you ran. -->

```bash
pnpm build
pnpm test
pnpm typecheck
```

<!-- If this touches the trust scoring pipeline, describe what scenarios you tested
     (e.g., high-trust session, cluster penalty, PoW challenge flow). -->

## Checklist

- [ ] `pnpm build` passes with zero errors
- [ ] `pnpm typecheck` passes with zero errors
- [ ] `pnpm test` passes (all packages)
- [ ] No new `any` types introduced
- [ ] No new magic numbers — constants are in `packages/core/src/types/constants.ts`
- [ ] Docs updated if public API changed (README, CONTRIBUTING, or inline JSDoc)
- [ ] If trust scoring math changed: paper (`paper/main.tex`) updated and justification in PR description
