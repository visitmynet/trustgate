import { defineConfig } from 'tsup'

export default defineConfig([
  // ── Library build (ESM + CJS + DTS) ──────────────────────────────────────────
  {
    entry: [
      'src/index.ts',
      'src/middleware/express.ts',
      'src/middleware/fastify.ts',
      'src/middleware/next.ts',
    ],
    format: ['esm', 'cjs'],
    dts: true,
    sourcemap: true,
    clean: true,
    external: ['express', 'fastify', 'next'],
  },
  // ── CLI build (ESM only — Node 22+ supports top-level await in .js) ───────────
  {
    entry: { 'cli/generate-key': 'src/cli/generate-key.ts' },
    format: ['esm'],
    dts: false,
    sourcemap: false,
    banner: { js: '#!/usr/bin/env node' },
    external: ['express', 'fastify', 'next'],
  },
])
