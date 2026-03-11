import { defineConfig } from 'tsup'

export default defineConfig([
  // ESM library build
  {
    entry: ['src/index.ts'],
    format: ['esm'],
    dts: true,
    sourcemap: true,
    clean: true,
    target: 'es2020',
    platform: 'browser',
  },
  // IIFE build for <script> tag usage — self-contained, auto-initializes
  {
    entry: { 'tg.min': 'src/auto.ts' },
    format: ['iife'],
    globalName: 'TrustGate',
    minify: true,
    sourcemap: false,
    platform: 'browser',
    target: 'es2018',
    outDir: 'dist',
    outExtension: () => ({ js: '.js' }),
  },
])
