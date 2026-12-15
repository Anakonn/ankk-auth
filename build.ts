import './scripts/openapi.mjs'
import { copyFile } from 'node:fs/promises'
import { build } from 'esbuild'
import { aot } from 'elysia/plugin/aot/esbuild'

const entry = 'src/index.ts'
await copyFile('src/assets/favicon.svg', 'dist/assets/favicon.svg')
await build({
  entryPoints: [entry],
  outfile: 'dist/worker.js',
  bundle: true,
  format: 'esm',
  conditions: ['workerd', 'worker', 'browser', 'import'],
  platform: 'browser',
  target: 'esnext',
  // Let Wrangler resolve database drivers, Node built-ins and runtime conditions.
  external: [
    'node:*',
    'cloudflare:*',
    'pg',
    'better-auth/*',
    '@better-auth/*',
    'effect',
    'drizzle-orm',
    'drizzle-orm/*',
  ],
  plugins: [aot(entry, { target: 'workerd' })],
})
