import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { globSync } from 'node:fs'
import { resolve } from 'node:path'

function diagnostics(config, expectedStatus) {
  const result = spawnSync(
    'effect-tsgo',
    ['diagnostics', '--project', resolve(config), '--strict', '--list-files', '--format', 'json'],
    {
      encoding: 'utf8',
    },
  )
  if (result.error) throw result.error
  assert.equal(result.status, expectedStatus, result.stderr + result.stdout)
  const report = JSON.parse(result.stdout)
  assert.equal(report.summary.filesWithoutPlugin, 0, 'Effect plugin disabled')
  return report
}

const report = diagnostics('tsconfig.effect.json', 0)
const checked = new Set(
  report.files
    .filter((f) => f.supportedEffect === 'v4' && f.detectedEffect === 'v4')
    .map((f) => resolve(f.file)),
)
const sources = globSync('src/**/*.ts')
assert.ok(sources.length > 0)
for (const source of sources)
  assert.ok(checked.has(resolve(source)), 'Effect v4 diagnostics skipped ' + source)
console.log('Effect v4 diagnostics passed for %d source files', sources.length)

// A clean run alone cannot distinguish disabled diagnostics from correct code.
const probe = diagnostics('test/tsconfig.effect-probe.json', 1)
for (const name of ['missingEffectContext', 'missingEffectError', 'unknownInEffectCatch']) {
  assert.ok(
    probe.diagnostics.some((d) => d.name === name && resolve(d.file) === resolve('test/effect-contract.ts')),
    'Expected ' + name,
  )
}
