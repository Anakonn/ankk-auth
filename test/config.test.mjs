import assert from 'node:assert/strict'
import test from 'node:test'
import { randomBytes } from 'node:crypto'
import { clientOrigins } from '#libs/auth/origins.ts'
import { createPool } from '#libs/db/index.ts'
import { testDatabase } from './database.mjs'

test('browser origins allow exact HTTPS origins and HTTP loopback only', () => {
  const origins = ['https://app.example.test', 'http://localhost:1234', 'http://127.0.0.1', 'http://[::1]']
  assert.deepEqual(clientOrigins(origins.join(', ')), origins)
  assert.deepEqual(clientOrigins(''), [])
  for (const bad of [
    'null',
    '*',
    'https://*.example.test',
    'https://x@app.example.test',
    'https://app.example.test/other',
    'http://app.example.test',
  ]) {
    assert.throws(() => clientOrigins(origins[0] + ',' + bad), /Invalid CLIENT_ORIGINS/)
  }
})

test('integration fixtures reject the default database port and connection overrides', () => {
  const url = 'postgresql://ankk_auth_test:' + randomBytes(24).toString('hex') + '@127.0.0.1:56000/postgres'
  assert.ok(testDatabase(url) === url)
  for (const bad of [
    url.replace('56000', '5432'),
    url.replace('127.0.0.1', 'example.test'),
    url + '?host=example.test',
    url.replace('56000', '90000'),
  ]) {
    assert.throws(() => testDatabase(bad), /test-postgres/)
  }
})

test('idle connection errors emit only a fixed diagnostic', async (t) => {
  const log = t.mock.method(console, 'error', () => {})
  const pool = createPool({ connectionString: 'postgresql://localhost/test' })
  try {
    pool.emit('error', new Error('sensitive details'))
    assert.deepEqual(
      log.mock.calls.map((call) => call.arguments),
      [['POSTGRES_IDLE_CONNECTION_ERROR']],
    )
  } finally {
    await pool.end()
  }
})
