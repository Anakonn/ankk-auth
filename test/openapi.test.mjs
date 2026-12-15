import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'
import { publicOperations } from '#libs/auth/public.ts'

test('the generated specification documents only the public API and its actual cookie policy', () => {
  const doc = JSON.parse(readFileSync('tmp/openapi.json', 'utf8'))
  assert.deepEqual(doc.security, [])
  const schemes = doc.components.securitySchemes
  assert.deepEqual(Object.keys(schemes), ['sessionCookie'])
  assert.equal(schemes.sessionCookie.in, 'cookie')
  assert.equal(schemes.sessionCookie.name, '__Secure-ankk-auth.session_token')
  assert.equal(Object.keys(doc.paths).length, 7)
  assert.ok(doc.paths['/v1/health'].get.responses[200])
  for (const { path, method } of publicOperations) {
    const verb = method.toLowerCase()
    assert.deepEqual(Object.keys(doc.paths[path]), [verb])
    const operation = doc.paths[path][verb]
    const optional = path.endsWith('/get-session') || path.endsWith('/sign-out')
    assert.deepEqual(operation.security, optional ? [{ sessionCookie: [] }, {}] : [])
    assert.ok(operation.responses[503])
    if (method === 'POST') assert.ok(operation.responses[415])
  }
  assert.ok(doc.paths['/v1/auth/callback/google'].get.responses[302].headers.Location.required)
})
