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
  assert.equal(Object.keys(doc.paths).length, publicOperations.length + 1)
  assert.ok(doc.paths['/v1/health'].get.responses[200])
  for (const { path, method } of publicOperations) {
    const verb = method.toLowerCase()
    assert.deepEqual(Object.keys(doc.paths[path]), [verb])
    const operation = doc.paths[path][verb]
    const optional = path.endsWith('/get-session') || path.endsWith('/sign-out')
    const organization = path.includes('/organization/')
    const required = organization || path.includes('/admin/')
    assert.deepEqual(
      operation.security,
      required ? [{ sessionCookie: [] }] : optional ? [{ sessionCookie: [] }, {}] : [],
    )
    if (required) assert.deepEqual(operation.tags, [organization ? 'Organization' : 'Admin'])
    assert.ok(operation.responses[503])
    if (method === 'POST') assert.ok(operation.responses[415])
  }
  assert.ok(doc.paths['/v1/auth/callback/google'].get.responses[302].headers.Location.required)
})

test('OpenAPI 3.1 references resolve and document only supported providers and models', async () => {
  const { default: Parser } = await import('@apidevtools/swagger-parser')
  const doc = await Parser.validate('tmp/openapi.json', { resolve: { external: false } })
  assert.equal(doc.openapi, '3.1.1')
  assert.deepEqual(Object.keys(doc.components.schemas).sort(), [
    'Invitation',
    'Member',
    'Organization',
    'Session',
    'User',
  ])
  const social = doc.paths['/v1/auth/sign-in/social'].post
  assert.deepEqual(social.requestBody.content['application/json'].schema.properties.provider.enum, ['google'])
  const signup = doc.paths['/v1/auth/sign-up/email'].post.requestBody
  assert.equal(signup.required, true)
  const password = signup.content['application/json'].schema.properties.password
  assert.equal(password.minLength, 8)
  assert.equal(password.maxLength, 128)
  const operations = Object.values(doc.paths).map((path) => Object.values(path)[0])
  assert.ok(operations.every((op) => op.operationId && op.summary && op.description))
  assert.equal(new Set(operations.map((op) => op.operationId)).size, operations.length)
})
