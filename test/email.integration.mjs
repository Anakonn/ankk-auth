import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import test from 'node:test'
import { readFileSync } from 'node:fs'
import { Elysia } from 'elysia'
import { betterAuth } from '#plugins/better-auth.ts'
import { Miniflare } from 'miniflare'
import { Client } from 'pg'
import { fixtureClient } from './client.mjs'

const dbURL = process.env.DATABASE_URL
const url = new URL(dbURL)
assert.ok(url.hostname === '127.0.0.1' && url.username === 'ankk_auth_test')
const baseURL = 'https://auth.ankk.dev'
const allowed = 'https://client.example.test'
const client = new Client({ connectionString: dbURL })
const bindings = {
  AUTH_ORIGIN: baseURL,
  CLIENT_ORIGINS: allowed,
  BETTER_AUTH_SECRETS: '1:' + randomBytes(32).toString('hex'),
  GOOGLE_CLIENT_ID: 'test',
  GOOGLE_CLIENT_SECRET: 'test',
}
const contents = readFileSync('tmp/preview/worker.js', 'utf8')
function worker(secrets) {
  return new Miniflare({
    workers: [
      {
        config: {
          name: 'auth',
          manifest: { mainModule: 'worker.js', modules: { 'worker.js': { type: 'esm', contents } } },
          compatibilityDate: '2026-12-15',
          compatibilityFlags: ['nodejs_compat'],
          env: {
            ...Object.fromEntries(Object.entries(secrets).map(([k, value]) => [k, { type: 'text', value }])),
            POSTGRES: { type: 'hyperdrive', id: 'fixture', dev: { connectionString: dbURL } },
          },
        },
      },
    ],
  })
}
const mf = worker(bindings)
test.before(async () => {
  await client.connect()
})
test.after(async () => {
  await mf.dispose()
  await client.end()
})

const sdk = fixtureClient({
  baseURL,
  fetch: (input, init) => {
    init.headers.set('Origin', allowed)
    return mf.dispatchFetch(input, init)
  },
})
const requestWith = (result) => {
  const cookie = result.setCookies.map((value) => value.split(';')[0]).join('; ')
  assert.ok(cookie.length > 0)
  return { request: new Request(baseURL, { headers: { cookie, origin: allowed } }) }
}
const credentials = () => ({
  name: 'Example',
  email: randomUUID() + '@example.test',
  password: randomBytes(22).toString('hex'),
})
test('auth fails closed with a missing Worker secret while health remains available', async () => {
  for (const key of ['BETTER_AUTH_SECRETS', 'GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET']) {
    const incomplete = { ...bindings }
    delete incomplete[key]
    const instance = worker(incomplete)
    try {
      const health = await instance.dispatchFetch(baseURL + '/v1/health')
      assert.equal(health.status, 200)
      assert.deepEqual(await health.json(), { ok: true })
      const auth = await instance.dispatchFetch(baseURL + '/v1/auth/get-session')
      assert.equal(auth.status, 503, key)
      assert.deepEqual(await auth.json(), { code: 'AUTH_UNAVAILABLE' })
    } finally {
      await instance.dispose()
    }
  }
})

test('Elysia CORS preserves private responses and rejects untrusted origins', async () => {
  const url = baseURL + '/v1/auth/get-session'
  for (const origin of [allowed, 'https://untrusted.example']) {
    const res = await mf.dispatchFetch(url, { headers: { Origin: origin } })
    const trusted = origin === allowed
    assert.equal(res.status, trusted ? 200 : 403)
    assert.equal(res.headers.get('access-control-allow-origin'), trusted ? allowed : null)
    assert.equal(res.headers.get('access-control-allow-credentials'), trusted ? 'true' : null)
    assert.match(res.headers.get('cache-control'), /no-store/)
    assert.equal(res.headers.get('referrer-policy'), 'no-referrer')
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff')
    assert.match(res.headers.get('vary'), /origin/i)
  }
  const wrongType = await mf.dispatchFetch(baseURL + '/v1/auth/sign-in/email', {
    method: 'POST',
    body: '{}',
    headers: { Origin: allowed, 'Content-Type': 'text/plain' },
  })
  assert.equal(wrongType.status, 415)
})

test('CORS preflight rejects untrusted origins, unsupported verbs and unknown operations', async () => {
  const check = (origin, method, path = 'sign-in/email') =>
    mf.dispatchFetch(baseURL + '/v1/auth/' + path, {
      method: 'OPTIONS',
      headers: {
        Origin: origin,
        'Access-Control-Request-Method': method,
        'Access-Control-Request-Headers': 'content-type',
      },
    })
  const accepted = await check(allowed, 'POST')
  assert.equal(accepted.status, 204)
  assert.equal(accepted.headers.get('access-control-allow-origin'), allowed)
  assert.equal(accepted.headers.get('access-control-allow-methods'), 'POST')
  assert.equal(accepted.headers.get('access-control-allow-credentials'), 'true')
  assert.match(accepted.headers.get('access-control-allow-headers'), /content-type/i)
  for (const [origin, verb, path, status] of [
    ['https://untrusted.example', 'POST', 'sign-in/email', 403],
    [allowed, 'DELETE', 'sign-in/email', 405],
    [allowed, 'POST', 'delete-user', 404],
  ]) {
    const rejected = await check(origin, verb, path)
    assert.equal(rejected.status, status)
    assert.equal(rejected.headers.get('access-control-allow-origin'), null)
  }
})

test('the API prefix is required exactly once for health and authentication', async () => {
  for (const endpoint of ['/health', '/auth/get-session', '/auth/callback/google']) {
    for (const prefix of ['', '/v1/v1', '/v2']) {
      const path = prefix + endpoint
      const response = await mf.dispatchFetch(baseURL + path)
      assert.equal(response.status, 404, path)
    }
  }
})

test('only the six registered Better Auth operations allow preflight and their declared method', async () => {
  const base = baseURL + '/v1/auth/'
  for (const [route, method] of [
    ['callback/google', 'GET'],
    ['get-session', 'GET'],
    ['sign-up/email', 'POST'],
    ['sign-in/email', 'POST'],
    ['sign-in/social', 'POST'],
    ['sign-out', 'POST'],
  ]) {
    const preflight = await mf.dispatchFetch(base + route, {
      method: 'OPTIONS',
      headers: { Origin: allowed },
    })
    assert.equal(preflight.status, 204, route)
    assert.equal(preflight.headers.get('access-control-allow-origin'), allowed)
    assert.equal(preflight.headers.get('access-control-allow-methods'), method)
    const wrong = await mf.dispatchFetch(base + route, { method: method === 'POST' ? 'GET' : 'POST' })
    assert.equal(wrong.status, 405, route)
    if (method === 'POST') {
      const missing = await mf.dispatchFetch(base + route, { method })
      assert.equal(missing.status, 415, route)
      assert.deepEqual(await missing.json(), { code: 'JSON_REQUIRED' })
    }
  }
  for (const route of ['list-sessions', 'callback/github', 'get-session/']) {
    const unknown = await mf.dispatchFetch(base + route, { method: 'OPTIONS', headers: { Origin: allowed } })
    assert.equal(unknown.status, 404, route)
  }
})

test('route, origin, method and callback boundaries', async () => {
  const path = baseURL + '/v1/auth/'
  const invoke = (route, init) => mf.dispatchFetch(path + route, init)
  assert.equal((await mf.dispatchFetch(baseURL + '/v1/health')).status, 200)
  assert.equal((await invoke('list-sessions')).status, 404)
  assert.equal(
    (await invoke('sign-in/email', { method: 'POST', headers: { Origin: 'https://untrusted.example' } }))
      .status,
    403,
  )
  assert.equal(
    (
      await sdk((client) =>
        client.signIn.social({
          provider: 'google',
          disableRedirect: true,
          callbackURL: 'https://untrusted.example',
        }),
      )
    ).status,
    403,
  )
  assert.equal((await invoke('callback/github')).status, 404)
})
test('signup, session, logout, password verification and expiry', async () => {
  const input = credentials()
  const created = await sdk((client) => client.signUp.email(input))
  assert.equal(created.status, 200, created.error?.code)
  assert.ok(created.setCookies.some((c) => /HttpOnly/i.test(c) && /Secure/i.test(c)))
  const first = requestWith(created)
  const session = await sdk((client) => client.getSession(), first)
  assert.equal(session.data?.user.id, created.data.user.id)
  assert.ok(!('token' in session.data.session))
  assert.equal((await sdk((client) => client.signOut(), first)).data?.success, true)
  const revoked = await sdk((client) => client.getSession(), first)
  assert.equal(revoked.error, null)
  assert.equal(revoked.data, null)
  assert.equal((await sdk((client) => client.signIn.email({ ...input, password: randomUUID() }))).status, 401)
  const loggedIn = await sdk((client) => client.signIn.email(input))
  assert.equal(loggedIn.status, 200)
  const second = requestWith(loggedIn)
  const id = (await sdk((client) => client.getSession(), second)).data.session.id
  await client.query("UPDATE session SET expires_at = now() - interval '1 second' WHERE id=$1", [id])
  const expired = await sdk((client) => client.getSession(), second)
  assert.equal(expired.error, null)
  assert.ok(expired.data === null)
})
test('concurrent session reads never create another session', async () => {
  const created = await sdk((client) => client.signUp.email(credentials()))
  assert.equal(created.status, 200)
  const user = created.data.user.id
  const req = requestWith(created)
  await client.query("UPDATE session SET expires_at=now()+interval '1 hour' WHERE user_id=$1", [user])
  const reads = await Promise.all([
    sdk((client) => client.getSession(), req),
    sdk((client) => client.getSession(), req),
  ])
  assert.ok(reads.every((r) => r.data?.user.id === user))
  const count = await client.query(
    "SELECT id FROM session WHERE user_id=$1 AND expires_at > now() + interval '1 day'",
    [user],
  )
  assert.equal(count.rowCount, 1)
  assert.equal((await sdk((client) => client.signOut(), req)).status, 200)
  assert.equal((await sdk((client) => client.getSession(), req)).data, null)
})

test('changing the active signing key requires a new session even while the old decryption key remains', async () => {
  const input = credentials()
  const signup = await sdk((client) => client.signUp.email(input))
  assert.equal(signup.status, 200)
  const previous = requestWith(signup)
  const rotated = worker({
    ...bindings,
    BETTER_AUTH_SECRETS: '2:' + randomBytes(32).toString('hex') + ',' + bindings.BETTER_AUTH_SECRETS,
  })
  try {
    const next = fixtureClient({
      baseURL,
      fetch: (url, init) => {
        init.headers.set('Origin', allowed)
        return rotated.dispatchFetch(url, init)
      },
    })
    const session = await next((client) => client.getSession(), previous)
    assert.equal(session.status, 200)
    assert.ok(session.data === null)
    const login = await next((client) => client.signIn.email(input))
    assert.equal(login.status, 200)
    const current = requestWith(login)
    assert.ok((await next((client) => client.getSession(), current)).data?.user.id === signup.data.user.id)
    assert.equal((await next((client) => client.signOut(), current)).status, 200)
    assert.equal((await sdk((client) => client.signOut(), previous)).status, 200)
  } finally {
    await rotated.dispose()
  }
})

test('auth macro exposes only a live session on an opt-in route', async () => {
  const fixture = new Elysia()
    .use(betterAuth(async () => ({ ...bindings, POSTGRES: { connectionString: dbURL } })))
    .get('/protected', { auth: true }, ({ user, session }) => ({ userId: user.id, owner: session.userId }))
  const auth = fixtureClient({
    baseURL,
    fetch(url, init) {
      init.headers.set('Origin', allowed)
      init.headers.set('cf-connecting-ip', '192.0.2.53')
      return fixture.handle(new Request(url, init))
    },
  })
  const url = baseURL + '/protected'
  const read = (options) => fixture.handle(new Request(url, { headers: options?.request.headers }))
  assert.equal((await mf.dispatchFetch(url)).status, 404)
  assert.equal((await read()).status, 401)
  const created = await auth((client) => client.signUp.email(credentials()))
  assert.equal(created.status, 200)
  const signedIn = requestWith(created)
  const active = await read(signedIn)
  assert.equal(active.status, 200)
  const userId = created.data.user.id
  assert.deepEqual(await active.json(), { userId, owner: userId })
  assert.equal((await auth((client) => client.signOut(), signedIn)).status, 200)
  assert.equal((await read(signedIn)).status, 401)
})

test('OpenAPI and unselected Better Auth handlers stay off the public Worker', async () => {
  for (const path of [
    '/openapi',
    '/openapi/json',
    '/v1/auth/open-api/generate-schema',
    '/v1/auth/ok',
    '/v1/auth/delete-user',
  ]) {
    assert.equal((await mf.dispatchFetch(baseURL + path)).status, 404, path)
  }
})
