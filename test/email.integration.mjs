import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import test from 'node:test'
import { readFileSync } from 'node:fs'
import { Miniflare } from 'miniflare'
import { Client } from 'pg'
import { createAnkkAuthClient } from '../dist/index.js'

const dbURL = process.env.DATABASE_URL
const url = new URL(dbURL)
assert.ok(url.hostname === '127.0.0.1' && url.username === 'ankk_auth_test')
const baseURL = 'https://auth.ankk.dev'
const allowed = 'https://client.example.test'
const client = new Client({ connectionString: dbURL })
const bindings = {
  AUTH_ORIGIN: baseURL,
  CLIENT_ORIGINS: allowed,
  BETTER_AUTH_SECRET: randomBytes(32).toString('hex'),
  GOOGLE_CLIENT_ID: 'test',
  GOOGLE_CLIENT_SECRET: 'test',
}
const contents = readFileSync('tmp/preview/worker.js', 'utf8')
const mf = new Miniflare({
  workers: [
    {
      config: {
        name: 'auth',
        manifest: { mainModule: 'worker.js', modules: { 'worker.js': { type: 'esm', contents } } },
        compatibilityDate: '2026-12-15',
        compatibilityFlags: ['nodejs_compat'],
        env: {
          ...Object.fromEntries(Object.entries(bindings).map(([k, value]) => [k, { type: 'text', value }])),
          POSTGRES: { type: 'hyperdrive', id: 'fixture', dev: { connectionString: dbURL } },
        },
      },
    },
  ],
})
test.before(async () => {
  await client.connect()
})
test.after(async () => {
  await mf.dispose()
  await client.end()
})

const sdk = createAnkkAuthClient({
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
test('route, origin, method and callback boundaries', async () => {
  const path = baseURL + '/v1/auth/'
  const invoke = (route, init) => mf.dispatchFetch(path + route, init)
  assert.equal((await mf.dispatchFetch(baseURL + '/v1/health')).status, 200)
  assert.equal((await invoke('list-sessions')).status, 404)
  assert.equal((await invoke('sign-up/email')).status, 405)
  assert.equal(
    (await invoke('sign-in/email', { method: 'POST', headers: { Origin: 'https://untrusted.example' } }))
      .status,
    403,
  )
  const preflight = await invoke('sign-in/email', { method: 'OPTIONS', headers: { Origin: allowed } })
  assert.equal(preflight.status, 204)
  assert.equal(preflight.headers.get('access-control-allow-origin'), allowed)
  assert.equal((await sdk.signInGoogle({ callbackURL: 'https://untrusted.example' })).status, 403)
  assert.equal((await invoke('callback/github')).status, 404)
})
test('signup, session, logout, password verification and expiry', async () => {
  const input = credentials()
  const created = await sdk.signUpEmail(input)
  assert.equal(created.status, 200, created.error?.code)
  assert.ok(created.setCookies.some((c) => /HttpOnly/i.test(c) && /Secure/i.test(c)))
  const first = requestWith(created)
  const session = await sdk.getSession(first)
  assert.equal(session.data?.user.id, created.data.user.id)
  assert.ok(!('token' in session.data.session))
  assert.equal((await sdk.signOut(first)).data?.success, true)
  const revoked = await sdk.getSession(first)
  assert.equal(revoked.error, null)
  assert.equal(revoked.data, null)
  assert.equal((await sdk.signInEmail({ ...input, password: randomUUID() })).status, 401)
  const loggedIn = await sdk.signInEmail(input)
  assert.equal(loggedIn.status, 200)
  const second = requestWith(loggedIn)
  const id = (await sdk.getSession(second)).data.session.id
  await client.query("UPDATE session SET expires_at = now() - interval '1 second' WHERE id=$1", [id])
  const expired = await sdk.getSession(second)
  assert.equal(expired.error, null)
  assert.ok(expired.data === null)
})
test('concurrent session reads never create another session', async () => {
  const created = await sdk.signUpEmail(credentials())
  assert.equal(created.status, 200)
  const user = created.data.user.id
  const req = requestWith(created)
  await client.query("UPDATE session SET expires_at=now()+interval '1 hour' WHERE user_id=$1", [user])
  const reads = await Promise.all([sdk.getSession(req), sdk.getSession(req)])
  assert.ok(reads.every((r) => r.data?.user.id === user))
  const count = await client.query(
    "SELECT id FROM session WHERE user_id=$1 AND expires_at > now() + interval '1 day'",
    [user],
  )
  assert.equal(count.rowCount, 1)
  assert.equal((await sdk.signOut(req)).status, 200)
  assert.equal((await sdk.getSession(req)).data, null)
})
