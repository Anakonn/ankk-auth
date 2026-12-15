import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import test from 'node:test'
import { readFileSync } from 'node:fs'
import { Elysia } from 'elysia'
import { betterAuth } from '#plugins/better-auth.ts'
import { publicOperations } from '#libs/auth/public.ts'
import { Miniflare } from 'miniflare'
import { Client } from 'pg'
import { applySetCookies } from 'better-auth/cookies'
import { fixtureClient } from './client.mjs'
import { contractFetch } from './contract.mjs'

import { testDatabase } from './database.mjs'
const dbURL = testDatabase()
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
          compatibilityDate: '2026-12-08',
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
const checkedFetch = contractFetch(mf, baseURL)
test.before(async () => {
  await client.connect()
})
test.after(async () => {
  await mf.dispose()
  await client.end()
})

const browser = fixtureClient({
  baseURL,
  fetch: (input, init) => {
    init.headers.set('Origin', allowed)
    return checkedFetch(input, init)
  },
})
const requestWith = (result) => {
  const headers = new Headers({ origin: allowed })
  applySetCookies(headers, result.setCookies)
  assert.ok(headers.get('cookie'))
  return { request: new Request(baseURL, { headers }) }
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
    if (status === 405) assert.equal(rejected.headers.get('allow'), 'POST, OPTIONS')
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

test('registered Better Auth operations allow preflight and their declared method only', async () => {
  const base = baseURL + '/v1/auth/'
  for (const { path, method } of publicOperations) {
    const route = path.slice('/v1/auth/'.length)
    const preflight = await mf.dispatchFetch(base + route, {
      method: 'OPTIONS',
      headers: { Origin: allowed },
    })
    assert.equal(preflight.status, 204, route)
    assert.equal(preflight.headers.get('access-control-allow-origin'), allowed)
    assert.equal(preflight.headers.get('access-control-allow-methods'), method)
    const wrong = await mf.dispatchFetch(base + route, { method: method === 'POST' ? 'GET' : 'POST' })
    assert.equal(wrong.status, 405, route)
    assert.equal(wrong.headers.get('allow'), method + ', OPTIONS')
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
  assert.equal((await checkedFetch(baseURL + '/v1/health')).status, 200)
  assert.equal((await invoke('list-sessions')).status, 404)
  assert.equal(
    (await invoke('sign-in/email', { method: 'POST', headers: { Origin: 'https://untrusted.example' } }))
      .status,
    403,
  )
  assert.equal(
    (
      await browser((client) =>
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
  const created = await browser((client) => client.signUp.email(input))
  assert.equal(created.status, 200, created.error?.code)
  assert.ok(created.setCookies.some((c) => /HttpOnly/i.test(c) && /Secure/i.test(c)))
  const first = requestWith(created)
  const session = await browser((client) => client.getSession(), first)
  assert.equal(session.data?.user.id, created.data.user.id)
  assert.ok(session.data.session.userId === created.data.user.id)
  assert.equal((await browser((client) => client.signOut(), first)).data?.success, true)
  const revoked = await browser((client) => client.getSession(), first)
  assert.equal(revoked.error, null)
  assert.equal(revoked.data, null)
  assert.equal(
    (await browser((client) => client.signIn.email({ ...input, password: randomUUID() }))).status,
    401,
  )
  const callbackURL = allowed + '/signed-in'
  const loggedIn = await browser((client) => client.signIn.email({ ...input, callbackURL }))
  assert.equal(loggedIn.status, 200)
  assert.equal(loggedIn.data.redirect, true)
  assert.equal(loggedIn.data.url, callbackURL)
  const second = requestWith(loggedIn)
  const id = (await browser((client) => client.getSession(), second)).data.session.id
  await client.query("UPDATE session SET expires_at = now() - interval '1 second' WHERE id=$1", [id])
  const expired = await browser((client) => client.getSession(), second)
  assert.equal(expired.error, null)
  assert.ok(expired.data === null)
})
test('concurrent session reads never create another session', async () => {
  const created = await browser((client) => client.signUp.email(credentials()))
  assert.equal(created.status, 200)
  const user = created.data.user.id
  const req = requestWith(created)
  await client.query("UPDATE session SET expires_at=now()+interval '1 hour' WHERE user_id=$1", [user])
  const reads = await Promise.all([
    browser((client) => client.getSession(), req),
    browser((client) => client.getSession(), req),
  ])
  assert.ok(reads.every((r) => r.data?.user.id === user))
  const count = await client.query(
    "SELECT id FROM session WHERE user_id=$1 AND expires_at > now() + interval '1 day'",
    [user],
  )
  assert.equal(count.rowCount, 1)
  assert.equal((await browser((client) => client.signOut(), req)).status, 200)
  assert.equal((await browser((client) => client.getSession(), req)).data, null)
})

test('changing the active signing key requires a new session even while the old decryption key remains', async () => {
  const input = credentials()
  const signup = await browser((client) => client.signUp.email(input))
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
    assert.equal((await browser((client) => client.signOut(), previous)).status, 200)
  } finally {
    await rotated.dispose()
  }
})

test('auth macro exposes only a live session on an opt-in route', async () => {
  const config = { ...bindings, POSTGRES: { connectionString: dbURL } }
  const fixture = new Elysia()
    .use(betterAuth(async () => config))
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
  const other = await auth((client) => client.signUp.email(credentials()))
  await client.query("UPDATE session SET expires_at=now()-interval '1 second' WHERE user_id=$1", [
    other.data.user.id,
  ])
  assert.equal((await read(requestWith(other))).status, 401)
  config.POSTGRES = {
    get connectionString() {
      throw new Error('binding unavailable')
    },
  }
  const unavailable = await read()
  assert.equal(unavailable.status, 503)
  assert.doesNotMatch(await unavailable.text(), /binding unavailable/)
  config.POSTGRES = { connectionString: dbURL }
  config.BETTER_AUTH_SECRETS = ''
  assert.equal((await read()).status, 503)
})

test('the bundled Worker serves the Scalar page and the generated public specification', async () => {
  const page = await mf.dispatchFetch(baseURL + '/openapi')
  assert.equal(page.status, 200)
  assert.match(page.headers.get('content-type'), /text\/html/)
  const text = await page.text()
  assert.ok(text.includes('/openapi/scalar.js'))
  assert.ok(text.includes('/openapi/json'))
  assert.match(text, /<link rel="icon" href="\/favicon\.svg"/)
  assert.ok(!text.includes('🦊'))
  assert.deepEqual(readFileSync('dist/assets/favicon.svg'), readFileSync('src/assets/favicon.svg'))
  assert.ok(!text.includes('cdn.jsdelivr.net'))
  const response = await mf.dispatchFetch(baseURL + '/openapi/json')
  assert.equal(response.status, 200)
  const spec = await response.json()
  assert.deepEqual(spec, JSON.parse(readFileSync('tmp/openapi.json', 'utf8')))
  const again = await mf.dispatchFetch(baseURL + '/openapi')
  assert.equal(again.status, 200)
  assert.equal(await again.text(), text)
  assert.equal(Object.keys(spec.paths).length, 44)
  assert.ok(spec.paths['/v1/health'].get.responses[200])
  assert.ok(spec.paths['/v1/auth/callback/google'].get.responses[302])
  assert.equal(response.headers.has('set-cookie'), false)
  assert.equal((await mf.dispatchFetch(baseURL + '/openapi/json', { method: 'POST' })).status, 404)
})

test('unselected Better Auth handlers stay off the public Worker', async () => {
  for (const path of [
    '/v1/auth/organization/add-member',
    '/v1/auth/organization/create-team',
    '/v1/auth/reference',
    '/v1/auth/open-api/generate-schema',
    '/v1/auth/ok',
    '/v1/auth/delete-user',
  ]) {
    assert.equal((await mf.dispatchFetch(baseURL + path)).status, 404, path)
  }
})

test('logout clears cookies but does not claim success when revocation fails', async () => {
  const isolated = fixtureClient({
    baseURL,
    fetch(url, init) {
      init.headers.set('origin', allowed)
      init.headers.set('cf-connecting-ip', '192.0.2.58')
      return checkedFetch(url, init)
    },
  })
  const created = await isolated((auth) => auth.signUp.email(credentials()))
  assert.equal(created.status, 200)
  const signedIn = requestWith(created)
  const current = await isolated((auth) => auth.getSession(), signedIn)
  // Lock just the synthetic session; let other tests continue using the same cluster.
  const id = current.data.session.id
  assert.match(id, /^[a-zA-Z0-9_-]+$/)
  await client.query(`CREATE FUNCTION fail_test_delete() RETURNS TRIGGER AS $$ BEGIN RAISE EXCEPTION 'simulated failure'; END $$ LANGUAGE plpgsql;
    CREATE TRIGGER test_delete BEFORE DELETE ON session FOR EACH ROW WHEN (OLD.id = '${id}') EXECUTE FUNCTION fail_test_delete();`)
  try {
    const result = await isolated((auth) => auth.signOut(), signedIn)
    assert.equal(result.status, 503)
    assert.equal(result.error?.code, 'SESSION_REVOCATION_UNCONFIRMED')
    assert.ok(result.setCookies.some((c) => c.includes('session_token=') && /max-age=0/i.test(c)))
    assert.equal((await client.query('SELECT 1 FROM session WHERE id=$1', [id])).rowCount, 1)
  } finally {
    await client.query('DROP TRIGGER test_delete ON session; DROP FUNCTION fail_test_delete()')
  }
  assert.equal((await isolated((auth) => auth.signOut(), signedIn)).status, 200)
  assert.equal((await isolated((auth) => auth.getSession(), signedIn)).data, null)
})

const fromClient = (ip) =>
  fixtureClient({
    baseURL,
    fetch(url, init) {
      init.headers.set('origin', allowed)
      init.headers.set('cf-connecting-ip', ip)
      return checkedFetch(url, init)
    },
  })
const adminClient = fromClient('192.0.2.91')

async function adminFixture() {
  const result = await adminClient((auth) => auth.signUp.email(credentials()))
  assert.equal(result.status, 200)
  assert.equal(result.data.user.role, 'user')
  const id = result.data.user.id
  // Bootstrap only in the disposable PostgreSQL cluster guarded by testDatabase().
  await client.query('UPDATE "user" SET role = $1 WHERE id = $2', ['admin', id])
  const session = requestWith(result)
  return { id, run: (operation) => adminClient(({ admin }) => operation(admin), session) }
}

test('admin permissions are read from the current session and ordinary signup cannot grant a role', async () => {
  const list = (auth) => auth.admin.listUsers({ query: { limit: 1 } })
  assert.equal((await adminClient(list)).status, 401)
  const input = credentials()
  const signup = fromClient('192.0.2.90')
  const rejected = await signup((auth) => auth.signUp.email({ ...input, role: 'admin' }))
  assert.equal(rejected.status, 400)
  assert.equal(rejected.error.code, 'FIELD_NOT_ALLOWED')
  assert.equal(rejected.setCookies.length, 0)
  const result = await signup((auth) => auth.signUp.email(input))
  assert.equal(result.status, 200)
  const userId = result.data.user.id
  const session = requestWith(result)
  const permission = (auth) => auth.admin.hasPermission({ permissions: { user: ['list'] } })
  assert.equal((await adminClient(permission, session)).data.success, false)
  assert.equal((await adminClient(list, session)).status, 403)
  assert.equal(
    (await adminClient((auth) => auth.admin.setRole({ userId, role: 'admin' }), session)).status,
    403,
  )
  const { run } = await adminFixture()
  assert.equal((await run((a) => a.setRole({ userId, role: 'admin' }))).data.user.role, 'admin')
  assert.equal((await adminClient(permission, session)).data.success, true)
  assert.equal((await adminClient(list, session)).status, 200)
  assert.equal((await run((a) => a.setRole({ userId, role: 'user' }))).status, 200)
  assert.equal((await adminClient(list, session)).status, 403)
})

test('admin user lifecycle, session revocation, ban and password changes use the published contract', async () => {
  const { run } = await adminFixture()
  const input = credentials()
  const created = await run((a) => a.createUser(input))
  assert.equal(created.status, 200)
  const userId = created.data.user.id
  const login = (app = adminClient) => app((auth) => auth.signIn.email(input))
  const user = await run((a) => a.getUser({ query: { id: userId } }))
  assert.equal(user.data.id, userId)
  const updated = await run((a) => a.updateUser({ userId, data: { name: 'Updated' } }))
  assert.equal(updated.data.name, 'Updated')
  const listed = await run((a) => a.listUsers({ query: { searchValue: input.email, limit: 2 } }))
  assert.equal(listed.data.users.length, 1)
  assert.equal(listed.data.users[0].id, userId)
  const first = requestWith(await login())
  const sessions = await run((a) => a.listUserSessions({ userId }))
  assert.equal(sessions.data.sessions.length, 1)
  const [{ token: sessionToken }] = sessions.data.sessions
  assert.ok(sessionToken)
  assert.equal((await run((a) => a.revokeUserSession({ sessionToken }))).data.success, true)
  const read = (session) => adminClient((auth) => auth.getSession(), session)
  assert.equal((await read(first)).data, null)
  const second = requestWith(await login())
  assert.equal((await run((a) => a.revokeUserSessions({ userId }))).data.success, true)
  assert.equal((await read(second)).data, null)
  const third = requestWith(await login())
  const ban = await run((a) => a.banUser({ userId, banReason: 'Fixture', banExpiresIn: 3600 }))
  assert.equal(ban.data.user.banned, true)
  assert.equal((await read(third)).data, null)
  const anotherBrowser = fromClient('192.0.2.92')
  assert.equal((await login(anotherBrowser)).status, 403)
  assert.equal((await run((a) => a.unbanUser({ userId }))).data.user.banned, false)
  const newPassword = credentials().password
  assert.equal((await run((a) => a.setUserPassword({ userId, newPassword }))).data.status, true)
  assert.equal((await login(anotherBrowser)).status, 401)
  input.password = newPassword
  assert.equal((await login(anotherBrowser)).status, 200)
  assert.equal((await run((a) => a.removeUser({ userId }))).data.success, true)
  assert.equal((await run((a) => a.getUser({ query: { id: userId } }))).status, 404)
})

test('impersonation forwards the admin return cookie and restores the administrator', async () => {
  const { run, id } = await adminFixture()
  const userId = (await run((a) => a.createUser(credentials()))).data.user.id
  const acting = await run((a) => a.impersonateUser({ userId }))
  assert.equal(acting.status, 200)
  assert.equal(acting.data.session.impersonatedBy, id)
  assert.equal(acting.data.session.userId, userId)
  assert.ok(acting.setCookies.some((c) => c.includes('.admin_session=') && c.includes('HttpOnly')))
  const impersonated = requestWith(acting)
  const back = await adminClient((auth) => auth.admin.stopImpersonating(), impersonated)
  assert.equal(back.status, 200)
  assert.equal(back.data.user.id, id)
  assert.equal(back.data.session.userId, id)
  assert.equal((await adminClient((auth) => auth.getSession(), impersonated)).data, null)
})

async function organizationFixture(ip) {
  const app = fromClient(ip)
  const input = credentials()
  const signup = await app((auth) => auth.signUp.email(input))
  assert.equal(signup.status, 200)
  const session = requestWith(signup)
  return {
    id: signup.data.user.id,
    email: input.email,
    call: (operation) => app(operation, session),
    run: (operation) => app(({ organization }) => operation(organization), session),
  }
}

test('organizations require a session and switching organizations preserves membership boundaries', async () => {
  const anonymous = fromClient('192.0.2.100')
  assert.equal((await anonymous((auth) => auth.organization.list())).status, 401)
  const owner = await organizationFixture('192.0.2.101')
  const slug = 'group-' + randomUUID()
  assert.equal((await owner.run((o) => o.checkSlug({ slug }))).data.status, true)
  const created = await owner.run((o) => o.create({ name: 'Group', slug }))
  assert.equal(created.status, 200)
  const organizationId = created.data.id
  const renamed = await owner.run((o) => o.update({ organizationId, data: { name: 'Renamed' } }))
  assert.equal(renamed.data.name, 'Renamed')
  const active = async () => (await owner.call((a) => a.getSession())).data.session.activeOrganizationId
  assert.equal(await active(), organizationId)
  assert.equal((await owner.run((o) => o.getActiveMember())).data.role, 'owner')
  assert.equal((await owner.run((o) => o.list())).data.length, 1)
  assert.equal((await owner.run((o) => o.getFullOrganization())).data.members.length, 1)
  assert.equal((await owner.run((o) => o.setActive({ organizationId: null }))).data, null)
  assert.equal(await active(), null)
  assert.equal((await owner.run((o) => o.getOrganization())).data, null)
  assert.equal((await owner.run((o) => o.setActive({ organizationId }))).data.id, organizationId)
  const outsider = await organizationFixture('192.0.2.102')
  await client.query('UPDATE "user" SET role = $1 WHERE id = $2', ['admin', outsider.id])
  assert.equal((await outsider.call((a) => a.admin.listUsers({ query: { limit: 1 } }))).status, 200)
  assert.equal((await outsider.run((o) => o.list())).data.length, 0)
  assert.equal((await outsider.run((o) => o.setActive({ organizationId }))).status, 403)
  assert.equal((await owner.run((o) => o.delete({ organizationId }))).status, 200)
})

test('only verified recipients can join and organization admins cannot administer the service', async () => {
  const owner = await organizationFixture('192.0.2.103')
  const guest = await organizationFixture('192.0.2.104')
  const created = await owner.run((o) => o.create({ name: 'Group', slug: 'group-' + randomUUID() }))
  assert.equal(created.status, 200)
  const organizationId = created.data.id
  const invite = await owner.run((o) =>
    o.inviteMember({ organizationId, email: guest.email, role: 'member' }),
  )
  assert.equal(invite.status, 200)
  const invitationId = invite.data.id
  const accept = () => guest.run((o) => o.acceptInvitation({ invitationId }))
  assert.equal((await accept()).status, 403)
  await client.query('UPDATE "user" SET email_verified = true WHERE id = $1', [guest.id])
  assert.equal((await guest.run((o) => o.listUserInvitations())).data[0].id, invitationId)
  assert.equal(
    (await guest.run((o) => o.getInvitation({ query: { id: invitationId } }))).data.organizationId,
    organizationId,
  )
  const accepted = await accept()
  assert.equal(accepted.status, 200)
  const memberId = accepted.data.member.id
  assert.equal((await owner.run((o) => o.listMembers({ query: { organizationId } }))).data.total, 2)
  const permission = () =>
    guest.run((o) => o.hasPermission({ organizationId, permissions: { member: ['update'] } }))
  assert.equal((await permission()).data.success, false)
  const grant = (o) => o.updateMemberRole({ memberId, organizationId, role: 'admin' })
  assert.equal((await guest.run(grant)).status, 403)
  assert.equal((await owner.run(grant)).data.role, 'admin')
  assert.equal((await permission()).data.success, true)
  assert.equal(
    (await guest.run((o) => o.getActiveMemberRole({ query: { organizationId } }))).data.role,
    'admin',
  )
  assert.equal((await guest.call((a) => a.admin.listUsers({ query: { limit: 1 } }))).status, 403)
  assert.equal(
    (await owner.run((o) => o.removeMember({ memberIdOrEmail: memberId, organizationId }))).status,
    200,
  )
  assert.equal((await guest.run((o) => o.list())).data.length, 0)
  assert.equal((await guest.run((o) => o.setActive({ organizationId }))).status, 403)
})

test('cancelled and rejected invitations do not confer membership and members can leave', async () => {
  const owner = await organizationFixture('192.0.2.105')
  const guest = await organizationFixture('192.0.2.106')
  await client.query('UPDATE "user" SET email_verified = true WHERE id = $1', [guest.id])
  const created = await owner.run((o) => o.create({ name: 'Example', slug: 'group-' + randomUUID() }))
  const organizationId = created.data.id
  const invite = async () => {
    const result = await owner.run((o) =>
      o.inviteMember({ organizationId, email: guest.email, role: 'member' }),
    )
    assert.equal(result.status, 200)
    return { invitationId: result.data.id }
  }
  const cancelled = await invite()
  assert.equal((await owner.run((o) => o.listInvitations({ query: { organizationId } }))).data.length, 1)
  assert.equal((await owner.run((o) => o.cancelInvitation(cancelled))).data.status, 'canceled')
  const rejected = await invite()
  assert.equal((await guest.run((o) => o.rejectInvitation(rejected))).data.invitation.status, 'rejected')
  for (const invitation of [cancelled, rejected]) {
    assert.equal((await guest.run((o) => o.acceptInvitation(invitation))).status, 400)
  }
  assert.equal((await guest.run((o) => o.list())).data.length, 0)
  const pending = await invite()
  assert.equal((await guest.run((o) => o.acceptInvitation(pending))).status, 200)
  assert.equal((await guest.run((o) => o.leave({ organizationId }))).data.organizationId, organizationId)
  assert.equal((await guest.run((o) => o.list())).data.length, 0)
})
