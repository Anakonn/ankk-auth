import assert from 'node:assert/strict'
import test from 'node:test'
import { fixtureClient } from './client.mjs'
import { createAnkkAuthClient } from '../dist/sdk/client.js'

const baseURL = 'https://auth.example.test'
const user = { id: 'u1', email: 'user@example.test', name: 'Test', emailVerified: false }
const session = { id: 's1', userId: user.id, expiresAt: '2030-01-01T00:00:00Z' }
const callbackURL = 'https://app.example.test/after'
const credentials = { email: user.email, password: 'synthetic', rememberMe: false, callbackURL }
const serverOptions = (headers) => ({ request: new Request(callbackURL, { headers }) })

function mockClient(...responses) {
  const calls = []
  const client = fixtureClient({
    baseURL: baseURL + '/',
    async fetch(url, init) {
      calls.push({ ...init, url: String(url) })
      return responses.shift()
    },
  })
  return { client, calls }
}

test('accepts only absolute HTTPS origins and local HTTP loopback', () => {
  const fetch = async () => Response.json(null)
  for (const invalid of [
    '/auth',
    '//auth.example.test',
    'http://auth.example.test',
    'file:///auth',
    'https://user@host',
    baseURL + '/v1',
    baseURL + '?',
    baseURL + '#fragment',
    baseURL + '/path/..',
    baseURL + '\\other',
    'https://',
    'https://host:99999',
  ]) {
    assert.throws(() => createAnkkAuthClient({ baseURL: invalid, fetch }), TypeError)
  }
  for (const local of ['http://localhost:8787', 'http://127.0.0.1', 'http://[::1]']) {
    createAnkkAuthClient({ baseURL: local, fetch })
  }
})

test('email routes use explicit inputs, include credentials and omit tokens from results', async () => {
  const { client, calls } = mockClient(
    Response.json({ user, token: null }, { status: 201 }),
    Response.json({ user, token: 'synthetic', redirect: true, url: callbackURL }),
  )
  const signup = { ...credentials, name: user.name }
  const created = await client((auth) => auth.signUp.email(signup))
  assert.deepEqual(created, { status: 201, data: { user }, error: null, setCookies: [] })
  const signedIn = await client((auth) => auth.signIn.email(credentials))
  assert.deepEqual(signedIn.data.user, user)
  assert.ok(!('token' in signedIn.data))
  assert.equal(calls.length, 2)
  for (const [index, path] of ['sign-up/email', 'sign-in/email'].entries()) {
    const call = calls[index]
    assert.equal(call.url, baseURL + '/v1/auth/' + path)
    assert.equal(call.method, 'POST')
    assert.equal(call.credentials, 'include')
    assert.equal(call.redirect, 'manual')
    assert.equal(call.headers.get('content-type'), 'application/json')
    assert.equal(call.headers.has('cookie'), false)
    assert.deepEqual(JSON.parse(call.body), index === 0 ? signup : credentials)
  }
})

test('Google initiation fixes the provider and returns the URL without following it', async () => {
  const url = 'https://accounts.google.com/o/oauth2/v2/auth?example=1'
  const state = '__Secure-ankk-auth.state=synthetic; Path=/; Secure; HttpOnly'
  const { client, calls } = mockClient(
    Response.json({ url, redirect: false }, { headers: { 'set-cookie': state } }),
    Response.json({ url: 'https://accounts.google.com.example.test/' }),
  )
  const result = await client((auth) =>
    auth.signIn.social({ callbackURL, provider: 'google', disableRedirect: true }),
  )
  assert.equal(result.data.url, url)
  assert.deepEqual(result.setCookies, [state])
  assert.equal(calls[0].url, baseURL + '/v1/auth/sign-in/social')
  assert.equal(calls[0].method, 'POST')
  assert.equal(calls[0].redirect, 'manual')
  assert.deepEqual(JSON.parse(calls[0].body), { provider: 'google', disableRedirect: true, callbackURL })
  await assert.rejects(
    client((auth) => auth.signIn.social({ provider: 'google' })),
    /Invalid Google/,
  )
})

test('Worker binding retains its receiver and concurrent session requests stay isolated', async () => {
  const binding = {
    calls: [],
    async fetch(url, init) {
      this.calls.push({ ...init, url: String(url) })
      return Response.json(
        init.headers.has('cookie') ? { user, session: { ...session, token: 'synthetic' } } : null,
      )
    },
  }
  const client = (options) => createAnkkAuthClient({ baseURL, fetch: binding, ...options })
  const [first, second, anonymous] = await Promise.all([
    client(
      serverOptions({ cookie: 'other=x; __Secure-ankk-auth.session_token=a; ankk-auth.extra=b' }),
    ).getSession(),
    client(serverOptions({ cookie: 'ankk-auth.session_token=b; ankk-auth.dont_remember=1' })).getSession(),
    client().getSession(),
  ])
  assert.deepEqual(first.data, { user, session: { ...session, expiresAt: new Date(session.expiresAt) } })
  assert.deepEqual(second.data, first.data)
  assert.deepEqual(anonymous, { data: null, error: null })
  assert.deepEqual(
    binding.calls.map((call) => call.headers.get('cookie')),
    ['__Secure-ankk-auth.session_token=a', 'ankk-auth.session_token=b; ankk-auth.dont_remember=1', null],
  )
  for (const call of binding.calls) {
    assert.equal(call.url, baseURL + '/v1/auth/get-session')
    assert.equal(call.method, 'GET')
    assert.ok(call.body == null)
    assert.equal(call.credentials, 'include')
    assert.equal(call.cache, 'no-store')
    assert.equal(call.headers.has('content-type'), false)
  }
})

test('session refresh supports Worker getAll when getSetCookie is unavailable', async () => {
  const refreshed = '__Secure-ankk-auth.session_token=new; Path=/; HttpOnly; Secure'
  const response = Response.json({ user, session })
  Object.defineProperties(response.headers, {
    getSetCookie: { value: undefined },
    getAll: { value: (name) => (name === 'Set-Cookie' ? [refreshed] : []) },
  })
  const { client } = mockClient(response)
  assert.deepEqual((await client((auth) => auth.getSession())).setCookies, [refreshed])
})

test('sign-out preserves CSRF metadata and separate cookie deletions with Expires dates', async () => {
  const expired = 'ankk-auth.session_token=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly'
  const other = 'ankk-auth.dont_remember=; Max-Age=0; Path=/'
  const headers = new Headers()
  for (const cookie of [expired, 'unrelated=x', other]) headers.append('set-cookie', cookie)
  const { client, calls } = mockClient(Response.json({ success: true }, { headers }))
  const origin = 'https://app.example.test'
  const result = await client(
    (auth) => auth.signOut(),
    serverOptions({
      cookie: 'ankk-auth.session_token=a; unrelated=b',
      origin,
      'sec-fetch-site': 'same-site',
      authorization: 'synthetic',
      'x-forwarded-host': 'other.test',
    }),
  )
  assert.deepEqual(result.data, { success: true })
  assert.deepEqual(result.setCookies, [expired, other])
  const [call] = calls
  assert.equal(call.url, baseURL + '/v1/auth/sign-out')
  assert.equal(call.method, 'POST')
  assert.deepEqual(JSON.parse(call.body), {})
  assert.equal(call.headers.get('origin'), origin)
  assert.equal(call.headers.get('sec-fetch-site'), 'same-site')
  assert.equal(call.headers.get('cookie'), 'ankk-auth.session_token=a')
  assert.equal(call.headers.has('authorization'), false)
  assert.equal(call.headers.has('x-forwarded-host'), false)
})

test('native errors preserve HTTP status and clear cookies on failure', async () => {
  const cleared = 'ankk-auth.session_token=; Max-Age=0'
  const { client } = mockClient(
    Response.json({ code: 'INVALID_EMAIL_OR_PASSWORD' }, { status: 401, headers: { 'set-cookie': cleared } }),
  )
  const result = await client((auth) => auth.signIn.email(credentials))
  assert.equal(result.error.status, 401)
  assert.equal(result.error.code, 'INVALID_EMAIL_OR_PASSWORD')
  assert.deepEqual(result.setCookies, [cleared])
})

test('malformed or mismatched sessions are distinct from a signed-out response', async () => {
  const { client } = mockClient(
    new Response('invalid'),
    Response.json({}),
    Response.json({ user, session: { ...session, userId: 'other' } }),
  )
  for (let i = 0; i < 3; i++)
    await assert.rejects(
      client((auth) => auth.getSession()),
      /Invalid authentication/,
    )
})

test('native client never retries credential submissions', async () => {
  let attempts = 0
  const client = createAnkkAuthClient({
    baseURL,
    async fetch() {
      attempts++
      throw new Error('offline')
    },
  })
  await assert.rejects(client.signIn.email(credentials), /offline/)
  assert.equal(attempts, 1)
})

test('public client limits operations and rejects per-call transport overrides before sending', async () => {
  let sent = false
  const auth = createAnkkAuthClient({
    baseURL,
    ...serverOptions({ cookie: 'ankk-auth.session_token=test' }),
    fetch: async () => {
      sent = true
      return Response.json(null)
    },
  })
  assert.equal(auth.$fetch, undefined)
  assert.equal(auth.listSessions, undefined)
  assert.equal(auth.deleteUser, undefined)
  assert.deepEqual(Object.keys(auth.signIn).sort(), ['email', 'social'])
  await assert.rejects(
    auth.getSession({ fetchOptions: { baseURL: callbackURL } }),
    /Unsupported authentication/,
  )
  await assert.rejects(
    auth.signIn.email(credentials, { customFetchImpl: async () => Response.json({}) }),
    /Unsupported authentication/,
  )
  await assert.rejects(auth.signIn.social({ provider: 'other' }), /Unsupported provider/)
  await assert.rejects(
    auth.admin.listUsers({ query: {}, fetchOptions: { baseURL: callbackURL } }),
    /Unsupported authentication/,
  )
  await assert.rejects(
    auth.admin.stopImpersonating({}, { customFetchImpl: async () => Response.json({}) }),
    /Unsupported authentication/,
  )
  await assert.rejects(auth.organization.list({}, { baseURL: callbackURL }), TypeError)
  assert.equal(
    auth.organization.checkRolePermission({ role: 'member', permissions: { member: ['update'] } }),
    false,
  )
  assert.equal(auth.admin.checkRolePermission({ role: 'user', permissions: { user: ['list'] } }), false)
  assert.equal(auth.admin.checkRolePermission({ role: 'admin', permissions: { user: ['list'] } }), true)
  assert.equal(sent, false)
})

test('admin session list and callbacks omit every session token', async () => {
  const { client } = mockClient(Response.json({ sessions: [{ ...session, token: 'synthetic' }] }))
  let called = false
  const result = await client((auth) =>
    auth.admin.listUserSessions(
      { userId: user.id },
      {
        onSuccess({ data }) {
          called = true
          assert.ok(!('token' in data.sessions[0]))
        },
      },
    ),
  )
  assert.ok(called)
  assert.equal(result.data.sessions[0].id, session.id)
  assert.ok(!('token' in result.data.sessions[0]))
})

test('per-call hooks receive only the sanitized public result', async () => {
  const { client } = mockClient(
    Response.json({ user, token: 'synthetic' }),
    Response.json({ user, session: { ...session, token: 'synthetic' } }),
  )
  let count = 0
  const hooks = {
    onSuccess({ data }) {
      count++
      assert.ok(!('token' in data))
      if (data.session) assert.ok(!('token' in data.session))
    },
  }
  await client((auth) => auth.signIn.email({ ...credentials, fetchOptions: hooks }))
  await client((auth) => auth.getSession({}, hooks))
  assert.equal(count, 2)
})

test('a user property does not bypass Google redirect validation', async () => {
  const { client } = mockClient(
    Response.json({ user: null, redirect: true, url: 'https://other.example.test/' }),
  )
  await assert.rejects(
    client((auth) => auth.signIn.social({ provider: 'google' })),
    /Invalid Google/,
  )
})

test('session requires both records and a valid expiry date', async () => {
  for (const body of [
    { user },
    { success: true },
    [1],
    { user, session: { ...session, expiresAt: 'unknown' } },
  ]) {
    const { client } = mockClient(Response.json(body))
    await assert.rejects(
      client((auth) => auth.getSession()),
      /Invalid authentication/,
    )
  }
})

test('the SDK rejects incomplete sign-in and logout responses', async () => {
  const { client } = mockClient(
    Response.json({}),
    Response.json({ success: false }),
    Response.json({ user, redirect: true, url: callbackURL }),
  )
  await assert.rejects(
    client((auth) => auth.signIn.email(credentials)),
    /Invalid authentication/,
  )
  await assert.rejects(
    client((auth) => auth.signOut()),
    /Invalid logout/,
  )
  await assert.rejects(
    client((auth) => auth.signIn.social({ provider: 'google', idToken: { token: 'synthetic' } })),
    /Unexpected Google/,
  )
})
