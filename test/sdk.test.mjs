import assert from 'node:assert/strict'
import test from 'node:test'
import { createAnkkAuthClient } from '../dist/index.js'

const baseURL = 'https://auth.example.test'
const user = { id: 'u1', email: 'user@example.test', name: 'Test', emailVerified: false }
const session = { id: 's1', userId: user.id, expiresAt: '2030-01-01T00:00:00Z' }
const callbackURL = 'https://app.example.test/after'
const credentials = { email: user.email, password: 'synthetic', rememberMe: false, callbackURL }
const serverOptions = (headers) => ({ request: new Request(callbackURL, { headers }) })

function mockClient(...responses) {
  const calls = []
  const client = createAnkkAuthClient({
    baseURL: baseURL + '/',
    async fetch(url, init) {
      calls.push({ url, ...init })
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
  const created = await client.signUpEmail({ ...signup, role: 'admin' })
  assert.deepEqual(created, { status: 201, data: { user }, error: null, setCookies: [] })
  const signedIn = await client.signInEmail({ ...credentials, ignored: true })
  assert.deepEqual(signedIn.data, { user })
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
  const result = await client.signInGoogle({ callbackURL, provider: 'other', disableRedirect: false })
  assert.deepEqual(result.data, { url })
  assert.deepEqual(result.setCookies, [state])
  assert.equal(calls[0].url, baseURL + '/v1/auth/sign-in/social')
  assert.equal(calls[0].method, 'POST')
  assert.equal(calls[0].redirect, 'manual')
  assert.deepEqual(JSON.parse(calls[0].body), { provider: 'google', disableRedirect: true, callbackURL })
  assert.equal((await client.signInGoogle()).error.code, 'INVALID_RESPONSE')
})

test('Worker binding retains its receiver and concurrent session requests stay isolated', async () => {
  const binding = {
    calls: [],
    async fetch(url, init) {
      this.calls.push({ url, ...init })
      return Response.json(
        init.headers.has('cookie') ? { user, session: { ...session, token: 'synthetic' } } : null,
      )
    },
  }
  const client = createAnkkAuthClient({ baseURL, fetch: binding })
  const [first, second, anonymous] = await Promise.all([
    client.getSession(
      serverOptions({ cookie: 'other=x; __Secure-ankk-auth.session_token=a; ankk-auth.extra=b' }),
    ),
    client.getSession(serverOptions({ cookie: 'ankk-auth.session_token=b; ankk-auth.dont_remember=1' })),
    client.getSession(),
  ])
  assert.deepEqual(first.data, { user, session })
  assert.deepEqual(second.data, first.data)
  assert.deepEqual(anonymous, { status: 200, data: null, error: null, setCookies: [] })
  assert.deepEqual(
    binding.calls.map((call) => call.headers.get('cookie')),
    ['__Secure-ankk-auth.session_token=a', 'ankk-auth.session_token=b; ankk-auth.dont_remember=1', null],
  )
  for (const call of binding.calls) {
    assert.equal(call.url, baseURL + '/v1/auth/get-session')
    assert.equal(call.method, 'GET')
    assert.equal(call.body, undefined)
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
  assert.deepEqual((await client.getSession()).setCookies, [refreshed])
})

test('sign-out preserves CSRF metadata and separate cookie deletions with Expires dates', async () => {
  const expired = 'ankk-auth.session_token=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly'
  const other = 'ankk-auth.dont_remember=; Max-Age=0; Path=/'
  const headers = new Headers()
  for (const cookie of [expired, 'unrelated=x', other]) headers.append('set-cookie', cookie)
  const { client, calls } = mockClient(Response.json({ success: true }, { headers }))
  const origin = 'https://app.example.test'
  const result = await client.signOut(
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

test('preserves status, auth error code and cookie clearing without upstream text', async () => {
  const cleared = 'ankk-auth.session_token=; Max-Age=0'
  const { client } = mockClient(
    Response.json(
      { code: 'INVALID_EMAIL_OR_PASSWORD', message: 'private' },
      {
        status: 401,
        headers: { 'set-cookie': cleared },
      },
    ),
    Response.json({ code: 'private details' }, { status: 403 }),
    new Response('private', { status: 502 }),
    Response.redirect('https://other.example.test/'),
  )
  assert.deepEqual(await client.signInEmail(credentials), {
    status: 401,
    data: null,
    error: { code: 'INVALID_EMAIL_OR_PASSWORD' },
    setCookies: [cleared],
  })
  for (const status of [403, 502, 302]) {
    assert.deepEqual(await client.getSession(), {
      status,
      data: null,
      error: { code: 'HTTP_ERROR' },
      setCookies: [],
    })
  }
})

test('malformed or mismatched sessions are distinct from a signed-out response', async () => {
  const { client } = mockClient(
    new Response('invalid'),
    Response.json({}),
    Response.json({ user, session: { ...session, userId: 'other' } }),
  )
  for (let i = 0; i < 3; i++) {
    assert.deepEqual(await client.getSession(), {
      status: 200,
      data: null,
      error: { code: 'INVALID_RESPONSE' },
      setCookies: [],
    })
  }
})

test('transport failures are sanitized and never retried', async () => {
  let attempts = 0
  const client = createAnkkAuthClient({
    baseURL,
    async fetch() {
      attempts++
      throw new Error('private')
    },
  })
  assert.deepEqual(await client.signInEmail(credentials), {
    status: 0,
    data: null,
    error: { code: 'NETWORK_ERROR' },
    setCookies: [],
  })
  assert.equal(attempts, 1)
})
