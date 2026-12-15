import { testDatabase } from './database.mjs';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, randomBytes, randomUUID, sign } from 'node:crypto';
import test from 'node:test';
import { symmetricDecrypt } from 'better-auth/crypto';
import { Pool } from 'pg';
import { createAuth } from '#libs/auth/index.ts';
import { convertV4MiniflareOptions, Miniflare, NoOpLog } from 'miniflare';
import { applySetCookies } from 'better-auth/cookies';
import { fixtureClient } from './client.mjs';
import { contractFetch } from './contract.mjs';

const origin = 'https://auth.ankk.dev';
const callback = origin + '/v1/auth/callback/google';
const successURL = origin + '/signed-in';
const errorURL = origin + '/login';
const clientId = 'synthetic.apps.googleusercontent.com';
const clientSecret = randomUUID();
const email = 'google@example.test';

function googleMock() {
  const accessToken = randomUUID();
  const refreshToken = randomUUID();
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const key = { ...publicKey.export({ format: 'jwk' }), alg: 'RS256', use: 'sig', kid: randomUUID() };
  const calls = [];
  const codes = new Map();
  const encode = (value) => Buffer.from(JSON.stringify(value)).toString('base64url');

  function idToken(corrupt = false, sub = '123456789012345678901') {
    const iat = Math.floor(Date.now() / 1000);
    const header = encode({ alg: key.alg, kid: key.kid, typ: 'JWT' });
    const payload = encode({
      iss: 'https://accounts.google.com',
      aud: clientId,
      sub,
      iat,
      exp: iat + 300,
      email,
      email_verified: true,
      name: 'Synthetic User'
    });
    const data = header + '.' + payload;
    const signature = sign('RSA-SHA256', Buffer.from(data), privateKey);
    if (corrupt) signature[0] ^= 1;
    return data + '.' + signature.toString('base64url');
  }

  async function outboundService(request) {
    if (request.method === 'GET' && request.url === 'https://www.googleapis.com/oauth2/v3/certs') {
      calls.push('jwks');
      return Response.json({ keys: [key] });
    }
    if (request.method === 'POST' && request.url === 'https://oauth2.googleapis.com/token') {
      const form = new URLSearchParams(await request.text());
      const code = form.get('code');
      const challenge = codes.get(code);
      codes.delete(code);
      const proof = createHash('sha256')
        .update(form.get('code_verifier') ?? '')
        .digest('base64url');
      if (
        challenge === proof &&
        form.get('grant_type') === 'authorization_code' &&
        form.get('redirect_uri') === callback &&
        form.get('client_id') === clientId &&
        form.get('client_secret') === clientSecret
      ) {
        calls.push('exchange');
        return Response.json({
          access_token: accessToken,
          refresh_token: refreshToken,
          token_type: 'Bearer',
          expires_in: 300,
          id_token: idToken()
        });
      }
    }
    // Never fall through to fetch. Record failures even if Better Auth catches them.
    calls.push('blocked');
    return Response.json({ error: 'invalid_request' }, { status: 400 });
  }

  return { calls, codes, idToken, outboundService, accessToken, refreshToken };
}

function cookiePair(cookies, name) {
  const matches = cookies.filter((line) => line.startsWith('__Secure-ankk-auth.' + name + '='));
  assert.equal(matches.length, 1, 'expected a single secure ' + name + ' cookie');
  const [line] = matches;
  assert.ok(/;\s*HttpOnly\b/i.test(line) && /;\s*Secure\b/i.test(line), 'expected HttpOnly and Secure');
  const headers = new Headers();
  applySetCookies(headers, matches);
  return headers.get('cookie');
}

function assertRejected(response, reason) {
  assert.equal(response.status, 302);
  const target = new URL(response.headers.get('location'));
  assert.ok(target.origin === origin && target.searchParams.get('error') === reason, 'unexpected OAuth error redirect');
  assert.ok(!response.headers.getSetCookie().some((line) => line.includes('ankk-auth.session_token=')));
}

test('Google authentication through the bundled Worker and PostgreSQL', async (t) => {
  const database = testDatabase();
  const google = googleMock();
  const bindings = {
    AUTH_ORIGIN: origin,
    CLIENT_ORIGINS: '',
    BETTER_AUTH_SECRETS: '1:' + randomBytes(32).toString('hex'),
    GOOGLE_CLIENT_ID: clientId,
    GOOGLE_CLIENT_SECRET: clientSecret
  };
  const mf = new Miniflare(
    convertV4MiniflareOptions({
      scriptPath: 'tmp/preview/worker.js',
      modules: true,
      compatibilityDate: '2026-12-08',
      compatibilityFlags: ['nodejs_compat'],
      cf: false,
      log: new NoOpLog(),
      hyperdrives: { POSTGRES: database },
      bindings,
      outboundService: google.outboundService
    })
  );
  t.after(async () => {
    await mf.dispose();
    assert.ok(!google.calls.includes('blocked'), 'unexpected outbound request or invalid token exchange');
  });
  const checkedFetch = contractFetch(mf, origin);
  // Isolate the synthetic clients without disabling the per-IP rate limit.
  const browser = (ip) =>
    fixtureClient({
      baseURL: origin,
      fetch(url, init) {
        init.headers.set('cf-connecting-ip', ip);
        return checkedFetch(url, init);
      }
    });

  const client = browser('192.0.2.41');

  async function start(ip = '192.0.2.41') {
    const request = new Request(origin, { headers: { origin } });
    const result = await browser(ip)(
      (auth) =>
        auth.signIn.social({
          provider: 'google',
          disableRedirect: true,
          callbackURL: successURL,
          errorCallbackURL: errorURL
        }),
      { request }
    );
    assert.equal(result.status, 200);
    assert.equal(result.error, null);
    const url = new URL(result.data.url);
    assert.equal(url.origin + url.pathname, 'https://accounts.google.com/o/oauth2/v2/auth');
    const params = url.searchParams;
    assert.equal(params.get('client_id'), clientId);
    assert.equal(params.get('redirect_uri'), callback);
    assert.equal(params.get('response_type'), 'code');
    assert.deepEqual(params.get('scope').split(' ').sort(), ['email', 'openid', 'profile']);
    assert.equal(params.get('code_challenge_method'), 'S256');
    const challenge = params.get('code_challenge');
    assert.ok(challenge && params.get('state'));
    const code = randomUUID();
    google.codes.set(code, challenge);
    return { ip, state: params.get('state'), cookie: cookiePair(result.setCookies, 'state'), code };
  }

  function complete({ ip, state, cookie, code, error }) {
    const params = new URLSearchParams(error ? { state, error } : { state, code });
    return checkedFetch(callback + '?' + params, {
      redirect: 'manual',
      headers: { cookie, 'cf-connecting-ip': ip }
    });
  }

  async function checkSession(cookies) {
    const cookie = cookiePair(cookies, 'session_token');
    const request = new Request(origin, { headers: { cookie } });
    const result = await client((auth) => auth.getSession(), { request });
    assert.equal(result.status, 200);
    assert.equal(result.error, null);
    assert.ok(result.data?.user.email === email && result.data.user.emailVerified);
    assert.ok(result.data.session.userId === result.data.user.id);
  }

  await t.test('a missing OAuth state ends at a safe local error page', async () => {
    const response = await mf.dispatchFetch(callback, { redirect: 'manual' });
    assert.equal(response.status, 302);
    const target = new URL(response.headers.get('location'));
    assert.equal(target.origin, origin);
    assert.equal(target.pathname, '/v1/auth/error');
    target.searchParams.set('error_description', 'test-marker');
    const page = await mf.dispatchFetch(target.href, { redirect: 'manual' });
    assert.equal(page.status, 400);
    assert.match(page.headers.get('cache-control'), /no-store/);
    assert.doesNotMatch(await page.text(), /test-marker/);
  });

  await t.test('mismatched browser state and denied consent never exchange a code', async () => {
    const first = await start();
    const other = await start();
    assert.ok(first.state !== other.state);
    assertRejected(await complete({ ...first, cookie: other.cookie }), 'state_mismatch');
    const denied = await complete({ ...other, error: 'access_denied' });
    assertRejected(denied, 'access_denied');
    assert.equal(new URL(denied.headers.get('location')).pathname, '/login');
    assert.deepEqual(google.calls, []);
  });

  await t.test('an expired OAuth state never reaches the token exchange', async () => {
    const flow = await start('192.0.2.43');
    const pool = new Pool({ connectionString: database });
    try {
      const changed = await pool.query(
        `
        UPDATE verification SET expires_at=now()-interval '1 minute',
          value=jsonb_set(value::jsonb,'{expiresAt}','0')::text
        WHERE value::jsonb->>'oauthState'=$1`,
        [flow.state]
      );
      assert.equal(changed.rowCount, 1);
    } finally {
      await pool.end();
    }
    assertRejected(await complete(flow), 'state_mismatch');
    assert.deepEqual(google.calls, []);
  });

  await t.test('PKCE callback establishes a session and rejects replay with the original cookie', async () => {
    const before = google.calls.length;
    const flow = await start();
    const response = await complete(flow);
    assert.equal(response.status, 302);
    assert.ok(response.headers.get('location') === successURL, 'expected successful callback redirect');
    await checkSession(response.headers.getSetCookie());
    assertRejected(await complete(flow), 'state_mismatch');
    assert.deepEqual(google.calls.slice(before), ['exchange']);
  });

  await t.test('a rotated key list can decrypt the Google token stored by the previous Worker', async (t) => {
    const original = process.env.BETTER_AUTH_SECRETS;
    t.after(() => {
      if (original === undefined) delete process.env.BETTER_AUTH_SECRETS;
      else process.env.BETTER_AUTH_SECRETS = original;
    });
    const pool = new Pool({ connectionString: database });
    try {
      const result = await pool.query(
        'SELECT a.access_token, a.refresh_token, a.id_token IS NULL AS discarded FROM account a JOIN "user" u ON a.user_id=u.id WHERE u.email=$1 AND a.provider_id=$2',
        [email, 'google']
      );
      assert.equal(result.rowCount, 1);
      assert.equal(result.rows[0].discarded, true);

      process.env.BETTER_AUTH_SECRETS = '2:' + randomBytes(32).toString('hex') + ',' + bindings.BETTER_AUTH_SECRETS;
      const rotated = createAuth(bindings, pool);
      const { secretConfig } = await rotated.$context;
      for (const [data, plain] of [
        [result.rows[0].access_token, google.accessToken],
        [result.rows[0].refresh_token, google.refreshToken]
      ]) {
        assert.ok(data?.startsWith('$ba$1$'));
        assert.ok((await symmetricDecrypt({ key: secretConfig, data })) === plain);
      }
    } finally {
      await pool.end();
    }
  });

  // Better Auth verifies client-submitted ID tokens via JWKS on sign-in/social.
  await t.test('Google ID token sign-in verifies RS256 signatures against the mock JWKS', async () => {
    const before = google.calls.length;
    const direct = fixtureClient({
      baseURL: origin,
      fetch(url, init) {
        init.headers.set('cf-connecting-ip', '192.0.2.42');
        init.headers.set('origin', origin);
        return checkedFetch(url, init);
      }
    });
    const submit = (token) => direct((auth) => auth.signIn.social({ provider: 'google', idToken: { token } }));
    const invalid = await submit(google.idToken(true));
    assert.equal(invalid.status, 401);
    assert.ok(!invalid.setCookies.some((line) => line.includes('ankk-auth.session_token=')));
    const valid = await submit(google.idToken());
    assert.equal(valid.status, 200);
    assert.ok(valid.data?.user.email === email && valid.data.user.emailVerified);
    await checkSession(valid.setCookies);
    const pool = new Pool({ connectionString: database });
    try {
      const { rows } = await pool.query("SELECT id_token IS NULL AS discarded FROM account WHERE provider_id='google'");
      assert.deepEqual(rows, [{ discarded: true }]);
    } finally {
      await pool.end();
    }
    assert.deepEqual(google.calls.slice(before), ['jwks', 'jwks']);
  });

  await t.test('another Google subject cannot claim a user by matching their verified email', async () => {
    const signIn = browser('192.0.2.44');
    const result = await signIn(
      (auth) =>
        auth.signIn.social({
          provider: 'google',
          idToken: { token: google.idToken(false, '123456789012345678902') }
        }),
      { request: new Request(origin, { headers: { origin } }) }
    );
    assert.equal(result.status, 401);
    assert.ok(!result.setCookies.some((line) => line.includes('ankk-auth.session_token=')));
    const pool = new Pool({ connectionString: database });
    try {
      const { rowCount } = await pool.query("SELECT 1 FROM account WHERE provider_id='google'");
      assert.equal(rowCount, 1);
    } finally {
      await pool.end();
    }
  });
});
