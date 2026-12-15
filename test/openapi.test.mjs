import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

test('the generated specification documents only the public API and its actual cookie policy', () => {
  const doc = JSON.parse(readFileSync('tmp/openapi.json', 'utf8'));
  assert.deepEqual(doc.security, []);
  const schemes = doc.components.securitySchemes;
  assert.deepEqual(Object.keys(schemes), ['sessionCookie']);
  assert.equal(schemes.sessionCookie.in, 'cookie');
  assert.equal(schemes.sessionCookie.name, '__Secure-ankk-auth.session_token');
  assert.ok(doc.paths['/v1/health'].get.responses[200]);
  assert.deepEqual(doc.paths['/v1/auth/sign-in/email'].post.security, []);
  assert.deepEqual(doc.paths['/v1/auth/sign-in/social'].post.security, []);
  assert.deepEqual(doc.paths['/v1/auth/get-session'].get.security, [{ sessionCookie: [] }, {}]);
  assert.equal(doc.paths['/v1/auth/delete-user/callback'].get.operationId, 'deleteUser_callback');
  assert.deepEqual(doc.paths['/v1/auth/list-sessions'].get.security, [{ sessionCookie: [] }]);
  assert.deepEqual(Object.keys(doc.paths['/v1/auth/get-session']), ['get']);
  assert.ok(doc.paths['/v1/auth/callback/google'].post.responses[302]);
  assert.ok(!doc.paths['/v1/auth/reference']);
  assert.ok(!doc.paths['/v1/auth/open-api/generate-schema']);
  for (const [path, methods] of Object.entries(doc.paths)) {
    if (path === '/v1/health') continue;
    assert.ok(path.startsWith('/v1/auth/'));
    for (const [verb, operation] of Object.entries(methods)) {
      if (path.includes('/organization/') || path.includes('/admin/')) {
        assert.deepEqual(operation.security, [{ sessionCookie: [] }]);
        assert.deepEqual(operation.tags, [path.includes('/organization/') ? 'Organization' : 'Admin']);
      }
      assert.ok(operation.responses[503]);
      if (verb === 'post') assert.ok(operation.responses[415]);
    }
  }
  for (const action of ['sign-up/email', 'sign-in/email']) {
    const { content } = doc.paths['/v1/auth/' + action].post.requestBody;
    assert.deepEqual(content['application/x-www-form-urlencoded'], content['application/json']);
  }
  assert.equal(doc.paths['/v1/auth/admin/list-users'].get.responses[401].content, undefined);
  assert.deepEqual(doc.paths['/v1/auth/sign-out'].post.responses[503].content['application/json'].schema.properties.code.enum, [
    'AUTH_UNAVAILABLE'
  ]);
  assert.ok(doc.paths['/v1/auth/callback/google'].get.responses[302].headers.Location.required);
});

test('OpenAPI 3.1 references resolve and document only supported providers and models', async () => {
  const { default: Parser } = await import('@apidevtools/swagger-parser');
  const doc = await Parser.validate('tmp/openapi.json', { resolve: { external: false } });
  assert.equal(doc.openapi, '3.1.1');
  assert.deepEqual(Object.keys(doc.components.schemas).sort(), ['Invitation', 'Member', 'Organization', 'Session', 'User']);
  const social = doc.paths['/v1/auth/sign-in/social'].post;
  assert.deepEqual(social.requestBody.content['application/json'].schema.properties.provider.enum, ['google']);
  const signup = doc.paths['/v1/auth/sign-up/email'].post.requestBody;
  assert.equal(signup.required, true);
  const password = signup.content['application/json'].schema.properties.password;
  assert.equal(password.minLength, 8);
  assert.equal(password.maxLength, 128);
  const operations = Object.values(doc.paths).flatMap((path) => Object.values(path));
  assert.ok(operations.every((op) => op.operationId && op.summary && op.description));
  assert.equal(new Set(operations.map((op) => op.operationId)).size, operations.length);
});
