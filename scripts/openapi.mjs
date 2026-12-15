// Generate the Better Auth routes at build time. Never read live credentials at build time.
import { randomBytes } from 'node:crypto';
import { mkdir, writeFile, copyFile } from 'node:fs/promises';
import { betterAuth } from 'better-auth/minimal';
import { freshSessionMiddleware, sensitiveSessionMiddleware, sessionMiddleware } from 'better-auth/api';
import { openAPI } from 'better-auth/plugins/open-api';
import { drizzleAdapter } from '@better-auth/drizzle-adapter/relations-v2';
import { drizzle } from 'drizzle-orm/node-postgres';
import { options } from '#libs/auth/options.ts';
import * as schema from '#libs/db/auth-schema.ts';

const generator = betterAuth({
  ...options,
  baseURL: 'https://auth.example.test',
  secrets: [{ version: 1, value: randomBytes(32).toString('hex') }],
  database: drizzleAdapter(drizzle.mock(), { provider: 'pg', schema }),
  plugins: [...options.plugins, openAPI()]
});
const spec = await generator.api.generateOpenAPISchema();
const { authCookies, password } = await generator.$context;
const optionalSession = ['getSession', 'signOut', 'sendVerificationEmail'];
// These endpoints check the session inside their handlers. Others use Better Auth middleware.
const sessionRequired = new Set(['/get-access-token', '/refresh-token', '/account-info', '/delete-user/callback']);
const sessionChecks = new Set([sessionMiddleware, sensitiveSessionMiddleware, freshSessionMiddleware]);
for (const endpoint of Object.values(generator.api)) {
  if (endpoint.options?.use?.some((hook) => sessionChecks.has(hook))) sessionRequired.add(endpoint.path);
}
const securitySchemes = { sessionCookie: { type: 'apiKey', in: 'cookie', name: authCookies.sessionToken.name } };
const { User, Session, Organization, Member, Invitation } = spec.components.schemas;
const components = { schemas: { User, Session, Organization, Member, Invitation }, securitySchemes };

// The adapter returns null for absent optional fields. OpenAPI 3.1 uses a union for these.
for (const model of [User, Session, Organization, Invitation]) {
  for (const [field, property] of Object.entries(model.properties)) {
    if (!model.required.includes(field) && property.type === 'string') property.type = ['string', 'null'];
  }
}
Organization.properties.metadata.type = ['object', 'string', 'null'];

const json = 'application/json';
const ref = (name) => ({ $ref: '#/components/schemas/' + name });
const array = (items) => ({ type: 'array', items });
const object = (properties) => ({ type: 'object', properties, required: Object.keys(properties) });
const nullable = (schema) => ({ anyOf: [schema, { type: 'null' }] });
const response = (description, schema) => ({ description, content: { [json]: { schema } } });
const member = ref('Member');
const invitation = ref('Invitation');
const org = ref('Organization');
// Only supply missing or mismatched response shapes. All other routes keep the generated schema.
const responses = {
  '/admin/get-user': ref('User'),
  '/admin/update-user': ref('User'),
  '/organization/delete': org,
  '/organization/set-active': nullable(org),
  '/organization/get-organization': nullable(org),
  '/organization/get-full-organization': nullable({ allOf: [org, object({ members: array(member), invitations: array(invitation) })] }),
  '/organization/update-member-role': member,
  '/organization/cancel-invitation': invitation,
  '/organization/accept-invitation': object({ invitation, member }),
  '/organization/reject-invitation': object({ invitation, member: { type: 'null' } }),
  '/organization/list-invitations': array(invitation),
  '/organization/check-slug': object({ status: { type: 'boolean' } }),
  '/organization/leave': member,
  '/organization/list-members': object({ members: array(member), total: { type: 'integer' } }),
  '/organization/get-active-member-role': object({ role: { type: 'string' } })
};
const cookie = { description: 'HttpOnly session cookie', schema: { type: 'string' } };
const location = { description: 'Redirect URL', schema: { type: 'string' } };
const error = (code) => object({ code: { type: 'string', enum: [code] } });
const paths = {};
for (const [path, methods] of Object.entries(spec.paths)) {
  if (path === '/error') continue; // The Worker serves its own text page here.
  const callback = path === '/callback/{id}';
  const route = options.basePath + (callback ? '/callback/google' : path);
  paths[route] = {};
  for (const [verb, op] of Object.entries(methods)) {
    if (path === '/get-session' && verb === 'post' && !options.session?.deferSessionRefresh) continue;
    paths[route][verb] = op;
    const admin = path.startsWith('/admin/');
    const organization = path.startsWith('/organization/');
    if (op.tags?.includes('Default')) op.tags = ['Better Auth'];
    if (callback) {
      op.operationId = verb === 'get' ? 'callbackGoogle' : 'callbackGooglePost';
      op.parameters = op.parameters.filter((p) => p.in !== 'path');
      op.responses[302] = {
        description: 'Google OAuth redirect',
        headers: { Location: { ...location, required: true }, 'Set-Cookie': cookie }
      };
    }
    // Keep published operation IDs when the plugin supplies no name.
    const name = path.slice(admin ? '/admin/'.length : 1);
    op.operationId ??= name
      .replace(/-(.)/g, (_, c) => c.toUpperCase())
      .replace(/\/(.)/g, (_, c) => (organization ? c.toUpperCase() : '_' + c));
    op.description ??= op.operationId;
    op.summary ??= op.description;
    op.security =
      admin || organization || sessionRequired.has(path)
        ? [{ sessionCookie: [] }]
        : optionalSession.includes(op.operationId)
          ? [{ sessionCookie: [] }, {}]
          : [];

    const res = op.responses;
    if (responses[path]) res[200] = response(op.description, responses[path]);
    if (admin) delete res[401].content;
    if (path === '/admin/stop-impersonating') {
      op.requestBody = { content: { [json]: { schema: { type: 'object' } } } };
      res[200] = response('Restored session', spec.paths['/admin/impersonate-user'].post.responses[200].content[json].schema);
    }
    const schema = res[200]?.content?.[json]?.schema;
    const fields = op.requestBody?.content?.[json]?.schema.properties;
    if (res[200]) res[200].headers = { ...res[200].headers, 'Set-Cookie': cookie };
    if (path.endsWith('/has-permission')) schema.properties.error.type = ['string', 'null'];
    if (path === '/organization/create') delete fields.userId;
    if (path === '/organization/invite-member') delete fields.teamId;
    if (path === '/organization/list-user-invitations') op.parameters = [];
    if (path === '/organization/has-permission') {
      op.requestBody.required = true;
      fields.organizationId = { type: 'string' };
    }
    if (path === '/sign-out') schema.required = ['success'];
    for (const key of ['password', 'newPassword', 'sessionToken']) if (fields?.[key]) fields[key].writeOnly = true;
    if (path === '/sign-in/social') fields.provider = { type: 'string', enum: ['google'] };
    if (path === '/sign-in/email' || path === '/sign-up/email') {
      op.requestBody.required = true;
      op.requestBody.content['application/x-www-form-urlencoded'] = op.requestBody.content[json];
      fields.email.format = 'email';
      schema.properties.user = ref('User');
      if (path === '/sign-up/email') {
        Object.assign(fields.password, { minLength: password.config.minPasswordLength, maxLength: password.config.maxPasswordLength });
        delete schema.properties.token.nullable;
        schema.required = ['user', 'token'];
      } else {
        delete schema.description;
        delete schema.properties.redirect.enum;
      }
    }
    if (path === '/sign-in/email' || path === '/sign-in/social') res[200].headers.Location = location;
    // Errors emitted by the Worker and Elysia in addition to Better Auth responses.
    res[403].content[json].schema = { anyOf: [res[403].content[json].schema, error('INVALID_ORIGIN')] };
    res[500].content['application/problem+json'] = {
      schema: object({ type: { type: 'string' }, code: { type: 'string' }, title: { type: 'string' }, status: { const: 500 } })
    };
    res[503] = response('Authentication unavailable', error('AUTH_UNAVAILABLE'));
    if (verb === 'post') res[415] = response('Unsupported media type', error('UNSUPPORTED_MEDIA_TYPE'));
  }
}
await mkdir('tmp', { recursive: true });
await writeFile('tmp/auth.openapi.json', JSON.stringify({ openapi: spec.openapi, components, paths }));
await mkdir('dist/assets/openapi', { recursive: true });
const scalarDir = new URL('../', import.meta.resolve('@scalar/api-reference'));
await copyFile(new URL('dist/browser/standalone.js', scalarDir), 'dist/assets/openapi/scalar.js');
for (const file of ['LICENSE', 'THIRD_PARTY_NOTICES']) await copyFile(new URL(file, scalarDir), 'dist/assets/openapi/' + file + '.txt');

if (process.argv.includes('--export')) {
  const { documentedApi } = await import('../src/plugins/openapi.ts');
  const response = await documentedApi.handle(new Request('http://localhost/openapi/json'));
  if (!response.ok) throw new Error('Failed to generate OpenAPI document');
  await writeFile('tmp/openapi.json', JSON.stringify(await response.json(), null, 2));
}
