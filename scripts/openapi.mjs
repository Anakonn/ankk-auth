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
const paths = {};
const cookieHeader = {
  description: '인증 상태에 따라 HttpOnly 쿠키를 발급, 갱신 또는 삭제합니다.',
  schema: { type: 'string' }
};
const locationHeader = { description: '인증 후 이동할 주소입니다.', schema: { type: 'string' } };
function workerError(description, codes) {
  return {
    description,
    content: {
      'application/json': {
        schema: { type: 'object', required: ['code'], properties: { code: { type: 'string', enum: codes } } }
      }
    }
  };
}
const summaries = {
  signUpWithEmailAndPassword: '이메일로 가입하기',
  signInEmail: '이메일로 로그인하기',
  socialSignIn: 'Google 로그인 시작하기',
  signOut: '현재 세션 로그아웃하기',
  getSession: '현재 세션 조회하기',
  callbackGoogle: 'Google 인증 결과 받기',
  setUserRole: '역할 변경하기',
  getUser: '사용자 조회하기',
  createUser: '사용자 만들기',
  adminUpdateUser: '사용자 수정하기',
  listUsers: '사용자 목록 조회하기',
  adminListUserSessions: '사용자의 세션 목록 조회하기',
  unbanUser: '사용자 차단 해제하기',
  banUser: '사용자 차단하기',
  impersonateUser: '사용자로 전환하기',
  stopImpersonating: '관리자 세션으로 돌아가기',
  revokeUserSession: '세션 하나 폐기하기',
  revokeUserSessions: '사용자의 모든 세션 폐기하기',
  removeUser: '사용자 삭제하기',
  setUserPassword: '사용자 비밀번호 설정하기',
  hasPermission: '내 권한 확인하기'
};
const optionalSession = ['getSession', 'signOut', 'sendVerificationEmail'];
// These endpoints check the session inside their handlers. Others use Better Auth middleware.
const sessionRequired = new Set(['/get-access-token', '/refresh-token', '/account-info', '/delete-user/callback']);
const sessionChecks = new Set([sessionMiddleware, sensitiveSessionMiddleware, freshSessionMiddleware]);
for (const endpoint of Object.values(generator.api)) {
  if (endpoint.options?.use?.some((hook) => sessionChecks.has(hook))) sessionRequired.add(endpoint.path);
}
const securitySchemes = {
  sessionCookie: {
    type: 'apiKey',
    in: 'cookie',
    name: authCookies.sessionToken.name,
    description: 'HTTPS에서 발급되는 세션 쿠키입니다. 로컬 HTTP에서는 ankk-auth.session_token을 사용합니다.'
  }
};
// Better Auth omits some Organization responses and reuses generic operation names.
const org = { $ref: '#/components/schemas/Organization' };
const member = { $ref: '#/components/schemas/Member' };
const invitation = { $ref: '#/components/schemas/Invitation' };
const nullable = (schema) => ({ anyOf: [schema, { type: 'null' }] });
const array = (items) => ({ type: 'array', items });
const object = (properties) => ({ type: 'object', properties, required: Object.keys(properties) });
const orgResponses = {
  create: ['조직 만들기', org],
  update: ['조직 수정하기', org],
  delete: ['조직 삭제하기', org],
  'set-active': ['활성 조직 선택 또는 해제하기', nullable(org)],
  'get-organization': ['조직 정보 조회하기', nullable(org)],
  'get-full-organization': [
    '조직과 멤버 및 초대 조회하기',
    nullable({ allOf: [org, object({ members: array(member), invitations: array(invitation) })] })
  ],
  list: ['내 조직 목록 조회하기', array(org)],
  'invite-member': ['멤버 초대하기', invitation],
  'cancel-invitation': ['초대 취소하기', invitation],
  'accept-invitation': ['초대 수락하기', object({ invitation, member })],
  'get-invitation': ['초대 조회하기', invitation],
  'reject-invitation': ['초대 거절하기', object({ invitation, member: { type: 'null' } })],
  'list-invitations': ['조직 초대 목록 조회하기', array(invitation)],
  'get-active-member': ['현재 멤버 조회하기', member],
  'check-slug': ['조직 주소 사용 가능 여부 확인하기', object({ status: { type: 'boolean' } })],
  'remove-member': ['멤버 내보내기', object({ member })],
  'update-member-role': ['조직 역할 변경하기', member],
  leave: ['조직 탈퇴하기', member],
  'list-user-invitations': ['내가 받은 초대 조회하기', array(invitation)],
  'list-members': ['멤버 목록 조회하기', object({ members: array(member), total: { type: 'integer' } })],
  'get-active-member-role': ['조직 내 역할 조회하기', object({ role: { type: 'string' } })],
  'has-permission': ['조직 권한 확인하기', object({ success: { type: 'boolean' }, error: { type: ['string', 'null'] } })]
};
// The Worker uses the native router. Derive the documented methods from the same configuration.
for (const [schemaPath, methods] of Object.entries(spec.paths)) {
  if (schemaPath === '/error') continue; // Local text page, not a JSON operation.
  const callback = schemaPath === '/callback/{id}';
  const path = options.basePath + (callback ? '/callback/google' : schemaPath);
  paths[path] = {};
  for (const [verb, operation] of Object.entries(methods)) {
    if (schemaPath === '/get-session' && verb === 'post') continue; // deferSessionRefresh is disabled.
    if (callback) operation.parameters = operation.parameters?.filter((p) => p.in !== 'path') ?? [];
    const isAdmin = schemaPath.startsWith('/admin/');
    const isOrganization = schemaPath.startsWith('/organization/');
    operation.tags = [isAdmin ? 'Admin' : isOrganization ? 'Organization' : 'Better Auth'];
    if (isOrganization) {
      const action = schemaPath.split('/').at(-1);
      const [summary, schema] = orgResponses[action];
      // An email filter is only valid for direct server calls, never over HTTP.
      if (action === 'list-user-invitations') operation.parameters = [];
      operation.operationId ??= 'organization' + action.replace(/(^|-)(.)/g, (_, _prefix, c) => c.toUpperCase());
      operation.summary = summary;
      operation.description ??= summary;
      operation.responses[200] = { description: summary, content: { 'application/json': { schema } } };
    }
    if (isAdmin) operation.operationId ??= schemaPath.slice(7).replace(/-(.)/g, (_, c) => c.toUpperCase());
    operation.operationId ??= schemaPath
      .slice(1)
      .replace(/-(.)/g, (_, c) => c.toUpperCase())
      .replaceAll('/', '_');
    const id = operation.operationId;
    const success = operation.responses[200];
    const json = success?.content?.['application/json'];
    const body = operation.requestBody?.content['application/json'].schema;
    if (success) success.headers = { 'Set-Cookie': cookieHeader };
    if (id === 'signUpWithEmailAndPassword' || id === 'signInEmail') {
      operation.requestBody.required = true;
      operation.requestBody.content['application/x-www-form-urlencoded'] = operation.requestBody.content['application/json'];
      body.properties.email.format = 'email';
      body.properties.rememberMe.default = true;
      body.properties.callbackURL.description =
        id === 'signInEmail'
          ? '로그인 후 돌아갈 앱 주소입니다.'
          : '이메일 검증을 켰을 때 사용할 주소입니다. 현재는 확인 메일을 보내지 않습니다.';
      Object.assign(body.properties.password, { format: 'password', writeOnly: true });
      json.schema.properties.user = { $ref: '#/components/schemas/User' };
      json.schema.properties.token = {
        type: 'string',
        description: '세션 토큰입니다. 로그에 기록하거나 다른 서비스에 전달하지 마세요.'
      };
      if (id === 'signUpWithEmailAndPassword') {
        operation.description = '가입과 동시에 로그인합니다. 이메일 소유권을 확인하는 메일은 발송하지 않습니다.';
        Object.assign(body.properties.password, {
          minLength: password.config.minPasswordLength,
          maxLength: password.config.maxPasswordLength
        });
        json.schema.required = ['token', 'user'];
      } else {
        operation.description =
          '이메일과 비밀번호로 로그인합니다. callbackURL이 있으면 응답 본문과 Location 헤더에 이동할 주소를 반환합니다.';
        success.headers.Location = locationHeader;
        success.description = '로그인 성공';
        delete json.schema.description;
        json.schema.properties.redirect = { type: 'boolean' };
        json.schema.properties.url = { type: 'string' };
      }
    }
    if (id === 'socialSignIn') {
      success.headers.Location = locationHeader;
      json.schema.oneOf = [
        { required: ['url', 'redirect'] },
        { required: ['token', 'user', 'redirect'], properties: { redirect: { const: false } } }
      ];
      body.properties.provider = { type: 'string', enum: ['google'] };
      operation.description =
        'Google 인증 주소를 반환합니다. disableRedirect가 true이면 자동으로 이동하지 않습니다. ID 토큰으로 직접 로그인하면 사용자와 세션 토큰을 반환합니다.';
    }
    if (id === 'getSession') operation.description = '로그인한 사용자와 세션 정보를 반환합니다. 활성 세션이 없으면 null을 반환합니다.';
    if (id === 'signOut') {
      json.schema.required = ['success'];
      json.schema.properties.success.const = true;
      operation.description = '인증 쿠키를 삭제하고 세션 폐기를 요청합니다. 성공 응답만으로 DB 삭제까지 보장하지 않습니다.';
    }
    if (isOrganization && body) {
      if (body.required?.length) operation.requestBody.required = true;
      if (schemaPath.endsWith('/create')) delete body.properties.userId;
      if (schemaPath.endsWith('/invite-member')) delete body.properties.teamId;
      if (schemaPath.endsWith('/has-permission')) body.properties.organizationId = { type: 'string' };
    }
    operation.security =
      isAdmin || isOrganization || sessionRequired.has(schemaPath)
        ? [{ sessionCookie: [] }]
        : optionalSession.includes(id)
          ? [{ sessionCookie: [] }, {}]
          : [];
    if (isAdmin) {
      if (id === 'stopImpersonating') {
        operation.description = '대리 로그인 세션을 종료하고 원래 관리자 세션으로 돌아갑니다.';
        operation.requestBody = { content: { 'application/json': { schema: { type: 'object' } } } };
        operation.responses[200] = {
          description: '원래 관리자 세션과 사용자',
          headers: { 'Set-Cookie': cookieHeader },
          content: spec.paths['/admin/impersonate-user'].post.responses[200].content
        };
      }
      if (id === 'hasPermission') json.schema.properties.error.type = ['string', 'null'];
      if (id === 'getUser' || id === 'adminUpdateUser') json.schema = { $ref: '#/components/schemas/User' };
      for (const key of ['password', 'newPassword', 'sessionToken']) {
        if (body?.properties[key]) body.properties[key].writeOnly = true;
      }
    }
    if (isAdmin) delete operation.responses[401].content;
    operation.responses[503] = workerError('인증 서비스를 사용할 수 없습니다.', ['AUTH_UNAVAILABLE']);
    operation.responses[403].content['application/json'].schema = {
      anyOf: [
        operation.responses[403].content['application/json'].schema,
        { type: 'object', required: ['code'], properties: { code: { const: 'INVALID_ORIGIN' } } }
      ]
    };
    if (verb === 'post') operation.responses[415] = workerError('지원하지 않는 요청 형식입니다.', ['UNSUPPORTED_MEDIA_TYPE']);
    if (callback) {
      operation.operationId = verb === 'get' ? 'callbackGoogle' : 'callbackGooglePost';
      operation.summary = summaries.callbackGoogle;
      operation.description =
        'Google 로그인 후 브라우저가 돌아오는 주소입니다. state와 함께 성공 시 code, 거절 시 error를 받습니다. 일회용 인증 결과를 확인한 뒤 앱 또는 오류 안내 화면으로 이동합니다.';
      for (const parameter of operation.parameters) if (parameter.name === 'state') parameter.required = true;
      operation.responses[302] = {
        description: '로그인을 요청한 앱 또는 오류 안내 화면으로 이동합니다.',
        headers: {
          Location: { ...locationHeader, required: true },
          'Set-Cookie': cookieHeader
        }
      };
    }
    operation.summary ??= summaries[operation.operationId] ?? operation.description ?? operation.operationId;
    operation.description ??= operation.summary;
    paths[path][verb] = operation;
  }
}
const { User, Session, Organization, Member, Invitation } = spec.components.schemas;
Organization.properties.metadata = { type: ['object', 'string', 'null'] };
for (const field of [
  Organization.properties.logo,
  Invitation.properties.role,
  Session.properties.activeOrganizationId,
  User.properties.image,
  User.properties.role,
  User.properties.banReason,
  User.properties.banExpires,
  Session.properties.impersonatedBy,
  Session.properties.ipAddress,
  Session.properties.userAgent
])
  field.type = ['string', 'null'];
const components = { schemas: { User, Session, Organization, Member, Invitation }, securitySchemes };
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
