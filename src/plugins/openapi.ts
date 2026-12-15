import { Elysia } from 'elysia'
import { openapi, type ElysiaOpenAPIConfig, type OpenAPIVersion } from '@elysia/openapi'
import { apiPrefix } from '../paths.ts'
import { health } from '../routes/health/index.ts'
import auth from '../../tmp/auth.openapi.json' with { type: 'json' }

// The build extracts Better Auth's schema once, before AOT compilation.
// Keep the wildcard auth mount and the OAuth error page outside this instance.
const { paths, components } = auth as ElysiaOpenAPIConfig['documentation'] & typeof auth

const api = new Elysia({ prefix: apiPrefix, strictPath: true }).use(health)

const scalar = {
  cdn: '/openapi/scalar.js',
  url: '/openapi/json',
  withDefaultFonts: false,
  hideTestRequestButton: true,
  hideClientButton: true,
  showDeveloperTools: 'never',
  telemetry: false,
  agent: { disabled: true },
} as const

export const documentedApi = new Elysia({ name: 'ankk-auth.openapi' }).use(api).use(
  openapi({
    // Keep the page handler dynamic in both Bun AOT and workerd.
    embedSpec: true,
    openapiVersion: auth.openapi as OpenAPIVersion,
    documentation: {
      info: {
        title: 'ANKK Auth API',
        version: '1.0.0',
        description:
          '앙크의 이메일·Google 로그인과 세션 관리 API입니다. 브라우저에서는 인증 서버의 HttpOnly 쿠키를 사용합니다.',
      },
      servers: [{ url: '/' }],
      tags: [
        {
          name: 'Better Auth',
          description:
            '로그인한 사용자의 세션은 쿠키로 확인합니다. 다른 출처에서 호출할 때는 등록된 앱에서 credentials를 include로 설정하세요.',
        },
        { name: '서비스 상태', description: '인증 없이 Worker의 응답을 확인합니다.' },
        { name: 'Organization', description: '현재 세션의 조직, 멤버와 초대를 관리합니다.' },
        { name: 'Admin', description: '사용자와 세션 관리. 서버에서 현재 세션의 권한을 검사합니다.' },
      ],
      security: [],
      components,
      paths,
    },
    scalar,
  }),
)
