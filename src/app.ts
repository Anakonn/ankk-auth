import { Elysia } from 'elysia'
import { cors } from '@elysia/cors'
import { trustedOrigins } from '#libs/auth/origins.ts'
import { createAuth } from '#libs/auth/index.ts'
import { createPool } from '#libs/db/index.ts'
import { documentedApi } from '#plugins/openapi.ts'
import { authBasePath } from './paths.ts'

export const app = new Elysia({ strictPath: true })
  .headers({
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
  })
  .onRequest(({ request, set, status }) => {
    if (new URL(request.url).origin !== process.env.AUTH_ORIGIN) return status(404, { code: 'NOT_FOUND' })
    if (!trustedOrigins) return status(503, { code: 'AUTH_UNAVAILABLE' })
    // Reject untrusted reads and preflights too.
    const origin = request.headers.get('Origin')
    if (origin && origin !== process.env.AUTH_ORIGIN && !trustedOrigins.includes(origin)) {
      delete set.headers['access-control-allow-credentials']
      set.headers.vary = 'Origin'
      return status(403, { code: 'INVALID_ORIGIN' })
    }
  })
  .use(
    cors({
      origin: (request) => !!request.headers.get('Origin'),
      credentials: true,
      methods: ['GET', 'POST'],
      allowedHeaders: ['Content-Type'],
      exposeHeaders: [],
      preflight: true,
    }),
  )
  // Never echo OAuth error details or accept another redirect here.
  .get(
    authBasePath + '/error',
    () =>
      new Response('로그인을 완료하지 못했습니다. 원래 앱으로 돌아가 다시 로그인해 주세요.', {
        status: 400,
        headers: {
          'Content-Type': 'text/plain; charset=utf-8',
          'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
        },
      }),
  )
  .use(documentedApi)
  // Mount at root so Better Auth receives the original versioned Google callback URL.
  .mount(async (request) => {
    if (!new URL(request.url).pathname.startsWith(authBasePath + '/'))
      return new Response(null, { status: 404 })
    // Load bindings at request time. The AOT compiler runs outside workerd.
    const { env } = await import('cloudflare:workers')
    if (
      !env.POSTGRES ||
      !env.BETTER_AUTH_SECRETS?.trim() ||
      !env.GOOGLE_CLIENT_ID?.trim() ||
      !env.GOOGLE_CLIENT_SECRET?.trim()
    )
      return Response.json({ code: 'AUTH_UNAVAILABLE' }, { status: 503 })

    const pool = createPool(env.POSTGRES)
    try {
      const auth = createAuth(env, pool)
      return await auth.handler(request)
    } finally {
      await pool.end().catch(() => console.error('POSTGRES_POOL_CLOSE_ERROR'))
    }
  })
export type App = typeof app
