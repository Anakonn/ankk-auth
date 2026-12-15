import { Elysia } from 'elysia'
import { cors } from '@elysia/cors'
import { clientOrigins } from '#libs/auth/origins.ts'
import { methodNotAllowed, publicMethod } from '#libs/auth/public.ts'
import { betterAuth } from '#plugins/better-auth.ts'
import { health } from './routes/health/index.ts'
import { apiPrefix, authBasePath } from './paths.ts'

// The build-time compiler imports the app outside workerd.
const loadEnv = async () => (await import('cloudflare:workers')).env

export const api = new Elysia({ prefix: apiPrefix, strictPath: true }).use(health)

export const app = new Elysia({ strictPath: true })
  .headers({
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
  })
  .onRequest(async ({ request, set, status }) => {
    const env = await loadEnv()
    if (new URL(request.url).origin !== env.AUTH_ORIGIN) return status(404, { code: 'NOT_FOUND' })
    // Worker bindings are request-scoped. Reject untrusted reads and preflights too.
    const origin = request.headers.get('Origin')
    let allowed: string[]
    try {
      allowed = clientOrigins(env.CLIENT_ORIGINS)
    } catch {
      return status(503, { code: 'AUTH_UNAVAILABLE' })
    }
    if (origin && origin !== env.AUTH_ORIGIN && !allowed.includes(origin)) {
      delete set.headers['access-control-allow-credentials']
      set.headers.vary = 'Origin'
      return status(403, { code: 'INVALID_ORIGIN' })
    }
    // The CORS plugin reflects the requested method. Restrict it to the public operation.
    if (request.method === 'OPTIONS') {
      const method = publicMethod(new URL(request.url).pathname)
      if (!method) return status(404, { code: 'NOT_FOUND' })
      const requested = request.headers.get('Access-Control-Request-Method')
      if (requested && requested !== method) return methodNotAllowed(method)
      if (!requested) set.headers['access-control-allow-methods'] = method
    }
  })
  .use(
    cors({
      origin: (request) => !!request.headers.get('Origin'),
      credentials: true,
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
  .use(api)
  // Mount at root so Better Auth receives the original versioned Google callback URL.
  .use(betterAuth(loadEnv))
export type App = typeof app
