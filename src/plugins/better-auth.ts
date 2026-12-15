import { Elysia } from 'elysia'
import { Effect } from 'effect'
import { AuthRuntime, runAuth, withAuth } from '#libs/auth/runtime.ts'
import { publicMethod } from '#libs/auth/public.ts'
import type { AuthEnv } from '../env.ts'
import type { createAuth } from '#libs/auth/index.ts'

export function betterAuth(loadEnv: () => Promise<AuthEnv>) {
  async function withRequestAuth<T>(operation: (auth: ReturnType<typeof createAuth>) => Promise<T>) {
    const env = await loadEnv()
    return runAuth(
      withAuth(operation).pipe(
        Effect.provideService(AuthRuntime, env),
        Effect.orElseSucceed(() => Response.json({ code: 'AUTH_UNAVAILABLE' }, { status: 503 })),
      ),
    )
  }

  return new Elysia({ name: 'better-auth' })
    .mount((request) => {
      const method = publicMethod(new URL(request.url).pathname)
      if (!method) return Response.json({ code: 'NOT_FOUND' }, { status: 404 })
      if (request.method !== method) return Response.json({ code: 'METHOD_NOT_ALLOWED' }, { status: 405 })
      if (
        request.method === 'POST' &&
        request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json'
      )
        return Response.json({ code: 'JSON_REQUIRED' }, { status: 415 })
      return withRequestAuth((auth) => auth.handler(request))
    })
    .macro({
      auth: {
        async derive({ request: { headers }, status }) {
          const session = await withRequestAuth((auth) =>
            auth.api.getSession({ headers, query: { disableRefresh: true } }),
          )
          if (session instanceof Response) return status(503, 'Authentication unavailable')
          if (!session) return status(401, 'Unauthorized')
          return { user: session.user, session: session.session }
        },
      },
    })
}
