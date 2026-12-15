import { Elysia } from 'elysia'
import { Effect } from 'effect'
import { AuthRuntime, runAuth, withAuth } from '#libs/auth/runtime.ts'
import { publicMethod, methodNotAllowed, signOutPath } from '#libs/auth/public.ts'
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
      const path = new URL(request.url).pathname
      const method = publicMethod(path)
      if (!method) return Response.json({ code: 'NOT_FOUND' }, { status: 404 })
      if (request.method !== method) return methodNotAllowed(method)
      if (
        request.method === 'POST' &&
        request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json'
      )
        return Response.json({ code: 'JSON_REQUIRED' }, { status: 415 })
      return withRequestAuth(async (auth) => {
        const response = await auth.handler(request)
        // The admin middleware can return a bare 401 with no JSON body.
        if (response.status === 401 && !response.body)
          return Response.json(
            { code: 'UNAUTHORIZED', message: 'Unauthorized' },
            { status: 401, headers: response.headers },
          )
        if (path !== signOutPath || !response.ok) return response

        // Better Auth can clear the cookie even when the database deletion failed.
        // Check the original credential against the session store without refreshing it.
        const revoked = await auth.api
          .getSession({
            headers: request.headers,
            query: { disableRefresh: true, disableCookieCache: true },
          })
          .then(
            (session) => session === null,
            () => false,
          )
        if (revoked) return response
        const headers = new Headers(response.headers)
        headers.delete('content-length')
        headers.delete('location')
        return Response.json({ code: 'SESSION_REVOCATION_UNCONFIRMED' }, { status: 503, headers })
      })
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
