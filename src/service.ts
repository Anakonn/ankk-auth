import { Context, Effect, Schema } from 'effect'
import { Pool } from 'pg'
import { createAuth } from './auth.ts'
import type { AuthEnv } from './env.ts'

export class AuthRuntime extends Context.Service<AuthRuntime, AuthEnv>()('ankk-auth/AuthRuntime') {}
class Unavailable extends Schema.TaggedError<Unavailable, { readonly brand: unique symbol }>()(
  'Unavailable',
  {},
) {}

const call = <A>(action: () => Promise<A>) =>
  Effect.tryPromise({ try: action, catch: () => new Unavailable() })

// Each request owns its connection. Never retry token exchange or other writes.
export const authenticate = Effect.fnUntraced(function* (request: Request) {
  const env = yield* AuthRuntime
  if (
    !env.POSTGRES ||
    !env.BETTER_AUTH_SECRET ||
    env.BETTER_AUTH_SECRET.length < 32 ||
    !env.GOOGLE_CLIENT_ID ||
    !env.GOOGLE_CLIENT_SECRET
  )
    return yield* new Unavailable()
  return yield* Effect.acquireUseRelease(
    Effect.sync(
      () =>
        new Pool({ connectionString: env.POSTGRES.connectionString, max: 2, connectionTimeoutMillis: 5000 }),
    ),
    (pool) => call(() => createAuth(env, pool).handler(request)),
    (pool) => call(() => pool.end()),
  )
})

export const runAuth = (program: Effect.Effect<Response>) => Effect.runPromise(program)

export function handleAuth(request: Request, env: AuthEnv) {
  return runAuth(
    authenticate(request).pipe(
      Effect.provideService(AuthRuntime, env),
      Effect.orElseSucceed(() => Response.json({ code: 'AUTH_UNAVAILABLE' }, { status: 503 })),
    ),
  )
}
