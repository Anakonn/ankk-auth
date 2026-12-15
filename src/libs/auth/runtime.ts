import { Context, Effect, Schema } from 'effect'
import type { AuthEnv } from '../../env.ts'
import { createAuth } from '#libs/auth/index.ts'
import { createPool } from '#libs/db/index.ts'

export class AuthRuntime extends Context.Service<AuthRuntime, AuthEnv>()('ankk-auth/AuthRuntime') {}
class Unavailable extends Schema.TaggedError<Unavailable, { readonly brand: unique symbol }>()(
  'Unavailable',
  {},
) {}

function isConfigured(env: AuthEnv) {
  return (
    !!env.POSTGRES &&
    typeof env.GOOGLE_CLIENT_ID === 'string' &&
    env.GOOGLE_CLIENT_ID.trim() !== '' &&
    typeof env.GOOGLE_CLIENT_SECRET === 'string' &&
    env.GOOGLE_CLIENT_SECRET.trim() !== ''
  )
}

const call = <A>(action: () => Promise<A>) =>
  Effect.tryPromise({ try: action, catch: () => new Unavailable() })

type Auth = ReturnType<typeof createAuth>

// The operation may consume a one-time code. Always release its pool, never retry it.
export function withAuth<A>(operation: (auth: Auth) => Promise<A>) {
  return Effect.gen(function* () {
    const env = yield* AuthRuntime
    if (!isConfigured(env)) return yield* new Unavailable()
    return yield* Effect.acquireUseRelease(
      Effect.try({ try: () => createPool(env.POSTGRES), catch: () => new Unavailable() }),
      (pool) => call(() => operation(createAuth(env, pool))),
      (pool) => call(() => pool.end()),
    )
  })
}

// The controller must supply all services and recover expected failures before execution.
export const runAuth = <A>(program: Effect.Effect<A>) => Effect.runPromise(program)
