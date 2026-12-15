import { betterAuth } from 'better-auth/minimal'
import { drizzleAdapter } from '@better-auth/drizzle-adapter/relations-v2'
import { drizzle } from 'drizzle-orm/node-postgres'
import type { Pool } from 'pg'
import { clientOrigins, type AuthEnv } from './env.ts'
import * as schema from './auth-schema.ts'
import { options } from './options.ts'

export function createAuth(env: AuthEnv, pool: Pool) {
  const db = drizzle({ client: pool, relations: schema.authRelations })
  return betterAuth({
    ...options,
    baseURL: env.AUTH_ORIGIN,
    secret: env.BETTER_AUTH_SECRET,
    trustedOrigins: clientOrigins(env),
    database: drizzleAdapter(db, { provider: 'pg', schema, transaction: true }),
    socialProviders: {
      google: { clientId: env.GOOGLE_CLIENT_ID, clientSecret: env.GOOGLE_CLIENT_SECRET },
    },
  })
}
