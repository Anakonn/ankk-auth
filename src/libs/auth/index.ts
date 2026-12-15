import { betterAuth } from 'better-auth/minimal'
import { drizzleAdapter } from '@better-auth/drizzle-adapter/relations-v2'
import { drizzle } from 'drizzle-orm/node-postgres'
import type { Pool } from 'pg'
import type { AuthEnv } from '../../env.ts'
import * as schema from '#libs/db/auth-schema.ts'
import { options } from './options.ts'
import { clientOrigins } from './origins.ts'
import { secretOptions } from './secrets.ts'

export function createAuth(env: AuthEnv, pool: Pool) {
  const keys = secretOptions(env.BETTER_AUTH_SECRETS)
  if (!keys) throw new Error('Invalid Better Auth key configuration')
  const db = drizzle({ client: pool, relations: schema.authRelations })
  return betterAuth({
    ...options,
    baseURL: env.AUTH_ORIGIN,
    onAPIError: { errorURL: env.AUTH_ORIGIN + options.basePath + '/error' },
    ...keys,
    trustedOrigins: clientOrigins(env.CLIENT_ORIGINS),
    database: drizzleAdapter(db, { provider: 'pg', schema, transaction: true }),
    socialProviders: {
      google: { clientId: env.GOOGLE_CLIENT_ID, clientSecret: env.GOOGLE_CLIENT_SECRET },
    },
  })
}
