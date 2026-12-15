import { betterAuth } from 'better-auth/minimal';
import { drizzleAdapter } from '@better-auth/drizzle-adapter/relations-v2';
import { drizzle } from 'drizzle-orm/node-postgres';
import type { Pool } from 'pg';
import type { AuthEnv } from '../../env.ts';
import * as schema from '#libs/db/auth-schema.ts';
import { options } from './options.ts';
import { trustedOrigins } from './origins.ts';

export function createAuth(env: AuthEnv, pool: Pool) {
  const db = drizzle({ client: pool, relations: schema.authRelations });
  // Better Auth reads BETTER_AUTH_SECRETS directly from the Worker environment.
  return betterAuth({
    ...options,
    baseURL: env.AUTH_ORIGIN,
    onAPIError: { errorURL: env.AUTH_ORIGIN + options.basePath + '/error' },
    trustedOrigins,
    database: drizzleAdapter(db, { provider: 'pg', schema, transaction: true }),
    socialProviders: {
      google: { clientId: env.GOOGLE_CLIENT_ID, clientSecret: env.GOOGLE_CLIENT_SECRET }
    }
  });
}
