import { randomBytes } from 'node:crypto';
import { betterAuth } from 'better-auth/minimal';
import { drizzleAdapter } from '@better-auth/drizzle-adapter/relations-v2';
import { drizzle } from 'drizzle-orm/node-postgres';
import { options } from '#libs/auth/options.ts';

// Schema generation is offline. Keep this independent of the generated module.
export const auth = betterAuth({
  ...options,
  baseURL: 'http://localhost:8787',
  secrets: [{ version: 1, value: randomBytes(32).toString('hex') }],
  database: drizzleAdapter(drizzle.mock(), { provider: 'pg', transaction: true })
});
