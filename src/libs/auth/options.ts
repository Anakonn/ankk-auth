import type { BetterAuthOptions } from 'better-auth/minimal'
import { admin } from 'better-auth/plugins/admin'
import { defaultRoles } from 'better-auth/plugins/admin/access'
import { organization } from 'better-auth/plugins/organization'
import { authBasePath } from '../../paths.ts'

/** Shared by schema generation and the Worker. No live connections at import time. */
export const options = {
  appName: 'ANKK Auth',
  basePath: authBasePath,
  plugins: [
    admin({ roles: defaultRoles }),
    // Email/password signup does not require verification. An invitation does.
    organization({ requireEmailVerificationOnInvitation: true }),
  ],
  emailAndPassword: { enabled: true },
  account: {
    encryptOAuthTokens: true,
    accountLinking: { disableImplicitLinking: true },
  },
  // An ID token is used to verify identity during login only.
  databaseHooks: {
    account: {
      create: { before: async (account) => ({ data: { ...account, idToken: null } }) },
      update: { before: async (patch) => ({ data: { ...patch, idToken: null } }) },
    },
  },
  session: { cookieCache: { enabled: false } },
  rateLimit: { enabled: true, storage: 'database' },
  advanced: {
    cookiePrefix: 'ankk-auth',
    ipAddress: { ipAddressHeaders: ['cf-connecting-ip'] },
  },
  logger: { disabled: true },
  telemetry: { enabled: false },
} satisfies BetterAuthOptions
