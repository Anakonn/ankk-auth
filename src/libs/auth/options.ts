import type { BetterAuthOptions } from 'better-auth/minimal'
import { admin } from 'better-auth/plugins/admin'
import { defaultRoles } from 'better-auth/plugins/admin/access'
import { authBasePath } from '../../paths.ts'

export const adminPlugin = admin({ roles: defaultRoles })

/** Shared by schema generation and the Worker. No live connections at import time. */
export const options = {
  appName: 'ANKK Auth',
  basePath: authBasePath,
  plugins: [adminPlugin],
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
