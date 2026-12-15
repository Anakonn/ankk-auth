import type { BetterAuthOptions } from 'better-auth/minimal'

export const basePath = '/v1/auth'

/** Shared by schema generation and the Worker. No live connections at import time. */
export const options = {
  appName: 'ANKK Auth',
  basePath,
  emailAndPassword: { enabled: true },
  account: {
    encryptOAuthTokens: true,
    accountLinking: { disableImplicitLinking: true },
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
