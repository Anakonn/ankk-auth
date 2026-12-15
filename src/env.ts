type SecretName = 'BETTER_AUTH_SECRET' | 'GOOGLE_CLIENT_ID' | 'GOOGLE_CLIENT_SECRET'
type ClientConfig = { AUTH_ORIGIN: string; CLIENT_ORIGINS: string }
export type AuthEnv = Pick<WorkerEnv, 'POSTGRES'> & ClientConfig & Record<SecretName, string>

export function clientOrigins(env: ClientConfig) {
  return env.CLIENT_ORIGINS.split(',')
    .map((value) => value.trim())
    .filter(Boolean)
}

// Local bindings are strings. Resolve Secrets Store bindings within the request.
function read(value: string | SecretsStoreSecret) {
  return typeof value === 'string' ? value : value.get()
}

export async function resolveAuthEnv(env: WorkerEnv): Promise<AuthEnv> {
  const [secret, id, key] = await Promise.all([
    read(env.BETTER_AUTH_SECRET),
    read(env.GOOGLE_CLIENT_ID),
    read(env.GOOGLE_CLIENT_SECRET),
  ])
  return {
    POSTGRES: env.POSTGRES,
    AUTH_ORIGIN: env.AUTH_ORIGIN,
    CLIENT_ORIGINS: env.CLIENT_ORIGINS,
    BETTER_AUTH_SECRET: secret,
    GOOGLE_CLIENT_ID: id,
    GOOGLE_CLIENT_SECRET: key,
  }
}
