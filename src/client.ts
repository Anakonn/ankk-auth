import { createAuthClient, type AuthClient } from 'better-auth/client'
import { authBasePath } from './paths.js'

export interface AnkkAuthOptions {
  baseURL: string
  fetch?: typeof fetch | { fetch: typeof fetch }
  /** Only for server-side calls. Create a client per incoming request. */
  request?: Pick<Request, 'headers'>
  responseHeaders?: Headers
}

function trustedOrigin(baseURL: string): string {
  if (typeof baseURL === 'string' && /^https?:\/\/[^/?#@\\\s]+\/?$/i.test(baseURL) && URL.canParse(baseURL)) {
    const url = new URL(baseURL)
    if (url.protocol === 'https:' || ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)) {
      return url.origin
    }
  }
  throw new TypeError('Expected an HTTPS origin or HTTP loopback origin')
}

// Keep in sync with the Worker cookiePrefix. Never forward an entire Cookie header.
const authCookie =
  /^(?:__Secure-)?ankk-auth\.(?:session_token|dont_remember|state|oauth_state|(?:session_data|account_data)(?:\.\d+)?)=/

function requestHeaders(incoming?: Headers): Headers {
  const headers = new Headers({ accept: 'application/json' })
  if (incoming) {
    const cookies = incoming
      .get('cookie')
      ?.split(';')
      .map((pair) => pair.trim())
      .filter((pair) => authCookie.test(pair) && !pair.includes(','))
    if (cookies?.length) headers.set('cookie', cookies.join('; '))
    // Preserve the browser's CSRF context. Never invent a trusted Origin.
    for (const key of ['origin', 'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-dest']) {
      const value = incoming.get(key)
      if (value) headers.set(key, value)
    }
  }
  return headers
}

function responseCookies(headers: Headers): string[] {
  // Older Workers expose getAll. Splitting a combined header breaks Expires dates.
  const workerHeaders = headers as Headers & { getAll?(name: string): string[] }
  const values = headers.getSetCookie?.() ?? workerHeaders.getAll?.('Set-Cookie') ?? []
  return values.filter((value) => authCookie.test(value))
}

function validateAuthResult(data: unknown) {
  if (data === null) return
  if (!data || typeof data !== 'object' || !Object.keys(data).length)
    throw new Error('Invalid authentication response')
  if ('url' in data && !('user' in data)) {
    const url = typeof data.url === 'string' && URL.canParse(data.url) ? new URL(data.url) : null
    if (!url || url.origin !== 'https://accounts.google.com' || url.username || url.password)
      throw new Error('Invalid Google redirect')
  }
  // Only HTTP-only cookies should carry session credentials across the app boundary.
  if ('token' in data) delete data.token
  if ('session' in data) {
    const { session } = data
    const user = 'user' in data && data.user
    if (
      !user ||
      typeof user !== 'object' ||
      !('id' in user) ||
      typeof user.id !== 'string' ||
      !session ||
      typeof session !== 'object' ||
      !('userId' in session) ||
      session.userId !== user.id
    )
      throw new Error('Invalid authentication session')
    if ('token' in session) delete session.token
  }
}

// Better Auth owns the methods, request payloads and session types.
export function createAnkkAuthClient({
  baseURL,
  fetch: transport,
  request,
  responseHeaders,
}: AnkkAuthOptions): AuthClient<{}> {
  return createAuthClient({
    baseURL: trustedOrigin(baseURL),
    basePath: authBasePath,
    fetchOptions: {
      headers: requestHeaders(request?.headers),
      credentials: 'include',
      cache: 'no-store',
      redirect: 'manual',
      retry: 0,
      customFetchImpl:
        typeof transport === 'function'
          ? transport
          : (transport?.fetch.bind(transport) ?? globalThis.fetch.bind(globalThis)),
      onResponse({ response }: { response: Response }) {
        if (responseHeaders) {
          for (const cookie of responseCookies(response.headers)) responseHeaders.append('Set-Cookie', cookie)
        }
      },
      onSuccess({ data }: { data: unknown }) {
        validateAuthResult(data)
      },
    },
  })
}

export type AnkkAuthClient = ReturnType<typeof createAnkkAuthClient>
export type AuthSession = AnkkAuthClient['$Infer']['Session']
