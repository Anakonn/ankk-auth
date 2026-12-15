export interface AnkkAuthOptions {
  /** Trusted configuration only. Never derive this origin from an incoming request. */
  baseURL: string
  /** A fetch function or a Worker service binding. Defaults to global fetch. */
  fetch?: AuthFetch | { fetch: AuthFetch }
}

type AuthFetch = (
  url: string,
  init: {
    method: 'GET' | 'POST'
    credentials: 'include'
    cache: 'no-store'
    redirect: 'manual'
    headers: Headers
    body?: string
  },
) => Promise<Response>

export interface AuthRequestOptions {
  /** Server only. Pass the original request for this call, never shared client state. */
  request: Pick<Request, 'headers'>
}

export interface EmailSignIn {
  email: string
  password: string
  rememberMe?: boolean
  callbackURL?: string
}

export interface EmailSignUp extends EmailSignIn {
  name: string
  image?: string
}

export interface GoogleSignIn {
  callbackURL?: string
  errorCallbackURL?: string
  newUserCallbackURL?: string
}

export interface AuthUser {
  id: string
  email: string
  name: string
  emailVerified: boolean
  image?: string | null
}

export interface AuthSession {
  user: AuthUser
  session: { id: string; userId: string; expiresAt: string }
}

export type AuthResult<T> = {
  /** Zero if no HTTP response was available. */
  status: number
  /** Server only. Append each value as a separate Set-Cookie header, even on failure. */
  setCookies: string[]
} & ({ data: T; error: null } | { data: null; error: { code: string } })

export interface AnkkAuthClient {
  signUpEmail(input: EmailSignUp, options?: AuthRequestOptions): Promise<AuthResult<{ user: AuthUser }>>
  signInEmail(input: EmailSignIn, options?: AuthRequestOptions): Promise<AuthResult<{ user: AuthUser }>>
  signInGoogle(input?: GoogleSignIn, options?: AuthRequestOptions): Promise<AuthResult<{ url: string }>>
  signOut(options?: AuthRequestOptions): Promise<AuthResult<{ success: true }>>
  getSession(options?: AuthRequestOptions): Promise<AuthResult<AuthSession | null>>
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

function requestHeaders(options?: AuthRequestOptions): Headers {
  const headers = new Headers({ accept: 'application/json' })
  const incoming = options?.request.headers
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

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

// Project the public fields explicitly so session tokens never land in result.data.
function readUser(value: unknown): { user: AuthUser } | undefined {
  if (!record(value) || !record(value['user'])) return
  const { id, email, name, emailVerified, image } = value['user']
  if (
    typeof id !== 'string' ||
    typeof email !== 'string' ||
    typeof name !== 'string' ||
    typeof emailVerified !== 'boolean' ||
    (image != null && typeof image !== 'string')
  )
    return
  return { user: { id, email, name, emailVerified, ...(image !== undefined && { image }) } }
}

function readSession(value: unknown): AuthSession | null | undefined {
  if (value === null) return null
  const account = readUser(value)
  if (!account || !record(value) || !record(value['session'])) return
  const { id, userId, expiresAt } = value['session']
  if (typeof id !== 'string' || userId !== account.user.id || typeof expiresAt !== 'string') return
  return { ...account, session: { id, userId, expiresAt } }
}

function readGoogleURL(value: unknown) {
  const target = record(value) ? value['url'] : undefined
  if (typeof target !== 'string' || !URL.canParse(target)) return
  const url = new URL(target)
  if (url.origin === 'https://accounts.google.com' && !url.username && !url.password) {
    return { url: target }
  }
}

export function createAnkkAuthClient({ baseURL, fetch: transport }: AnkkAuthOptions): AnkkAuthClient {
  const base = trustedOrigin(baseURL) + '/v1/auth/'
  const send =
    typeof transport === 'function'
      ? transport
      : transport
        ? transport.fetch.bind(transport)
        : globalThis.fetch.bind(globalThis)

  async function call<T>(
    route: string,
    body: object | undefined,
    options: AuthRequestOptions | undefined,
    decode: (value: unknown) => T | undefined,
  ): Promise<AuthResult<T>> {
    const headers = requestHeaders(options)
    if (body) headers.set('content-type', 'application/json')
    let response: Response
    try {
      response = await send(base + route, {
        method: body ? 'POST' : 'GET',
        credentials: 'include',
        cache: 'no-store',
        redirect: 'manual',
        headers,
        ...(body && { body: JSON.stringify(body) }),
      })
    } catch {
      return { status: 0, setCookies: [], data: null, error: { code: 'NETWORK_ERROR' } }
    }

    const status = response.status
    const setCookies = responseCookies(response.headers)
    const value: unknown = await response.json().catch(() => undefined)
    if (!response.ok) {
      const upstream = record(value) ? value['code'] : undefined
      const code =
        typeof upstream === 'string' && /^[A-Z][A-Z0-9_]{0,79}$/.test(upstream) ? upstream : 'HTTP_ERROR'
      return { status, setCookies, data: null, error: { code } }
    }
    const data = decode(value)
    if (data === undefined) {
      return { status, setCookies, data: null, error: { code: 'INVALID_RESPONSE' } }
    }
    return { status, setCookies, data, error: null }
  }

  return {
    signUpEmail({ email, password, name, image, rememberMe, callbackURL }, options) {
      return call(
        'sign-up/email',
        { email, password, name, image, rememberMe, callbackURL },
        options,
        readUser,
      )
    },
    signInEmail({ email, password, rememberMe, callbackURL }, options) {
      return call('sign-in/email', { email, password, rememberMe, callbackURL }, options, readUser)
    },
    signInGoogle({ callbackURL, errorCallbackURL, newUserCallbackURL } = {}, options) {
      return call(
        'sign-in/social',
        {
          provider: 'google',
          disableRedirect: true,
          callbackURL,
          errorCallbackURL,
          newUserCallbackURL,
        },
        options,
        readGoogleURL,
      )
    },
    signOut(options) {
      return call('sign-out', {}, options, (value) =>
        record(value) && value['success'] === true ? { success: true as const } : undefined,
      )
    },
    getSession(options) {
      return call('get-session', undefined, options, readSession)
    },
  }
}
