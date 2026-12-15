import { createAuthClient } from 'better-auth/client'
import { adminClient, organizationClient } from 'better-auth/client/plugins'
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
  /^(?:__Secure-)?ankk-auth\.(?:session_token|admin_session|dont_remember|state|oauth_state|(?:session_data|account_data)(?:\.\d+)?)=/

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

// Resolve the upstream shape when emitting declarations. No Better Auth server
// types or server-side tokens belong in the installed browser client.
type Role<T> = T extends (infer U)[] ? Role<U>[] : string extends T ? string : T
// Expand invitation status into literal strings without importing the server type alias.
type LiteralValues<T> = T extends string ? T & Record<never, never> : T
type Public<T> = T extends (infer U)[]
  ? Public<U>[]
  : T extends object
    ? {
        [K in keyof T as K extends 'token' | 'fetchOptions' ? never : K]: K extends 'status'
          ? LiteralValues<T[K]>
          : K extends 'role'
            ? Role<T[K]>
            : K extends
                  'data' | 'user' | 'users' | 'session' | 'sessions' | 'error' | 'invitation' | 'invitations'
              ? Public<T[K]>
              : T[K]
      }
    : T

type Result = { data: unknown; error: unknown }
type Hooks<T> = { onSuccess?: (context: { data: T }) => void | Promise<void> }

function isObject(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

function isUser(value: unknown): value is Record<string, unknown> {
  return (
    isObject(value) &&
    typeof value.id === 'string' &&
    !!value.id &&
    typeof value.email === 'string' &&
    typeof value.name === 'string' &&
    typeof value.emailVerified === 'boolean'
  )
}

function validateSession(value: unknown) {
  if (value === null) return
  if (
    !isObject(value) ||
    !isUser(value.user) ||
    !isObject(value.session) ||
    typeof value.session.id !== 'string' ||
    !value.session.id ||
    value.session.userId !== value.user.id ||
    !(value.session.expiresAt instanceof Date) ||
    !Number.isFinite(value.session.expiresAt.getTime())
  )
    throw new Error('Invalid authentication session')
}

function validateLogin({ data }: { data: unknown }) {
  if (!isObject(data) || !isUser(data.user)) throw new Error('Invalid authentication response')
}

function validateGoogleSession(context: { data: unknown }) {
  validateLogin(context)
  const { data } = context
  if (!isObject(data) || data.redirect !== false || data.url !== undefined)
    throw new Error('Unexpected Google redirect')
}

function validateGoogle({ data }: { data: unknown }) {
  const url =
    isObject(data) && typeof data.url === 'string' && URL.canParse(data.url) ? new URL(data.url) : null
  if (!url || url.origin !== 'https://accounts.google.com' || url.username || url.password)
    throw new Error('Invalid Google redirect')
}

// Do not pass through arbitrary Better Fetch options (including custom transports).
function checkHooks(options: unknown) {
  if (
    options !== undefined &&
    (!isObject(options) || Object.keys(options).some((key) => key !== 'onSuccess'))
  )
    throw new TypeError('Unsupported authentication request options')
}

type WithHooks<I, T> = I & { fetchOptions?: Hooks<T> }
type Action<I, R extends Result> = (input: WithHooks<I, R['data']>, hooks?: Hooks<R['data']>) => Promise<R>
type ReadAction<R extends Result, I = {}> = (
  options?: WithHooks<I, R['data']>,
  hooks?: Hooks<R['data']>,
) => Promise<R>

function action<I, R extends Result>(invoke: (input: I) => Promise<R>): Action<Public<I>, Public<R>> {
  return async (input, hooks) => {
    checkHooks(hooks)
    checkHooks(input.fetchOptions)
    const result = (await invoke(input as I)) as Public<R>
    if (!result.error) await (input.fetchOptions ?? hooks)?.onSuccess?.({ data: result.data })
    return result
  }
}

function withoutBody<R extends Result>(invoke: () => Promise<R>): ReadAction<Public<R>> {
  const run = action((_: object) => invoke())
  return (options = {}, hooks) => run(options, hooks)
}

// Better Auth creates the plugin methods lazily. Apply the SDK's transport and
// result policy once without duplicating its routes, request shapes or method list.
function pluginActions<T extends object>(actions: T) {
  type Methods = {
    [K in keyof T]: T[K] extends (...args: infer A) => Promise<infer R extends Result>
      ? undefined extends A[0]
        ? ReadAction<Public<R>, Public<NonNullable<A[0]>>>
        : Action<Public<A[0]>, Public<R>>
      : T[K]
  }
  return new Proxy({} as Methods, {
    get(_, key) {
      const invoke: unknown = Reflect.get(actions, key)
      if (typeof invoke !== 'function' || key === 'checkRolePermission') return invoke
      const run = action(({ fetchOptions: _, ...input }: { fetchOptions?: unknown }) => invoke(input))
      return (input = {}, hooks?: Hooks<unknown>) => run(input, hooks)
    },
  })
}

export function createAnkkAuthClient({
  baseURL,
  fetch: transport,
  request,
  responseHeaders,
}: AnkkAuthOptions) {
  const origin = trustedOrigin(baseURL)
  const send =
    typeof transport === 'function'
      ? transport
      : (transport?.fetch.bind(transport) ?? globalThis.fetch.bind(globalThis))
  const client = createAuthClient({
    plugins: [adminClient({}), organizationClient({})],
    baseURL: origin,
    basePath: authBasePath,
    fetchOptions: {
      retry: 0,
      async customFetchImpl(input, init) {
        const url = new URL(input instanceof Request ? input.url : String(input))
        if (
          url.origin !== origin ||
          url.username ||
          url.password ||
          !url.pathname.startsWith(authBasePath + '/')
        )
          throw new TypeError('Unexpected authentication destination')
        const headers = requestHeaders(request?.headers)
        if (init?.method === 'POST') headers.set('content-type', 'application/json')
        const response = await send(url.href, {
          method: init?.method,
          body: init?.body,
          headers,
          credentials: 'include',
          cache: 'no-store',
          redirect: 'manual',
        })
        if (responseHeaders) {
          for (const cookie of responseCookies(response.headers)) responseHeaders.append('Set-Cookie', cookie)
        }
        return response
      },
      onSuccess({ data }: { data: unknown }) {
        if (!isObject(data)) return
        delete data.token
        if (isObject(data.session)) delete data.session.token
        if (Array.isArray(data.sessions)) {
          for (const session of data.sessions) if (isObject(session)) delete session.token
        }
      },
    },
  })

  type Email = Public<Parameters<typeof client.signIn.email>[0]>
  type Signup = Public<Parameters<typeof client.signUp.email>[0]> & Pick<Email, 'rememberMe'>
  type Social = Parameters<typeof client.signIn.social>[0]
  type Google = Pick<
    Social,
    'callbackURL' | 'errorCallbackURL' | 'newUserCallbackURL' | 'disableRedirect'
  > & {
    provider: 'google'
    idToken?: Pick<NonNullable<Social['idToken']>, 'token' | 'nonce'>
  }
  const session = withoutBody(async () => {
    const result = await client.getSession()
    if (!result.error) validateSession(result.data)
    return result
  })
  const logout = withoutBody(async () => {
    const result = await client.signOut()
    if (!result.error && result.data?.success !== true) throw new Error('Invalid logout response')
    return result
  })
  return {
    admin: pluginActions(client.admin),
    organization: pluginActions(client.organization),
    signIn: {
      email: action(({ email, password, rememberMe, callbackURL }: Email) =>
        client.signIn.email({ email, password, rememberMe, callbackURL }, { onSuccess: validateLogin }),
      ),
      social: action(
        ({
          provider,
          idToken,
          callbackURL,
          errorCallbackURL,
          newUserCallbackURL,
          disableRedirect,
        }: Google) => {
          if (provider !== 'google') throw new TypeError('Unsupported provider')
          if (idToken) {
            const { token, nonce } = idToken
            return client.signIn.social(
              { provider, idToken: { token, nonce } },
              { onSuccess: validateGoogleSession },
            )
          }
          return client.signIn.social(
            { provider, callbackURL, errorCallbackURL, newUserCallbackURL, disableRedirect },
            { onSuccess: validateGoogle },
          )
        },
      ),
    },
    signUp: {
      email: action(({ name, image, email, password, rememberMe, callbackURL }: Signup) => {
        const fields = { name, image, email, password, rememberMe, callbackURL }
        return client.signUp.email(fields, { onSuccess: validateLogin })
      }),
    },
    getSession: session,
    signOut: logout,
  }
}

export type AnkkAuthClient = ReturnType<typeof createAnkkAuthClient>
export type AuthSession = NonNullable<Awaited<ReturnType<AnkkAuthClient['getSession']>>['data']>
