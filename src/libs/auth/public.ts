import { callbackOAuth, getSession, signInEmail, signInSocial, signOut, signUpEmail } from 'better-auth/api'
import { authBasePath } from '../../paths.ts'
import { adminPlugin } from './options.ts'

// Publish only the enabled operations. Better Auth owns their paths and handlers.
export const publicOperations = [
  signUpEmail(),
  signInEmail(),
  signInSocial(),
  signOut,
  getSession(),
  callbackOAuth,
  ...Object.values(adminPlugin.endpoints),
].map(({ path, options }) => ({
  path: authBasePath + path.replace(':id', 'google'),
  schemaPath: path.replace(':id', '{id}'),
  // Session refresh via POST and form-post OAuth callbacks are not part of v1.
  method: Array.isArray(options.method) ? 'GET' : options.method,
}))

export function publicMethod(pathname: string) {
  return publicOperations.find(({ path }) => path === pathname)?.method
}

export const signOutPath = authBasePath + signOut.path

export function methodNotAllowed(method: string) {
  return Response.json(
    { code: 'METHOD_NOT_ALLOWED' },
    { status: 405, headers: { Allow: method + ', OPTIONS' } },
  )
}
