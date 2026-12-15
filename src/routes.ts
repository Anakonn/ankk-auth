import { basePath } from './options.ts'

export const routes = new Map(
  [
    ['/sign-up/email', 'POST'],
    ['/sign-in/email', 'POST'],
    ['/sign-in/social', 'POST'],
    ['/callback/google', 'GET'],
    ['/get-session', 'GET'],
    ['/sign-out', 'POST'],
  ].map(([path, method]) => [basePath + path, method]),
)
