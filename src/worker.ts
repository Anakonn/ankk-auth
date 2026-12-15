import { Elysia } from 'elysia'
import { clientOrigins, resolveAuthEnv } from './env.ts'
import { routes } from './routes.ts'
import { handleAuth } from './service.ts'

function error(status: number, code: string) {
  return Response.json({ code }, { status, headers: { 'Cache-Control': 'no-store' } })
}

async function dispatch(request: Request) {
  const { env } = await import('cloudflare:workers')
  const url = new URL(request.url)
  const method = routes.get(url.pathname)
  if (!method || url.origin !== env.AUTH_ORIGIN) return error(404, 'NOT_FOUND')
  const origin = request.headers.get('Origin')
  const allowed = !origin || origin === env.AUTH_ORIGIN || clientOrigins(env).includes(origin)
  if (!allowed) return error(403, 'INVALID_ORIGIN')
  if (request.method === 'OPTIONS')
    return new Response(null, {
      status: 204,
      headers: { 'Access-Control-Allow-Methods': method, 'Access-Control-Allow-Headers': 'Content-Type' },
    })
  if (request.method !== method) return error(405, 'METHOD_NOT_ALLOWED')
  if (
    method === 'POST' &&
    request.headers.get('content-type')?.split(';')[0].trim().toLowerCase() !== 'application/json'
  )
    return error(415, 'JSON_REQUIRED')
  return handleAuth(request, await resolveAuthEnv(env))
}

export const app = new Elysia().get('/v1/health', () => ({ ok: true })).mount(dispatch)

export default {
  async fetch(request) {
    try {
      const { env } = await import('cloudflare:workers')
      // Short-lived preview probe, removed once the Cloudflare handshake is verified.
      if (
        new URL(request.url).pathname === '/v1/health' &&
        request.method === 'GET' &&
        request.headers.get('Upgrade')?.toLowerCase() === 'websocket'
      ) {
        const [client, server] = Object.values(new WebSocketPair())
        server.accept()
        server.send('ready')
        server.close(1000)
        return new Response(null, { status: 101, webSocket: client })
      }
      const result = await app.handle(request)
      const headers = new Headers(result.headers)
      headers.set('Cache-Control', 'no-store')
      headers.set('Referrer-Policy', 'no-referrer')
      headers.set('X-Content-Type-Options', 'nosniff')
      headers.append('Vary', 'Origin')
      const origin = request.headers.get('Origin')
      if (origin && clientOrigins(env).includes(origin)) {
        headers.set('Access-Control-Allow-Origin', origin)
        headers.set('Access-Control-Allow-Credentials', 'true')
      }
      return new Response(result.body, { status: result.status, headers })
    } catch {
      return error(500, 'AUTH_ERROR')
    }
  },
} satisfies ExportedHandler<WorkerEnv>
