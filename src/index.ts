import { app } from './app.ts'

// The AOT plugin reads this export at build time.
export { app }

export default {
  async fetch(request: Request) {
    const response = await app.handle(request)
    if (!response.headers.get('content-type')?.startsWith('text/html') || new URL(request.url).pathname !== '/openapi')
      return response

    // The Scalar template in @elysia/openapi embeds its own favicon.
    return new HTMLRewriter()
      .on('head link[rel="icon"]', {
        element(link) {
          link.setAttribute('href', '/favicon.svg')
        },
      })
      .transform(response)
  },
} satisfies ExportedHandler<WorkerEnv>
