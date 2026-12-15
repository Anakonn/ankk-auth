import { createAnkkAuthClient } from '../dist/sdk/client.js'

// Capture HTTP metadata for assertions without exposing test state to the SDK.
export function fixtureClient({ baseURL, fetch }) {
  return async (operation, { request } = {}) => {
    let status
    let calls = 0
    const responseHeaders = new Headers()
    const client = createAnkkAuthClient({
      baseURL,
      request,
      responseHeaders,
      async fetch(url, init) {
        if (++calls !== 1) throw new Error('Unexpected repeated authentication request')
        const response = await fetch(url, init)
        status = response.status
        return response
      },
    })
    const result = await operation(client)
    return { ...result, status, setCookies: responseHeaders.getSetCookie() }
  }
}
