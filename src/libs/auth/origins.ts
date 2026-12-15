// Both CORS and Better Auth must treat this setting as exact origins, never patterns.
export function clientOrigins(value: string) {
  return value
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean)
    .map((origin) => {
      if (!URL.canParse(origin) || origin.includes('*')) throw new Error('Invalid CLIENT_ORIGINS')
      const url = new URL(origin)
      const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
      if (url.origin !== origin || !(url.protocol === 'https:' || (url.protocol === 'http:' && loopback)))
        throw new Error('Invalid CLIENT_ORIGINS')
      return origin
    })
}
