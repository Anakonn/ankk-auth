// CORS and Better Auth share the same exact origins. Reject the entire list on a bad entry.
export function clientOrigins(value: string) {
  const origins = value
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean);
  for (const origin of origins) {
    if (!URL.canParse(origin) || origin.includes('*')) return;
    const url = new URL(origin);
    const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    if (url.origin !== origin || !(url.protocol === 'https:' || (url.protocol === 'http:' && loopback))) return;
  }
  return origins;
}

export const trustedOrigins = clientOrigins(process.env.CLIENT_ORIGINS ?? '');
