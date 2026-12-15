export function testDatabase(url = process.env.DATABASE_URL) {
  // Match the disposable cluster created by scripts/test-postgres.sh, including
  // its generated password format. Reject URL parameters that could reroute pg.
  const match = /^postgresql:\/\/ankk_auth_test:[a-f0-9]{48}@127\.0\.0\.1:(\d{4,5})\/postgres$/.exec(
    url ?? '',
  )
  const port = Number(match?.[1])
  if (!match || port < 1024 || port > 65535 || port === 5432) {
    throw new Error('Run via bash scripts/test-postgres.sh test/*.integration.mjs')
  }
  return url
}
