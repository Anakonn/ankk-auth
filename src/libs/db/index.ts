import { Pool } from 'pg'
import type { AuthEnv } from '../../env.ts'

// Hyperdrive manages upstream connections. A pg pool must stay inside one request.
export function createPool(binding: AuthEnv['POSTGRES']) {
  const pool = new Pool({ connectionString: binding.connectionString, max: 2, connectionTimeoutMillis: 5000 })
  // Idle-client failures are events, outside the query's Effect error channel.
  pool.on('error', () => {
    if (!pool.ending && !pool.ended) console.error('POSTGRES_IDLE_CONNECTION_ERROR')
  })
  return pool
}
