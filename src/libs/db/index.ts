import { Pool } from 'pg'
import type { AuthEnv } from '../../env.ts'

// Hyperdrive manages upstream connections. A pg pool must stay inside one request.
export function createPool(binding: AuthEnv['POSTGRES']) {
  return new Pool({ connectionString: binding.connectionString, max: 2, connectionTimeoutMillis: 5000 })
}
