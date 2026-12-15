// Generate offline so the deployed Worker never exposes the entire Better Auth router.
import { randomBytes } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import { toOpenAPISchema } from '@elysia/openapi'
import { betterAuth } from 'better-auth/minimal'
import { openAPI } from 'better-auth/plugins/open-api'
import { drizzleAdapter } from '@better-auth/drizzle-adapter/relations-v2'
import { drizzle } from 'drizzle-orm/node-postgres'
import { basePath, options } from '../src/options.ts'
import * as schema from '../src/auth-schema.ts'
import { app } from '../src/worker.ts'
import { routes } from '../src/routes.ts'

const generator = betterAuth({
  ...options,
  baseURL: 'http://localhost:8787',
  secret: randomBytes(32).toString('hex'),
  database: drizzleAdapter(drizzle.mock(), { provider: 'pg', schema }),
  plugins: [openAPI()],
})
const spec = await generator.api.generateOpenAPISchema()
const { paths } = toOpenAPISchema(app)
for (const [path, method] of routes) {
  const name = path.slice(basePath.length).replace('/callback/google', '/callback/{id}')
  const verb = method.toLowerCase()
  const operation = spec.paths[name]?.[verb]
  if (!operation) throw new Error('Undocumented route ' + path)
  if (operation.parameters) operation.parameters = operation.parameters.filter((p) => p.in !== 'path')
  paths[path] = { [verb]: operation }
}
spec.paths = paths
spec.servers = [{ url: '/' }]
spec.info = { title: 'ANKK Auth', version: '1.0.0' }
await mkdir('tmp', { recursive: true })
await writeFile('tmp/openapi.json', JSON.stringify(spec, null, 2))
