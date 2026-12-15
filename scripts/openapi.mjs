// Generate offline so the deployed Worker never exposes the entire Better Auth router.
import { randomBytes } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import { Elysia } from 'elysia'
import { openapi } from '@elysia/openapi'
import { betterAuth } from 'better-auth/minimal'
import { openAPI } from 'better-auth/plugins/open-api'
import { drizzleAdapter } from '@better-auth/drizzle-adapter/relations-v2'
import { drizzle } from 'drizzle-orm/node-postgres'
import { publicOperations } from '#libs/auth/public.ts'
import { options } from '#libs/auth/options.ts'
import * as schema from '#libs/db/auth-schema.ts'
import { api } from '../src/app.ts'

const generator = betterAuth({
  ...options,
  baseURL: 'http://localhost:8787',
  secrets: [{ version: 1, value: randomBytes(32).toString('hex') }],
  database: drizzleAdapter(drizzle.mock(), { provider: 'pg', schema }),
  plugins: [openAPI()],
})
const spec = await generator.api.generateOpenAPISchema()
const paths = {}
for (const { path, method, schemaPath } of publicOperations) {
  const verb = method.toLowerCase()
  const operation = spec.paths[schemaPath]?.[verb]
  if (!operation) throw new Error('Undocumented route ' + path)
  if (operation.parameters) operation.parameters = operation.parameters.filter((p) => p.in !== 'path')
  operation.tags = ['Better Auth']
  paths[path] = { [verb]: operation }
}
// Keep the OpenAPI endpoints on this offline Elysia instance only.
const docs = new Elysia().use(api).use(
  openapi({
    openapiVersion: spec.openapi,
    documentation: {
      ...spec,
      info: { title: 'ANKK Auth', version: '1.0.0' },
      servers: [{ url: '/' }],
      components: spec.components,
      paths,
    },
  }),
)
const response = await docs.handle(new Request('http://localhost/openapi/json'))
if (!response.ok) throw new Error('Failed to generate OpenAPI document')
await mkdir('tmp', { recursive: true })
await writeFile('tmp/openapi.json', JSON.stringify(await response.json(), null, 2))
