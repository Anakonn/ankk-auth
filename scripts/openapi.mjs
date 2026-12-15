// Generate offline so the deployed Worker never exposes the entire Better Auth router.
import { randomBytes } from 'node:crypto'
import { mkdir, writeFile } from 'node:fs/promises'
import { Elysia } from 'elysia'
import { openapi } from '@elysia/openapi'
import { betterAuth } from 'better-auth/minimal'
import { openAPI } from 'better-auth/plugins/open-api'
import { drizzleAdapter } from '@better-auth/drizzle-adapter/relations-v2'
import { drizzle } from 'drizzle-orm/node-postgres'
import { callbackOAuth, getSession, signOut } from 'better-auth/api'
import { publicOperations } from '#libs/auth/public.ts'
import { options } from '#libs/auth/options.ts'
import * as schema from '#libs/db/auth-schema.ts'
import { api } from '../src/app.ts'

const generator = betterAuth({
  ...options,
  baseURL: 'https://auth.example.test',
  secrets: [{ version: 1, value: randomBytes(32).toString('hex') }],
  database: drizzleAdapter(drizzle.mock(), { provider: 'pg', schema }),
  plugins: [openAPI()],
})
const spec = await generator.api.generateOpenAPISchema()
const paths = {}
const optionalSession = [getSession().path, signOut.path]
const securitySchemes = {
  sessionCookie: {
    type: 'apiKey',
    in: 'cookie',
    name: (await generator.$context).authCookies.sessionToken.name,
    description: 'Secure cookie on HTTPS. Local HTTP uses ankk-auth.session_token.',
  },
}
for (const { path, method, schemaPath } of publicOperations) {
  const verb = method.toLowerCase()
  const operation = spec.paths[schemaPath]?.[verb]
  if (!operation) throw new Error('Undocumented route ' + path)
  if (operation.parameters) operation.parameters = operation.parameters.filter((p) => p.in !== 'path')
  operation.tags = ['Better Auth']
  operation.security = optionalSession.includes(schemaPath) ? [{ sessionCookie: [] }, {}] : []
  operation.responses[503] = { description: 'Authentication unavailable or session revocation unconfirmed' }
  if (verb === 'post') operation.responses[415] = { description: 'Expected application/json' }
  if (schemaPath === callbackOAuth.path.replace(':id', '{id}')) {
    operation.responses[302] = {
      description: 'Return to the app or the sign-in error page',
      headers: {
        Location: { required: true, schema: { type: 'string', format: 'uri' } },
      },
    }
  }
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
      security: [],
      components: { ...spec.components, securitySchemes },
      paths,
    },
  }),
)
const response = await docs.handle(new Request('http://localhost/openapi/json'))
if (!response.ok) throw new Error('Failed to generate OpenAPI document')
await mkdir('tmp', { recursive: true })
await writeFile('tmp/openapi.json', JSON.stringify(await response.json(), null, 2))
