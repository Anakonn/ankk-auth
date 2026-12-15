import { Elysia, t } from 'elysia'

export const health = new Elysia({ name: 'ankk-auth.health' }).get(
  '/health',
  { response: { 200: t.Object({ ok: t.Literal(true) }) } },
  () => ({ ok: true as const }),
)
