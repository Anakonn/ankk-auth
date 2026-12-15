import { Elysia } from 'elysia'

export const health = new Elysia({ name: 'ankk-auth.health' }).get('/health', () => ({ ok: true }))
