import assert from 'node:assert/strict'
import { randomBytes, randomUUID } from 'node:crypto'
import test from 'node:test'
import { symmetricDecrypt, symmetricEncrypt } from 'better-auth/crypto'
import { Pool } from 'pg'
import { createAuth } from '#libs/auth/index.ts'
import { secretOptions } from '#libs/auth/secrets.ts'

const key = () => randomBytes(32).toString('hex')

test('invalid versions, duplicates and short keys are rejected without a fallback', () => {
  const value = key()
  for (const input of [
    undefined,
    '',
    value,
    '0:',
    '1:short',
    '1:' + value + ',',
    '1:' + value + ',1:' + key(),
    '-1:' + value,
    '2x:' + value,
    '9007199254740992:' + value,
    '2:' + value + ',1:short',
  ]) {
    assert.ok(secretOptions(input) === undefined)
  }
})

test('the first entry encrypts, earlier keys read their own versions and version 1 reads legacy data', async () => {
  // Resolving Better Auth's crypto config does not open a database connection.
  const pool = new Pool()
  async function config(raw) {
    const auth = createAuth(
      {
        BETTER_AUTH_SECRETS: raw,
        AUTH_ORIGIN: 'https://auth.example.test',
        CLIENT_ORIGINS: '',
        GOOGLE_CLIENT_ID: 'test',
        GOOGLE_CLIENT_SECRET: 'test',
      },
      pool,
    )
    return (await auth.$context).secretConfig
  }
  const token = randomUUID()
  const old = key()
  const current = key()
  try {
    const legacy = await symmetricEncrypt({ key: old, data: token })
    const first = await config('1:' + old)
    const previous = await symmetricEncrypt({ key: first, data: token })
    const rotated = await config('2:' + current + ',1:' + old)
    const latest = await symmetricEncrypt({ key: rotated, data: token })
    assert.ok(previous.startsWith('$ba$1$') && latest.startsWith('$ba$2$'))
    for (const data of [legacy, previous, latest]) {
      assert.ok((await symmetricDecrypt({ key: rotated, data })) === token)
    }
    const retired = await config('2:' + current)
    assert.ok((await symmetricDecrypt({ key: retired, data: latest })) === token)
    await assert.rejects(symmetricDecrypt({ key: retired, data: previous }))
    const rollback = await config('1:' + old + ',2:' + current)
    assert.ok((await symmetricEncrypt({ key: rollback, data: token })).startsWith('$ba$1$'))
  } finally {
    await pool.end()
  }
})
