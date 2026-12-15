import assert from 'node:assert/strict';
import { randomBytes, randomUUID } from 'node:crypto';
import test from 'node:test';
import { symmetricDecrypt, symmetricEncrypt } from 'better-auth/crypto';
import { Pool } from 'pg';
import { createAuth } from '#libs/auth/index.ts';

const key = () => randomBytes(32).toString('hex');

async function config(raw) {
  const original = process.env.BETTER_AUTH_SECRETS;
  const pool = new Pool();
  try {
    process.env.BETTER_AUTH_SECRETS = raw;
    const auth = createAuth({ AUTH_ORIGIN: 'https://auth.example.test', GOOGLE_CLIENT_ID: 'test', GOOGLE_CLIENT_SECRET: 'test' }, pool);
    return (await auth.$context).secretConfig;
  } finally {
    if (original === undefined) delete process.env.BETTER_AUTH_SECRETS;
    else process.env.BETTER_AUTH_SECRETS = original;
    await pool.end();
  }
}

test('Better Auth rejects malformed entries and duplicate key versions', async () => {
  for (const input of [key(), '0:', '1:' + key() + ',1:' + key(), '-1:' + key()]) {
    await assert.rejects(config(input), { name: 'BetterAuthError' });
  }
});

test('Better Auth uses the first version for encryption and reads retained versions', async () => {
  const token = randomUUID();
  const old = key();
  const current = key();
  const first = await config('1:' + old);
  const previous = await symmetricEncrypt({ key: first, data: token });
  const rotated = await config('2:' + current + ',1:' + old);
  const latest = await symmetricEncrypt({ key: rotated, data: token });
  assert.ok(previous.startsWith('$ba$1$') && latest.startsWith('$ba$2$'));
  for (const data of [previous, latest]) {
    assert.ok((await symmetricDecrypt({ key: rotated, data })) === token);
  }
  const retired = await config('2:' + current);
  assert.ok((await symmetricDecrypt({ key: retired, data: latest })) === token);
  await assert.rejects(symmetricDecrypt({ key: retired, data: previous }));
  const rollback = await config('1:' + old + ',2:' + current);
  assert.ok((await symmetricEncrypt({ key: rollback, data: token })).startsWith('$ba$1$'));
});
