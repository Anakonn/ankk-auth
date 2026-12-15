import { Effect } from 'effect'
import { AuthRuntime, authenticate, runAuth } from '../src/service'
import type { AuthEnv } from '../src/env'
declare const env: AuthEnv
declare const request: Request
const program = authenticate(request)
// @ts-expect-error The runtime has not yet been supplied.
void runAuth(program.pipe(Effect.orDie))
const ready = program.pipe(Effect.provideService(AuthRuntime, env))
// @ts-expect-error The Worker boundary requires handled errors.
void runAuth(ready)
void runAuth(ready.pipe(Effect.orDie))
export const untyped = Effect.tryPromise({ try: async () => 1, catch: (cause) => cause })
