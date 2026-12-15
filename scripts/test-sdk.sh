#!/usr/bin/env bash
set -euo pipefail
mkdir -p tmp
dir=$(mktemp -d "$PWD/tmp/sdk.XXXXXXXX")
trap 'rm -rf -- "$dir"' EXIT
bun pm pack --destination "$dir" >/dev/null
archive=$(find "$dir" -name '*.tgz' -print -quit)
tar -tf "$archive" | while read -r file; do
  case "$file" in
    package/package.json|package/README.md|package/dist/sdk/client.js|package/dist/sdk/client.d.ts|package/dist/sdk/paths.js) ;;
    *) echo "Unexpected SDK content $file" >&2; exit 1 ;;
  esac
done
tsc="$PWD/node_modules/.bin/tsc"
cd "$dir"
echo '{"private":true,"type":"module"}' >package.json
bun add --ignore-scripts --no-progress "$archive" >/dev/null
cat >check.ts <<'TS'
import { createAnkkAuthClient, type AuthSession } from '@anakonn/ankk-auth-client'
const sdk = createAnkkAuthClient({
  baseURL: 'https://auth.example.test',
  fetch: {fetch: async () => Response.json(null)}
})
// The consumer has no ambient Node or Bun declarations.
if (false) {
  // @ts-expect-error Never expose authenticated low-level fetch.
  void sdk.$fetch
  // @ts-expect-error Not a public operation on this Worker.
  void sdk.listSessions
  // @ts-expect-error Per-call destinations are not configurable.
  await sdk.getSession({ fetchOptions: { baseURL: 'https://other.example.test' } })
  // @ts-expect-error Credentials are removed before the application sees the session.
  void (null as unknown as AuthSession).session.token
  const login = await sdk.signIn.email({email:'name@example.test',password:'synthetic'})
  // @ts-expect-error No login token in the public result.
  void login.data?.token
  const users = await sdk.admin.listUsers({ query: { limit: 10 } })
  const role: string | undefined = users.data?.users[0]?.role
  const listed = await sdk.admin.listUserSessions({ userId: 'example' })
  // @ts-expect-error Admin session lists must also omit credentials.
  void listed.data?.sessions[0].token
  // @ts-expect-error Admin calls use the same fixed transport.
  await sdk.admin.getUser({query: {id:'example'}, fetchOptions:{baseURL:'https://other.example.test'}})
  await sdk.admin.stopImpersonating()
  const org = await sdk.organization.create({ name: 'Sample', slug: 'sample' })
  await sdk.organization.list()
  await sdk.organization.listMembers({query: {organizationId: org.data?.id, limit: 10}})
  // @ts-expect-error Adding a member directly is a server-only action.
  await sdk.organization.addMember({userId: 'example', role: 'member'})
  // @ts-expect-error Organization requests cannot override transport.
  await sdk.organization.list({fetchOptions:{baseURL:'https://other.example.test'}})
}
const result = await sdk.getSession()
const session: AuthSession | null = result.data
if (result.error || session !== null) throw Error('SDK contract mismatch')
TS
cat >tsconfig.json <<'JSON'
{"compilerOptions":{"strict":true,"types":[],"typeRoots":["./node_modules/@types"],"noEmit":true,"module":"nodenext","target":"es2022"},"files":["check.ts"]}
JSON
"$tsc" -p tsconfig.json
node check.ts

# Release jobs publish the exact archive that passed the consumer checks.
if [[ -n "${SDK_PACK_DIR:-}" ]]; then
  mkdir -p "$SDK_PACK_DIR"
  cp "$archive" "$SDK_PACK_DIR/"
fi
