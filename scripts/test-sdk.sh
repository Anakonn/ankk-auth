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
import { createAnkkAuthClient, type AuthSession } from '@anakonn/ankk-auth'
const sdk = createAnkkAuthClient({
  baseURL: 'https://auth.example.test',
  fetch: {fetch: async () => Response.json(null)}
})
const result = await sdk.getSession()
const session: AuthSession | null = result.data
if (result.error || session !== null) throw Error('SDK contract mismatch')
TS
"$tsc" --ignoreConfig --types node,bun-types/sqlite --strict --noEmit --module nodenext --target es2022 check.ts
node check.ts
