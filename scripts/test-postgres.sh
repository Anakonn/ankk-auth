#!/usr/bin/env bash
set -euo pipefail

# Never use a developer's or runner's application database for fixtures.
unset PGHOSTADDR PGSERVICE PGSERVICEFILE PGOPTIONS PGSSLMODE PGTARGETSESSIONATTRS
export TZ=UTC
pg_bin=$(pg_config --bindir)
export PATH="$pg_bin:$PATH"
mkdir -p tmp
dir=$(mktemp -d "$PWD/tmp/pg-test.XXXXXXXX")
cleanup() {
  if [[ -f "$dir/data/postmaster.pid" ]]; then
    pg_ctl -D "$dir/data" -m fast -w stop || return 1
  fi
  rm -rf -- "$dir"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

password=$(node -p "require('node:crypto').randomBytes(24).toString('hex')")
printf '%s\n' "$password" > "$dir/password"
initdb -D "$dir/data" -U ankk_auth_test --auth-host=scram-sha-256 --auth-local=trust \
  --pwfile="$dir/password" --no-locale -E UTF8 >/dev/null
port=$(node -e "const s = require('node:net').createServer().listen(0, '127.0.0.1', () => { console.log(s.address().port); s.close() })")
pg_ctl -D "$dir/data" -o "-h 127.0.0.1 -p $port -c unix_socket_directories=''" -l "$dir/server.log" -w start
base="postgresql://ankk_auth_test:$password@127.0.0.1:$port"
export DATABASE_URL="$base/postgres"
pnpm exec drizzle-kit migrate
node --test "$@"
