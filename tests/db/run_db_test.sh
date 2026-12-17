#!/bin/bash
set -e
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TEMP="$(mktemp -d)"
trap 'pg_ctl -D "$TEMP/db" -m fast stop >/dev/null 2>&1 || true; rm -rf "$TEMP"' EXIT

initdb -D "$TEMP/db" -U sea_test -A trust --no-locale -E UTF8 >/dev/null
pg_ctl -D "$TEMP/db" -l "$TEMP/postgres.log" -o "-k $TEMP -p 55434 -c listen_addresses=''" -w start >/dev/null
psql -X -q -v ON_ERROR_STOP=1 -h "$TEMP" -p 55434 -U sea_test -d postgres -f "$ROOT/database/schema.sql"
psql -X -q -h "$TEMP" -p 55434 -U sea_test -d postgres -v app_user=sea_app -v app_password=test_app_password \
    -f "$ROOT/database/roles.sql" >/dev/null

cd "$ROOT"
for BINARY in "$@"; do
    echo "== $(basename "$BINARY")"
    DATABASE_HOST="$TEMP" DATABASE_PORT=55434 DATABASE_NAME=postgres DATABASE_USER=sea_app DATABASE_PASSWORD=test_app_password \
    QUERY_DIRECTORY="$ROOT/database/queries" "$BINARY"
done
