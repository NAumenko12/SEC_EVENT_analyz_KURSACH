#!/bin/bash
set -e
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
TEMP="$(mktemp -d)"
SERVER_PID=""
WORKER_PID=""
stop(){
    if [ -n "$1" ]; then kill "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; fi
}
cleanup(){
    stop "$WORKER_PID"
    stop "$SERVER_PID"
    pg_ctl -D "$TEMP/db" -m fast stop >/dev/null 2>&1 || true
    rm -rf "$TEMP"
}
trap cleanup EXIT

initdb -D "$TEMP/db" -U sea_test -A trust --no-locale -E UTF8 >/dev/null
pg_ctl -D "$TEMP/db" -l "$TEMP/postgres.log" -o "-k $TEMP -p 55435 -c listen_addresses=''" -w start >/dev/null
psql -X -q -v ON_ERROR_STOP=1 -h "$TEMP" -p 55435 -U sea_test -d postgres -f "$ROOT/database/schema.sql"
psql -X -q -h "$TEMP" -p 55435 -U sea_test -d postgres -v app_user=sea_app -v app_password=test_app_password \
    -f "$ROOT/database/roles.sql" >/dev/null

export DATABASE_HOST="$TEMP" DATABASE_PORT=55435 DATABASE_NAME=postgres DATABASE_USER=sea_app DATABASE_PASSWORD=test_app_password
export QUERY_DIRECTORY="$ROOT/database/queries" UPLOAD_DIRECTORY="$TEMP/uploads" API_HOST=127.0.0.1 API_PORT=18080
export API_THREADS=8 API_DB_CONNECTIONS=4 WORKER_THREADS=2 UPLOAD_DAILY_MB=25
export PGHOST="$TEMP" PGPORT=55435 PGUSER=sea_test PGDATABASE=postgres TEST_UPLOAD_DIRECTORY="$TEMP/uploads"
export TEST_SERVER_LOG="$TEMP/server.log"

"$ROOT/$1" > "$TEMP/server.log" 2>&1 &
SERVER_PID=$!
shift
if [ "$1" = "--worker" ]; then
    export WORKER_BINARY="$ROOT/$2"
    "$WORKER_BINARY" > "$TEMP/worker.log" 2>&1 &
    WORKER_PID=$!
    shift 2
fi

for i in $(seq 1 50); do
    curl -s http://127.0.0.1:18080/api/health >/dev/null 2>&1 && break
    sleep 0.1
done

STATUS=0
for TEST in "$@"; do
    echo "== $TEST"
    python3 "$ROOT/$TEST" 18080 || { STATUS=1; break; }
done
echo "== журнал сервера"
cat "$TEMP/server.log"
if [ -n "$WORKER_PID" ]; then
    echo "== журнал worker"
    cat "$TEMP/worker.log"
fi
exit $STATUS
