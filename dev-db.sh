#!/usr/bin/env bash
# Local PostgreSQL, Redis and (if installed) Mailpit for development, run from this project folder.
# No root, no system service, no docker: data, sockets and logs live in ./.dev-db/.
#
#   ./dev-db.sh [start]   start them (initialises PostgreSQL on first run)
#   ./dev-db.sh stop      stop them
#   ./dev-db.sh status    show what is running
#   ./dev-db.sh env       print DATABASE_URL, REDIS_URL and (with Mailpit) MILD_SMTP_URL
#   ./dev-db.sh psql      open psql on the dev database
#   ./dev-db.sh reset     stop both and delete ./.dev-db/
#
# Ports: MILD_PG_PORT (default 55432) and MILD_REDIS_PORT (default 56379), on 127.0.0.1 only.
# Mailpit (https://mailpit.axllent.org, a single binary) is started when `mailpit` is on PATH:
# SMTP on MILD_MAILPIT_SMTP_PORT (default 1025), web inbox on MILD_MAILPIT_UI_PORT (default 8025).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEV="$ROOT/.dev-db"
PGDATA="$DEV/postgres"
REDIS_DIR="$DEV/redis"
RUN="$DEV/run"
LOGS="$DEV/log"

PG_PORT="${MILD_PG_PORT:-55432}"
REDIS_PORT="${MILD_REDIS_PORT:-56379}"
MAILPIT_SMTP_PORT="${MILD_MAILPIT_SMTP_PORT:-1025}"
MAILPIT_UI_PORT="${MILD_MAILPIT_UI_PORT:-8025}"
MAILPIT_DIR="$DEV/mailpit"
PG_USER=mild
PG_PASSWORD=mild
PG_DB=mild_auth

DATABASE_URL="postgres://$PG_USER:$PG_PASSWORD@127.0.0.1:$PG_PORT/$PG_DB"
REDIS_URL="redis://127.0.0.1:$REDIS_PORT"
SMTP_URL="smtp://127.0.0.1:$MAILPIT_SMTP_PORT"

die() { echo "dev-db: $*" >&2; exit 1; }

# Find a PostgreSQL server binary: PATH first, then the newest Debian/Ubuntu install.
pg_bin() {
    if command -v "$1" >/dev/null 2>&1; then command -v "$1"; return; fi
    local dir
    for dir in $(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V -r); do
        if [ -x "$dir/$1" ]; then echo "$dir/$1"; return; fi
    done
    die "$1 not found; install PostgreSQL"
}

[ "$(id -u)" -ne 0 ] || die "do not run as root"

pg_running() { [ -f "$PGDATA/PG_VERSION" ] && "$(pg_bin pg_ctl)" -D "$PGDATA" status >/dev/null 2>&1; }
redis_running() { redis-cli -p "$REDIS_PORT" ping >/dev/null 2>&1; }
mailpit_installed() { command -v mailpit >/dev/null 2>&1; }
mailpit_running() { [ -f "$RUN/mailpit.pid" ] && kill -0 "$(cat "$RUN/mailpit.pid")" 2>/dev/null; }
pg_cmd() { "$1" -h "$RUN" -p "$PG_PORT" -U "$PG_USER" "${@:2}"; }

start_postgres() {
    if pg_running; then echo "postgres: already running on port $PG_PORT"; return; fi
    mkdir -p "$RUN" "$LOGS"
    local fresh=0
    if [ ! -f "$PGDATA/PG_VERSION" ]; then
        echo "postgres: initialising $PGDATA"
        local pwfile="$DEV/pwfile"
        printf '%s\n' "$PG_PASSWORD" > "$pwfile"
        # Unix socket: trust (only this user can reach .dev-db/run); TCP: password.
        "$(pg_bin initdb)" -D "$PGDATA" -U "$PG_USER" --pwfile="$pwfile" \
            --auth-local=trust --auth-host=scram-sha-256 -E UTF8 --locale=C.UTF-8 >"$LOGS/initdb.log" 2>&1 \
            || { rm -f "$pwfile"; die "initdb failed, see $LOGS/initdb.log"; }
        rm -f "$pwfile"
        fresh=1
    fi
    chmod 700 "$RUN"
    "$(pg_bin pg_ctl)" -D "$PGDATA" -l "$LOGS/postgres.log" -w -s \
        -o "-p $PG_PORT -k $RUN -c listen_addresses=127.0.0.1" start \
        || die "postgres did not start, see $LOGS/postgres.log"
    if [ "$fresh" = 1 ]; then
        pg_cmd "$(pg_bin createdb)" "$PG_DB"
    fi
    echo "postgres: running on 127.0.0.1:$PG_PORT (log: .dev-db/log/postgres.log)"
}

start_redis() {
    if redis_running; then echo "redis: already running on port $REDIS_PORT"; return; fi
    command -v redis-server >/dev/null || die "redis-server not found; install Redis"
    mkdir -p "$REDIS_DIR" "$RUN" "$LOGS"
    redis-server --port "$REDIS_PORT" --bind 127.0.0.1 --dir "$REDIS_DIR" \
        --unixsocket "$RUN/redis.sock" --unixsocketperm 700 \
        --daemonize yes --pidfile "$RUN/redis.pid" --logfile "$LOGS/redis.log"
    for _ in $(seq 50); do redis_running && break; sleep 0.1; done
    redis_running || die "redis did not start, see $LOGS/redis.log"
    echo "redis: running on 127.0.0.1:$REDIS_PORT (log: .dev-db/log/redis.log)"
}

start_mailpit() {
    if ! mailpit_installed; then echo "mailpit: not installed (optional; mail goes to target/dev-mail)"; return; fi
    if mailpit_running; then echo "mailpit: already running (inbox http://localhost:$MAILPIT_UI_PORT)"; return; fi
    mkdir -p "$MAILPIT_DIR" "$RUN" "$LOGS"
    nohup mailpit --smtp "127.0.0.1:$MAILPIT_SMTP_PORT" --listen "127.0.0.1:$MAILPIT_UI_PORT" \
        --database "$MAILPIT_DIR/mailpit.db" >"$LOGS/mailpit.log" 2>&1 &
    echo $! > "$RUN/mailpit.pid"
    sleep 0.5
    mailpit_running || die "mailpit did not start, see $LOGS/mailpit.log"
    echo "mailpit: SMTP 127.0.0.1:$MAILPIT_SMTP_PORT, inbox http://localhost:$MAILPIT_UI_PORT"
}

stop_all() {
    if pg_running; then "$(pg_bin pg_ctl)" -D "$PGDATA" -m fast -w -s stop && echo "postgres: stopped"
    else echo "postgres: not running"; fi
    if redis_running; then redis-cli -p "$REDIS_PORT" shutdown >/dev/null 2>&1 || true; echo "redis: stopped"
    else echo "redis: not running"; fi
    if mailpit_running; then kill "$(cat "$RUN/mailpit.pid")" && rm -f "$RUN/mailpit.pid" && echo "mailpit: stopped"
    elif mailpit_installed; then echo "mailpit: not running"; fi
}

print_env() {
    echo "DATABASE_URL=$DATABASE_URL"
    echo "REDIS_URL=$REDIS_URL"
    if mailpit_installed; then echo "MILD_SMTP_URL=$SMTP_URL"; fi
}

case "${1:-start}" in
    start) start_postgres; start_redis; start_mailpit; print_env ;;
    stop) stop_all ;;
    status)
        if pg_running; then echo "postgres: running on port $PG_PORT"; else echo "postgres: stopped"; fi
        if redis_running; then echo "redis: running on port $REDIS_PORT"; else echo "redis: stopped"; fi
        if mailpit_running; then echo "mailpit: running (inbox http://localhost:$MAILPIT_UI_PORT)"
        elif mailpit_installed; then echo "mailpit: stopped"; else echo "mailpit: not installed"; fi ;;
    env) print_env ;;
    psql) pg_running || die "postgres is not running; run ./dev-db.sh start"
          shift; pg_cmd psql -d "$PG_DB" "$@" ;;
    reset) stop_all; rm -rf "$DEV"; echo "removed .dev-db/" ;;
    *) die "unknown command '$1' (start|stop|status|env|psql|reset)" ;;
esac
