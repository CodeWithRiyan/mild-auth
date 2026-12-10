#!/usr/bin/env bash
# Checks and tests for mild-auth. The tests always run twice: on SQLite and on PostgreSQL.
#
# MILD_TEST_DATABASE_URL (environment first, then .env) picks the databases:
#   not set         SQLite in memory (sqlite::memory:) + the local ./dev-db.sh PostgreSQL
#   sqlite:...      that SQLite file                   + the local ./dev-db.sh PostgreSQL
#   postgres://...  SQLite in memory                   + that PostgreSQL
# The local PostgreSQL is started when needed and stopped again if ci.sh started it.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

step() { printf '\n==> %s\n' "$*"; }
die() { echo "ci: $*" >&2; exit 1; }

# Value of a variable in .env (last assignment wins); quotes and `export` are handled.
dotenv_value() {
    [ -f .env ] || return 0
    sed -nE "s/^[[:space:]]*(export[[:space:]]+)?$1[[:space:]]*=[[:space:]]*(.*)$/\2/p" .env | tail -n 1 |
        sed -E "s/[[:space:]]+#.*$//; s/^\"(.*)\"$/\1/; s/^'(.*)'$/\1/"
}

url="${MILD_TEST_DATABASE_URL-$(dotenv_value MILD_TEST_DATABASE_URL)}"
sqlite_url="sqlite::memory:"
postgres_url=""
case "$url" in
    "") ;;
    sqlite:*) sqlite_url="$url" ;;
    postgres://* | postgresql://*) postgres_url="$url" ;;
    *) die "MILD_TEST_DATABASE_URL must start with sqlite: or postgres://, got '$url'" ;;
esac

step "cargo fmt --check"
cargo fmt --all --check

step "cargo clippy"
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings

step "cargo build (no features, all features)"
cargo build --locked --workspace
cargo build --locked --workspace --all-features

# Tests run with the default features (single organization) and with all features (multi-org).
run_tests() {
    MILD_TEST_DATABASE_URL="$1" cargo nextest run --locked --workspace
    MILD_TEST_DATABASE_URL="$1" cargo nextest run --locked --workspace --all-features
}

step "tests on SQLite ($sqlite_url): default features, then all features"
run_tests "$sqlite_url"

if [ -z "$postgres_url" ]; then
    dev_db_status="$(./dev-db.sh status)"
    if [[ "$dev_db_status" != *"postgres: running"* ]]; then
        step "starting local PostgreSQL (./dev-db.sh)"
        ./dev-db.sh start
        trap './dev-db.sh stop >/dev/null' EXIT
    fi
    postgres_url="$(./dev-db.sh env | sed -n 's/^DATABASE_URL=//p')"
fi
step "tests on PostgreSQL ($(sed -E 's#(//[^:/@]*):[^@]*@#\1:***@#' <<<"$postgres_url")): default features, then all features"
run_tests "$postgres_url"

step "doc tests (default features, then all features)"
cargo test --locked --workspace --doc
cargo test --locked --workspace --all-features --doc

step "documentation: links, and the HTTP walk-through against the quickstart example"
python3 scripts/check-docs.py --quick

step "ok: SQLite and PostgreSQL passed"
