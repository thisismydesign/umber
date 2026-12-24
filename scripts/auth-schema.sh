#!/usr/bin/env bash
# Regenerates crates/ferrumbase/sql/auth.sql: runs GoTrue's own migrations on an empty database and dumps the result.
# Needs TEST_DATABASE_URL (a superuser), psql and pg_dump.
set -euo pipefail
cd "$(dirname "$0")/.."
scripts/fetch-services.sh

base=${TEST_DATABASE_URL%/*}
db=ferrumbase_auth_schema
query() { psql "$base/$1" -v ON_ERROR_STOP=1 -qAtc "$2"; }
trap 'query postgres "drop database if exists $db with (force)"' EXIT

query postgres "drop database if exists $db with (force)"
query postgres "create database $db"
query postgres "do \$\$ begin create role supabase_auth_admin login noinherit; exception when duplicate_object then null; end \$\$"
query postgres "alter role supabase_auth_admin login password 'auth-schema'"
query postgres "alter role supabase_auth_admin set search_path = auth"
query "$db" "create schema auth authorization supabase_auth_admin"

DATABASE_URL="postgres://supabase_auth_admin:auth-schema@${base#*@}/$db" \
GOTRUE_DB_DRIVER=postgres GOTRUE_DB_MIGRATIONS_PATH=.bin/gotrue/migrations \
API_EXTERNAL_URL=http://localhost GOTRUE_SITE_URL=http://localhost \
GOTRUE_JWT_SECRET=only-needed-to-start-the-migration .bin/gotrue/auth migrate

{
  cat <<'SQL'
-- The `auth` schema as GoTrue v2.197.0 leaves it, with its migrations marked as applied, so GoTrue
-- itself can take over the same database. Made by scripts/auth-schema.sh; do not edit.
-- GoTrue is MIT-licensed, Copyright (c) 2021 Supabase, Copyright (c) 2017 Netlify.
SQL
  pg_dump "$base/$db" -n auth --schema-only |
    sed -E '/^--/d; /^$/d; /^SET /d; /^\\(un)?restrict/d; /^SELECT pg_catalog.set_config/d'
  query "$db" "select 'INSERT INTO auth.schema_migrations (version) VALUES ' || string_agg('(' || quote_literal(version) || ')', ', ' order by version) || ';' from auth.schema_migrations"
} > crates/ferrumbase/sql/auth.sql
