#!/usr/bin/env bash
# Copies an application from a self-hosted or local Supabase to a database `ferrumbase migrate` has prepared, with
# the application's own migrations applied and nothing in its tables yet. Reads the source, never writes to it.
#
#   SOURCE_DATABASE_URL  a superuser on Supabase's database
#   TARGET_DATABASE_URL  a superuser on the prepared one
#   SOURCE_STORAGE_DIR   storage-api's files, down to its bucket: …/volumes/storage/stub/stub; leave out for none
#   TARGET_STORAGE_DIR   FERRUMBASE_STORAGE_DIR
#   SCHEMAS              the application's schemas, space-separated; default "public"
#   TRUST_CONFIRMED_ADDRESSES=1  lets people who confirmed by mail add a provider without another step; read
#                        docs/deploy.md first
#
# Users keep their ids, passwords and sessions. Give the server the same JWT secret, and storage links that are
# already out keep working too.
set -euo pipefail
: "${SOURCE_DATABASE_URL:?}" "${TARGET_DATABASE_URL:?}"
if [ -n "${SOURCE_STORAGE_DIR:-}" ]; then : "${TARGET_STORAGE_DIR:?}"; fi

source() { psql "$SOURCE_DATABASE_URL" -X -v ON_ERROR_STOP=1 -q "$@"; }
target() { psql "$TARGET_DATABASE_URL" -X -v ON_ERROR_STOP=1 -q "$@"; }

users=$(target -Atc 'select count(*) from auth.users')
if [ "$users" != 0 ]; then
  echo "The target already has users; import into a fresh database" >&2
  exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Columns both sides have, since the two may be a version apart; generated ones make themselves.
columns() {
  local list="select string_agg(quote_ident(attname), ',' order by attname) from pg_attribute
    where attrelid = '$1'::regclass and attnum > 0 and not attisdropped and attgenerated = ''"
  comm -12 <(source -Atc "$list" | tr , '\n' | sort) <(target -Atc "$list" | tr , '\n' | sort) | paste -sd,
}

{
  echo "begin;"
  # Rows arrive as they were: no trigger runs, and keys are checked by having been valid.
  echo "set local session_replication_role = replica;"
  # Before January 2026 it went without saying.
  method="alter table auth.oauth_clients alter token_endpoint_auth_method"
  echo "$method drop not null;"
  echo "delete from storage.objects; delete from storage.buckets;"
  for table in auth.users auth.identities auth.mfa_factors auth.mfa_recovery_code_sets auth.mfa_recovery_codes \
    auth.webauthn_credentials auth.oauth_clients auth.oauth_consents auth.sessions auth.mfa_amr_claims auth.refresh_tokens storage.buckets storage.objects; do
    # An older GoTrue has fewer.
    there=$(source -Atc "select to_regclass('$table')")
    if [ -z "$there" ] && [[ $table == auth.mfa_recovery_code* || $table == auth.webauthn_credentials || $table == auth.oauth_* ]]; then continue; fi
    names=$(columns "$table")
    source -c "\\copy (select $names from $table) to '$work/$table'"
    echo "\\copy $table ($names) from '$work/$table'"
  done
  echo "update auth.oauth_clients set token_endpoint_auth_method =
    case client_type when 'public' then 'none' else 'client_secret_basic' end
    where token_endpoint_auth_method is null;"
  echo "$method set not null;"
  echo "select setval('auth.refresh_tokens_id_seq', (select coalesce(max(id), 0) + 1 from auth.refresh_tokens));"
} > "$work/import.sql"

for schema in ${SCHEMAS:-public}; do
  pg_dump "$SOURCE_DATABASE_URL" --data-only --schema "$schema" --no-owner --no-privileges > "$work/$schema.sql"
  # `set role` and search_path of the dump end with it.
  echo "\\i $work/$schema.sql" >> "$work/import.sql"
done
if [ -n "${TRUST_CONFIRMED_ADDRESSES:-}" ]; then
  cat "$(dirname "$0")/trust-confirmed-addresses.sql" >> "$work/import.sql"
fi
echo "commit;" >> "$work/import.sql"

# Files first: without rows they are harmless, and this can run again.
if [ -n "${SOURCE_STORAGE_DIR:-}" ]; then
  mkdir -p "$TARGET_STORAGE_DIR"
  cp -a "$SOURCE_STORAGE_DIR/." "$TARGET_STORAGE_DIR/"
fi
target -f "$work/import.sql" > /dev/null

echo "Imported $(target -Atc 'select count(*) from auth.users') users and" \
  "$(target -Atc 'select count(*) from storage.objects') files"
