-- Run on every migrate, so each statement must hold when it has run before.

-- Every function here says where it looks, with `pg_temp` last. Where nobody says so, PostgreSQL looks there first for
-- tables and types, even with an empty path, and whoever calls a function that runs with more rights than theirs could
-- have it use a type of their own, whose checks then have those rights.
--
-- Those that policies call for each row name everything in full instead. PostgreSQL can put their bodies in the
-- policy's place then, where it would otherwise change the path and back each time. These are GoTrue's, but for that
-- and for `json`: `jsonb` would be built whole to read one claim.
create or replace function auth.uid() returns uuid language sql stable as $$
  select coalesce(
    case when pg_catalog.current_setting('request.jwt.claim.sub', true) operator(pg_catalog.<>) ''
      then pg_catalog.current_setting('request.jwt.claim.sub', true) end,
    case when pg_catalog.current_setting('request.jwt.claims', true) operator(pg_catalog.<>) ''
      then pg_catalog.current_setting('request.jwt.claims', true)::pg_catalog.json operator(pg_catalog.->>) 'sub' end
  )::pg_catalog.uuid
$$;
create or replace function auth.role() returns text language sql stable as $$
  select coalesce(
    case when pg_catalog.current_setting('request.jwt.claim.role', true) operator(pg_catalog.<>) ''
      then pg_catalog.current_setting('request.jwt.claim.role', true) end,
    case when pg_catalog.current_setting('request.jwt.claims', true) operator(pg_catalog.<>) ''
      then pg_catalog.current_setting('request.jwt.claims', true)::pg_catalog.json operator(pg_catalog.->>) 'role' end
  )
$$;
create or replace function auth.email() returns text language sql stable as $$
  select coalesce(
    case when pg_catalog.current_setting('request.jwt.claim.email', true) operator(pg_catalog.<>) ''
      then pg_catalog.current_setting('request.jwt.claim.email', true) end,
    case when pg_catalog.current_setting('request.jwt.claims', true) operator(pg_catalog.<>) ''
      then pg_catalog.current_setting('request.jwt.claims', true)::pg_catalog.json operator(pg_catalog.->>) 'email' end
  )
$$;
create or replace function auth.jwt() returns jsonb language sql stable as $$
  select coalesce(
    case when pg_catalog.current_setting('request.jwt.claim', true) operator(pg_catalog.<>) ''
      then pg_catalog.current_setting('request.jwt.claim', true) end,
    case when pg_catalog.current_setting('request.jwt.claims', true) operator(pg_catalog.<>) ''
      then pg_catalog.current_setting('request.jwt.claims', true) end
  )::pg_catalog.jsonb
$$;
do $$
declare
  helper text;
begin
  foreach helper in array array['uid', 'role', 'email', 'jwt'] loop
    execute format('alter function auth.%I() reset all', helper);
    -- GoTrue changes them in its migrations.
    execute format('alter function auth.%I() owner to supabase_auth_admin', helper);
  end loop;
end $$;

grant usage on schema auth to anon, authenticated, service_role, postgres;

-- GoTrue cannot read a null there, which some were given.
update auth.mfa_factors set secret = '' where secret is null;

create schema if not exists extensions;
grant usage on schema extensions to anon, authenticated, service_role, postgres;
do $$
declare
  extension text;
begin
  for extension in
    select name from pg_catalog.pg_available_extensions
    where name in ('pgcrypto', 'uuid-ossp') and installed_version is null
  loop
    execute format('create extension %I with schema extensions', extension);
  end loop;
end;
$$;

grant usage on schema public to anon, authenticated, service_role;
grant usage, create on schema public to postgres;

create schema if not exists storage;
grant usage on schema storage to anon, authenticated, service_role, postgres;

create table if not exists storage.buckets (
  id text primary key,
  name text not null unique check (length(name) <= 100),
  owner uuid,
  owner_id text,
  public boolean not null default false,
  avif_autodetection boolean default false,
  file_size_limit bigint,
  allowed_mime_types text[],
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  versioning_status text not null default 'DISABLED',
  lifecycle_configuration jsonb,
  lifecycle_configuration_generation uuid
);

create table if not exists storage.objects (
  id uuid primary key default gen_random_uuid(),
  bucket_id text not null references storage.buckets (id),
  name text not null,
  owner uuid,
  owner_id text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  last_accessed_at timestamptz not null default now(),
  metadata jsonb,
  user_metadata jsonb,
  path_tokens text[] generated always as (string_to_array(name, '/')) stored,
  version text,
  archived_at timestamptz,
  is_delete_marker boolean not null default false,
  is_versioned boolean not null default false
);
-- An older storage-api, or an older version of this, made the tables without these. storage-api adds them the same way.
alter table storage.buckets add column if not exists versioning_status text not null default 'DISABLED',
  add column if not exists lifecycle_configuration jsonb,
  add column if not exists lifecycle_configuration_generation uuid;
alter table storage.objects add column if not exists user_metadata jsonb,
  add column if not exists archived_at timestamptz,
  add column if not exists is_delete_marker boolean not null default false,
  add column if not exists is_versioned boolean not null default false;
do $$
begin
  if not exists (
    select from pg_catalog.pg_constraint
    where conrelid = 'storage.buckets'::regclass and conname = 'buckets_versioning_status_check'
  ) then
    alter table storage.buckets add constraint buckets_versioning_status_check
      check (versioning_status in ('DISABLED', 'ENABLED', 'SUSPENDED'));
  end if;
  -- As long as storage-api was not done with them yet.
  alter table storage.buckets drop constraint if exists buckets_versioning_dark_check;
end $$;
-- Of an object one row is current, at most one is from when its bucket kept no versions, and the rest are told apart.
create unique index if not exists idx_objects_current_version on storage.objects (bucket_id, name collate "C")
  where archived_at is null;
create unique index if not exists idx_objects_null_version on storage.objects (bucket_id, name collate "C")
  where not is_versioned;
create unique index if not exists objects_bucket_id_name_version_key
  on storage.objects (bucket_id, name collate "C", version) nulls not distinct;
create index if not exists idx_objects_delete_markers on storage.objects (bucket_id, name collate "C")
  where is_delete_marker;
-- These let an object have one row only.
drop index if exists storage.objects_bucket_id_name, storage.bucketid_objname;

alter table storage.buckets enable row level security;
alter table storage.objects enable row level security;
grant select, insert, update, delete on storage.buckets, storage.objects to anon, authenticated;
grant all on storage.buckets, storage.objects to service_role, postgres;

create or replace function storage.foldername(name text) returns text[] language sql immutable as $$
  select (pg_catalog.string_to_array(name, '/'))[
    1 : pg_catalog.cardinality(pg_catalog.string_to_array(name, '/')) operator(pg_catalog.-) 1
  ]
$$;

create or replace function storage.filename(name text) returns text language sql immutable as $$
  select (pg_catalog.string_to_array(name, '/'))[pg_catalog.cardinality(pg_catalog.string_to_array(name, '/'))]
$$;

create or replace function storage.extension(name text) returns text language sql immutable as $$
  select pg_catalog.reverse(pg_catalog.split_part(pg_catalog.reverse(storage.filename(name)), '.', 1))
$$;

-- Buckets of vectors. Each index has a table of its own among `storage_vectors`, called by its id.
create table if not exists storage.buckets_vectors (
  id text primary key,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create table if not exists storage.vector_indexes (
  id text primary key default gen_random_uuid(),
  name text collate "C" not null,
  bucket_id text not null references storage.buckets_vectors (id),
  data_type text not null,
  dimension integer not null,
  distance_metric text not null,
  metadata_configuration jsonb,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create unique index if not exists vector_indexes_name_bucket_id_idx on storage.vector_indexes (name, bucket_id);
alter table storage.buckets_vectors enable row level security;
alter table storage.vector_indexes enable row level security;
grant select on storage.buckets_vectors, storage.vector_indexes to anon, authenticated;
grant all on storage.buckets_vectors, storage.vector_indexes to service_role, postgres;

create schema if not exists storage_vectors;
grant usage, create on schema storage_vectors to service_role;
-- Whether pgvector is there with what an index is made of. Nobody has to have it who has no such buckets, so it comes
-- with the first index.
create or replace function storage_vectors.prepare() returns boolean
language plpgsql security definer set search_path = pg_catalog, pg_temp as $$
begin
  perform pg_advisory_xact_lock(hashtextextended('storage_vectors.prepare', 0));
  if not exists (select from pg_extension where extname = 'vector')
    and exists (select from pg_available_extensions where name = 'vector') then
    create extension vector with schema extensions;
  end if;
  return exists (
    select from pg_extension join pg_type on typnamespace = extnamespace and typname = 'halfvec'
    where extname = 'vector'
  );
end;
$$;
revoke execute on function storage_vectors.prepare() from public;
grant execute on function storage_vectors.prepare() to service_role;

-- What the current request does, such as `storage.object.upload`, for policies that tell requests apart.
create or replace function storage.operation() returns text language sql stable as $$
  select pg_catalog.current_setting('storage.operation', true)
$$;

-- `object.upload` is as good as `storage.object.upload`.
create or replace function storage.allow_any_operation(expected_operations text[]) returns boolean language sql stable
as $$
  select exists (
    select from pg_catalog.unnest(expected_operations) wanted
    where wanted operator(pg_catalog.<>) '' and pg_catalog.regexp_replace(wanted, '^storage[.]', '')
      operator(pg_catalog.=) pg_catalog.regexp_replace(storage.operation(), '^storage[.]', '')
  )
$$;
create or replace function storage.allow_only_operation(expected_operation text) returns boolean language sql stable
as $$ select storage.allow_any_operation(array[expected_operation]) $$;

-- Without this a bucket could forget that it has versions.
create or replace function storage.enforce_versioning_status_transition() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp
as $$
begin
  if new.versioning_status = 'DISABLED' and old.versioning_status <> 'DISABLED'
    or new.versioning_status = 'SUSPENDED' and old.versioning_status = 'DISABLED' then
    raise 'Cannot transition bucket versioning status from % to %', old.versioning_status, new.versioning_status;
  end if;
  return new;
end $$;
create or replace trigger enforce_versioning_status_transition before update of versioning_status on storage.buckets
  for each row execute function storage.enforce_versioning_status_transition();

-- storage-api made the schema where it keeps its own ledger there. What it has of the rest it changes in its later
-- migrations, going by what the earlier ones left, and an older one does not say yet that it deletes for itself.
do $storage$
begin
if to_regclass('storage.migrations') is not null then
  return;
end if;

-- A row that goes by itself leaves its file. The server says that it sees to those.
create or replace function storage.protect_delete() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp
as $$
begin
  if coalesce(current_setting('storage.allow_delete_query', true), '') <> 'true' then
    raise 'Direct deletion from storage tables is not allowed. Use the Storage API instead.' using
      errcode = 'insufficient_privilege', hint = 'This prevents accidental data loss from orphaned objects.';
  end if;
  return null;
end $$;
create or replace trigger protect_objects_delete before delete on storage.objects
  for each statement execute function storage.protect_delete();
create or replace trigger protect_buckets_delete before delete on storage.buckets
  for each statement execute function storage.protect_delete();

create or replace function storage.get_size_by_bucket(
  noncurrent_versions text default 'include', delete_markers text default 'include'
) returns table (size bigint, bucket_id text)
language sql stable set search_path = pg_catalog, pg_temp
as $$
  select sum((metadata ->> 'size')::bigint)::bigint, it.bucket_id from storage.objects it
  where case noncurrent_versions when 'only' then archived_at is not null when 'exclude' then archived_at is null
      else true end
    and case delete_markers when 'only' then is_delete_marker when 'exclude' then not is_delete_marker else true end
  group by it.bucket_id
$$;

-- What is in a folder, whatever the case of `prefix` and `search`: files, and folders without an id.
create or replace function storage.search(
  prefix text, bucketname text, limits integer default 100, levels integer default 1, offsets integer default 0,
  search text default '', sortcolumn text default 'name', sortorder text default 'asc',
  noncurrent_versions text default 'exclude', delete_markers text default 'exclude'
) returns table (
  name text, id uuid, updated_at timestamptz, created_at timestamptz, last_accessed_at timestamptz, metadata jsonb,
  version text, archived_at timestamptz, is_delete_marker boolean, is_versioned boolean
)
language sql stable set search_path = pg_catalog, pg_temp
as $$
  with asked as (
    select coalesce(prefix, '') || coalesce(search, '') as start, lower(coalesce(sortorder, 'asc')) = 'asc' as up,
      case when lower(sortcolumn) in ('updated_at', 'created_at', 'last_accessed_at') then lower(sortcolumn) end as by
  ), found as (
    select it.*, asked.*, strpos(substr(it.name, length(start) + 1), '/') as cut from storage.objects it, asked
    where it.bucket_id = bucketname and starts_with(lower(it.name), lower(start))
      and case noncurrent_versions when 'only' then it.archived_at is not null when 'include' then true
        else it.archived_at is null end
      and case delete_markers when 'only' then it.is_delete_marker when 'include' then true
        else not it.is_delete_marker end
  ), entries as (
    select it.name as path, lower(it.name) as sorted, it.id, it.updated_at, it.created_at, it.last_accessed_at,
      it.metadata, it.version, it.archived_at, it.is_delete_marker, it.is_versioned, up, by,
      case by when 'updated_at' then it.updated_at when 'created_at' then it.created_at
        when 'last_accessed_at' then it.last_accessed_at end as at
    from found it where cut = 0
    union all
    -- Sorted by name, folders whose names differ in case alone are one.
    select (array_agg(folder order by lower(it.name) collate "C"))[1], lower(folder) || '/', null, null, null, null,
      null, null, null, null, null, up, by, null
    from found it, lateral (values (left(it.name, length(start) + cut - 1))) said (folder)
    where cut > 0 group by up, by, lower(folder), case when by is not null then folder end
  )
  select case
      when by is null then substr(path, coalesce(length(prefix), 0) + 1)
      else array_to_string((string_to_array(path, '/'))[coalesce(cardinality(string_to_array(prefix, '/')), 1) :], '/')
    end, it.id, it.updated_at, it.created_at, it.last_accessed_at, it.metadata, it.version, it.archived_at,
    it.is_delete_marker, it.is_versioned
  from entries it
  order by by is not null and it.id is not null,
    case when up and by is not null and it.id is null then path end,
    case when not up and by is not null and it.id is null then path end desc,
    case when up then at end, case when not up then at end desc,
    case when up then case when by is null then sorted else path end end collate "C",
    case when not up then case when by is null then sorted else path end end collate "C" desc,
    path collate "C", it.archived_at desc, it.version
  limit least(coalesce(limits, 100), 1500) offset offsets
$$;

-- The same page by page, with whole names, and case counting.
create or replace function storage.search_v2(
  prefix text, bucket_name text, limits integer default 100, levels integer default 1, start_after text default '',
  sort_order text default 'asc', sort_column text default 'name', sort_column_after text default '',
  noncurrent_versions text default 'exclude', delete_markers text default 'exclude',
  start_after_archived_at timestamptz default null, start_after_version text default '',
  start_after_is_continuation boolean default false
) returns table (
  key text, name text, id uuid, updated_at timestamptz, created_at timestamptz, last_accessed_at timestamptz,
  metadata jsonb, version text, archived_at timestamptz, is_delete_marker boolean, is_versioned boolean
)
language sql stable set search_path = pg_catalog, pg_temp
as $$
  with asked as (
    select coalesce(prefix, '') as start, coalesce(start_after, '') as past, lower(sort_order) is distinct from 'desc' as up,
      case when lower(sort_column) in ('updated_at', 'created_at') then lower(sort_column) end as by,
      date_trunc('milliseconds', coalesce(nullif(sort_column_after, '')::timestamptz, 'epoch')) as past_at,
      noncurrent_versions in ('include', 'only') as several
  ), found as (
    select it.*, asked.*, strpos(substr(it.name, length(start) + 1), '/') as cut from storage.objects it, asked
    where it.bucket_id = bucket_name and starts_with(it.name, start)
      and case noncurrent_versions when 'only' then it.archived_at is not null when 'include' then true
        else it.archived_at is null end
      and case delete_markers when 'only' then it.is_delete_marker when 'include' then true
        else not it.is_delete_marker end
      and (by is not null or past = '' or several and start_after_is_continuation and it.name collate "C" = past
        or case when up then it.name collate "C" > past else it.name collate "C" < past end)
  ), entries as (
    select it.name as path, it.id, it.updated_at, it.created_at, it.last_accessed_at, it.metadata, it.version,
      it.archived_at, it.is_delete_marker, it.is_versioned, several, up, by, past, past_at,
      case by when 'updated_at' then it.updated_at when 'created_at' then it.created_at end as at
    from found it where cut = 0
    union all
    select folder, null, first, first, null, null, null, null, null, null, false, up, by, past, past_at,
      case when by is not null then first end
    from (
      select left(it.name, length(start) + cut) as folder, min(it.created_at) as first, up, by, past, past_at
      from found it where cut > 0 group by 1, up, by, past, past_at
    ) folders
    -- Its name may be past while there is more in it.
    where by is not null or up or folder collate "C" < past or past = ''
  )
  select split_part(path, '/', levels), path, it.id, case when it.id is not null or by is not null then it.updated_at end,
    case when it.id is not null or by is not null then it.created_at end, it.last_accessed_at, it.metadata, it.version,
    it.archived_at, it.is_delete_marker, it.is_versioned
  from entries it
  where past = ''
    or by is null and (path <> past or several and start_after_is_continuation and case
      coalesce(date_trunc('milliseconds', it.archived_at), 'infinity')
      when coalesce(start_after_archived_at, 'infinity') then it.version > start_after_version
      else coalesce(date_trunc('milliseconds', it.archived_at), 'infinity') < coalesce(start_after_archived_at, 'infinity')
      end)
    or by is not null and case
      when up then (date_trunc('milliseconds', at), path collate "C", case when several then coalesce(it.version, '') else '' end)
        > (past_at, past, case when several then start_after_version else '' end)
      else (date_trunc('milliseconds', at), path collate "C", case when several then coalesce(it.version, '') else '' end)
        < (past_at, past, case when several then start_after_version else '' end) end
  order by case when up then date_trunc('milliseconds', at) end, case when not up then date_trunc('milliseconds', at) end desc,
    case when up then path end collate "C", case when not up then path end collate "C" desc,
    case when by is null then it.archived_at end desc, case when up then it.version end, it.version desc
  limit least(coalesce(limits, 100), 1500)
$$;
end $storage$;

-- Or storage-api could not replace these when it takes the database back.
do $$
declare
  helper regprocedure;
begin
  for helper in select oid from pg_catalog.pg_proc where pronamespace = 'storage'::regnamespace
    and proname in ('foldername', 'filename', 'extension', 'operation', 'allow_any_operation', 'allow_only_operation',
      'enforce_versioning_status_transition')
    and proowner <> 'supabase_storage_admin'::regrole
  loop
    execute format('alter function %s owner to supabase_storage_admin', helper);
  end loop;
end $$;

-- Where pg_graphql is, it fills these itself. Migrations made elsewhere name them.
do $$
begin
  if not exists (select from pg_available_extensions where name = 'pg_graphql') then
    create schema if not exists graphql;
    create schema if not exists graphql_public;
    grant usage on schema graphql, graphql_public to postgres, anon, authenticated, service_role;
    if to_regprocedure('graphql_public.graphql(text, text, jsonb, jsonb)') is null then
      create function graphql_public.graphql(
        "operationName" text default null, query text default null, variables jsonb default null,
        extensions jsonb default null
      ) returns jsonb
      language sql stable set search_path = pg_catalog, pg_temp
      as $f$ select '{"errors": [{"message": "GraphQL within SQL is not supported by Umber. Ask /graphql/v1."}]}'::jsonb $f$;
    end if;
  end if;
end $$;

-- What once took the place of a vault and kept nothing.
do $$
begin
  if exists (select from pg_catalog.pg_constraint where conname = 'vault_is_not_supported') then
    drop view vault.decrypted_secrets;
    drop table vault.secrets;
    drop function vault.create_secret(text, text, text), vault.update_secret(uuid, text, text, text);
    drop schema vault;
  end if;
end $$;

-- Tells the REST API to read the schema again after any change to it, whoever makes it.
create or replace function extensions.pgrst_watch() returns event_trigger
language plpgsql set search_path = pg_catalog, pg_temp
as $$ begin notify pgrst, 'reload schema'; end $$;
do $$
begin
  if not exists (select from pg_catalog.pg_event_trigger where evtname in ('pgrst_ddl_watch', 'pgrst_drop_watch')) then
    create event trigger pgrst_ddl_watch on ddl_command_end execute function extensions.pgrst_watch();
    create event trigger pgrst_drop_watch on sql_drop execute function extensions.pgrst_watch();
  end if;
end;
$$;

-- What only the server itself may call.
create schema if not exists umber;
revoke all on schema umber from public;
grant usage on schema umber to authenticator;

-- The Supabase CLI's own ledger, so `supabase db push` and `umber migrate` agree on what has run.
create schema if not exists supabase_migrations;
create table if not exists supabase_migrations.schema_migrations (
  version text primary key,
  statements text[],
  name text
);
