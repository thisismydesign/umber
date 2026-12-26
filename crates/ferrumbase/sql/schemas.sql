-- Run on every migrate, so each statement must hold when it has run before.

-- Every function here says where it looks, with `pg_temp` last. Where nobody says so, PostgreSQL looks there first for
-- tables and types, even with an empty path, and whoever calls a function that runs with more rights than theirs could
-- have it use a type of their own, whose checks then have those rights.
--
-- Those that policies call for each row name everything in full instead. PostgreSQL can put their bodies in the
-- policy's place then, where it would otherwise change the path and back each time. These are GoTrue's, but for that.
create or replace function auth.uid() returns uuid language sql stable as $$
  select coalesce(
    case when pg_catalog.current_setting('request.jwt.claim.sub', true) operator(pg_catalog.<>) ''
      then pg_catalog.current_setting('request.jwt.claim.sub', true) end,
    case when pg_catalog.current_setting('request.jwt.claims', true) operator(pg_catalog.<>) ''
      then pg_catalog.current_setting('request.jwt.claims', true)::pg_catalog.jsonb operator(pg_catalog.->>) 'sub' end
  )::pg_catalog.uuid
$$;
create or replace function auth.role() returns text language sql stable as $$
  select coalesce(
    case when pg_catalog.current_setting('request.jwt.claim.role', true) operator(pg_catalog.<>) ''
      then pg_catalog.current_setting('request.jwt.claim.role', true) end,
    case when pg_catalog.current_setting('request.jwt.claims', true) operator(pg_catalog.<>) ''
      then pg_catalog.current_setting('request.jwt.claims', true)::pg_catalog.jsonb operator(pg_catalog.->>) 'role' end
  )
$$;
create or replace function auth.email() returns text language sql stable as $$
  select coalesce(
    case when pg_catalog.current_setting('request.jwt.claim.email', true) operator(pg_catalog.<>) ''
      then pg_catalog.current_setting('request.jwt.claim.email', true) end,
    case when pg_catalog.current_setting('request.jwt.claims', true) operator(pg_catalog.<>) ''
      then pg_catalog.current_setting('request.jwt.claims', true)::pg_catalog.jsonb operator(pg_catalog.->>) 'email' end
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
  updated_at timestamptz not null default now()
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
  version text
);
create unique index if not exists objects_bucket_id_name on storage.objects (bucket_id, name collate "C");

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

-- What the current request does, such as `storage.object.upload`, for policies that tell requests apart.
create or replace function storage.operation() returns text language sql stable as $$
  select pg_catalog.current_setting('storage.operation', true)
$$;

-- There is no vault here: a secret in a table would be a secret in every backup. These have its shape, so that
-- migrations which once used it and later dropped it still run; anything that would store a secret is refused.
create schema if not exists vault;
create table if not exists vault.secrets (
  id uuid primary key default gen_random_uuid(),
  name text unique,
  description text not null default '',
  secret text not null constraint vault_is_not_supported check (false),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
do $$
begin
  if to_regclass('vault.decrypted_secrets') is null then
    create view vault.decrypted_secrets as select *, secret as decrypted_secret from vault.secrets;
    create function vault.create_secret(new_secret text, new_name text default null, new_description text default '')
    returns uuid language plpgsql set search_path = pg_catalog, pg_temp
    as $refuse$ begin raise 'vault is not supported by Ferrumbase' using errcode = 'feature_not_supported'; end $refuse$;
    create function vault.update_secret(
      secret_id uuid, new_secret text default null, new_name text default null, new_description text default null
    )
    returns void language plpgsql set search_path = pg_catalog, pg_temp
    as $refuse$ begin raise 'vault is not supported by Ferrumbase' using errcode = 'feature_not_supported'; end $refuse$;
  end if;
end;
$$;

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
create schema if not exists ferrumbase;
revoke all on schema ferrumbase from public;
grant usage on schema ferrumbase to authenticator;

-- The Supabase CLI's own ledger, so `supabase db push` and `ferrumbase migrate` agree on what has run.
create schema if not exists supabase_migrations;
create table if not exists supabase_migrations.schema_migrations (
  version text primary key,
  statements text[],
  name text
);
