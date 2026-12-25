-- Database webhooks: a trigger that tells an address of each change to a row.
create schema if not exists supabase_functions;
create table if not exists supabase_functions.hooks (
  id bigserial primary key,
  hook_table_id integer not null,
  hook_name text not null,
  created_at timestamptz not null default now(),
  request_id bigint
);
create index if not exists supabase_functions_hooks_request_id_idx on supabase_functions.hooks (request_id);
create index if not exists supabase_functions_hooks_h_table_id_h_name_idx
  on supabase_functions.hooks (hook_table_id, hook_name);

-- `http_request(url, method, headers, params, timeout in milliseconds)`; the last three may be left out or 'null'.
create or replace function supabase_functions.http_request() returns trigger
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
declare
  url text := nullif(tg_argv[0], 'null');
  method text := nullif(tg_argv[1], 'null');
  headers jsonb := coalesce(nullif(tg_argv[2], 'null')::jsonb, '{"Content-Type": "application/json"}');
  params jsonb := coalesce(nullif(tg_argv[3], 'null')::jsonb, '{}');
  patience integer := coalesce(nullif(tg_argv[4], 'null')::integer, 1000);
  request_id bigint;
begin
  if url is null then
    raise 'url argument is missing';
  elsif method is null then
    raise 'method argument is missing';
  elsif method = 'GET' then
    request_id := net.http_get(url, params, headers, patience);
  elsif method = 'POST' then
    request_id := net.http_post(url, jsonb_build_object(
      'old_record', old, 'record', new, 'type', tg_op, 'table', tg_table_name, 'schema', tg_table_schema
    ), params, headers, patience);
  else
    raise 'method argument % is invalid', method;
  end if;
  insert into supabase_functions.hooks (hook_table_id, hook_name, request_id) values (tg_relid, tg_name, request_id);
  return new;
end $$;

do $$
begin
  if obj_description('supabase_functions'::regnamespace, 'pg_namespace') is null then
    grant usage on schema supabase_functions
      to supabase_functions_admin, postgres, anon, authenticated, service_role;
    grant all on all tables in schema supabase_functions to postgres, service_role;
    grant all on all sequences in schema supabase_functions to postgres, service_role;
    alter table supabase_functions.hooks owner to supabase_functions_admin;
    alter function supabase_functions.http_request() owner to supabase_functions_admin;
    comment on schema supabase_functions is 'Made by Ferrumbase, for database webhooks';
  end if;
end $$;
