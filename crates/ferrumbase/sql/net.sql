-- pg_net's functions, for a PostgreSQL without it. The server sends what they put in the queue.
create schema if not exists net;

do $$
begin
  if to_regtype('net.http_method') is null then
    create domain net.http_method as text check (lower(value) in ('get', 'post', 'delete'));
    create type net.request_status as enum ('PENDING', 'SUCCESS', 'ERROR');
    create type net.http_response as (status_code integer, headers jsonb, body text);
    create type net.http_response_result as (status net.request_status, message text, response net.http_response);
  end if;
end $$;

-- As pg_net has them: neither outlives a crash of the database.
create unlogged table if not exists net.http_request_queue (
  id bigserial,
  method net.http_method not null,
  url text not null,
  headers jsonb,
  body bytea,
  timeout_milliseconds integer not null
);
create index if not exists http_request_queue_id on net.http_request_queue (id);
create unlogged table if not exists net._http_response (
  id bigint,
  status_code integer,
  content_type text,
  headers jsonb,
  content text,
  timed_out boolean,
  error_msg text,
  created timestamptz not null default now()
);
create index if not exists _http_response_created_idx on net._http_response (created);
create index if not exists _http_response_id on net._http_response (id);

create or replace function net._urlencode_string(string varchar) returns text
language sql immutable set search_path = pg_catalog, pg_temp
as $$
  select coalesce(string_agg(
    case when c ~ '[A-Za-z0-9._~-]' then c
      else regexp_replace(encode(convert_to(c, 'UTF8'), 'hex'), '(..)', '%\1', 'g') end, ''), '')
  from regexp_split_to_table(string, '') c
$$;

create or replace function net._encode_url_with_params_array(url text, params_array text[]) returns text
language plpgsql immutable set search_path = pg_catalog, pg_temp
as $$
declare
  part text[] := regexp_match(url, '^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#\s]+)(/[^?#\s]*)?(?:\?([^#\s]*))?(#\S*)?$');
  query text;
begin
  if url is null then
    return null;
  elsif part is null then
    raise 'invalid URL "%"', url;
  end if;
  query := concat_ws('&', nullif(part[4], ''), nullif(array_to_string(params_array, '&'), ''));
  return lower(part[1]) || '://' || part[2] || coalesce(part[3], '/') || coalesce('?' || nullif(query, ''), '')
    || coalesce(part[5], '');
end $$;

-- Heard once what called it is committed.
create or replace function net.wake() returns void
language sql set search_path = pg_catalog, pg_temp
as $$ select pg_notify('ferrumbase_net', '') $$;

create or replace function net._ask(
  method text, url text, params jsonb, headers jsonb, body bytea, timeout_milliseconds integer
) returns bigint
language plpgsql set search_path = pg_catalog, pg_temp
as $$
declare
  pairs text[] := array(
    select net._urlencode_string(key) || '=' || net._urlencode_string(value) from jsonb_each_text(params)
  );
  request_id bigint;
begin
  insert into net.http_request_queue (method, url, headers, body, timeout_milliseconds)
  values (method, net._encode_url_with_params_array(url, pairs), headers, body, timeout_milliseconds)
  returning id into request_id;
  perform net.wake();
  return request_id;
end $$;

create or replace function net.http_get(
  url text, params jsonb default '{}', headers jsonb default '{}', timeout_milliseconds integer default 5000
) returns bigint
language sql security definer set search_path = pg_catalog, pg_temp
as $$ select net._ask('GET', url, params, headers, null, timeout_milliseconds) $$;

create or replace function net.http_post(
  url text, body jsonb default '{}', params jsonb default '{}',
  headers jsonb default '{"Content-Type": "application/json"}', timeout_milliseconds integer default 5000
) returns bigint
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
declare
  kind text := (select value from jsonb_each_text(headers) where lower(key) = 'content-type' limit 1);
begin
  if kind <> 'application/json' then
    raise 'Content-Type header must be "application/json"';
  elsif kind is null then
    headers := coalesce(headers, '{}') || '{"Content-Type": "application/json"}';
  end if;
  return net._ask('POST', url, params, headers, convert_to(body::text, 'UTF8'), timeout_milliseconds);
end $$;

create or replace function net.http_delete(
  url text, params jsonb default '{}', headers jsonb default '{}', timeout_milliseconds integer default 5000,
  body jsonb default null
) returns bigint
language sql security definer set search_path = pg_catalog, pg_temp
as $$ select net._ask('DELETE', url, params, headers, convert_to(body::text, 'UTF8'), timeout_milliseconds) $$;

create or replace function net._await_response(request_id bigint) returns boolean
language plpgsql set search_path = pg_catalog, pg_temp
as $$
begin
  while not exists (select from net._http_response where id = request_id) loop
    perform pg_sleep(0.05);
  end loop;
  return true;
end $$;

create or replace function net._http_collect_response(request_id bigint, async boolean default true)
returns net.http_response_result
language plpgsql set search_path = pg_catalog, pg_temp
as $$
declare
  found net._http_response;
begin
  if not async then
    perform net._await_response(request_id);
  end if;
  select * into found from net._http_response where id = request_id;
  if found.id is null or found.error_msg is not null then
    return ('ERROR', coalesce(found.error_msg, 'request matching request_id not found'), null)::net.http_response_result;
  end if;
  return ('SUCCESS', 'ok', (found.status_code, found.headers, found.content)::net.http_response)::net.http_response_result;
end $$;

-- What the server does with the queue. Whoever takes a request sends it, and nobody sends it again. It takes no more
-- than so many, nor than so many bytes to send, but one at least when it has nothing else to do.
create or replace function ferrumbase.net_take(most integer, bytes bigint, idle boolean)
returns setof net.http_request_queue
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
declare
  next record;
  taken bigint[] := '{}';
begin
  for next in
    select id, coalesce(octet_length(body), 0) as size from net.http_request_queue
    order by id limit most for update skip locked
  loop
    bytes := bytes - next.size;
    exit when bytes < 0 and not (idle and taken = '{}');
    taken := taken || next.id;
  end loop;
  return query delete from net.http_request_queue where id = any (taken) returning *;
end $$;

create or replace function ferrumbase.net_answer(
  id bigint, status_code integer, content_type text, headers jsonb, content text, timed_out boolean, error_msg text
) returns void
language sql security definer set search_path = pg_catalog, pg_temp
as $$ insert into net._http_response values (id, status_code, content_type, headers, content, timed_out, error_msg) $$;

-- Drops answers after pg_net's six hours, and says in how many seconds the next one is due, and whether requests wait.
create or replace function ferrumbase.net_sweep() returns table (due double precision, waiting boolean)
language sql security definer set search_path = pg_catalog, pg_temp
as $$
  delete from net._http_response where created <= now() - interval '6 hours';
  select extract(epoch from min(created) + interval '6 hours' - now())::double precision,
    exists (select from net.http_request_queue)
  from net._http_response;
$$;

-- Once only, so that what an operator takes back stays so.
do $$
declare
  made record;
begin
  if obj_description('net'::regnamespace, 'pg_namespace') is null then
    for made in
      select oid::regprocedure as signature, pronamespace = 'net'::regnamespace and proname like 'http\_%' as open
      from pg_catalog.pg_proc where pronamespace = 'net'::regnamespace or pronamespace = 'ferrumbase'::regnamespace
    loop
      execute format('revoke all on function %s from public', made.signature);
      if made.open then
        execute format(
          'grant execute on function %s to supabase_functions_admin, postgres, anon, authenticated, service_role',
          made.signature
        );
      end if;
    end loop;
    grant usage on schema net to supabase_functions_admin, postgres, anon, authenticated, service_role;
    grant execute on all functions in schema net to postgres, service_role;
    grant all on all tables in schema net to postgres, service_role;
    grant all on all sequences in schema net to postgres, service_role;
    grant execute on function ferrumbase.net_take(integer, bigint, boolean), ferrumbase.net_sweep(),
      ferrumbase.net_answer(bigint, integer, text, jsonb, text, boolean, text) to authenticator;
    comment on schema net is 'Made by Ferrumbase, in place of pg_net';
  end if;
end $$;
