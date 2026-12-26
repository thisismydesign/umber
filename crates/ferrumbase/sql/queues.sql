-- pgmq's functions, for a PostgreSQL without it: a queue is a table in the schema `pgmq`, and nothing runs beside it.
create schema if not exists pgmq;
create table if not exists pgmq.meta (
  queue_name varchar not null unique,
  is_partitioned boolean not null,
  is_unlogged boolean not null,
  created_at timestamptz not null default now()
);

do $$
begin
  if to_regtype('pgmq.message_record') is null then
    create type pgmq.message_record as (
      msg_id bigint, read_ct integer, enqueued_at timestamptz, vt timestamptz, message jsonb, headers jsonb
    );
    create type pgmq.queue_record as (
      queue_name varchar, is_partitioned boolean, is_unlogged boolean, created_at timestamptz
    );
    create type pgmq.metrics_result as (
      queue_name text, queue_length bigint, newest_msg_age_sec integer, oldest_msg_age_sec integer,
      total_messages bigint, scrape_time timestamptz, queue_visible_length bigint
    );
  end if;
end $$;

create or replace function pgmq.format_table_name(queue_name text, prefix text) returns text
language plpgsql immutable set search_path = pg_catalog, pg_temp
as $$
begin
  if queue_name ~ '\$|;|--|''' then
    raise 'queue name contains invalid characters: $, ;, --, or \''';
  end if;
  return lower(prefix || '_' || queue_name);
end $$;

create or replace function pgmq.validate_queue_name(queue_name text) returns void
language plpgsql immutable set search_path = pg_catalog, pg_temp
as $$
begin
  if length(queue_name) >= 48 then
    raise 'queue name is too long, maximum length is 48 characters';
  end if;
end $$;

create or replace function pgmq._make(queue_name text, unlogged boolean) returns void
language plpgsql set search_path = pg_catalog, pg_temp
as $$
declare
  queue text := pgmq.format_table_name(queue_name, 'q');
  archive text := pgmq.format_table_name(queue_name, 'a');
begin
  perform pgmq.validate_queue_name(queue_name);
  execute format('create %s table if not exists pgmq.%I (
      msg_id bigint primary key generated always as identity,
      read_ct integer not null default 0,
      enqueued_at timestamptz not null default now(),
      vt timestamptz not null,
      message jsonb,
      headers jsonb
    )', case when unlogged then 'unlogged' end, queue);
  execute format('create table if not exists pgmq.%I (
      msg_id bigint primary key,
      read_ct integer not null default 0,
      enqueued_at timestamptz not null default now(),
      archived_at timestamptz not null default now(),
      vt timestamptz not null,
      message jsonb,
      headers jsonb
    )', archive);
  execute format('create index if not exists %I on pgmq.%I (vt)', queue || '_vt_idx', queue);
  execute format('create index if not exists %I on pgmq.%I (archived_at)', 'archived_at_idx_' || queue_name, archive);
  insert into pgmq.meta (queue_name, is_partitioned, is_unlogged) values (_make.queue_name, false, unlogged)
  on conflict do nothing;
end $$;

create or replace function pgmq.create(queue_name text) returns void
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq._make(queue_name, false) $$;
create or replace function pgmq.create_non_partitioned(queue_name text) returns void
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq._make(queue_name, false) $$;
create or replace function pgmq.create_unlogged(queue_name text) returns void
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq._make(queue_name, true) $$;

-- Partitions are pg_partman's, which a PostgreSQL without pgmq hardly has.
create or replace function pgmq.create_partitioned(
  queue_name text, partition_interval text default '10000', retention_interval text default '100000'
) returns void
language plpgsql set search_path = pg_catalog, pg_temp
as $$
begin
  raise 'pg_partman is required for partitioned queues, and not supported by Ferrumbase'
    using errcode = 'feature_not_supported';
end $$;
create or replace function pgmq.convert_archive_partitioned(
  table_name text, partition_interval text default '10000', retention_interval text default '100000',
  leading_partition integer default 10
) returns void
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq.create_partitioned(table_name) $$;

create or replace function pgmq.drop_queue(queue_name text) returns boolean
language plpgsql set search_path = pg_catalog, pg_temp
as $$
begin
  execute format('drop table if exists pgmq.%I', pgmq.format_table_name(queue_name, 'q'));
  execute format('drop table if exists pgmq.%I', pgmq.format_table_name(queue_name, 'a'));
  delete from pgmq.meta where meta.queue_name = drop_queue.queue_name;
  return true;
end $$;
create or replace function pgmq.drop_queue(queue_name text, partitioned boolean) returns boolean
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq.drop_queue(queue_name) $$;

create or replace function pgmq.purge_queue(queue_name text) returns bigint
language plpgsql set search_path = pg_catalog, pg_temp
as $$
declare
  queue text := pgmq.format_table_name(queue_name, 'q');
  purged bigint;
begin
  execute format('select count(*) from pgmq.%I', queue) into purged;
  execute format('truncate table pgmq.%I', queue);
  return purged;
end $$;

-- An archive outlives its queue only as part of the extension; here both are tables like any other.
create or replace function pgmq.detach_archive(queue_name text) returns void
language sql set search_path = pg_catalog, pg_temp
as $$ select $$;

create or replace function pgmq.list_queues() returns setof pgmq.queue_record
language sql set search_path = pg_catalog, pg_temp
as $$ select queue_name, is_partitioned, is_unlogged, created_at from pgmq.meta $$;

create or replace function pgmq.send_batch(queue_name text, msgs jsonb[], headers jsonb[], delay timestamptz)
returns setof bigint
language plpgsql set search_path = pg_catalog, pg_temp
as $$
begin
  return query execute format(
    'insert into pgmq.%I (vt, message, headers)
     select $2, unnest($1), unnest(coalesce($3, array[]::jsonb[])) returning msg_id',
    pgmq.format_table_name(queue_name, 'q')
  ) using msgs, delay, headers;
end $$;
create or replace function pgmq.send_batch(queue_name text, msgs jsonb[]) returns setof bigint
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq.send_batch(queue_name, msgs, null, clock_timestamp()) $$;
create or replace function pgmq.send_batch(queue_name text, msgs jsonb[], headers jsonb[]) returns setof bigint
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq.send_batch(queue_name, msgs, headers, clock_timestamp()) $$;
create or replace function pgmq.send_batch(queue_name text, msgs jsonb[], delay integer) returns setof bigint
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq.send_batch(queue_name, msgs, null, clock_timestamp() + make_interval(secs => delay)) $$;
create or replace function pgmq.send_batch(queue_name text, msgs jsonb[], delay timestamptz) returns setof bigint
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq.send_batch(queue_name, msgs, null, delay) $$;
create or replace function pgmq.send_batch(queue_name text, msgs jsonb[], headers jsonb[], delay integer)
returns setof bigint
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq.send_batch(queue_name, msgs, headers, clock_timestamp() + make_interval(secs => delay)) $$;

create or replace function pgmq.send(queue_name text, msg jsonb, headers jsonb, delay timestamptz) returns setof bigint
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq.send_batch(queue_name, array[msg], array[headers], delay) $$;
create or replace function pgmq.send(queue_name text, msg jsonb) returns setof bigint
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq.send(queue_name, msg, null::jsonb, clock_timestamp()) $$;
create or replace function pgmq.send(queue_name text, msg jsonb, headers jsonb) returns setof bigint
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq.send(queue_name, msg, headers, clock_timestamp()) $$;
create or replace function pgmq.send(queue_name text, msg jsonb, delay integer) returns setof bigint
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq.send(queue_name, msg, null, clock_timestamp() + make_interval(secs => delay)) $$;
create or replace function pgmq.send(queue_name text, msg jsonb, delay timestamptz) returns setof bigint
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq.send(queue_name, msg, null, delay) $$;
create or replace function pgmq.send(queue_name text, msg jsonb, headers jsonb, delay integer) returns setof bigint
language sql set search_path = pg_catalog, pg_temp
as $$ select pgmq.send(queue_name, msg, headers, clock_timestamp() + make_interval(secs => delay)) $$;

-- Whoever reads a message has it to themselves for `vt` seconds.
create or replace function pgmq.read(queue_name text, vt integer, qty integer, conditional jsonb default '{}')
returns setof pgmq.message_record
language plpgsql set search_path = pg_catalog, pg_temp
as $$
begin
  return query execute format(
    'with next as (
       select msg_id from pgmq.%1$I
       where vt <= clock_timestamp() and (coalesce($3, ''{}'') = ''{}'' or message @> $3)
       order by msg_id limit $2 for update skip locked
     )
     update pgmq.%1$I it set vt = clock_timestamp() + make_interval(secs => $1), read_ct = read_ct + 1
     from next where it.msg_id = next.msg_id
     returning it.msg_id, it.read_ct, it.enqueued_at, it.vt, it.message, it.headers',
    pgmq.format_table_name(queue_name, 'q')
  ) using vt, qty, conditional;
end $$;

create or replace function pgmq.read_with_poll(
  queue_name text, vt integer, qty integer, max_poll_seconds integer default 5, poll_interval_ms integer default 100,
  conditional jsonb default '{}'
) returns setof pgmq.message_record
language plpgsql set search_path = pg_catalog, pg_temp
as $$
declare
  until timestamptz := clock_timestamp() + make_interval(secs => max_poll_seconds);
begin
  while clock_timestamp() < until loop
    return query select * from pgmq.read(queue_name, vt, qty, conditional);
    if found then
      return;
    end if;
    perform pg_sleep(poll_interval_ms / 1000.0);
  end loop;
end $$;

create or replace function pgmq.pop(queue_name text) returns setof pgmq.message_record
language plpgsql set search_path = pg_catalog, pg_temp
as $$
begin
  return query execute format(
    'delete from pgmq.%1$I where msg_id = (
       select msg_id from pgmq.%1$I where vt <= clock_timestamp() order by msg_id limit 1 for update skip locked
     ) returning msg_id, read_ct, enqueued_at, vt, message, headers',
    pgmq.format_table_name(queue_name, 'q')
  );
end $$;

create or replace function pgmq.set_vt(queue_name text, msg_id bigint, vt integer) returns setof pgmq.message_record
language plpgsql set search_path = pg_catalog, pg_temp
as $$
begin
  return query execute format(
    'update pgmq.%I set vt = clock_timestamp() + make_interval(secs => $2) where msg_id = $1
     returning msg_id, read_ct, enqueued_at, vt, message, headers',
    pgmq.format_table_name(queue_name, 'q')
  ) using msg_id, vt;
end $$;

create or replace function pgmq.archive(queue_name text, msg_ids bigint[]) returns setof bigint
language plpgsql set search_path = pg_catalog, pg_temp
as $$
begin
  return query execute format(
    'with gone as (delete from pgmq.%I where msg_id = any ($1) returning *)
     insert into pgmq.%I (msg_id, vt, read_ct, enqueued_at, message, headers)
     select msg_id, vt, read_ct, enqueued_at, message, headers from gone returning msg_id',
    pgmq.format_table_name(queue_name, 'q'), pgmq.format_table_name(queue_name, 'a')
  ) using msg_ids;
end $$;
create or replace function pgmq.archive(queue_name text, msg_id bigint) returns boolean
language sql set search_path = pg_catalog, pg_temp
as $$ select exists (select from pgmq.archive(queue_name, array[msg_id])) $$;

create or replace function pgmq.delete(queue_name text, msg_ids bigint[]) returns setof bigint
language plpgsql set search_path = pg_catalog, pg_temp
as $$
begin
  return query execute format(
    'delete from pgmq.%I where msg_id = any ($1) returning msg_id', pgmq.format_table_name(queue_name, 'q')
  ) using msg_ids;
end $$;
create or replace function pgmq.delete(queue_name text, msg_id bigint) returns boolean
language sql set search_path = pg_catalog, pg_temp
as $$ select exists (select from pgmq.delete(queue_name, array[msg_id])) $$;

create or replace function pgmq.metrics(queue_name text) returns pgmq.metrics_result
language plpgsql set search_path = pg_catalog, pg_temp
as $$
declare
  queue text := pgmq.format_table_name(queue_name, 'q');
  result pgmq.metrics_result;
begin
  execute format(
    'select $1, count(*), extract(epoch from now() - max(enqueued_at))::integer,
       extract(epoch from now() - min(enqueued_at))::integer,
       (select case when is_called then last_value else 0 end from pgmq.%I), now(),
       count(*) filter (where vt <= now())
     from pgmq.%I', queue || '_msg_id_seq', queue
  ) into result using queue_name;
  return result;
end $$;
create or replace function pgmq.metrics_all() returns setof pgmq.metrics_result
language sql set search_path = pg_catalog, pg_temp
as $$ select one.* from pgmq.meta, pgmq.metrics(meta.queue_name) one $$;

do $$
begin
  if obj_description('pgmq'::regnamespace, 'pg_namespace') is null then
    grant usage on schema pgmq to postgres, anon, authenticated, service_role;
    grant create on schema pgmq to postgres;
    grant all on all tables in schema pgmq to postgres, service_role;
    alter default privileges in schema pgmq grant all on tables to postgres, service_role;
    alter default privileges in schema pgmq grant usage, select, update on sequences
      to postgres, anon, authenticated, service_role;
    comment on schema pgmq is 'Made by Ferrumbase, in place of pgmq';

    -- What Supabase puts before it for clients. They reach it once the REST API serves the schema, and a queue once
    -- they may use its tables, where row security has its say. Made once: from then on it is the application's, to
    -- change, restrict or drop.
    if to_regnamespace('pgmq_public') is null then
      create schema pgmq_public;
      create function pgmq_public.send(queue_name text, message jsonb, sleep_seconds integer default 0)
      returns setof bigint
      language sql set search_path = pg_catalog, pg_temp
      as 'select pgmq.send(queue_name, message, sleep_seconds)';
      create function pgmq_public.send_batch(queue_name text, messages jsonb[], sleep_seconds integer default 0)
      returns setof bigint
      language sql set search_path = pg_catalog, pg_temp
      as 'select pgmq.send_batch(queue_name, messages, sleep_seconds)';
      create function pgmq_public.read(queue_name text, sleep_seconds integer, n integer)
      returns setof pgmq.message_record
      language sql set search_path = pg_catalog, pg_temp
      as 'select * from pgmq.read(queue_name, sleep_seconds, n)';
      create function pgmq_public.pop(queue_name text) returns setof pgmq.message_record
      language sql set search_path = pg_catalog, pg_temp
      as 'select * from pgmq.pop(queue_name)';
      create function pgmq_public.archive(queue_name text, message_id bigint) returns boolean
      language sql set search_path = pg_catalog, pg_temp
      as 'select pgmq.archive(queue_name, message_id)';
      create function pgmq_public.delete(queue_name text, message_id bigint) returns boolean
      language sql set search_path = pg_catalog, pg_temp
      as 'select pgmq.delete(queue_name, message_id)';
      grant usage on schema pgmq_public to postgres, anon, authenticated, service_role;
    end if;
  end if;
end $$;
