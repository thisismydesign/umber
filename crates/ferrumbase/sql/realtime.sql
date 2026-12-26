-- Functions look for types in pg_temp last, not first as they would: anyone may put a `text` of their own there.
-- Run on every migrate, so each statement must hold when it has run before, also on a database that Supabase's own
-- Realtime has used. The names are its own.
create schema if not exists realtime;
grant usage on schema realtime to anon, authenticated, service_role, postgres;
grant usage, create on schema realtime to supabase_realtime_admin;

-- Broadcasts from the database, and what policies are asked about: whether a caller sees or adds a row with the
-- `extension` and topic decides what it may do there.
do $$
begin
  if to_regclass('realtime.messages') is null then
    create table realtime.messages (
      topic text not null,
      extension text not null,
      payload jsonb,
      event text,
      private boolean default false,
      updated_at timestamp not null default (clock_timestamp() at time zone 'utc'),
      inserted_at timestamp not null default (clock_timestamp() at time zone 'utc'),
      id uuid not null default gen_random_uuid(),
      primary key (id, inserted_at)
    ) partition by range (inserted_at);
    create index messages_inserted_at_topic_index on realtime.messages (inserted_at desc, topic)
      where extension = 'broadcast' and private is true;
    alter table realtime.messages owner to supabase_realtime_admin;
    grant select, insert, update on realtime.messages to anon, authenticated, service_role, postgres;
  end if;
end;
$$;

-- Changing the table waits for whoever is broadcasting, and has everyone else who would wait too, so it is changed only
-- where it is not yet as it should be.
do $$
declare
  has name[] := array(
    select attname from pg_catalog.pg_attribute where attrelid = 'realtime.messages'::regclass and not attisdropped
  );
begin
  if not (select relrowsecurity from pg_catalog.pg_class where oid = 'realtime.messages'::regclass) then
    alter table realtime.messages enable row level security;
  end if;
  if not 'binary_payload' = any (has) then
    alter table realtime.messages add column binary_payload bytea;
  end if;
  if not 'skip_broadcast' = any (has) then
    alter table realtime.messages add column skip_broadcast boolean not null default false;
  end if;
  -- Which transaction wrote a row, for the server to know what it has not read yet.
  if not 'ferrumbase_xact' = any (has) then
    alter table realtime.messages add column ferrumbase_xact xid8;
    alter table realtime.messages alter column ferrumbase_xact set default pg_current_xact_id();
  end if;
  if to_regclass('realtime.messages_ferrumbase_order') is null then
    create index messages_ferrumbase_order on realtime.messages (ferrumbase_xact, inserted_at, id);
  end if;
end;
$$;

do $$
begin
  if to_regprocedure('realtime.topic()') is null then
    create function realtime.topic() returns text
    language sql stable set search_path = pg_catalog, pg_temp
    as $f$ select nullif(current_setting('realtime.topic', true), '') $f$;
  end if;

  -- A broadcast that fails must not undo the change it tells of, so these only warn. The policies they ask look for
  -- tables where their caller does, so they name everything in full instead of setting a path.
  if to_regprocedure('realtime.send(jsonb, text, text, boolean)') is null then
    create function realtime.send(payload jsonb, event text, topic text, private boolean default true) returns void
    language plpgsql
    as $f$
    declare
      own_id pg_catalog.uuid default pg_catalog.gen_random_uuid();
    begin
      perform pg_catalog.set_config('realtime.topic', topic, true);
      insert into realtime.messages (id, payload, event, topic, private, extension) values (
        own_id, case when payload operator(pg_catalog.?) 'id' then payload
          else pg_catalog.jsonb_set(payload, '{id}', pg_catalog.to_jsonb(own_id)) end,
        event, topic, private, 'broadcast'
      );
    exception when others then
      raise warning 'WarnSendingBroadcastMessage: %', sqlerrm;
    end;
    $f$;
  end if;
  if to_regprocedure('realtime.send_binary(bytea, text, text, boolean)') is null then
    create function realtime.send_binary(payload bytea, event text, topic text, private boolean default true) returns void
    language plpgsql
    as $f$
    begin
      perform pg_catalog.set_config('realtime.topic', topic, true);
      insert into realtime.messages (binary_payload, event, topic, private, extension)
      values (payload, event, topic, private, 'broadcast');
    exception when others then
      raise warning 'WarnSendingBroadcastMessage: %', sqlerrm;
    end;
    $f$;
  end if;
  if to_regprocedure('realtime.broadcast_changes(text, text, text, text, text, record, record, text)') is null then
    create function realtime.broadcast_changes(
      topic_name text, event_name text, operation text, table_name text, table_schema text, new record, old record,
      level text default 'ROW'
    ) returns void
    language plpgsql
    as $f$
    begin
      if level operator(pg_catalog.=) 'STATEMENT' then
        raise exception 'function can only be triggered for each row, not for each statement';
      end if;
      if not operation operator(pg_catalog.=) any ('{INSERT,UPDATE,DELETE}') then
        raise exception 'Unexpected operation type: %', operation;
      end if;
      perform realtime.send(
        pg_catalog.jsonb_build_object(
          'old_record', old, 'record', new, 'operation', operation, 'table', table_name, 'schema', table_schema
        ),
        event_name, topic_name
      );
    exception when others then
      raise exception 'Failed to process the row: %', sqlerrm;
    end;
    $f$;
  end if;
end;
$$;

-- Wakes the server. A commit that notifies waits for the one before it, so it is done only while the server sleeps, when
-- it holds this lock; when it does not, whoever holds a share of it keeps it from falling asleep.
create or replace function realtime.tell_ferrumbase() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp
as $$
begin
  if not pg_try_advisory_xact_lock_shared(hashtextextended('ferrumbase_realtime', 0)) then
    perform pg_notify('ferrumbase_realtime', '');
  end if;
  return null;
end;
$$;
do $$
begin
  if not exists (
    select from pg_catalog.pg_trigger where tgrelid = 'realtime.messages'::regclass and tgname = 'tell_ferrumbase'
  ) then
    create trigger tell_ferrumbase after insert on realtime.messages for each row
      when (new.event is not null and not new.skip_broadcast) execute function realtime.tell_ferrumbase();
  end if;
end;
$$;

-- A partition for each day, some days ahead; those of more than three days ago go. The server calls it, whose own role
-- may not change tables. Everyone who broadcasts waits while it waits for the table, so it soon gives up.
create or replace function realtime.tend_messages() returns void
language plpgsql security definer set search_path = pg_catalog, pg_temp set lock_timeout = '500ms'
as $$
declare
  today date := (now() at time zone 'utc')::date;
  one date;
  part text;
begin
  perform pg_advisory_xact_lock(hashtext('realtime.tend_messages'));
  for one in select generate_series(today - 1, today + 3, interval '1 day') loop
    part := to_char(one, '"messages_"YYYY_MM_DD');
    if to_regclass('realtime.' || part) is null then
      execute format('create table realtime.%I partition of realtime.messages for values from (%L) to (%L)', part, one, one + 1);
    end if;
  end loop;
  for part in
    select child.relname from pg_catalog.pg_inherits join pg_catalog.pg_class child on child.oid = inhrelid
    where inhparent = 'realtime.messages'::regclass and relname ~ '^messages_\d{4}_\d{2}_\d{2}$'
      and to_date(substr(relname, 10), 'YYYY_MM_DD') < today - 3
  loop
    execute format('drop table realtime.%I', part);
  end loop;
end;
$$;
revoke all on function realtime.tend_messages() from public;
grant execute on function realtime.tend_messages() to service_role;
do $$
declare
  owner name := (select pg_get_userbyid(relowner) from pg_class where oid = 'realtime.messages'::regclass);
  part regclass;
begin
  execute format('alter function realtime.tend_messages() owner to %I', owner);
  for part in
    select inhrelid from pg_inherits join pg_class on pg_class.oid = inhrelid
    where inhparent = 'realtime.messages'::regclass and pg_get_userbyid(relowner) <> owner
  loop
    execute format('alter table %s owner to %I', part, owner);
  end loop;
end;
$$;
do $$
begin
  perform realtime.tend_messages();
exception when lock_not_available then
  raise warning 'realtime.messages is in use; the server will add its partitions';
end;
$$;

-- The tables whose changes clients may watch: `alter publication supabase_realtime add table ...`.
do $$
begin
  if not exists (select from pg_catalog.pg_publication where pubname = 'supabase_realtime') then
    create publication supabase_realtime;
    if current_setting('server_version_num')::integer >= 180000 then
      alter publication supabase_realtime set (publish_generated_columns = stored);
    end if;
  end if;
end;
$$;

-- Decoding what was written takes a role that may replicate, which could also leave a slot behind that keeps all of it for
-- ever. So `serve` has no such role, but these: a slot of its own that goes with its connection, and what is in it.
-- An expression and not a query: PostgreSQL fails to end the query when somebody creates a table meanwhile.
create or replace function realtime.open_changes() returns name
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
begin
  return (pg_create_logical_replication_slot('ferrumbase_' || pg_backend_pid(), 'pgoutput', true)).slot_name;
end;
$$;
-- As `pgoutput` writes them; of a change of more than `longest` bytes only its kind and the table's number. Stops after the
-- transaction that makes it `enough`.
create or replace function realtime.read_changes(enough integer, longest integer) returns setof bytea
language sql security definer set search_path = pg_catalog, pg_temp set log_min_messages = fatal
as $$
  select case when octet_length(data) > longest and get_byte(data, 0) in (68, 73, 85) then substr(data, 1, 5) else data end
  from pg_logical_slot_get_binary_changes(
    'ferrumbase_' || pg_backend_pid(), null, enough, 'proto_version', '1', 'publication_names', 'supabase_realtime'
  )
$$;
-- Lets the slot move on, which otherwise begins anew each time with up to fifteen seconds of what was written.
-- PostgreSQL 15 cannot be asked to.
create or replace function realtime.tidy_changes() returns void
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$ begin if to_regproc('pg_log_standby_snapshot') is not null then perform pg_log_standby_snapshot(); end if; end $$;
do $$
begin
  if to_regproc('pg_catalog.pg_log_standby_snapshot') is not null then
    grant execute on function pg_catalog.pg_log_standby_snapshot() to supabase_replication_admin;
  end if;
end;
$$;
-- Which changes each of many callers may see, for the server, which has prepared `ferrumbase_seen` to look for their rows.
-- It runs as each of them in turn, whose policies look for tables where it does itself, so it sets no path.
-- Each one's settings are undone, or what a policy remembers would answer for the next. It ends before the last after a
-- second, so that nobody pays for the others' time, and with one that takes longer than a statement may.
create or replace function realtime.may_see(askers jsonb)
returns table (asker bigint, changes bigint[], state text, problem text)
language plpgsql
as $$
declare
  one pg_catalog.jsonb;
begin
  perform pg_catalog.set_config('transaction_read_only', 'on', true);
  for asker, one in select ordinality, value from pg_catalog.jsonb_array_elements(askers) with ordinality loop
    begin
      select null, null, null into changes, state, problem;
      perform pg_catalog.set_config('role', one operator(pg_catalog.->>) 'role', true),
        pg_catalog.set_config('request.jwt.claims', one operator(pg_catalog.->>) 'claims', true),
        pg_catalog.set_config('request.jwt.claim.sub', one operator(pg_catalog.->>) 'sub', true),
        pg_catalog.set_config('request.jwt.claim.role', one operator(pg_catalog.->>) 'role', true);
      execute pg_catalog.format('execute ferrumbase_seen (%L)', one operator(pg_catalog.->) 'rows') into changes;
      raise sqlstate 'FB000';
    exception
      when sqlstate 'FB000' then null;
      when others or assert_failure or query_canceled then select sqlstate, sqlerrm into state, problem;
    end;
    return next;
    exit when state operator(pg_catalog.=) '57014' or pg_catalog.clock_timestamp()
      operator(pg_catalog.>) (pg_catalog.statement_timestamp() operator(pg_catalog.+) interval '1 second');
  end loop;
end;
$$;
revoke all on function realtime.may_see(jsonb) from public;
grant execute on function realtime.may_see(jsonb) to service_role;
-- It would otherwise log two lines each time it is called.
grant set on parameter log_min_messages to supabase_replication_admin;
alter function realtime.tidy_changes() owner to supabase_replication_admin;
alter function realtime.open_changes() owner to supabase_replication_admin;
alter function realtime.read_changes(integer, integer) owner to supabase_replication_admin;
revoke all on function realtime.open_changes(), realtime.read_changes(integer, integer), realtime.tidy_changes() from public;
grant execute on function realtime.open_changes(), realtime.read_changes(integer, integer), realtime.tidy_changes() to service_role;
