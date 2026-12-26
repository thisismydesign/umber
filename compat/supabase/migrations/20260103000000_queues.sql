-- Queues that clients use as row security lets them, and secrets that only what runs with more rights may read.
create extension if not exists pgmq;
create extension if not exists supabase_vault;

-- As Supabase's dashboard makes it when queues are given to clients.
do $$
begin
  if to_regprocedure('pgmq_public.send(text, jsonb, integer)') is null then
    create schema pgmq_public;
    grant usage on schema pgmq_public, pgmq to anon, authenticated, service_role;
    create function pgmq_public.send(queue_name text, message jsonb, sleep_seconds integer default 0)
    returns setof bigint language plpgsql set search_path = ''
    as $f$ begin return query select * from pgmq.send(queue_name, message, sleep_seconds); end $f$;
    create function pgmq_public.send_batch(queue_name text, messages jsonb[], sleep_seconds integer default 0)
    returns setof bigint language plpgsql set search_path = ''
    as $f$ begin return query select * from pgmq.send_batch(queue_name, messages, sleep_seconds); end $f$;
    create function pgmq_public.read(queue_name text, sleep_seconds integer, n integer)
    returns setof pgmq.message_record language plpgsql set search_path = ''
    as $f$ begin return query select * from pgmq.read(queue_name, sleep_seconds, n); end $f$;
    create function pgmq_public.pop(queue_name text)
    returns setof pgmq.message_record language plpgsql set search_path = ''
    as $f$ begin return query select * from pgmq.pop(queue_name); end $f$;
    create function pgmq_public.archive(queue_name text, message_id bigint)
    returns boolean language plpgsql set search_path = ''
    as $f$ begin return pgmq.archive(queue_name, message_id); end $f$;
    create function pgmq_public.delete(queue_name text, message_id bigint)
    returns boolean language plpgsql set search_path = ''
    as $f$ begin return pgmq.delete(queue_name, message_id); end $f$;
    grant all on all tables in schema pgmq to service_role;
    alter default privileges in schema pgmq grant all on tables to service_role;
    alter default privileges in schema pgmq grant usage, select, update on sequences
      to anon, authenticated, service_role;
  end if;
end $$;

select pgmq.create('chores');
alter table pgmq.q_chores enable row level security;
alter table pgmq.a_chores enable row level security;
grant select, insert, update, delete on pgmq.q_chores to authenticated;
grant select, insert on pgmq.a_chores to authenticated;
create policy "one's own chores" on pgmq.q_chores for all to authenticated
  using (message ->> 'for' = (select auth.uid())::text) with check (message ->> 'for' = (select auth.uid())::text);
create policy "one's own chores, done" on pgmq.a_chores for all to authenticated
  using (message ->> 'for' = (select auth.uid())::text) with check (message ->> 'for' = (select auth.uid())::text);

create function public.queue(command text, name text, details jsonb default '{}') returns jsonb
language plpgsql security definer set search_path = ''
as $$
begin
  return case command
    when 'create' then to_jsonb(pgmq.create(name)::text)
    when 'create_unlogged' then to_jsonb(pgmq.create_unlogged(name)::text)
    when 'create_partitioned' then to_jsonb(pgmq.create_partitioned(name)::text)
    when 'drop' then to_jsonb(pgmq.drop_queue(name))
    when 'purge' then to_jsonb(pgmq.purge_queue(name))
    when 'metrics' then to_jsonb(pgmq.metrics(name))
    when 'list' then (select jsonb_agg(to_jsonb(it)) from pgmq.list_queues() it where queue_name = name)
    when 'send' then (select jsonb_agg(it) from pgmq.send(name, details -> 'message', details -> 'headers') it)
    when 'read' then (
      select jsonb_agg(to_jsonb(it)) from pgmq.read(name, 30, 10, coalesce(details -> 'where', '{}')) it
    )
    when 'poll' then (select jsonb_agg(to_jsonb(it)) from pgmq.read_with_poll(name, 30, 1, 3, 50) it)
    when 'set_vt' then (
      select jsonb_agg(to_jsonb(it)) from pgmq.set_vt(name, (details ->> 'id')::bigint, (details ->> 'vt')::integer) it
    )
    when 'archive' then (select jsonb_agg(it) from pgmq.archive(name, array[(details ->> 'id')::bigint, -1]) it)
    when 'delete' then (select jsonb_agg(it) from pgmq.delete(name, array[(details ->> 'id')::bigint, -1]) it)
  end;
end $$;

create function public.keep_secret(name text, secret text, description text default '') returns uuid
language sql security definer set search_path = ''
as $$ select vault.create_secret(secret, name, description) $$;
create function public.change_secret(name text, secret text) returns void
language sql security definer set search_path = ''
as $$ select vault.update_secret((select id from vault.secrets it where it.name = change_secret.name), secret) $$;
create function public.secret(name text) returns jsonb
language sql security definer set search_path = ''
as $$ select to_jsonb(it) from vault.decrypted_secrets it where it.name = secret.name $$;

revoke all on function public.queue(text, text, jsonb), public.keep_secret(text, text, text),
  public.change_secret(text, text), public.secret(text) from public, anon, authenticated;
grant execute on function public.queue(text, text, jsonb), public.keep_secret(text, text, text),
  public.change_secret(text, text), public.secret(text) to service_role;
