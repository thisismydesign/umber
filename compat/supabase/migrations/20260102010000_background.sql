-- What happens behind the requests: calls to other addresses, webhooks, scheduled jobs.
create extension if not exists pg_net with schema extensions;
create extension if not exists pg_cron;

create table public.signals (
  id bigint generated always as identity primary key,
  name text not null,
  details jsonb,
  at timestamptz not null default clock_timestamp()
);
alter table public.signals enable row level security;
grant all on public.signals to service_role;

create function public.ask(method text, url text, params jsonb, headers jsonb, body jsonb, patience integer)
returns bigint
language sql security invoker
as $$
  select case method
    when 'GET' then net.http_get(url, params, headers, patience)
    when 'POST' then net.http_post(url, body, params, headers, patience)
    when 'DELETE' then net.http_delete(url, params, headers, patience)
  end
$$;
create function public.answer(request bigint) returns jsonb
language sql security definer set search_path = ''
as $$ select to_jsonb(it) from net._http_response it where id = request $$;

create table public.hooked (id integer primary key, body text);
alter table public.hooked enable row level security;
grant all on public.hooked to service_role;
create function public.hook(url text, method text, headers text) returns void
language plpgsql security definer set search_path = ''
as $$
begin
  drop trigger if exists tell on public.hooked;
  execute format('create trigger tell after insert or update or delete on public.hooked for each row
    execute function supabase_functions.http_request(%L, %L, %L, ''{}'', ''5000'')', url, method, headers);
end $$;
-- Where such a trigger tells its story.
create function public.hear(old_record jsonb, record jsonb, type text, "table" text, schema text) returns void
language sql
as $$
  insert into public.signals (name, details)
  values ('hook', jsonb_build_object('old', old_record, 'new', record, 'type', type, 'table', "table", 'schema', schema))
$$;

create function public.schedule(name text, schedule text, command text) returns bigint
language sql security definer set search_path = ''
as $$ select cron.schedule(name, schedule, command) $$;
create function public.unschedule(name text) returns boolean
language sql security definer set search_path = ''
as $$ select cron.unschedule(name) $$;
create function public.pause(name text, active boolean) returns void
language sql security definer set search_path = ''
as $$ select cron.alter_job((select jobid from cron.job where jobname = pause.name), active := pause.active) $$;
create function public.job(name text) returns jsonb
language sql security definer set search_path = ''
as $$ select to_jsonb(it) from cron.job it where jobname = job.name $$;
create function public.runs(job bigint) returns setof jsonb
language sql security definer set search_path = ''
as $$ select to_jsonb(it) from cron.job_run_details it where jobid = job order by runid $$;

revoke all on function public.ask(text, text, jsonb, jsonb, jsonb, integer), public.answer(bigint),
  public.hook(text, text, text), public.hear(jsonb, jsonb, text, text, text), public.schedule(text, text, text),
  public.unschedule(text), public.pause(text, boolean), public.job(text), public.runs(bigint)
  from public, anon, authenticated;
grant execute on function public.ask(text, text, jsonb, jsonb, jsonb, integer), public.answer(bigint),
  public.hook(text, text, text), public.hear(jsonb, jsonb, text, text, text), public.schedule(text, text, text),
  public.unschedule(text), public.pause(text, boolean), public.job(text), public.runs(bigint)
  to service_role;
grant execute on function public.ask(text, text, jsonb, jsonb, jsonb, integer) to anon, authenticated;
