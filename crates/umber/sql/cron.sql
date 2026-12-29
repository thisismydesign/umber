-- pg_cron's functions and tables, for a PostgreSQL without it. The server runs the jobs.
create schema if not exists cron;
do $$
declare
  left_over record;
begin
  -- Of a schema that somebody dropped.
  if to_regclass('cron.job') is null then
    drop table if exists umber.cron_due, umber.cron_running, umber.cron_reboot;
    for left_over in
      select oid::regprocedure as signature from pg_catalog.pg_proc
      where pronamespace = 'umber'::regnamespace and proname ~ '^cron_as_\d+$'
    loop
      execute format('drop function %s', left_over.signature);
    end loop;
  end if;
end $$;
create sequence if not exists cron.jobid_seq;
create sequence if not exists cron.runid_seq;
create table if not exists cron.job (
  jobid bigint primary key default nextval('cron.jobid_seq'),
  schedule text not null,
  command text not null,
  nodename text not null default 'localhost',
  nodeport integer not null default current_setting('port')::integer,
  database text not null default current_database(),
  username text not null default current_user,
  active boolean not null default true,
  jobname text,
  constraint jobname_username_uniq unique (jobname, username)
);
create table if not exists cron.job_run_details (
  jobid bigint,
  runid bigint primary key default nextval('cron.runid_seq'),
  job_pid integer,
  database text,
  username text,
  command text,
  status text,
  return_message text,
  start_time timestamptz,
  end_time timestamptz
);
create index if not exists job_run_details_jobid on cron.job_run_details (jobid, runid);
-- The last time each job was due, which one server among several takes for itself. They take turns by locking it, so
-- nothing else is to touch it, not even a job's end: whoever ends one might be in no hurry to commit.
create table if not exists umber.cron_due (
  jobid bigint primary key,
  due timestamptz not null
);
-- When PostgreSQL had started as each `@reboot` job was made or switched on: later starts are what it waits for.
create table if not exists umber.cron_reboot (
  jobid bigint primary key,
  since timestamptz not null
);

-- The numbers a field stands for, or null when it is not one.
create or replace function cron._numbers(field text, least_ integer, most integer, names text[]) returns integer[]
language plpgsql immutable strict set search_path = pg_catalog, pg_temp
as $$
declare
  part text;
  said text[];
  first integer;
  last integer;
  numbers integer[] := '{}';
begin
  foreach part in array string_to_array(lower(field), ',') loop
    said := regexp_match(part, '^(?:(\*)|(\d{1,2}|[a-z]{3})(?:-(\d{1,2}|[a-z]{3}))?)(?:/(\d{1,4}))?$');
    -- A step needs a range to go through.
    if said is null or said[4]::integer = 0 or said[1] is null and said[3] is null and said[4] is not null then
      return null;
    end if;
    first := case
      when said[1] is not null then least_
      when said[2] ~ '\d' then said[2]::integer
      else array_position(names, said[2]) - 1 + least_
    end;
    last := case
      when said[1] is not null then most
      when said[3] is null then first
      when said[3] ~ '\d' then said[3]::integer
      else array_position(names, said[3]) - 1 + least_
    end;
    if first is null or last is null or least(first, last) < least_ or greatest(first, last) > most then
      return null;
    end if;
    numbers := numbers || array(select generate_series(first, last, coalesce(said[4]::integer, 1)));
  end loop;
  return numbers;
end $$;

-- When a schedule is due, for the server to reckon with.
create or replace function cron._times(schedule text) returns jsonb
language plpgsql immutable strict set search_path = pg_catalog, pg_temp
as $$
declare
  said text := btrim(schedule, E' \t\n');
  field text[];
  minutes integer[];
  hours integer[];
  days integer[];
  months integer[];
  weekdays integer[];
begin
  if said ~* '^0*([1-9]|[1-5]\d)\s+seconds?$' then
    return jsonb_build_object('every', substring(said from '\d+')::integer);
  elsif lower(said) = '@reboot' then
    return '{"reboot": true}';
  end if;
  said := case lower(said)
    when '@yearly' then '0 0 1 1 *'
    when '@annually' then '0 0 1 1 *'
    when '@monthly' then '0 0 1 * *'
    when '@weekly' then '0 0 * * 0'
    when '@daily' then '0 0 * * *'
    when '@midnight' then '0 0 * * *'
    when '@hourly' then '0 * * * *'
    else said
  end;
  field := regexp_split_to_array(said, '\s+');
  minutes := cron._numbers(field[1], 0, 59, '{}');
  hours := cron._numbers(field[2], 0, 23, '{}');
  -- The last day of a month, whichever that is.
  days := case when field[3] = '$' then '{}' else cron._numbers(field[3], 1, 31, '{}') end;
  months := cron._numbers(field[4], 1, 12, '{jan,feb,mar,apr,may,jun,jul,aug,sep,oct,nov,dec}');
  weekdays := cron._numbers(field[5], 0, 7, '{sun,mon,tue,wed,thu,fri,sat}');
  if num_nulls(minutes, hours, days, months, weekdays) > 0 then
    raise 'invalid schedule: %', schedule
      using hint = 'Use cron format (e.g. 5 4 * * *), or interval format ''[1-59] seconds''';
  end if;
  return jsonb_build_object(
    'minutes', minutes, 'hours', hours, 'days', days, 'months', months, 'weekdays', weekdays,
    'last_day', field[3] = '$',
    -- With both a day of the month and one of the week, either will do.
    'both', field[3] like '*%' or field[5] like '*%'
  );
end $$;

-- Runs as whoever changes a job, whom row security may not hold back.
create or replace function cron._check() returns trigger
language plpgsql set search_path = pg_catalog, pg_temp
as $$
begin
  if (tg_op <> 'INSERT' and old.username <> current_user or tg_op <> 'DELETE' and new.username <> current_user)
    and not (select rolsuper from pg_catalog.pg_roles where rolname = current_user)
  then
    raise 'must be superuser to % a job for another role', case tg_op when 'INSERT' then 'create' else 'alter' end
      using errcode = 'insufficient_privilege';
  end if;
  if tg_op = 'DELETE' then
    return old;
  end if;
  perform cron._times(new.schedule);
  -- One of a database that was copied under another name stays as it is.
  if new.database <> current_database() and (tg_op = 'INSERT' or new.database <> old.database) then
    raise 'jobs in another database are not supported by Umber' using errcode = 'feature_not_supported';
  elsif (tg_op = 'INSERT' or (new.nodename, new.nodeport) is distinct from (old.nodename, old.nodeport))
    and (new.nodename not in ('localhost', '127.0.0.1', '::1', '') or new.nodeport <> current_setting('port')::integer)
  then
    raise 'jobs on another server (nodename, nodeport) are not supported by Umber'
      using errcode = 'feature_not_supported';
  elsif new.username is distinct from old.username and to_regrole(quote_ident(new.username)) is null then
    raise 'role "%" does not exist', new.username using errcode = 'undefined_object';
  end if;
  return new;
end $$;

create or replace function umber.cron_changed() returns trigger
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
declare
  -- None when the owner is gone as well.
  door regprocedure := to_regprocedure(
    'umber.cron_as_' || to_regrole(quote_ident(old.username))::oid || '(text, text)'
  );
begin
  perform pg_notify('umber_cron', '');
  -- Or its owner could never be dropped.
  if door is not null and not exists (select from cron.job where username = old.username) then
    execute format('drop function %s', door);
  end if;
  if tg_op = 'DELETE' then
    delete from umber.cron_reboot where jobid = old.jobid;
  elsif (new.schedule, new.active) is distinct from (old.schedule, old.active)
    and cron._times(new.schedule) ? 'reboot'
  then
    insert into umber.cron_reboot (jobid, since) values (new.jobid, pg_postmaster_start_time())
    on conflict (jobid) do update set since = excluded.since;
  end if;
  return null;
end $$;

create or replace trigger check_job before insert or update or delete on cron.job
  for each row execute function cron._check();
create or replace trigger tell_of_job after insert or update or delete on cron.job
  for each row execute function umber.cron_changed();

create or replace function cron.schedule(schedule text, command text) returns bigint
language sql strict set search_path = pg_catalog, pg_temp
as $$ insert into cron.job (schedule, command) values (schedule, command) returning jobid $$;

create or replace function cron.schedule_in_database(
  job_name text, schedule text, command text, database text, username text default null, active boolean default true
) returns bigint
language plpgsql set search_path = pg_catalog, pg_temp
as $$
declare
  id bigint;
begin
  if job_name is null then
    raise 'job_name can not be NULL';
  end if;
  insert into cron.job as job (jobname, schedule, command, database, username, active)
  values (job_name, schedule, command, database, coalesce(username, current_user), active)
  on conflict on constraint jobname_username_uniq do update
    set schedule = excluded.schedule, command = excluded.command, active = excluded.active
  returning job.jobid into id;
  return id;
end $$;

create or replace function cron.schedule(job_name text, schedule text, command text) returns bigint
language plpgsql set search_path = pg_catalog, pg_temp
as $$
declare
  id bigint;
begin
  if job_name is null then
    raise 'job_name can not be NULL';
  end if;
  insert into cron.job as job (jobname, schedule, command) values (job_name, schedule, command)
  on conflict on constraint jobname_username_uniq do update
    set schedule = excluded.schedule, command = excluded.command
  returning job.jobid into id;
  return id;
end $$;

create or replace function cron.alter_job(
  job_id bigint, schedule text default null, command text default null, database text default null,
  username text default null, active boolean default null
) returns void
language plpgsql set search_path = pg_catalog, pg_temp
as $$
begin
  update cron.job as job set
    schedule = coalesce(alter_job.schedule, job.schedule), command = coalesce(alter_job.command, job.command),
    database = coalesce(alter_job.database, job.database), username = coalesce(alter_job.username, job.username),
    active = coalesce(alter_job.active, job.active)
  where job.jobid = job_id;
  if not found then
    raise 'Job % does not exist or you don''t own it', job_id;
  end if;
end $$;

create or replace function cron.unschedule(job_id bigint) returns boolean
language plpgsql strict set search_path = pg_catalog, pg_temp
as $$
begin
  delete from cron.job where jobid = job_id;
  if not found then
    raise 'could not find valid entry for job %', job_id;
  end if;
  return true;
end $$;

create or replace function cron.unschedule(job_name text) returns boolean
language plpgsql strict set search_path = pg_catalog, pg_temp
as $$
begin
  delete from cron.job where jobname = job_name and username = current_user;
  if not found then
    raise 'could not find valid entry for job ''%''', job_name;
  end if;
  return true;
end $$;

-- What the server needs to know, by the database's clock.
create or replace function umber.cron_jobs() returns table (now timestamptz, jobid bigint, times jsonb)
language sql security definer set search_path = pg_catalog, pg_temp
as $$
  select clock_timestamp(), job.jobid, case when times ? 'reboot' then (
    select jsonb_build_object('once', pg_postmaster_start_time()) from umber.cron_reboot before
    where before.jobid = job.jobid and since < pg_postmaster_start_time() and not exists (
      select from umber.cron_due last where last.jobid = job.jobid and due >= pg_postmaster_start_time()
    )
  ) else times end
  from (values (1)) one left join cron.job job on job.active, cron._times(job.schedule) times
$$;

-- A setting as the job's owner would find it on a connection of their own.
create or replace function umber.cron_setting(owner text, wanted text) returns text
language sql stable security definer set search_path = pg_catalog, pg_temp
as $$
  select substr(setting, length(wanted) + 2)
  from pg_catalog.pg_db_role_setting, unnest(setconfig) setting
  where starts_with(setting, wanted || '=') and setrole in (0, to_regrole(quote_ident(owner)))
    and setdatabase in (0, (select oid from pg_catalog.pg_database where datname = current_database()))
  order by setrole = 0, setdatabase = 0 limit 1
$$;

-- Runs under way. `pid` and `since` are of the connection that a run is for: nobody else may do it, and once that is
-- gone it is over.
create table if not exists umber.cron_running (
  runid bigint primary key,
  jobid bigint not null,
  pid integer not null,
  since timestamptz not null,
  begun boolean not null default false
);

-- PostgreSQL has a superuser's function do something with somebody else's rights by way of a function of theirs only.
-- This is what is in it, and it never holds what a job says, since anybody may read it.
create or replace function umber.cron_door_source() returns text
language sql immutable set search_path = pg_catalog, pg_temp
as $source$ select $body$
declare
  done bigint;
begin
  -- Temporary tables come last, or whoever is at the other end could put its own in the way.
  perform set_config('search_path', path || ', pg_temp', true);
  execute command;
  get diagnostics done = row_count;
  -- What waits for the commit is the owner's to do as well.
  set constraints all immediate;
  return done;
end $body$ $source$;

-- Whether the one there is for `owner` is that and no other.
create or replace function umber.cron_door(owner oid) returns boolean
language sql stable security definer set search_path = pg_catalog, pg_temp
as $$
  select exists (
    select from pg_proc join pg_language language on language.oid = prolang
    where pronamespace = 'umber'::regnamespace and proname = 'cron_as_' || owner and proowner = owner
      and prosecdef and lanname = 'plpgsql' and proargtypes = '25 25'::oidvector
      and proconfig = array['search_path=pg_catalog, pg_temp'] and prosrc = umber.cron_door_source()
  )
$$;

-- Takes a run for the server's connection `pid`, unless another one has it, or the job is still running, or there is no
-- such job now. Says how PostgreSQL would sum its command up, not what that is.
create or replace function umber.cron_claim(job bigint, due timestamptz, pid integer)
returns table (run bigint, patience text, word text, several boolean)
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
#variable_conflict use_variable
declare
  it cron.job;
  owner oid;
  door text;
  said text;
begin
  -- Of whom nobody will hear any more. It may have been done, if the connection went as the server was told so.
  with gone as (
    delete from umber.cron_running one where one.jobid = job and not exists (
      select from pg_stat_activity there where there.pid = one.pid and there.backend_start = one.since
    ) returning one.runid
  )
  update cron.job_run_details details
  set status = 'failed', return_message = 'the server went away', end_time = clock_timestamp()
  from gone where details.runid = gone.runid;
  -- From here on nothing waits for what others may hold.
  lock table umber.cron_due in exclusive mode;
  delete from umber.cron_due last where not exists (select from cron.job one where one.jobid = last.jobid);
  if exists (select from umber.cron_running one where one.jobid = job) then
    return;
  end if;
  insert into umber.cron_due as last select one.jobid, due from cron.job one where one.jobid = job and one.active
  on conflict (jobid) do update set due = excluded.due
  -- Or the clock was wrong before.
  where last.due < excluded.due or last.due > clock_timestamp() + interval '1 minute';
  if not found then
    return;
  end if;
  select * into it from cron.job one where one.jobid = job;
  insert into cron.job_run_details (jobid, job_pid, database, username, command, status, start_time)
  values (it.jobid, pid, it.database, it.username, it.command, 'running', clock_timestamp())
  returning runid into run;
  insert into umber.cron_running (runid, jobid, pid, since)
  values (run, job, pid, coalesce((
    select there.backend_start from pg_stat_activity there where there.pid = pid and there.usename = 'umber_cron'
  ), '-infinity'));

  owner := to_regrole(quote_ident(it.username));
  if owner is not null and not umber.cron_door(owner) then
    door := format('umber.%I(text, text)', 'cron_as_' || owner);
    execute format('drop function if exists %s', door);
    execute format(
      'create function umber.%I(command text, path text) returns bigint language plpgsql security definer
         set search_path = pg_catalog, pg_temp as %L', 'cron_as_' || owner, umber.cron_door_source()
    );
    execute format('revoke all on function %s from public', door);
    execute format('alter function %s owner to %I', door, it.username);
  end if;

  said := btrim(it.command, E' \t\r\n;');
  word := upper(substring(said from '^[A-Za-z]*'));
  several := word <> 'DO' and said like '%;%';
  patience := coalesce(umber.cron_setting(it.username, 'statement_timeout'), '0');
  return next;
end $$;

-- Does what the job does, once, on the connection it was claimed for, and says to how many rows. All it goes by is
-- looked at again here, since nothing keeps a job from being changed after it was claimed.
create or replace function umber.cron_run(run bigint) returns bigint
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
#variable_conflict use_variable
declare
  it cron.job;
  owner oid;
  done bigint;
begin
  update umber.cron_running one set begun = true from pg_stat_activity there
  where one.runid = run and not one.begun and one.pid = pg_backend_pid()
    and there.pid = one.pid and there.backend_start = one.since;
  if not found then
    raise 'there is no such run' using errcode = 'insufficient_privilege';
  end if;
  select job.* into it from cron.job job join cron.job_run_details details using (jobid, username, command)
  where details.runid = run and job.active;
  owner := to_regrole(quote_ident(it.username));
  if owner is null or not umber.cron_door(owner) then
    raise 'the job or its owner was changed as it began';
  end if;
  execute format('select umber.%I($1, $2)', 'cron_as_' || owner) into done
  using it.command, coalesce(umber.cron_setting(it.username, 'search_path'), '"$user", public, extensions');
  return done;
end $$;

-- What became of a run, as the server heard it.
create or replace function umber.cron_end(run bigint, status text, message text) returns void
language sql security definer set search_path = pg_catalog, pg_temp
as $$
  with ours as (delete from umber.cron_running where runid = run returning runid)
  update cron.job_run_details details
  set status = cron_end.status, return_message = message, end_time = clock_timestamp()
  from ours where details.runid = ours.runid
$$;

-- For a run that no connection was to be had for.
create or replace function umber.cron_miss(job bigint, due timestamptz, message text) returns void
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
#variable_conflict use_variable
declare
  run bigint := (select claimed.run from umber.cron_claim(job, due, 0) claimed);
begin
  delete from umber.cron_running where runid = run;
  update cron.job_run_details
  set status = 'failed', return_message = message, start_time = due, end_time = clock_timestamp(), job_pid = null
  where runid = run;
end $$;

do $$
begin
  if obj_description('cron'::regnamespace, 'pg_namespace') is null then
    alter table cron.job enable row level security;
    alter table cron.job_run_details enable row level security;
    create policy cron_job_policy on cron.job using (username = current_user);
    create policy cron_job_run_details_policy on cron.job_run_details using (username = current_user);
    -- The schema is the gate. What gets through writes its own jobs only, see `_check`.
    grant usage on schema cron to postgres with grant option;
    grant select, delete on cron.job to public;
    grant insert (schedule, command, database, username, active, jobname),
      update (schedule, command, database, username, active, jobname) on cron.job to public;
    grant select, delete on cron.job_run_details to public;
    grant usage, select on cron.jobid_seq to public;
    grant select on cron.runid_seq to public;
    revoke all on function cron.alter_job(bigint, text, text, text, text, boolean),
      cron.schedule_in_database(text, text, text, text, text, boolean) from public;
    grant execute on all functions in schema cron to postgres with grant option;
    revoke all on function umber.cron_changed(), umber.cron_jobs(), umber.cron_setting(text, text),
      umber.cron_door(oid), umber.cron_door_source(), umber.cron_claim(bigint, timestamptz, integer),
      umber.cron_run(bigint), umber.cron_end(bigint, text, text),
      umber.cron_miss(bigint, timestamptz, text) from public;
    grant execute on function umber.cron_jobs(), umber.cron_claim(bigint, timestamptz, integer),
      umber.cron_end(bigint, text, text), umber.cron_miss(bigint, timestamptz, text) to authenticator;
    grant usage on schema umber to umber_cron;
    grant execute on function umber.cron_run(bigint) to umber_cron;
    comment on schema cron is 'Made by Umber, in place of pg_cron';
  end if;
end $$;
