-- Roles belong to the whole cluster, so they may exist already. The names and attributes are Supabase's.
do $$
declare
  role record;
begin
  for role in
    select * from (values
      ('postgres', 'nologin createrole createdb bypassrls'),
      ('anon', 'nologin noinherit'),
      ('authenticated', 'nologin noinherit'),
      ('service_role', 'nologin noinherit bypassrls'),
      ('authenticator', 'login noinherit'),
      ('supabase_auth_admin', 'login noinherit'),
      -- Runs jobs, and may do nothing else.
      ('ferrumbase_cron', 'login noinherit'),
      ('supabase_storage_admin', 'nologin noinherit'),
      ('supabase_realtime_admin', 'nologin noinherit'),
      ('supabase_replication_admin', 'nologin noinherit replication'),
      ('supabase_admin', 'nologin noinherit'),
      ('supabase_functions_admin', 'nologin noinherit'),
      ('dashboard_user', 'nologin noinherit'),
      -- For migrations that name them. They have no rights here.
      ('pgbouncer', 'nologin noinherit'),
      ('supabase_etl_admin', 'nologin noinherit'),
      ('supabase_privileged_role', 'nologin noinherit'),
      ('supabase_read_only_user', 'nologin noinherit')
    ) as wanted (name, attributes)
    where not exists (select from pg_catalog.pg_roles where rolname = wanted.name)
  loop
    execute format('create role %I %s', role.name, role.attributes);
  end loop;
end;
$$;

grant anon, authenticated, service_role to authenticator;

-- What a job leaves behind runs as this one, which may change itself like any other.
alter role ferrumbase_cron login noinherit connection limit -1 valid until 'infinity';
alter role ferrumbase_cron reset all;
do $$
begin
  execute format('alter role ferrumbase_cron in database %I reset all', current_database());
end $$;

-- A stray query from a client must not hold a connection for long.
alter role anon set statement_timeout = '3s';
alter role authenticated set statement_timeout = '8s';
alter role authenticator set statement_timeout = '8s';
alter role authenticator set lock_timeout = '8s';
alter role supabase_auth_admin set search_path = auth;
alter role supabase_auth_admin set idle_in_transaction_session_timeout = '60s';
