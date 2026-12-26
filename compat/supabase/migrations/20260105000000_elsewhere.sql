-- What migrations name that is Supabase's own: extensions, roles, and Storage's functions.
create extension if not exists pgjwt with schema extensions;
create extension if not exists pg_graphql with schema graphql;
comment on extension pg_graphql is 'pg_graphql: GraphQL support';
grant usage on schema graphql_public to anon, authenticated, service_role;
do $$
begin
  if to_regnamespace('cron') is null then
    create extension pg_cron;
  end if;
end $$;
grant select on public.lists to supabase_read_only_user;

create function public.token(claims json, secret text, algorithm text) returns jsonb
language sql set search_path = ''
as $$
  select jsonb_build_object('token', token, 'header', header, 'payload', payload, 'valid', valid)
  from (select extensions.sign(claims, secret, algorithm) as token) it, extensions.verify(token, secret, algorithm)
$$;

create function public.files_by_search(prefix text, bucket text, options jsonb) returns jsonb
language sql security definer set search_path = ''
as $$
  select jsonb_agg(to_jsonb(it) - '{updated_at,created_at,last_accessed_at,version,id}'::text[])
  from storage.search(
    prefix, bucket, (options ->> 'limit')::integer, 1, coalesce((options ->> 'offset')::integer, 0),
    coalesce(options ->> 'search', ''), coalesce(options ->> 'column', 'name'), coalesce(options ->> 'order', 'asc')
  ) it
$$;
create function public.files_by_page(prefix text, bucket text, options jsonb) returns jsonb
language sql security definer set search_path = ''
as $$
  select jsonb_agg(jsonb_build_array(key, name, id is null))
  from storage.search_v2(
    prefix, bucket, (options ->> 'limit')::integer, coalesce((options ->> 'level')::integer, 1),
    coalesce(options ->> 'after', ''), coalesce(options ->> 'order', 'asc')
  )
$$;
create function public.bucket_size(bucket text) returns bigint
language sql security definer set search_path = ''
as $$ select size from storage.get_size_by_bucket() where bucket_id = bucket $$;
create function public.forget_files(bucket text) returns void
language sql security definer set search_path = ''
as $$ delete from storage.objects where bucket_id = bucket $$;
revoke all on function public.files_by_search(text, text, jsonb), public.files_by_page(text, text, jsonb),
  public.bucket_size(text), public.forget_files(text) from public, anon, authenticated;
grant execute on function public.files_by_search(text, text, jsonb), public.files_by_page(text, text, jsonb),
  public.bucket_size(text), public.forget_files(text) to service_role;

insert into storage.buckets (id, name) values ('names', 'names'), ('names only', 'names only') on conflict do nothing;
create policy "names may be read" on storage.objects for select to authenticated
  using (bucket_id = 'names only' and storage.allow_any_operation(array['object.list', 'storage.object.list_v2']));
create policy "one way in" on storage.objects for insert to authenticated
  with check (bucket_id = 'names only' and storage.allow_only_operation('object.upload'));
