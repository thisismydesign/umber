-- Whoever has an authenticator uses it: until then their session sees and changes nothing.

create function public.has_used_factor() returns boolean
language sql stable security definer set search_path = ''
as $$
  select coalesce(auth.jwt() ->> 'aal' = 'aal2', false) or not exists (
    select from auth.mfa_factors where user_id = auth.uid() and status = 'verified'
  )
$$;
revoke all on function public.has_used_factor() from public, anon;
grant execute on function public.has_used_factor() to authenticated, service_role;

create policy "second factor" on public.profiles as restrictive
  for all to authenticated using ((select public.has_used_factor()));
create policy "second factor" on public.lists as restrictive
  for all to authenticated using ((select public.has_used_factor()));
create policy "second factor" on public.members as restrictive
  for all to authenticated using ((select public.has_used_factor()));
create policy "second factor" on public.tasks as restrictive
  for all to authenticated using ((select public.has_used_factor()));
create policy "second factor" on public.comments as restrictive
  for all to authenticated using ((select public.has_used_factor()));
create policy "second factor" on storage.objects as restrictive
  for all to authenticated using (bucket_id <> 'photos' or (select public.has_used_factor()));

-- These look past the policies.
create or replace function public.join_list(code text) returns table (id uuid, name text)
language sql security definer set search_path = '' rows 1
as $$
  insert into public.members (list_id, user_id)
    select l.id, auth.uid() from public.lists l
    where l.invite_code = code and public.has_used_factor() for share on conflict do nothing;
  select l.id, l.name from public.lists l where l.invite_code = code and public.has_used_factor();
$$;
create or replace function public.renew_links(list uuid) returns void
language sql security definer set search_path = ''
as $$
  update public.lists set
    invite_code = replace(gen_random_uuid()::text, '-', ''),
    calendar_token = replace(gen_random_uuid()::text, '-', '')
  where id = list and owner = auth.uid() and public.has_used_factor();
$$;
