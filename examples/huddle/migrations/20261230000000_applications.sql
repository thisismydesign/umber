-- An application that somebody lets in, as Postcard is, reads their lists and changes nothing.

create function public.is_person() returns boolean
language sql stable set search_path = ''
as $$ select auth.jwt() ->> 'client_id' is null $$;
revoke all on function public.is_person() from public, anon;
grant execute on function public.is_person() to authenticated, service_role;

do $$
declare
  target regclass;
begin
  foreach target in array '{public.profiles,public.lists,public.members,public.tasks,public.comments,storage.objects,realtime.messages}'::regclass[] loop
    execute format('create policy "applications add nothing" on %s as restrictive
      for insert to authenticated with check ((select public.is_person()))', target);
    execute format('create policy "applications change nothing" on %s as restrictive
      for update to authenticated using ((select public.is_person()))', target);
    execute format('create policy "applications remove nothing" on %s as restrictive
      for delete to authenticated using ((select public.is_person()))', target);
  end loop;
end;
$$;

-- What lets anybody in who knows it, so an application is not shown it. That takes a table: policies hide rows.
create table public.list_keys (
  list_id uuid primary key references public.lists (id) on delete cascade,
  invite_code text not null unique default replace(gen_random_uuid()::text, '-', ''),
  calendar_token text not null unique default replace(gen_random_uuid()::text, '-', '')
);
insert into public.list_keys select id, invite_code, calendar_token from public.lists;
alter table public.list_keys enable row level security;
create policy "members see them, and no application" on public.list_keys for select to authenticated
  using (public.is_member(list_id) and (select public.has_used_factor()) and (select public.is_person()));
revoke all on public.list_keys from anon, authenticated;
grant select on public.list_keys to authenticated;
grant all on public.list_keys to service_role;

drop trigger tell_the_room on public.lists;
alter table public.lists drop invite_code, drop calendar_token;
create trigger tell_the_room after update of name on public.lists
  for each row execute function public.tell_the_room();
create trigger tell_the_room after update on public.list_keys
  for each row execute function public.tell_the_room();

create function public.make_keys() returns trigger
language plpgsql security definer set search_path = ''
as $$ begin insert into public.list_keys (list_id) values (new.id); return new; end $$;
revoke all on function public.make_keys() from public, anon, authenticated;
create trigger make_keys after insert on public.lists for each row execute function public.make_keys();

-- These look past the policies.
create or replace function public.join_list(code text) returns table (id uuid, name text)
language sql security definer set search_path = '' rows 1
as $$
  insert into public.members (list_id, user_id)
    select k.list_id, auth.uid() from public.list_keys k
    where k.invite_code = code and public.has_used_factor() and public.is_person() for share on conflict do nothing;
  select l.id, l.name from public.lists l join public.list_keys k on k.list_id = l.id
    where k.invite_code = code and public.has_used_factor() and public.is_person();
$$;
create or replace function public.renew_links(list uuid) returns void
language sql security definer set search_path = ''
as $$
  update public.list_keys set
    invite_code = replace(gen_random_uuid()::text, '-', ''),
    calendar_token = replace(gen_random_uuid()::text, '-', '')
  where list_id = list and public.owns(list) and public.has_used_factor() and public.is_person();
$$;
