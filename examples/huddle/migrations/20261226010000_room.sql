-- Where a list's members meet: a private channel, `list:<room>`. Whoever is removed or leaves has the old room's name,
-- and may even still be in it, so the others get a new one.
alter table public.lists add column room uuid not null default gen_random_uuid();

create function public.in_the_room() returns boolean
language sql stable security definer set search_path = pg_catalog, pg_temp
as $$
  select exists (
    select from public.members join public.lists on lists.id = list_id
    where user_id = auth.uid() and 'list:' || room = realtime.topic()
  ) and public.has_used_factor()
$$;
revoke all on function public.in_the_room() from public, anon;
grant execute on function public.in_the_room() to authenticated;
create policy "members hear each other" on realtime.messages
  for select to authenticated using (public.in_the_room());
create policy "members speak to each other" on realtime.messages
  for insert to authenticated with check (public.in_the_room());

-- The database says that something changed, so nobody has to remember to. What it was is read under the tables' policies.
create function public.tell_the_room() returns trigger
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
declare
  list uuid;
begin
  if tg_table_name = 'comments' then
    select list_id into list from public.tasks where id = new.task_id;
  elsif tg_table_name = 'lists' then
    list := new.id;
  else
    list := coalesce(new.list_id, old.list_id);
  end if;
  perform realtime.send('{}', 'changed', 'list:' || room) from public.lists where id = list;
  return null;
end;
$$;
create trigger tell_the_room after insert or update or delete on public.tasks
  for each row execute function public.tell_the_room();
create trigger tell_the_room after insert on public.comments
  for each row execute function public.tell_the_room();
create trigger tell_the_room after update of name, invite_code on public.lists
  for each row execute function public.tell_the_room();

create function public.change_rooms() returns trigger
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
begin
  perform realtime.send('{}', 'changed', 'list:' || room) from public.lists where id = old.list_id;
  update public.lists set room = gen_random_uuid() where id = old.list_id;
  return null;
end;
$$;
create trigger change_rooms after delete on public.members
  for each row execute function public.change_rooms();
revoke all on function public.tell_the_room(), public.change_rooms() from public, anon, authenticated;
