-- A list's page watches its tasks and their comments themselves, so nothing has to tell the room of those. What else
-- changes, a list and who is on it, the room still hears.
alter publication supabase_realtime add table public.tasks, public.comments;
drop trigger tell_the_room on public.tasks;
drop trigger tell_the_room on public.comments;
create or replace function public.tell_the_room() returns trigger
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
begin
  -- Of a list, or of its keys.
  perform realtime.send('{}', 'changed', 'list:' || room) from public.lists
    where id = coalesce(to_jsonb(new) ->> 'list_id', to_jsonb(new) ->> 'id')::uuid;
  return null;
end;
$$;
-- Of a task that is gone, only what identifies it is known, which has to be enough to tell whose list it was on.
create unique index tasks_on_a_list on public.tasks (list_id, id);
alter table public.tasks replica identity using index tasks_on_a_list;
