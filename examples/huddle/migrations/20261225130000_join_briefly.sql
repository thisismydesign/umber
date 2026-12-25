-- Joining holds the list's row, and removing somebody waits for it. As a row of `lists` the answer could be embedded
-- from, which let a member keep that row for as long as they liked.
drop function public.join_list(text);
create function public.join_list(code text) returns table (id uuid, name text)
language sql security definer set search_path = '' rows 1
as $$
  insert into public.members (list_id, user_id)
    select l.id, auth.uid() from public.lists l where l.invite_code = code for share on conflict do nothing;
  select l.id, l.name from public.lists l where l.invite_code = code;
$$;
revoke all on function public.join_list(text) from public, anon;
grant execute on function public.join_list(text) to authenticated, service_role;
