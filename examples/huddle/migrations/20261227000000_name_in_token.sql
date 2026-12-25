-- The name somebody goes by, in their token, so that a page can greet them before it has asked for anything. Auth calls
-- this for every token when FERRUMBASE_HOOK_CUSTOM_ACCESS_TOKEN names it.
create function public.name_in_token(event jsonb) returns jsonb
language sql stable security definer set search_path = ''
as $$
  select jsonb_set(event, '{claims,name}', to_jsonb(
    coalesce((select p.name from public.profiles p where p.id = (event ->> 'user_id')::uuid), 'Guest')
  ));
$$;
revoke execute on function public.name_in_token from public, anon, authenticated;
grant usage on schema public to supabase_auth_admin;
grant execute on function public.name_in_token to supabase_auth_admin;
