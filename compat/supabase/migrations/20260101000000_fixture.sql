-- What the black-box tests run against: owner-scoped tables, a parent and its children, functions and buckets.

create extension if not exists "uuid-ossp" with schema extensions;
create type public.mood as enum ('happy', 'sad');

create function public.touch_updated_at() returns trigger
language plpgsql
as $$ begin new.updated_at = now(); return new; end $$;

create table public.lists (
  id uuid primary key default uuid_generate_v4(),
  owner uuid not null references auth.users (id) on delete cascade default auth.uid(),
  title text not null check (length(title) between 1 and 200),
  tags text[] not null default '{}',
  pinned boolean not null default false,
  mood public.mood,
  share_token text unique,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
comment on table public.lists is 'Lists people keep.';
comment on column public.lists.title is 'Shown on the tile';
alter table public.lists enable row level security;
create policy "owner manages lists" on public.lists
  for all to authenticated using (owner = auth.uid()) with check (owner = auth.uid());
create trigger lists_touch before update on public.lists
  for each row execute function public.touch_updated_at();

create table public.items (
  id bigint generated always as identity primary key,
  owner uuid not null references auth.users (id) on delete cascade default auth.uid(),
  list_id uuid not null references public.lists (id) on delete cascade,
  external_id text,
  data jsonb not null default '{}' check (jsonb_typeof(data) = 'object'),
  amount numeric,
  due date,
  unique (owner, external_id)
);
alter table public.items enable row level security;
create policy "owner manages items" on public.items
  for all to authenticated using (owner = auth.uid()) with check (owner = auth.uid());

-- Reached with a secret key only.
create table public.ledger (
  id bigint generated always as identity primary key,
  caller text not null,
  at timestamptz not null default now()
);
alter table public.ledger enable row level security;

grant select, delete on public.lists to authenticated;
grant insert (title, tags, pinned, mood), update (title, tags, pinned, mood) on public.lists to authenticated;
grant select, insert, update, delete on public.items to authenticated;
grant all on all tables in schema public to service_role;
grant all on all sequences in schema public to service_role;

create function public.share_list(list_id uuid) returns setof public.lists
language sql security definer set search_path = '' rows 1
as $$
  update public.lists l set share_token = coalesce(l.share_token, replace(gen_random_uuid()::text, '-', ''))
  where l.id = list_id and l.owner = auth.uid() returning l.*;
$$;
create function public.shared_list(token text) returns table (id uuid, title text, tags text[])
language sql stable security definer set search_path = ''
as $$ select l.id, l.title, l.tags from public.lists l where l.share_token = shared_list.token $$;
create function public.whoami() returns jsonb
language sql stable
as $$ select jsonb_build_object('user', current_user, 'uid', auth.uid(), 'role', auth.role(), 'email', auth.email()) $$;
create function public.add(a integer, b integer default 1) returns integer
language sql immutable as $$ select a + b $$;
create function public.refuse(reason text) returns void
language plpgsql
as $$ begin raise exception using message = reason, errcode = 'check_violation', hint = 'Try again'; end $$;
create function public.put_items(list uuid, entries jsonb) returns void
language sql
as $$ insert into public.items (list_id, data) select list, e from jsonb_array_elements(entries) e $$;

-- Anyone may leave something here; nobody without a secret key reads it.
create table public.suggestions (
  id bigint generated always as identity primary key,
  body text not null,
  at timestamptz not null default now()
);
alter table public.suggestions enable row level security;
grant insert (body) on public.suggestions to anon, authenticated;
grant all on public.suggestions to service_role;
create policy "anyone suggests" on public.suggestions for insert to anon, authenticated with check (body <> '');

-- What an application's trigger sees of somebody new.
create table public.arrivals (id uuid primary key, app_metadata jsonb, user_metadata jsonb);
alter table public.arrivals enable row level security;
grant select on public.arrivals to service_role;
create function public.note_arrival() returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  insert into public.arrivals values (new.id, new.raw_app_meta_data, new.raw_user_meta_data);
  return new;
end $$;
create trigger note_arrival after insert on auth.users for each row execute function public.note_arrival();

revoke all on all functions in schema public from public, anon, authenticated;
grant execute on function public.shared_list(text), public.whoami(), public.add(integer, integer), public.refuse(text)
  to anon, authenticated, service_role;
grant execute on function public.share_list(uuid), public.put_items(uuid, jsonb) to authenticated, service_role;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('images', 'images', false, 1000, '{image/png,image/jpeg}'), ('open', 'open', true, null, null), ('kept', 'kept', false, null, null),
  ('inbox', 'inbox', false, null, null);
-- Policies that read what is said of a file, and with what request it comes.
insert into storage.buckets (id, name) values ('described', 'described'), ('pieces', 'pieces');
create policy "described files" on storage.objects for insert to authenticated with check (
  bucket_id = 'described' and metadata->>'mimetype' = 'text/plain'
  and (metadata->>'contentLength')::int <= 1000 and user_metadata->>'by' = 'ada'
);
create policy "files in pieces" on storage.objects for insert to authenticated
  with check (bucket_id = 'pieces' and storage.operation() like 'storage.tus.upload.%');
-- Drop a file in; nobody without a secret key sees what is there.
create policy "anyone drops files" on storage.objects for insert to anon with check (bucket_id = 'inbox');
create policy "owner manages own images" on storage.objects
  for all to authenticated
  using (bucket_id in ('images', 'kept') and (storage.foldername(name))[1] = auth.uid()::text)
  with check (bucket_id in ('images', 'kept') and (storage.foldername(name))[1] = auth.uid()::text);

-- Supabase answers GraphQL with an extension, which has to be asked for.
do $$
begin
  if exists (select from pg_available_extensions where name = 'pg_graphql') then
    create extension if not exists pg_graphql;
  end if;
end;
$$;
