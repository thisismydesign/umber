-- People, the lists they share, and the tasks on them. Whoever is a member of a list sees and changes all of it.

create table public.profiles (
  id uuid primary key references auth.users (id) on delete cascade,
  name text not null check (length(name) between 1 and 60)
);

create function public.make_profile() returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  insert into public.profiles (id, name) values (
    new.id,
    left(coalesce(nullif(trim(new.raw_user_meta_data ->> 'name'), ''), nullif(split_part(new.email, '@', 1), ''), 'Guest'), 60)
  );
  return new;
end;
$$;
create trigger make_profile after insert on auth.users for each row execute function public.make_profile();

create table public.lists (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(name) between 1 and 80),
  owner uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  -- Whoever knows these may join, or read what is due.
  invite_code text not null unique default replace(gen_random_uuid()::text, '-', ''),
  calendar_token text not null unique default replace(gen_random_uuid()::text, '-', ''),
  created_at timestamptz not null default now()
);

create table public.members (
  list_id uuid not null references public.lists (id) on delete cascade,
  user_id uuid not null references public.profiles (id) on delete cascade,
  joined_at timestamptz not null default now(),
  primary key (list_id, user_id)
);
create index on public.members (user_id);

create table public.tasks (
  id uuid primary key default gen_random_uuid(),
  list_id uuid not null references public.lists (id) on delete cascade,
  title text not null check (length(title) between 1 and 200),
  notes text not null default '' check (length(notes) <= 5000),
  done boolean not null default false,
  due date,
  assignee uuid references public.profiles (id) on delete set null,
  created_by uuid default auth.uid() references public.profiles (id) on delete set null,
  -- The object's name in the `photos` bucket; only the list's own, since clearing it removes the object.
  photo text check (starts_with(photo, list_id::text || '/')),
  created_at timestamptz not null default now(),
  search tsvector generated always as (to_tsvector('simple', title || ' ' || notes)) stored
);
create index on public.tasks (list_id, created_at);
create index on public.tasks using gin (search);

create table public.comments (
  id bigint generated always as identity primary key,
  task_id uuid not null references public.tasks (id) on delete cascade,
  author uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  body text not null check (length(body) between 1 and 2000),
  created_at timestamptz not null default now()
);
create index on public.comments (task_id, id);

-- Policies ask these, which look past the policies of `members` themselves.
create function public.is_member(list uuid) returns boolean
language sql stable security definer set search_path = ''
as $$ select exists (select from public.members where list_id = list and user_id = auth.uid()) $$;
create function public.owns(list uuid) returns boolean
language sql stable security definer set search_path = ''
as $$ select exists (select from public.lists where id = list and owner = auth.uid()) $$;
create function public.shares_a_list_with(person uuid) returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (
    select from public.members mine join public.members theirs using (list_id)
    where mine.user_id = auth.uid() and theirs.user_id = person
  )
$$;
create function public.owns_photo_folder(object text) returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (
    select from public.members where user_id = auth.uid() and list_id::text = split_part(object, '/', 1)
  )
$$;

create function public.join_owner() returns trigger
language plpgsql security definer set search_path = ''
as $$ begin insert into public.members (list_id, user_id) values (new.id, new.owner); return new; end $$;
create trigger join_owner after insert on public.lists for each row execute function public.join_owner();

create function public.join_list(code text) returns setof public.lists
language sql security definer set search_path = '' rows 1
as $$
  insert into public.members (list_id, user_id)
    select id, auth.uid() from public.lists where invite_code = code for share on conflict do nothing;
  select * from public.lists where invite_code = code;
$$;

-- Whoever had the old invitation or calendar address has nothing.
create function public.renew_links(list uuid) returns void
language sql security definer set search_path = ''
as $$
  update public.lists set
    invite_code = replace(gen_random_uuid()::text, '-', ''),
    calendar_token = replace(gen_random_uuid()::text, '-', '')
  where id = list and owner = auth.uid();
$$;

-- In this order and together, or somebody asking to join in a loop is back before the old invitation ends.
create function public.remove_member(list uuid, person uuid) returns void
language sql set search_path = ''
as $$
  select public.renew_links(list);
  delete from public.members where list_id = list and user_id = person;
$$;

-- A computed column: `select=*,progress`.
create function public.progress(public.lists) returns jsonb
language sql stable set search_path = ''
as $$
  select jsonb_build_object('done', count(*) filter (where done), 'all', count(*))
  from public.tasks where list_id = $1.id
$$;

alter table public.profiles enable row level security;
alter table public.lists enable row level security;
alter table public.members enable row level security;
alter table public.tasks enable row level security;
alter table public.comments enable row level security;

create policy "people see those they share a list with" on public.profiles
  for select to authenticated using (id = auth.uid() or public.shares_a_list_with(id));
create policy "people name themselves" on public.profiles
  for update to authenticated using (id = auth.uid()) with check (id = auth.uid());
create policy "members see a list" on public.lists
  for select to authenticated using (owner = auth.uid() or public.is_member(id));
create policy "anyone starts a list" on public.lists
  for insert to authenticated with check (owner = auth.uid());
create policy "owners rename a list" on public.lists
  for update to authenticated using (owner = auth.uid()) with check (owner = auth.uid());
create policy "owners remove a list" on public.lists
  for delete to authenticated using (owner = auth.uid());
create policy "members see each other" on public.members
  for select to authenticated using (public.is_member(list_id));
-- An owner removes anyone else, and stays.
create policy "members leave" on public.members
  for delete to authenticated using (case when public.owns(list_id) then user_id <> auth.uid() else user_id = auth.uid() end);
create policy "members keep the tasks" on public.tasks
  for all to authenticated using (public.is_member(list_id)) with check (public.is_member(list_id));
create policy "members read the comments" on public.comments
  for select to authenticated using (exists (select from public.tasks where id = task_id));
create policy "members comment as themselves" on public.comments
  for insert to authenticated
  with check (author = auth.uid() and exists (select from public.tasks where id = task_id));

grant select, update (name) on public.profiles to authenticated;
grant select, insert (name), update (name), delete on public.lists to authenticated;
grant select, delete on public.members to authenticated;
grant select, delete, insert (id, list_id, title, notes, due, assignee, photo),
  update (title, notes, done, due, assignee, photo) on public.tasks to authenticated;
grant select, insert (task_id, body) on public.comments to authenticated;
grant all on all tables in schema public to service_role;
revoke all on all functions in schema public from public, anon;
grant execute on function public.is_member(uuid), public.owns(uuid), public.renew_links(uuid), public.remove_member(uuid, uuid), public.shares_a_list_with(uuid), public.owns_photo_folder(text),
  public.join_list(text), public.progress(public.lists) to authenticated, service_role;

insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('photos', 'photos', false, 10485760, '{image/png,image/jpeg,image/webp,image/gif}');
-- Named `<list>/<file>`.
create policy "members keep the photos" on storage.objects
  for all to authenticated
  using (bucket_id = 'photos' and public.owns_photo_folder(name))
  with check (bucket_id = 'photos' and public.owns_photo_folder(name));
