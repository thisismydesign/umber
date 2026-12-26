-- Tables whose changes clients watch: one that everybody may read, and one where a row is its owner's.
create table public.readings (id int primary key, room text not null, value numeric(6, 2), at timestamptz, tags text[]);
alter table public.readings replica identity full;
grant select on public.readings to anon, authenticated;
create table public.letters (id int primary key, owner uuid not null, body text, hidden text);
alter table public.letters enable row level security;
create policy "owners read" on public.letters for select to authenticated using (owner = auth.uid());
revoke all on public.letters from anon, authenticated;
grant select (id, owner, body) on public.letters to authenticated;
grant all on public.readings, public.letters to service_role;
alter publication supabase_realtime add table public.readings, public.letters;
