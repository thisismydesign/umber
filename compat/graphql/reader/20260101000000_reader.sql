-- Types from places the caller may not see, for a role that can only read.

comment on schema public is '@graphql({"inflect_names": true, "introspection": true})';
create extension if not exists citext with schema extensions;
create schema elsewhere;
grant usage on schema elsewhere to anon, service_role;
create type elsewhere.mood as enum ('happy', 'sad');
create schema locked;
create type locked.secret as enum ('a');
create type public.unusable as enum ('b');
revoke all on type public.unusable from public;

create table public.oddity (
  id integer primary key,
  word extensions.citext,
  mood elsewhere.mood,
  moods elsewhere.mood[],
  hidden text,
  secrets locked.secret[],
  unusables public.unusable[]
);
insert into public.oddity (id, word, mood, moods) values (1, 'Word', 'sad', '{happy,sad}');
create table public.word (word text primary key);
comment on table public.word is '@graphql({"aggregate": {"enabled": true}})';
grant select on public.oddity, public.word to anon, service_role;
