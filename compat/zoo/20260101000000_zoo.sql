-- One of everything the REST API's description has to put into words, and data to ask about.

comment on schema public is 'A zoo.
With a second line.';
create type public.mood as enum ('happy', 'sad');
create type public.point as (x integer, y integer);
create domain public.short_text as text check (length(value) < 10);
create domain public.positive as integer check (value > 0);

create table public.keepers (
  id smallint primary key,
  name varchar(40) not null default 'someone',
  code char(3) default 'abc'
);
comment on table public.keepers is 'People who feed the animals.
They come early.';

create table public.animals (
  id bigserial primary key,
  keeper_id smallint not null references public.keepers (id),
  deputy_id smallint constraint animals_deputy_fkey references public.keepers (id),
  name text not null default 'nameless',
  "odd Name" text default 'it''s',
  weight numeric(6, 2) default 1.5,
  height real,
  speed double precision default '-2'::integer,
  legs integer default 4,
  tame boolean not null default true,
  mood public.mood default 'happy',
  moods public.mood[],
  tags text[] default '{}',
  scores integer[],
  grid integer[][],
  born date default '2020-01-01',
  seen timestamptz default now(),
  woke timestamp,
  feeds time,
  nap interval,
  data jsonb default '{}',
  raw json,
  photo bytea,
  home inet,
  stay daterange,
  place public.point,
  nick public.short_text,
  rank public.positive,
  token uuid default gen_random_uuid(),
  search tsvector,
  flags bit(4),
  label varchar,
  docs jsonb[],
  quoted text default 'say "hi"',
  slashed text default E'a\\b',
  blank text default '',
  big bigint default 9,
  doubled integer generated always as (legs * 2) stored
);
comment on column public.animals.name is 'What it answers to';
comment on column public.animals.keeper_id is 'Who feeds it';

create table public.visits (
  animal_id bigint references public.animals (id) on delete cascade,
  day date,
  visitors integer not null default 0,
  primary key (animal_id, day)
);
create table public.notes (
  animal_id bigint,
  day date,
  line integer,
  body text,
  primary key (animal_id, day, line),
  foreign key (animal_id, day) references public.visits (animal_id, day)
);
create table public.nothing_unique (a integer, b text);
create table public.underscored (_id integer primary key, _data jsonb, plain text);
-- A column of each kind that a filter has to be read as.
create domain public.label as text;
create table public.typed (
  id integer primary key,
  at timestamptz, stamp timestamp, hour time, zoned timetz, day date, span interval,
  mood public.mood, moods public.mood[], label public.label, name varchar(10), code char(3),
  ratio double precision, small real, price numeric(10,2), big bigint, tame boolean,
  bits bit(5), more_bits varbit, raw bytea, key uuid, home inet, tags text[], counts integer[],
  stay tstzrange, doc jsonb, "order" integer
);
-- Some of its columns may be read, and one is of a kind few programs know.
create table public.parcels (
  id integer primary key, keeper_id smallint references public.keepers (id),
  open text, shut text, spans int4multirange, weight real
);
create table public.hidden (id integer primary key);
create table public.read_only (id integer primary key);

create view public.tame_animals as select id, name, keeper_id, legs from public.animals where tame;
comment on view public.tame_animals is 'Safe to pet';
create view public.legs_by_keeper as
  select keeper_id, count(*) as animals, sum(legs) as legs from public.animals group by keeper_id;
create materialized view public.census as select count(*) as total from public.animals;

-- What the description may not say, and what it says another way.
create schema offstage;
create table offstage.vets (id integer primary key);
create table offstage.wards (id integer primary key);
create table public.checkups (
  id integer primary key references offstage.vets (id),
  ward integer references offstage.wards (id),
  keeper smallint references public.keepers (id)
);
create view public.wards_b as select id from offstage.wards;
create view public.wards_a as select id from offstage.wards;
create view public.ward_visits as select id, ward from public.checkups;
-- A relationship of this name stands in for the foreign key.
create function public.keepers(public.checkups) returns setof public.keepers rows 1
language sql stable as $$ select * from public.keepers where id = $1.keeper $$;
create table public.bare ();
create view public.guestbook as select distinct body from public.notes;
create function public.sign_guestbook() returns trigger language plpgsql as $$ begin return new; end $$;
create trigger sign instead of insert on public.guestbook for each row execute function public.sign_guestbook();

create function public.full_name(public.animals) returns text
language sql stable as $$ select $1.name || ' the ' || coalesce($1.mood::text, 'calm') $$;
create function public.deputy_of(public.animals) returns setof public.keepers rows 1
language sql stable as $$ select * from public.keepers where id = $1.deputy_id $$;

create function public.feed(animal bigint, food text default 'hay', amounts integer[] default '{1,2}', extra jsonb default null)
returns text language sql as $$ select food || ' for ' || animal $$;
comment on function public.feed is 'Feeds one animal.
It says what it ate.';
create function public.sum_of(variadic numbers integer[]) returns integer
language sql immutable as $$ select sum(n)::integer from unnest(numbers) n $$;
create function public.of_mood(wanted public.mood) returns setof public.animals
language sql stable as $$ select * from public.animals where mood = wanted order by id $$;
create function public.bounds(out low integer, out high integer)
language sql stable as $$ select min(legs), max(legs) from public.animals $$;
create function public.now_ish() returns timestamptz language sql stable as $$ select '2026-01-01 00:00+00'::timestamptz $$;
create function public.echo(jsonb) returns jsonb language sql immutable as $$ select $1 $$;
create function public.overloaded(a integer) returns text language sql immutable as $$ select 'one' $$;
create function public.overloaded(a integer, b integer) returns text language sql immutable as $$ select 'two' $$;
create function public.legs_table(min integer) returns table (name text, legs integer)
language sql stable as $$ select name, legs from public.animals where legs >= min order by id $$;
create function public.fails(code text) returns void language plpgsql as $$
begin raise sqlstate 'PT418' using message = code, detail = 'short', hint = 'stout'; end $$;
create function public.stable_mix(ids integer[], doc jsonb, docs jsonb[], flag boolean, code char(3), num numeric, moods public.mood[], at timestamptz default now())
returns integer language sql stable as $$ select 1 $$;
create function public.trigger_only() returns trigger language plpgsql as $$ begin return new; end $$;
create procedure public.tidy(days integer) language sql as $$ select 1 $$;

grant select, insert, update, delete on all tables in schema public to anon, authenticated, service_role;
grant usage on all sequences in schema public to anon, authenticated, service_role;
revoke all on public.hidden from anon, authenticated, service_role;
revoke select on public.parcels from anon, authenticated, service_role;
grant select (id, keeper_id, open, spans, weight) on public.parcels to anon, authenticated, service_role;
revoke insert, update, delete on public.read_only from anon, authenticated, service_role;

insert into public.keepers (id, name) values (1, 'Ada'), (2, 'Bob'), (3, 'Eve');
-- The same on both databases.
alter table public.animals alter token set default '00000000-0000-4000-8000-000000000000', alter seen set default '2026-01-01 00:00+00';
insert into public.animals (id, keeper_id, deputy_id, name, legs, tame, mood, tags, scores, weight, born, data, stay, search) values
  (1, 1, 2, 'Rex', 4, true, 'happy', '{big,loud}', '{1,2,3}', 30.25, '2019-05-01', '{"diet": {"main": "meat"}, "n": 5, "toys": ["ball", "bone"]}', '[2026-01-01,2026-02-01)', to_tsvector('english', 'a loud dog barking')),
  (2, 1, null, 'Tom', 4, false, 'sad', '{small}', '{4}', 4.5, '2021-07-01', '{"diet": {"main": "fish"}, "n": 10}', '[2026-03-01,2026-04-01)', to_tsvector('english', 'a quiet cat')),
  (3, 2, 1, 'Bird, "Tweety"', 2, true, null, '{small,loud}', null, 0.1, null, '{"n": null}', null, null);
select setval('public.animals_id_seq', 10);
insert into public.visits values (1, '2026-01-01', 5), (1, '2026-01-02', 7), (2, '2026-01-01', 2);
insert into public.notes values (1, '2026-01-01', 1, 'sunny'), (1, '2026-01-01', 2, 'busy');
insert into public.nothing_unique values (1, 'x'), (1, 'x'), (2, null);
insert into public.read_only values (1);
insert into public.parcels
  select n, nullif(n % 4, 0), 'o' || n % 3, 's' || n, int4multirange(int4range(9 - n, 10)), n * 1.1 from generate_series(1, 8) n;
insert into public.typed
  select n, '2026-01-01 10:00+00'::timestamptz + n * interval '1 day', '2026-01-01 10:00'::timestamp + n * interval '1 day',
    time '10:00' + n * interval '1 minute', timetz '10:00+02', date '2026-01-01' + n, n * interval '1 day',
    (array['happy', 'sad'])[n % 2 + 1]::public.mood, array['happy']::public.mood[], 'l' || n, 'n' || n, 'c' || n,
    n * 1.5, n * 0.5, n * 1.25, 9007199254740992 + n, n % 2 = 0, n::bit(5), n::bit(3)::varbit,
    decode('0' || n, 'hex'), ('00000000-0000-4000-8000-00000000000' || n)::uuid, ('10.0.0.' || n)::inet,
    array['t' || n], array[n, 1], tstzrange('2026-01-01', '2026-02-01'), jsonb_build_object('n', n), 10 - n
  from generate_series(1, 9) n;
insert into public.underscored values (1, '{"k": "a"}', 'x'), (2, '{"k": "b"}', 'y');
refresh materialized view public.census;
