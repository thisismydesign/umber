-- Types and keys whose names or kinds need care: a name in quotes as Prisma makes them, a schema nobody else may use,
-- and keys that are an enum, a `real` or a `timetz`.

create schema offstage;
create type public.mood as enum ('happy', 'sad');
create type public."OrderStatus" as enum ('NEW', 'PAID', 'it''s "odd"');
create type offstage.size as enum ('small', 'large');
create domain public."Status" as public."OrderStatus";
create type offstage.mood as enum ('happy', 'grim');

create table public."Order" (
  id integer primary key,
  status public."OrderStatus" not null default 'NEW',
  past public."OrderStatus"[] default '{}',
  final public."Status",
  size offstage.size,
  sizes offstage.size[],
  mood offstage.mood,
  codes char(3)[]
);

-- Each key is of a kind that JSON renders otherwise than PostgreSQL compares it.
create table public.kinds (
  mark public.mood unique, weight real unique, hour timetz unique, status public."OrderStatus" unique, size offstage.size unique,
  id integer primary key, title text
);
create table public.things (
  id integer primary key, title text,
  by_mark public.mood references public.kinds (mark), by_weight real references public.kinds (weight),
  by_hour timetz references public.kinds (hour), by_status public."OrderStatus" references public.kinds (status),
  by_size offstage.size references public.kinds (size)
);
create table public.tags_of (
  thing integer references public.things (id), kind public.mood references public.kinds (mark), primary key (thing, kind)
);
create function public.by_status(wanted public."OrderStatus") returns setof public."Order"
language sql stable as $$ select * from public."Order" where status = wanted order by id $$;
create function public.when_due(public.things) returns timestamptz
language sql stable as $$ select '2026-01-01 00:00+00'::timestamptz + $1.id * interval '1 day' $$;

create type public.pair as (kind public.mood, status public."OrderStatus", n integer);
create function public.a_pair() returns public.pair language sql stable as $$ select ('sad', 'PAID', 1)::public.pair $$;
create function public.pairs() returns setof public.pair language sql stable as $$ select ('sad', 'PAID', 1)::public.pair $$;
create function public.numbered(_from integer) returns table (_id integer, _name text)
  language sql stable as $$ select n, 'number ' || n from generate_series(_from, 4) n $$;

-- A resource may go by the name of the column it joins on, and names may look like parameters or be long.
create table public.tree (
  id integer primary key, parent integer references public.tree (id), label text, "p$1" integer, "p$2" integer
);
create table public.leaf (id integer primary key, tree integer references public.tree (id) on delete cascade, note text);
create function public.forest() returns setof public.tree language sql stable as $$ select * from public.tree order by id $$;
create function public.below(public.tree) returns setof public.tree
language sql stable as $$ select * from public.tree where parent = $1.id order by id $$;
create table public.wide (
  id integer primary key,
  a_column_whose_name_takes_nearly_all_the_room_there_is_for_it_1 integer,
  a_column_whose_name_takes_nearly_all_the_room_there_is_for_it_2 integer,
  unique (a_column_whose_name_takes_nearly_all_the_room_there_is_for_it_1, a_column_whose_name_takes_nearly_all_the_room_there_is_for_it_2)
);
create table public.wider (
  id integer primary key,
  a_column_whose_name_takes_nearly_all_the_room_there_is_for_it_1 integer,
  a_column_whose_name_takes_nearly_all_the_room_there_is_for_it_2 integer,
  foreign key (a_column_whose_name_takes_nearly_all_the_room_there_is_for_it_1, a_column_whose_name_takes_nearly_all_the_room_there_is_for_it_2)
    references public.wide (a_column_whose_name_takes_nearly_all_the_room_there_is_for_it_1, a_column_whose_name_takes_nearly_all_the_room_there_is_for_it_2)
);

-- Names that could be taken for the server's own, and settings a function brings along.
create table public.veiled (_id integer primary key, _note text);
create function public.unveiled() returns setof public.veiled language sql stable as $$ select * from public.veiled $$;
create function public.count_to(n integer) returns setof integer language sql stable as $$ select generate_series(1, n) $$;
create function public.its_settings() returns text[] language sql volatile
set statement_timeout = '7s' set default_transaction_isolation = 'serializable'
as $$ select array[current_setting('statement_timeout'), current_setting('transaction_isolation')] $$;

grant select, insert, update, delete on all tables in schema public to anon, authenticated, service_role;
insert into public.tree values (1, null, 'root', 10, 1), (2, 1, 'a$1', 1, 10), (3, 1, 'b', 3, 2), (4, 2, 'c', null, null);
insert into public.leaf values (1, 1, 'x'), (2, 1, 'y'), (3, 3, null), (4, null, 'z');
insert into public.veiled values (1, 'a'), (2, 'b'), (3, null);
insert into public.wide values (1, 1, 2), (2, 2, 1);
insert into public.wider values (1, 1, 2), (2, 2, 1), (3, null, 1);
insert into public."Order" values
  (1, 'NEW', '{}', null, 'small', '{small}', 'happy', '{abc}'),
  (2, 'PAID', '{NEW,PAID}', 'PAID', 'large', '{small,large}', 'grim', '{abc,de}'),
  (3, 'it''s "odd"', '{NEW}', 'NEW', null, null, null, null);
insert into public.kinds values
  ('happy', 1.1, '10:00+02', 'NEW', 'small', 1, 'one'), ('sad', 2.5, '11:00+02', 'PAID', 'large', 2, 'two');
insert into public.things values
  (1, 'a', 'happy', 1.1, '10:00+02', 'PAID', 'large'), (2, 'b', 'sad', 2.5, '11:00+02', 'NEW', 'small'), (3, 'c $1', null, null, null, null, null);
insert into public.tags_of values (1, 'happy'), (1, 'sad'), (2, 'sad');
