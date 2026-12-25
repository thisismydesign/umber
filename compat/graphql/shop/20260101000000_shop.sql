-- One of everything pg_graphql makes something of.

comment on schema public is 'A shop. @graphql({"inflect_names": true, "introspection": true, "max_rows": 5})';

create type public.order_state as enum ('new', 'paid', 'in transit');
comment on type public.order_state is '@graphql({"name": "State", "mappings": {"in transit": "IN_TRANSIT", "new": "NEW"}})';
create type public.size as enum ('S', 'M');
create type public.pair as (a integer, b integer);
create domain public.short as text check (length(value) < 10);

create table public.customer_account (
  id uuid primary key,
  email varchar(20) not null,
  nick public.short,
  balance numeric(10, 2) not null default 0,
  visits bigint not null default 0,
  score real,
  ratio double precision,
  active boolean not null default true,
  born date,
  wakes time,
  seen timestamptz,
  settled timestamp,
  settings jsonb,
  raw json,
  tags text[],
  counts integer[],
  bigs bigint[],
  sums numeric[],
  docs jsonb[],
  sizes public.size[],
  size public.size,
  home inet,
  point public.pair,
  cash money,
  invited_by_id uuid references public.customer_account (id),
  secret text,
  doubled bigint generated always as (visits * 2) stored
);
comment on table public.customer_account is 'Who buys. @graphql({"description": "Who buys", "totalCount": {"enabled": true}, "aggregate": {"enabled": true}})';
comment on column public.customer_account.nick is '@graphql({"name": "nickname", "description": "What friends say"})';
create index on public.customer_account (invited_by_id);

create table public."order" (
  id serial primary key,
  customer_id uuid not null references public.customer_account (id) on delete cascade,
  state public.order_state not null default 'new',
  placed_at timestamptz not null default '2026-01-01 00:00+00',
  note text
);
comment on table public."order" is '@graphql({"name": "Purchase"})';
comment on constraint order_customer_id_fkey on public."order" is '@graphql({"foreign_name": "buyer", "local_name": "purchases"})';

create table public.order_line (
  order_id integer references public."order" (id),
  line smallint,
  product text not null,
  amount integer not null check (amount > 0),
  price numeric not null default 1,
  primary key (order_id, line)
);
comment on table public.order_line is '@graphql({"max_rows": 2, "aggregate": {"enabled": true}})';
create table public.receipt (
  id bigint generated always as identity primary key,
  order_id integer not null unique references public."order" (id),
  body text default 'thanks'
);
create table public.serial_number (
  code char(3) primary key,
  "and" text,
  "odd name" text,
  _hidden_ text
);
-- Two ways to one table, only partly unique, and no key at all.
create table public.gift (
  id integer primary key,
  giver uuid references public.customer_account (id),
  taker uuid references public.customer_account (id)
);
create unique index on public.gift (giver) where taker is null;
create table public.no_key (a integer);
create table public.private_note (id integer primary key, owner text not null, body text);
alter table public.private_note enable row level security;
create policy "own notes" on public.private_note using (owner = current_setting('request.jwt.claims', true)::json ->> 'sub');
create table public.unreachable (id integer primary key);
-- Its key has the columns the other way round, and others are called what the SQL made for it calls its rows.
create table public.seat (
  "row" integer,
  number integer,
  b1 text,
  b2 text,
  primary key (number, "row")
);

create view public.active_customer as select id, email, visits from public.customer_account where active;
comment on view public.active_customer is '@graphql({"primary_key_columns": ["id"], "foreign_keys": [{"local_name": "activeCustomers", "local_columns": ["id"], "foreign_name": "account", "foreign_schema": "public", "foreign_table": "customer_account", "foreign_columns": ["id"]}]})';

create function public._full_name(public.customer_account) returns text
language sql stable as $$ select $1.email || '!' $$;
create function public.visits_twice(public.customer_account) returns bigint
language sql stable as $$ select $1.visits * 2 $$;
create function public.big_list(public.customer_account) returns bigint[]
language sql stable as $$ select array[$1.visits, 1] $$;
create function public.last_order(public.customer_account) returns setof public."order" rows 1
language sql stable as $$ select * from public."order" where customer_id = $1.id order by id desc limit 1 $$;
create function public.paid_orders(public.customer_account) returns setof public."order"
language sql stable as $$ select * from public."order" where customer_id = $1.id and state = 'paid' $$;
create function public.add_up(a integer, b integer default 2) returns integer
language sql immutable as $$ select a + b $$;
create function public.words(some_words text[], flag boolean default true, big bigint default null, note text default 'x') returns text[]
language sql stable as $$ select some_words || flag::text || big::text || note $$;
create function public.scaled(a double precision default 1.5, b real default 2, c text default null, d smallint default 3) returns double precision
language sql stable as $$ select a * b $$;
comment on function public.scaled is '@graphql({"name": "scale", "description": "A times b"})';
create function public.document() returns jsonb language sql stable as $$ select '{"a": 1}'::jsonb $$;
create function public.find_customer(wanted text) returns public.customer_account
language sql stable as $$ select * from public.customer_account where email = wanted $$;
create function public.customers_like(pattern text) returns setof public.customer_account
language sql stable as $$ select * from public.customer_account where email like pattern $$;
create function public.first(first integer) returns setof public.customer_account
language sql stable as $$ select * from public.customer_account $$;
create function public.touch(who uuid, by integer default 1) returns public.customer_account
language sql volatile as $$ update public.customer_account set visits = visits + by where id = who returning * $$;
create function public.log_all(word text) returns setof public.receipt
language sql volatile as $$ update public.receipt set body = body || word returning * $$;
create function public.void_like() returns void language sql volatile as $$ select null $$;
create function public.of_state(wanted public.order_state) returns integer language sql stable as $$ select 1 $$;
create function public.nameless(integer) returns integer language sql stable as $$ select 1 $$;
create function public.twice(a integer) returns integer language sql stable as $$ select 1 $$;
create function public.twice(a text) returns integer language sql stable as $$ select 1 $$;
create function public.on_change() returns trigger language plpgsql as $$ begin return new; end $$;
create function public.fails(why text) returns integer language plpgsql stable as $$ begin raise exception '%', why; end $$;
create view public.keyless as select email, visits from public.customer_account;
create function public.noted(public.customer_account) returns public.keyless
language sql stable as $$ select email, visits from public.customer_account where id = $1.id $$;
create function public.numbers() returns setof integer language sql stable as $$ select 1 $$;
create function public.label(public.seat) returns text
language sql stable as $$ select $1."row" || '-' || $1.number $$;
create function public.beside(public.seat) returns public.seat
language sql stable as $$ select * from public.seat where "row" = $1."row" and number = $1.number + 1 $$;
create function public.best_seat() returns public.seat
language sql stable as $$ select * from public.seat where "row" = 1 and number = 2 $$;
create function public.who() returns text language sql stable as $$ select current_user::text $$;

grant select, insert, update, delete on all tables in schema public to authenticated, service_role;
grant usage on all sequences in schema public to authenticated, service_role;
revoke all on public.unreachable from authenticated;
revoke select, insert, update on public.customer_account from authenticated;
grant select (id, email, visits, active), insert (id, email), update (email) on public.customer_account to authenticated;
revoke insert, update, delete on public.receipt from authenticated;
revoke execute on function public.document() from public;
grant execute on function public.document() to service_role;
grant select on public.receipt to anon;

insert into public.customer_account
  (id, email, nick, balance, visits, score, ratio, active, born, wakes, seen, settled, settings, raw, tags, counts, bigs, sums, docs, sizes, size, home, point, invited_by_id)
values
  ('00000000-0000-4000-8000-000000000001', 'ada@x.test', 'ada', 10.50, 9007199254740993, 1.5, 0.1, true, '1990-01-01', '07:00', '2026-01-01 10:00+00', '2026-01-01 10:00', '{"theme": "dark"}', '{"b" : 1}', '{a,b}', '{1,2}', '{9007199254740993}', '{1.10}', array['{"x": 1}'::jsonb], '{S,M}', 'S', '10.0.0.1', '(1,2)', null),
  ('00000000-0000-4000-8000-000000000002', 'bo@x.test', null, 0, 2, null, null, true, null, null, null, null, null, null, '{}', null, null, null, null, null, 'M', null, null, '00000000-0000-4000-8000-000000000001'),
  ('00000000-0000-4000-8000-000000000003', 'cy@y.test', 'cy', -3, 0, 7, 1e100, false, '2001-02-03', '23:59:59.5', '2026-02-01 10:00+02', null, '[]', 'null', '{b,"c d"}', '{3}', '{}', '{}', '{}', '{}', null, null, null, '00000000-0000-4000-8000-000000000001');
insert into public."order" (customer_id, state, note) values
  ('00000000-0000-4000-8000-000000000001', 'paid', 'first'),
  ('00000000-0000-4000-8000-000000000001', 'in transit', null),
  ('00000000-0000-4000-8000-000000000002', 'new', 'it''s "quoted" \ and % _'),
  ('00000000-0000-4000-8000-000000000001', 'paid', null),
  ('00000000-0000-4000-8000-000000000001', 'new', 'fifth'),
  ('00000000-0000-4000-8000-000000000001', 'paid', 'sixth');
insert into public.order_line values (1, 1, 'tea', 2, 3.25), (1, 2, 'cup', 1, 10), (1, 3, 'pot', 1, 20.125), (2, 1, 'tea', 5, 3);
insert into public.receipt (order_id) values (1), (2);
insert into public.seat values (1, 1, 'x', null), (1, 2, null, 'y'), (2, 1, null, null), (2, 2, 'z', 'z');
insert into public.serial_number values ('abc', 'x', 'y', 'z');
insert into public.gift values (1, '00000000-0000-4000-8000-000000000001', '00000000-0000-4000-8000-000000000002');
insert into public.private_note values (1, 'ada', 'mine'), (2, 'bo', 'not mine');
