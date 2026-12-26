-- pgjwt's functions, for a PostgreSQL without it: tokens signed with a shared secret.
-- pgcrypto may be elsewhere.
set local check_function_bodies = off;
create or replace function extensions.url_encode(data bytea) returns text
language sql immutable set search_path = pg_catalog, pg_temp
as $$ select translate(encode(data, 'base64'), E'+/=\n', '-_') $$;

create or replace function extensions.url_decode(data text) returns bytea
language sql immutable set search_path = pg_catalog, pg_temp
as $$ select decode(translate(data, '-_', '+/') || repeat('=', (4 - length(data) % 4) % 4), 'base64') $$;

create or replace function extensions.algorithm_sign(signables text, secret text, algorithm text) returns text
language sql immutable set search_path = pg_catalog, pg_temp
as $$
  -- Without a digest `hmac` refuses.
  select extensions.url_encode(extensions.hmac(signables, secret, case algorithm
    when 'HS256' then 'sha256' when 'HS384' then 'sha384' when 'HS512' then 'sha512' else '' end))
$$;

create or replace function extensions.sign(payload json, secret text, algorithm text default 'HS256') returns text
language sql immutable set search_path = pg_catalog, pg_temp
as $$
  select signables || '.' || extensions.algorithm_sign(signables, secret, algorithm)
  from (values (
    extensions.url_encode(convert_to('{"alg":"' || algorithm || '","typ":"JWT"}', 'utf8')) || '.'
      || extensions.url_encode(convert_to(payload::text, 'utf8'))
  )) it (signables)
$$;

create or replace function extensions.try_cast_double(inp text) returns double precision
language sql immutable set search_path = pg_catalog, pg_temp
as $$ select case when pg_input_is_valid(inp, 'double precision') then inp::double precision end $$;

create or replace function extensions.verify(token text, secret text, algorithm text default 'HS256')
returns table (header json, payload json, valid boolean)
language sql stable set search_path = pg_catalog, pg_temp
as $$
  select head, body, part[3] = extensions.algorithm_sign(part[1] || '.' || part[2], secret, algorithm)
    and tstzrange(
      to_timestamp(extensions.try_cast_double(body ->> 'nbf')), to_timestamp(extensions.try_cast_double(body ->> 'exp'))
    ) @> now()
  from (values (string_to_array(token, '.'))) it (part), lateral (values (
    convert_from(extensions.url_decode(part[1]), 'utf8')::json, convert_from(extensions.url_decode(part[2]), 'utf8')::json
  )) said (head, body)
$$;
set local check_function_bodies to default;
