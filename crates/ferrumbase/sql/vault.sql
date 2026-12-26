-- supabase_vault's functions, for a PostgreSQL without it. What it keeps is sealed with a key that the database never
-- keeps: the server gives it to its own connections, for as long as they last.
create schema if not exists vault;
create table if not exists vault.secrets (
  id uuid primary key default gen_random_uuid(),
  name text,
  description text not null default '',
  -- `v1.<authentication and contents in base64>.<id of the key>`
  secret text not null constraint use_vault_create_secret check (secret like 'v1.%'),
  key_id uuid,
  nonce bytea,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create unique index if not exists secrets_name_idx on vault.secrets (name) where name is not null;

-- Whatever is put in here is the connection's from then on, and in no table. `db.rs` says why.
do $$
begin
  if to_regclass('vault._keys') is null then
    create table vault._keys (keys text);
    create or replace function vault._take_keys() returns trigger
    language plpgsql set search_path = pg_catalog, pg_temp
    as $f$
    declare
      -- As an expression, not a query, whose values some extensions log. The same goes for `_key`.
      taken text := set_config('ferrumbase.vault_keys', new.keys, false);
    begin
      return null;
    end $f$;
    create trigger take_keys before insert on vault._keys for each row execute function vault._take_keys();
    -- Also where triggers are off, or the key would stay in the table.
    alter table vault._keys enable always trigger take_keys;
    grant usage on schema vault to authenticator, supabase_auth_admin, ferrumbase_cron;
    grant insert on vault._keys to postgres, service_role, authenticator, supabase_auth_admin, ferrumbase_cron;
  end if;
end $$;

-- The key of that id, or else the first.
create or replace function vault._key(wanted text default null) returns text[]
language plpgsql stable set search_path = pg_catalog, pg_temp
as $$
declare
  given text := nullif(current_setting('ferrumbase.vault_keys', true), '');
  entry text;
begin
  if given is null then
    raise 'the vault is shut: this connection has no key' using
      errcode = 'object_not_in_prerequisite_state',
      hint = 'The server and `ferrumbase migrate` have it when FERRUMBASE_ENCRYPTION_KEYS is set.';
  end if;
  foreach entry in array string_to_array(given, ',') loop
    if wanted is null or split_part(entry, '=', 1) = wanted then
      return string_to_array(entry, '=');
    end if;
  end loop;
  raise 'the vault has a secret sealed with the key "%", which FERRUMBASE_ENCRYPTION_KEYS does not have', wanted
    using errcode = 'object_not_in_prerequisite_state';
end $$;

-- AES-256 in CBC mode, and then HMAC-SHA-256 over all of it and the row it is in, each with a key of its own.
create or replace function vault._seal(owner uuid, secret text, nonce bytea) returns text
language plpgsql set search_path = pg_catalog, pg_temp
as $$
declare
  key text[] := vault._key();
  bytes bytea := decode(key[2], 'hex');
  contents bytea;
  sign bytea;
begin
  if secret is null then
    return null;
  end if;
  contents := extensions.encrypt_iv(
    convert_to(secret, 'UTF8'), extensions.hmac('encrypt', bytes, 'sha256'), nonce, 'aes-cbc/pad:pkcs'
  );
  sign := extensions.hmac(
    convert_to(owner || ' ' || key[1] || ' ', 'UTF8') || nonce || contents,
    extensions.hmac('authenticate', bytes, 'sha256'), 'sha256'
  );
  return 'v1.' || translate(encode(sign || contents, 'base64'), E'\n', '') || '.' || key[1];
end $$;

create or replace function vault._open(owner uuid, sealed text, nonce bytea) returns text
language plpgsql stable set search_path = pg_catalog, pg_temp
as $$
declare
  id text := regexp_replace(sealed, '^v1\.[^.]*\.', '');
  bytes bytea := decode((vault._key(id))[2], 'hex');
  data bytea := decode(split_part(sealed, '.', 2), 'base64');
  contents bytea := substr(data, 33);
begin
  -- Or some of the contents could be passed off as the end of the nonce.
  if octet_length(nonce) is distinct from 16 or substr(data, 1, 32) is distinct from extensions.hmac(
    convert_to(owner || ' ' || id || ' ', 'UTF8') || nonce || contents,
    extensions.hmac('authenticate', bytes, 'sha256'), 'sha256'
  ) then
    raise 'the vault has a secret that was changed, moved to another row or sealed with another key';
  end if;
  return convert_from(
    extensions.decrypt_iv(contents, extensions.hmac('encrypt', bytes, 'sha256'), nonce, 'aes-cbc/pad:pkcs'), 'UTF8'
  );
end $$;

create or replace view vault.decrypted_secrets as
  select id, name, description, secret, vault._open(id, secret, nonce) as decrypted_secret, key_id, nonce, created_at,
    updated_at
  from vault.secrets;

create or replace function vault.create_secret(
  new_secret text, new_name text default null, new_description text default '', new_key_id uuid default null
) returns uuid
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
declare
  made uuid := gen_random_uuid();
  fresh bytea := extensions.gen_random_bytes(16);
begin
  insert into vault.secrets (id, name, description, secret, nonce)
  values (made, new_name, new_description, vault._seal(made, new_secret, fresh), fresh);
  return made;
end $$;

create or replace function vault.update_secret(
  secret_id uuid, new_secret text default null, new_name text default null, new_description text default null,
  new_key_id uuid default null
) returns void
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
declare
  fresh bytea := case when new_secret is not null then extensions.gen_random_bytes(16) end;
begin
  update vault.secrets it set
    secret = case when new_secret is null then it.secret else vault._seal(it.id, new_secret, fresh) end,
    nonce = coalesce(fresh, it.nonce), name = coalesce(new_name, it.name),
    description = coalesce(new_description, it.description), updated_at = now()
  where it.id = secret_id;
end $$;

do $$
begin
  if obj_description('vault'::regnamespace, 'pg_namespace') is null then
    revoke all on all functions in schema vault from public;
    grant usage on schema vault to postgres with grant option;
    grant usage on schema vault to service_role;
    grant select, delete, truncate, references on vault.secrets, vault.decrypted_secrets to postgres with grant option;
    grant select, delete on vault.secrets, vault.decrypted_secrets to service_role;
    grant execute on function vault.create_secret(text, text, text, uuid),
      vault.update_secret(uuid, text, text, text, uuid), vault._open(uuid, text, bytea), vault._key(text)
      to postgres with grant option;
    grant execute on function vault.create_secret(text, text, text, uuid),
      vault.update_secret(uuid, text, text, text, uuid), vault._open(uuid, text, bytea), vault._key(text)
      to service_role;
    comment on schema vault is 'Made by Ferrumbase, in place of supabase_vault';
  end if;
  if not exists (select from pg_extension where extname = 'pgcrypto' and extnamespace = 'extensions'::regnamespace) then
    raise warning 'the vault does not work before: alter extension pgcrypto set schema extensions';
  end if;
end $$;
