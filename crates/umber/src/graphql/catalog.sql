-- What the current role finds in the schemas of $1, in the shape catalog.rs reads.
with schemas as (
  select oid, nspname from pg_namespace
  where nspname = any ($1) and has_schema_privilege(oid, 'usage')
),
relations as (
  select c.*, s.nspname from pg_class c join schemas s on s.oid = c.relnamespace
  where c.relkind in ('r', 'v', 'm', 'f')
),
columns as (
  select a.*, r.relname, r.nspname from pg_attribute a join relations r on r.oid = a.attrelid
  where a.attnum > 0 and not a.attisdropped
),
functions as (
  select p.*, s.nspname from pg_proc p join schemas s on s.oid = p.pronamespace
  where s.nspname not in ('graphql', 'graphql_public', 'auth', 'extensions') and p.prokind = 'f'
),
named as (
  select atttypid as oid from columns
  union select prorettype from functions
  union select unnest(proargtypes) from functions
  union select oid from pg_type where typtype = 'e' and typnamespace in (select oid from schemas)
),
types as (
  select t.* from pg_type t
  where (t.oid in (select oid from named) or t.oid in (select typelem from pg_type where oid in (select oid from named)))
    and has_schema_privilege(t.typnamespace, 'usage')
)
select jsonb_build_object(
  'schemas', (
    select coalesce(jsonb_agg(jsonb_build_object(
      'name', nspname, 'comment', obj_description(oid, 'pg_namespace')
    )), '[]') from schemas
  ),
  'types', (
    select coalesce(jsonb_agg(jsonb_build_object(
      'oid', t.oid::bigint,
      'name', t.typname,
      'kind', case
        when t.typcategory = 'A' then 'array'
        when t.typcategory = 'E' then 'enum'
        when t.typcategory = 'C' and c.relkind = 'c' then 'composite'
        when t.typcategory = 'C' then 'table'
        else 'other'
      end,
      'element', nullif(t.typelem, 0)::bigint,
      'relation', c.oid::bigint,
      'schema', (select nspname from pg_namespace where oid = t.typnamespace),
      'usable', has_type_privilege(t.oid, 'usage'),
      'comment', obj_description(t.oid, 'pg_type'),
      'labels', (select jsonb_agg(enumlabel order by enumsortorder) from pg_enum where enumtypid = t.oid)
    ) order by t.oid), '[]') from types t left join pg_class c on c.oid = t.typrelid
  ),
  'tables', (
    select coalesce(jsonb_agg(jsonb_build_object(
      'oid', r.oid::bigint,
      'schema', r.nspname,
      'name', r.relname,
      'comment', obj_description(r.oid, 'pg_class'),
      'secured', r.relrowsecurity,
      'selectable', has_table_privilege(r.oid, 'select'),
      'deletable', has_table_privilege(r.oid, 'delete'),
      'keys', (
        select coalesce(jsonb_agg(jsonb_build_object('primary', i.indisprimary, 'columns', (
          -- As the table has them, which is the order in every nodeId and cursor that pg_graphql gave out.
          select coalesce(jsonb_agg(a.attname order by a.attnum), '[]')
          from pg_attribute a where a.attrelid = i.indrelid and a.attnum = any(i.indkey)
        ))), '[]')
        from pg_index i where i.indrelid = r.oid and i.indisunique and i.indpred is null
      ),
      'columns', (
        select coalesce(jsonb_agg(jsonb_build_object(
          'name', a.attname,
          'type', a.atttypid::bigint,
          'sql_type', format_type(a.atttypid, a.atttypmod),
          'max_length', nullif(a.atttypmod, -1) - 4,
          'required', a.attnotnull,
          'filled', a.attgenerated <> '' or pg_get_serial_sequence(format('%I.%I', a.nspname, a.relname), a.attname) is not null,
          'comment', col_description(a.attrelid, a.attnum),
          'selectable', has_column_privilege(a.attrelid, a.attnum, 'select'),
          'insertable', has_column_privilege(a.attrelid, a.attnum, 'insert'),
          'updatable', has_column_privilege(a.attrelid, a.attnum, 'update')
        ) order by a.attnum), '[]')
        from columns a where a.attrelid = r.oid
      )
    ) order by r.oid), '[]') from relations r
  ),
  'foreign_keys', (
    select coalesce(jsonb_agg(jsonb_build_object(
      'comment', obj_description(f.oid, 'pg_constraint'),
      'from', f.conrelid::bigint,
      'from_columns', (
        select jsonb_agg(a.attname order by n) from unnest(f.conkey) with ordinality k(attnum, n)
        join pg_attribute a on a.attrelid = f.conrelid and a.attnum = k.attnum
      ),
      'to', f.confrelid::bigint,
      'to_columns', (
        select jsonb_agg(a.attname order by n) from unnest(f.confkey) with ordinality k(attnum, n)
        join pg_attribute a on a.attrelid = f.confrelid and a.attnum = k.attnum
      )
    ) order by f.oid), '[]')
    from pg_constraint f
    where f.contype = 'f' and f.conrelid in (select oid from relations) and f.confrelid in (select oid from relations)
  ),
  'functions', (
    select coalesce(jsonb_agg(jsonb_build_object(
      'schema', p.nspname,
      'name', p.proname,
      'comment', obj_description(p.oid, 'pg_proc'),
      'returns', p.prorettype::bigint,
      -- "returns setof … rows 1" is one record, and the only way to one PostgreSQL can inline.
      'many', p.proretset and p.prorows <> 1,
      'volatile', p.provolatile = 'v',
      'executable', has_function_privilege(p.oid, 'execute'),
      'arguments', (
        select coalesce(jsonb_agg(jsonb_build_object(
          'name', nullif(p.proargnames[n], ''),
          'type', type::bigint,
          'sql_type', type::regtype::text
        ) order by n), '[]')
        from unnest(p.proargtypes) with ordinality a(type, n)
      ),
      'defaults', p.pronargdefaults,
      'default_text', pg_get_expr(p.proargdefaults, 0)
    ) order by p.oid), '[]') from functions p
  )
)
