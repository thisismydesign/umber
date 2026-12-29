-- What the types of a database are made from, for the schemas in $1, or all but $2 and PostgreSQL's own, in the shape
-- mod.rs reads.
with recursive wanted as (
  select oid, nspname, nspowner from pg_namespace
  where case when cardinality($1::text[]) > 0 then nspname = any ($1)
    else nspname <> all ($2::text[] || '{information_schema,pg_catalog,pg_toast}') end
),
relations as (
  select c.*, w.nspname from pg_class c join wanted w on w.oid = c.relnamespace
  where c.relkind in ('f', 'v', 'm') or c.relkind in ('r', 'p') and (
    pg_has_role(c.relowner, 'usage')
    or has_table_privilege(c.oid, 'select, insert, update, delete, truncate, references, trigger')
    or has_any_column_privilege(c.oid, 'select, insert, update, references')
  )
),
-- Views, and those they read.
read as (
  select oid from relations where relkind in ('v', 'm')
  union
  select c.oid from read r
  join pg_rewrite w on w.ev_class = r.oid
  join pg_depend d on d.classid = 'pg_rewrite'::regclass and d.objid = w.oid and d.refclassid = 'pg_class'::regclass
  join pg_class c on c.oid = d.refobjid and c.relkind in ('v', 'm')
),
-- A trigger or a rule that does something instead writes the whole row.
replaced as (
  select tgrelid as oid from pg_trigger where tgtype & 64 <> 0 and tgtype & 20 <> 0 and not tgisinternal
  union
  select ev_class from pg_rewrite where is_instead and ev_type in ('2', '3') and ev_qual::text = '<>'
),
names as not materialized (
  select a.attrelid, a.attnum, a.attname from pg_attribute a where a.attnum > 0
),
foreign_keys as (
  select k.*, w.nspname from pg_constraint k join wanted w on w.oid = k.connamespace
  where k.contype = 'f' and k.conparentid = 0
)
select jsonb_build_object(
  'schemas', (
    select coalesce(jsonb_agg(nspname), '[]') from wanted
    where not starts_with(nspname, 'pg_')
      and (pg_has_role(nspowner, 'usage') or has_schema_privilege(oid, 'create, usage'))
  ),
  'relations', (
    select coalesce(jsonb_agg(jsonb_build_object(
      'id', r.oid::bigint,
      'schema', r.nspname,
      'name', r.relname,
      'kind', case r.relkind when 'p' then 'r' else r.relkind end,
      'insertable', r.relkind = 'v' and pg_relation_is_updatable(r.oid, true) & 8 <> 0,
      'updatable', r.relkind = 'v' and pg_relation_is_updatable(r.oid, true) & 4 <> 0,
      'columns', (
        select coalesce(jsonb_agg(jsonb_build_object(
          'number', a.attnum,
          'name', a.attname,
          'type', coalesce(b.typname, t.typname),
          'type_schema', (
            select nspname from pg_namespace where oid = coalesce(b.typnamespace, t.typnamespace)
          ),
          'nullable', not (a.attnotnull or t.typtype = 'd' and t.typnotnull),
          'promised', r.relkind in ('v', 'm')
            and coalesce(col_description(r.oid, a.attnum) ~ '(?n)^\s*@notNull\s*$', false),
          'identity', a.attidentity <> '',
          'filled', a.attidentity <> '' or a.atthasdef,
          'computed', a.attidentity = 'a' or a.attgenerated <> '',
          'writable', r.relkind in ('r', 'p') or r.relkind in ('v', 'f') and (
            pg_column_is_updatable(r.oid, a.attnum, false) or r.oid in (select oid from replaced)
          )
        )), '[]')
        from pg_attribute a
        join pg_type t on t.oid = a.atttypid
        left join pg_type b on t.typtype = 'd' and b.oid = t.typbasetype
        where a.attrelid = r.oid and a.attnum > 0 and not a.attisdropped and (
          pg_has_role(r.relowner, 'usage')
          or has_column_privilege(r.oid, a.attnum, 'select, insert, update, references')
        )
      )
    )), '[]') from relations r
  ),
  'types', (
    select jsonb_agg(jsonb_build_object(
      'id', t.oid::bigint,
      'schema', n.nspname,
      'name', t.typname,
      'format', format_type(t.oid, null),
      'relation', nullif(t.typrelid, 0)::bigint,
      'labels', (
        select coalesce(jsonb_agg(enumlabel order by enumsortorder), '[]') from pg_enum where enumtypid = t.oid
      ),
      'attributes', (
        select coalesce(jsonb_agg(jsonb_build_object('name', attname, 'type', atttypid::bigint) order by attnum), '[]')
        from pg_attribute where attrelid = c.oid and c.relkind = 'c' and not attisdropped
      )
    ))
    from pg_type t
    join pg_namespace n on n.oid = t.typnamespace
    left join pg_class c on c.oid = t.typrelid
    where t.typrelid = 0 or c.relkind in ('c', 'r', 'v', 'm', 'p', 'f')
  ),
  'functions', (
    select coalesce(jsonb_agg(jsonb_build_object(
      'id', p.oid::bigint,
      'schema', w.nspname,
      'name', p.proname,
      'takes', pg_get_function_arguments(p.oid),
      'identity', pg_get_function_identity_arguments(p.oid),
      'returns', pg_get_function_result(p.oid),
      'return_type', p.prorettype::bigint,
      'relation', nullif(t.typrelid, 0)::bigint,
      'many', p.proretset,
      'rows', p.prorows,
      'arguments', (
        select coalesce(jsonb_agg(jsonb_build_object(
          'mode', coalesce(p.proargmodes[n::integer], 'i'),
          'name', coalesce(p.proargnames[n::integer], ''),
          'type', type::bigint,
          'optional', n > p.pronargs - p.pronargdefaults and n <= p.pronargs
        ) order by n), '[]')
        from unnest(coalesce(p.proallargtypes, p.proargtypes)) with ordinality a (type, n)
      )
    )), '[]')
    from pg_proc p
    join wanted w on w.oid = p.pronamespace
    join pg_type t on t.oid = p.prorettype
    where p.prokind = 'f' and p.prorettype not in ('trigger'::regtype, 'event_trigger'::regtype)
  ),
  'foreign_keys', (
    select coalesce(jsonb_agg(jsonb_build_object(
      'name', k.conname,
      'from', jsonb_build_object('id', k.conrelid::bigint, 'schema', k.nspname, 'name', source.relname, 'columns', (
        select jsonb_agg(jsonb_build_array(attnum, attname) order by n)
        from unnest(k.conkey) with ordinality u (attnum, n) join names using (attnum) where attrelid = k.conrelid
      )),
      'to', jsonb_build_object(
        'id', k.confrelid::bigint,
        'schema', n.nspname,
        'name', target.relname,
        'columns', (
          select jsonb_agg(jsonb_build_array(attnum, attname) order by n)
          from unnest(k.confkey) with ordinality u (attnum, n) join names using (attnum) where attrelid = k.confrelid
        )
      ),
      'unique', exists (
        select from pg_constraint u where u.conrelid = k.conrelid and u.contype in ('p', 'u')
          and k.conkey = array(select unnest(u.conkey) order by 1)
      )
    )), '[]')
    from foreign_keys k
    join pg_class source on source.oid = k.conrelid
    join pg_class target on target.oid = k.confrelid
    join pg_namespace n on n.oid = target.relnamespace
  ),
  'views', (
    select coalesce(jsonb_agg(jsonb_build_object(
      'id', c.oid::bigint,
      'schema', n.nspname,
      'name', c.relname,
      'wanted', c.oid in (select oid from relations),
      'columns', (select coalesce(jsonb_object_agg(attnum, attname), '{}') from names where attrelid = c.oid),
      'definition', w.ev_action::text,
      'reads', (
        select coalesce(jsonb_agg(distinct d.refobjid::bigint), '[]') from pg_depend d
        where d.classid = 'pg_rewrite'::regclass and d.objid = w.oid and d.refclassid = 'pg_class'::regclass
          and d.refobjid <> c.oid and d.refobjid in (select oid from read)
      ),
      'firm', (
        select coalesce(jsonb_agg(jsonb_build_array(d.refobjid::bigint, d.refobjsubid)), '[]')
        from pg_depend d
        join pg_attribute a on a.attrelid = d.refobjid and a.attnum = d.refobjsubid
        join pg_type t on t.oid = a.atttypid
        where d.classid = 'pg_rewrite'::regclass and d.objid = w.oid and d.refclassid = 'pg_class'::regclass
          and d.refobjsubid > 0 and (a.attnotnull or t.typtype = 'd' and t.typnotnull)
      )
    )), '[]')
    from read join pg_class c using (oid) join pg_namespace n on n.oid = c.relnamespace
    join pg_rewrite w on w.ev_class = c.oid and w.ev_type = '1'
  )
)
