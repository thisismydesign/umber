-- Tables and views of schema $1 the current role may use at all, one JSON object each.
with recursive base (oid, base, not_null) as (
  -- A domain is described as what it is over.
  select oid, oid, typnotnull from pg_catalog.pg_type where typtype <> 'd'
  union all
  select d.oid, b.base, d.typnotnull or b.not_null
  from pg_catalog.pg_type d join base b on b.oid = d.typbasetype where d.typtype = 'd'
)
select json_build_object(
  'name', c.relname,
  'comment', obj_description(c.oid, 'pg_class'),
  'insertable', c.relkind in ('r', 'p') or (pg_relation_is_updatable(c.oid, true) & 8) = 8,
  'updatable', c.relkind in ('r', 'p') or (pg_relation_is_updatable(c.oid, true) & 4) = 4,
  'deletable', c.relkind in ('r', 'p') or (pg_relation_is_updatable(c.oid, true) & 16) = 16,
  'columns', (
    select coalesce(json_agg(json_build_object(
      'name', a.attname,
      'comment', col_description(c.oid, a.attnum),
      'required', a.attnotnull or base.not_null,
      'type', format_type(base.base, null),
      'max_length', case
        when base.base in ('bpchar'::regtype, 'varchar'::regtype) and a.atttypmod > 4 then a.atttypmod - 4
        when base.base in ('bit'::regtype, 'varbit'::regtype) and a.atttypmod > 0 then a.atttypmod
      end,
      'default', pg_get_expr(d.adbin, d.adrelid),
      'choices', (
        select coalesce(json_agg(e.enumlabel order by e.enumsortorder), '[]')
        from pg_catalog.pg_enum e where e.enumtypid = base.base
      )
    ) order by a.attnum), '[]')
    from pg_catalog.pg_attribute a
    join base on base.oid = a.atttypid
    left join pg_catalog.pg_attrdef d on d.adrelid = a.attrelid and d.adnum = a.attnum
    where a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped
  )
)
from pg_catalog.pg_class c
join pg_catalog.pg_namespace n on n.oid = c.relnamespace
where n.nspname = $1
  and c.relkind in ('r', 'p', 'v', 'm', 'f')
  and not c.relispartition
  and (
    has_table_privilege(c.oid, 'select, insert, update, delete, truncate, references, trigger')
    or has_any_column_privilege(c.oid, 'select, insert, update, references')
  )
order by c.relname
