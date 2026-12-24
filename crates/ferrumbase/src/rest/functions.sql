-- Functions of schema $1 the current role may call over HTTP, one JSON object each; of overloads, the longest.
select json_build_object(
  'name', name,
  'comment', comment,
  'volatile', volatile,
  'parameters', parameters
)
from (
  select distinct on (p.proname)
    p.proname as name,
    obj_description(p.oid, 'pg_proc') as comment,
    p.provolatile = 'v' as volatile,
    (
      select coalesce(json_agg(json_build_object(
        'name', coalesce(p.proargnames[i], ''),
        'type', format_type(p.proargtypes[i - 1], null),
        'required', i <= p.pronargs - p.pronargdefaults,
        'variadic', p.provariadic <> 0 and i = p.pronargs
      ) order by i), '[]')
      from generate_series(1, p.pronargs) i
    ) as parameters
  from pg_catalog.pg_proc p
  join pg_catalog.pg_namespace n on n.oid = p.pronamespace
  where n.nspname = $1
    and p.prokind = 'f'
    and p.prorettype not in ('trigger'::regtype, 'event_trigger'::regtype)
    and has_function_privilege(p.oid, 'execute')
    -- Arguments travel by name, except one that is the whole body.
    and (
      (select coalesce(bool_and(coalesce(p.proargnames[i], '') <> ''), true) from generate_series(1, p.pronargs) i)
      or (p.pronargs = 1 and p.proargtypes[0] in (
        'json'::regtype, 'jsonb'::regtype, 'text'::regtype, 'xml'::regtype, 'bytea'::regtype
      ))
    )
  order by p.proname, p.pronargs desc
) functions
order by name
