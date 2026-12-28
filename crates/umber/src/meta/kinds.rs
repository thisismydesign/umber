//! What `/pg` describes and changes, each as the SQL that does it.
//!
//! A change is written by PostgreSQL itself: a query over the request's body, `$1`, and the thing as it is, `$2`, gives
//! the statements to run, with `format` quoting every name and value. What is SQL by nature goes in as it came: the
//! conditions of policies, checks and triggers, defaults given as expressions, a function's arguments and result.

/// A kind of thing in the database, at a path of its own.
pub struct Kind {
    pub path: &'static str,
    /// As messages call one.
    pub noun: &'static str,
    /// Selects every one.
    pub all: &'static str,
    /// Leaves out what was not asked for, of the rows `r`; see [`IN_SCHEMA`].
    pub scope: &'static str,
    pub order: &'static str,
    /// What one is found by.
    pub key: &'static str,
    /// Whether its columns come with it: with one, and with each of many unless asked otherwise.
    pub columned: Option<bool>,
    pub create: Option<Change>,
    pub update: Option<Change>,
    pub remove: Option<&'static str>,
    /// Fields of a body that go into statements as words, and the words there are.
    pub words: &'static [(&'static str, &'static [&'static str])],
    /// Fields that may be null, which is then what they become, or as good as not given; any other is refused so.
    pub nulls: &'static [&'static str],
}

/// Fields that are lists, and whether they may be empty; of any other list, whoever sends none of it would get
/// something else than they asked for.
pub const LISTS: [(&str, bool); 10] = [
    ("admins", false),
    ("args", true),
    ("config", true),
    ("events", false),
    ("function_args", true),
    ("member_of", false),
    ("members", false),
    ("primary_keys", true),
    ("roles", false),
    ("tables", true),
];

/// Fields that may be or hold objects.
pub const OBJECTS: [&str; 4] = ["config", "config_params", "default_value", "primary_keys"];

pub struct Change {
    pub script: &'static str,
    /// Finds what came of it among the rows `r`.
    pub result: &'static str,
    /// Or everything the body lists.
    pub many: bool,
}

macro_rules! one {
    ($script:expr, $result:expr $(,)?) => {
        Some(Change { script: $script, result: $result, many: false })
    };
}

/// `$1` are the schemas asked for, `$2` those left out, and `$3` whether PostgreSQL's own count.
const IN_SCHEMA: &str = "case when cardinality($1::text[]) > 0 then r.schema = any ($1)
  else r.schema <> all ($2::text[]) and ($3::boolean or r.schema not in ('information_schema', 'pg_catalog', 'pg_toast')) end";
const NOT_RESERVED: &str = "($3::boolean or not starts_with(r.name, 'pg_'))";
const SAME: &str = "r.id = ($2->>'id')::bigint";

const NOTHING: Kind = Kind {
    path: "",
    noun: "",
    all: "",
    scope: "true",
    order: "r.id",
    key: "id",
    columned: None,
    create: None,
    update: None,
    remove: None,
    words: &[],
    nulls: &[],
};

pub const COLUMNS: &str = "
select
  c.oid::bigint as table_id,
  n.nspname as schema,
  c.relname as table,
  c.oid || '.' || a.attnum as id,
  a.attnum as ordinal_position,
  a.attname as name,
  pg_get_expr(d.adbin, d.adrelid) as default_value,
  case
    when e.typelem <> 0 and e.typlen = -1 then 'ARRAY'
    when e.typnamespace = 'pg_catalog'::regnamespace then format_type(e.oid, null)
    else 'USER-DEFINED'
  end as data_type,
  e.typname as format,
  a.attidentity <> '' as is_identity,
  case a.attidentity when 'a' then 'ALWAYS' when 'd' then 'BY DEFAULT' end as identity_generation,
  a.attgenerated <> '' as is_generated,
  not (a.attnotnull or t.typtype = 'd' and t.typnotnull) as is_nullable,
  c.relkind in ('r', 'p') or c.relkind in ('v', 'f') and pg_column_is_updatable(c.oid, a.attnum, false) as is_updatable,
  exists (
    select from pg_constraint u where u.conrelid = c.oid and u.contype = 'u' and u.conkey = array[a.attnum]
  ) as is_unique,
  array(
    select enumlabel from pg_enum where enumtypid = e.oid or enumtypid = nullif(e.typelem, 0) order by enumsortorder
  ) as enums,
  (
    select substring(pg_get_constraintdef(k.oid, true) from '^CHECK \\((.*)\\)')
    from pg_constraint k where k.conrelid = c.oid and k.contype = 'c' and k.conkey = array[a.attnum]
    order by k.oid limit 1
  ) as check,
  col_description(c.oid, a.attnum) as comment
from pg_attribute a
join pg_class c on c.oid = a.attrelid
join pg_namespace n on n.oid = c.relnamespace
join pg_type t on t.oid = a.atttypid
join pg_type e on e.oid = case t.typtype when 'd' then t.typbasetype else t.oid end
left join pg_attrdef d on d.adrelid = a.attrelid and d.adnum = a.attnum
where a.attnum > 0 and not a.attisdropped and c.relkind in ('r', 'v', 'm', 'f', 'p')
  and not pg_is_other_temp_schema(n.oid)
  and (pg_has_role(c.relowner, 'usage') or has_column_privilege(c.oid, a.attnum, 'select, insert, update, references'))";

pub const KINDS: &[Kind] = &[
    Kind {
        path: "schemas",
        noun: "schema",
        all: "
select n.oid::bigint as id, n.nspname as name, r.rolname as owner
from pg_namespace n join pg_roles r on r.oid = n.nspowner
where (pg_has_role(n.nspowner, 'usage') or has_schema_privilege(n.oid, 'create, usage'))
  and not starts_with(n.nspname, 'pg_temp_') and not starts_with(n.nspname, 'pg_toast_temp_')",
        scope: "($3::boolean or r.name <> 'information_schema' and not starts_with(r.name, 'pg_'))",
        create: one!(
            "select format('create schema %I authorization %I', name, coalesce(owner, current_user))
from jsonb_to_record($1) as new(name text, owner text)",
            "r.name = $1->>'name'",
        ),
        update: one!(
            "select concat_ws(E'\\n',
  format('alter schema %I owner to ', old.name) || quote_ident(new.owner) || ';',
  format('alter schema %I rename to ', old.name) || quote_ident(new.name) || ';'
) from jsonb_to_record($1) as new(name text, owner text), jsonb_to_record($2) as old(name text)",
            SAME,
        ),
        remove: Some(
            "select format('drop schema %I %s', $2->>'name', case when $1->>'cascade' = 'true' then 'cascade' end)",
        ),
        ..NOTHING
    },
    Kind {
        path: "tables",
        noun: "table",
        all: "
select
  c.oid::bigint as id,
  n.nspname as schema,
  c.relname as name,
  c.relrowsecurity as rls_enabled,
  c.relforcerowsecurity as rls_forced,
  case c.relreplident when 'd' then 'DEFAULT' when 'i' then 'INDEX' when 'f' then 'FULL' else 'NOTHING' end as replica_identity,
  pg_total_relation_size(c.oid) as bytes,
  pg_size_pretty(pg_total_relation_size(c.oid)) as size,
  pg_stat_get_live_tuples(c.oid) as live_rows_estimate,
  pg_stat_get_dead_tuples(c.oid) as dead_rows_estimate,
  obj_description(c.oid, 'pg_class') as comment,
  (
    select coalesce(jsonb_agg(jsonb_build_object(
      'table_id', c.oid::bigint, 'schema', n.nspname, 'table_name', c.relname, 'name', a.attname
    ) order by array_position(i.indkey, a.attnum)), '[]')
    from pg_index i join pg_attribute a on a.attrelid = i.indrelid and a.attnum = any (i.indkey)
    where i.indrelid = c.oid and i.indisprimary
  ) as primary_keys,
  (
    select coalesce(jsonb_agg(jsonb_build_object(
      'id', k.oid::bigint,
      'constraint_name', k.conname,
      'source_schema', sn.nspname, 'source_table_name', s.relname, 'source_column_name', sa.attname,
      'target_table_schema', tn.nspname, 'target_table_name', t.relname, 'target_column_name', ta.attname
    ) order by k.oid, sa.attnum, ta.attnum), '[]')
    from pg_constraint k
    join pg_class s on s.oid = k.conrelid
    join pg_namespace sn on sn.oid = s.relnamespace
    join pg_attribute sa on sa.attrelid = s.oid and sa.attnum = any (k.conkey)
    join pg_class t on t.oid = k.confrelid
    join pg_namespace tn on tn.oid = t.relnamespace
    join pg_attribute ta on ta.attrelid = t.oid and ta.attnum = any (k.confkey)
    where k.contype = 'f' and c.oid in (k.conrelid, k.confrelid)
  ) as relationships
from pg_class c join pg_namespace n on n.oid = c.relnamespace
where c.relkind in ('r', 'p') and not pg_is_other_temp_schema(n.oid) and (
  pg_has_role(c.relowner, 'usage')
  or has_table_privilege(c.oid, 'select, insert, update, delete, truncate, references, trigger')
  or has_any_column_privilege(c.oid, 'select, insert, update, references')
)",
        scope: IN_SCHEMA,
        columned: Some(true),
        create: one!(
            "select format('create table %I.%I ();', schema, name)
  || case when $1 ? 'comment' then format('comment on table %I.%I is %L;', schema, name, comment) else '' end
from (
  select coalesce(schema, 'public') as schema, name, comment
  from jsonb_to_record($1) as body(schema text, name text, comment text)
) as new",
            "r.schema = coalesce($1->>'schema', 'public') and r.name = $1->>'name'",
        ),
        update: one!(
            "select concat_ws(E'\\n',
  format('alter table %I.%I %s row level security;', old.schema, old.name,
    case when new.rls_enabled then 'enable' when not new.rls_enabled then 'disable' end)
    || case when $1 ? 'rls_enabled' then '' end,
  format('alter table %I.%I %s row level security;', old.schema, old.name,
    case when new.rls_forced then 'force' when not new.rls_forced then 'no force' end)
    || case when $1 ? 'rls_forced' then '' end,
  format('alter table %I.%I replica identity %s;', old.schema, old.name, case new.replica_identity
    when 'INDEX' then 'using index ' || quote_ident(new.replica_identity_index) else new.replica_identity end)
    || case when $1 ? 'replica_identity' then '' end,
  case when $1 ? 'primary_keys' then concat(
    (
      select format('alter table %I.%I drop constraint %I;', old.schema, old.name, conname)
      from pg_constraint where contype = 'p' and conrelid = old.id
    ),
    (
      select format('alter table %I.%I add primary key (%s);', old.schema, old.name, string_agg(format('%I', key->>'name'), ', '))
      from jsonb_array_elements(new.primary_keys) key having count(*) > 0
    )
  ) end,
  case when $1 ? 'comment' then format('comment on table %I.%I is %L;', old.schema, old.name, new.comment) end,
  format('alter table %I.%I set schema ', old.schema, old.name) || quote_ident(new.schema) || ';',
  format('alter table %I.%I rename to ', coalesce(new.schema, old.schema), old.name)
    || quote_ident(nullif(new.name, old.name)) || ';'
)
from jsonb_to_record($1) as new(
  name text, schema text, rls_enabled boolean, rls_forced boolean, replica_identity text, replica_identity_index text,
  primary_keys jsonb, comment text
), jsonb_to_record($2) as old(id oid, schema text, name text)",
            SAME,
        ),
        remove: Some(
            "select format('drop table %I.%I %s', $2->>'schema', $2->>'name', case when $1->>'cascade' = 'true' then 'cascade' end)",
        ),
        words: &[("replica_identity", &["DEFAULT", "INDEX", "FULL", "NOTHING"])],
        nulls: &["comment"],
        ..NOTHING
    },
    Kind {
        path: "columns",
        noun: "column",
        all: COLUMNS,
        scope: IN_SCHEMA,
        order: "r.table_id, r.ordinal_position",
        create: one!(
            "select format(E'alter table %I.%I add column %I %s\n', n.nspname, c.relname, new.name,
    -- Names for an integer with a sequence, and no types.
    case when lower(new.type) in ('serial', 'bigserial', 'smallserial', 'serial4', 'serial8', 'serial2') then new.type
      when new.type::regtype is not null then new.type end)
  || case when new.is_identity then format(' generated %s as identity', coalesce(new.identity_generation, 'BY DEFAULT')) else '' end
  || case when not $1 ? 'default_value' then ''
    when new.default_value_format = 'expression' then ' default ' || new.default_value
    else format(' default %L', new.default_value) end
  || case when new.is_nullable then ' null' when not new.is_nullable then ' not null' else '' end
  || case when new.is_primary_key then ' primary key' else '' end
  || case when new.is_unique then ' unique' else '' end
  || case when $1 ? 'check' then format(' check (%s)', new.check) else '' end
  || ';'
  || case when $1 ? 'comment' then format('comment on column %I.%I.%I is %L;', n.nspname, c.relname, new.name, new.comment) else '' end
from jsonb_to_record($1) as new(
  table_id oid, name text, type text, default_value text, default_value_format text, is_identity boolean,
  identity_generation text, is_nullable boolean, is_primary_key boolean, is_unique boolean, comment text, \"check\" text
)
join pg_class c on c.oid = new.table_id
join pg_namespace n on n.oid = c.relnamespace",
            "r.table_id = ($1->>'table_id')::bigint and r.name = $1->>'name'",
        ),
        update: one!(
            "select concat_ws(E'\\n',
  the || case when is_nullable then ' drop not null;' when not is_nullable then ' set not null;' end,
  -- As it is written, a comment at its end too. The cast is to the type without its length, or its domain's: with one
  -- it would cut values to fit, which PostgreSQL refuses to when they are only stored.
  the || format(E' set data type %s\n using %I::%s;', type, was, (
    with recursive below as (
      select t.oid, t.typtype, t.typbasetype, t.typelem, 0 as lists, 0 as step from pg_type t where t.oid = type::regtype
      union all
      select t.oid, t.typtype, t.typbasetype, t.typelem, lists + (below.typtype <> 'd')::integer, step + 1
      from below left join pg_type item on item.oid = below.typelem
      join pg_type t on t.oid = case when below.typtype = 'd' then below.typbasetype when item.typtype = 'd' then item.oid end
    )
    select format_type(oid, -1) || repeat('[]', lists) from below order by step desc limit 1
  )) || case when $1 ? 'type' then '' end,
  case
    when drop_default then the || ' drop default;'
    when not $1 ? 'default_value' then null
    when default_value_format = 'expression' then the || format(' set default %s;', default_value)
    else the || format(' set default %L;', default_value)
  end,
  the || case
    when not is_identity then ' drop identity if exists;'
    when had_identity then format(' set generated %s;', identity_generation) || case when $1 ? 'identity_generation' then '' end
    when is_identity then format(' add generated %s as identity;', coalesce(identity_generation, 'BY DEFAULT'))
  end,
  case
    when is_unique and not was_unique then format('alter table %s add unique (%I);', of, was)
    when not is_unique then (
      select string_agg(format('alter table %s drop constraint %I;', of, conname), E'\\n')
      from pg_constraint where contype = 'u' and conrelid = table_id and conkey = array[number]
    )
  end,
  case when $1 ? 'comment' then format('comment on column %s.%I is %L;', of, was, comment) end,
  case when $1 ? 'check' then (
    select format('alter table %s drop constraint %I;', of, conname)
    from pg_constraint where contype = 'c' and conrelid = table_id and conkey = array[number]
    order by oid limit 1
  ) end,
  -- One that is about more would not be found as this column's again.
  format('alter table %s add constraint %I check (', of, own) || \"check\" || ');'
    || format('do %L;', format(
      'begin assert (select conkey = array[%s]::smallint[] from pg_constraint where conrelid = %s and conname = %L), %L; end',
      number, table_id, own, 'a column''s check must be about that column alone'
    )),
  format('alter table %s rename column %I to ', of, was) || quote_ident(nullif(name, was)) || ';'
)
from (
  select new.*, old.name as was, old.is_identity as had_identity, old.is_unique as was_unique, old.table_id,
    old.ordinal_position as number,
    format('%I.%I', old.schema, old.table) as of,
    format('alter table %I.%I alter column %I', old.schema, old.table, old.name) as the,
    left(old.table || '_' || old.name, 57) || '_check' as own
  from jsonb_to_record($1) as new(
    name text, type text, drop_default boolean, default_value text, default_value_format text, is_identity boolean,
    identity_generation text, is_nullable boolean, is_unique boolean, comment text, \"check\" text
  ), jsonb_to_record($2) as old(
    table_id oid, schema text, \"table\" text, name text, ordinal_position smallint, is_identity boolean, is_unique boolean
  )
) as change",
            "r.id = $2->>'id'",
        ),
        remove: Some(
            "select format('alter table %I.%I drop column %I %s', $2->>'schema', $2->>'table', $2->>'name',
  case when $1->>'cascade' = 'true' then 'cascade' end)",
        ),
        words: &[
            ("default_value_format", &["expression", "literal"]),
            ("identity_generation", &["BY DEFAULT", "ALWAYS"]),
        ],
        nulls: &["check", "comment", "default_value"],
        ..NOTHING
    },
    Kind {
        path: "views",
        noun: "view",
        all: "
select c.oid::bigint as id, n.nspname as schema, c.relname as name,
  pg_relation_is_updatable(c.oid, false) & 20 = 20 as is_updatable, obj_description(c.oid, 'pg_class') as comment
from pg_class c join pg_namespace n on n.oid = c.relnamespace where c.relkind = 'v'",
        scope: IN_SCHEMA,
        columned: Some(true),
        ..NOTHING
    },
    Kind {
        path: "materialized-views",
        noun: "materialized view",
        all: "
select c.oid::bigint as id, n.nspname as schema, c.relname as name,
  c.relispopulated as is_populated, obj_description(c.oid, 'pg_class') as comment
from pg_class c join pg_namespace n on n.oid = c.relnamespace where c.relkind = 'm'",
        scope: IN_SCHEMA,
        columned: Some(false),
        ..NOTHING
    },
    Kind {
        path: "foreign-tables",
        noun: "foreign table",
        all: "
select c.oid::bigint as id, n.nspname as schema, c.relname as name, obj_description(c.oid, 'pg_class') as comment
from pg_class c join pg_namespace n on n.oid = c.relnamespace where c.relkind = 'f'",
        scope: IN_SCHEMA,
        columned: Some(true),
        ..NOTHING
    },
    Kind {
        path: "functions",
        noun: "function",
        all: "
select
  p.oid::bigint as id,
  n.nspname as schema,
  p.proname as name,
  l.lanname as language,
  case when l.lanname = 'internal' then '' else p.prosrc end as definition,
  case when l.lanname = 'internal' then p.prosrc else pg_get_functiondef(p.oid) end as complete_statement,
  (
    select coalesce(jsonb_agg(jsonb_build_object(
      'mode', case p.proargmodes[n::integer]
        when 'o' then 'out' when 'b' then 'inout' when 'v' then 'variadic' when 't' then 'table' else 'in' end,
      'name', coalesce(p.proargnames[n::integer], ''),
      'type_id', type::bigint,
      'has_default', case when n <= p.pronargs then n > p.pronargs - p.pronargdefaults end
    ) order by n), '[]')
    from unnest(coalesce(p.proallargtypes, p.proargtypes)) with ordinality a (type, n)
  ) as args,
  pg_get_function_arguments(p.oid) as argument_types,
  pg_get_function_identity_arguments(p.oid) as identity_argument_types,
  p.prorettype::bigint as return_type_id,
  pg_get_function_result(p.oid) as return_type,
  nullif(t.typrelid, 0)::bigint as return_type_relation_id,
  p.proretset as is_set_returning_function,
  case when p.proretset then nullif(p.prorows, 0) end as prorows,
  case p.provolatile when 'i' then 'IMMUTABLE' when 's' then 'STABLE' else 'VOLATILE' end as behavior,
  p.prosecdef as security_definer,
  (
    select jsonb_object_agg(split_part(setting, '=', 1), substr(setting, strpos(setting, '=') + 1))
    from unnest(p.proconfig) setting
  ) as config_params
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
join pg_language l on l.oid = p.prolang
join pg_type t on t.oid = p.prorettype
where p.prokind = 'f'",
        scope: IN_SCHEMA,
        create: one!(
            "select format('create function %I.%I(%s) returns %s as %L language %I %s %s ',
    coalesce(schema, 'public'), name, (select string_agg(value, ', ') from jsonb_array_elements_text(args)),
    coalesce(return_type, 'void'), definition, coalesce(language, 'sql'), behavior,
    case when security_definer then 'security definer' end)
  || coalesce((
    select string_agg(format('set %s to %s', quote_ident(key), value), ' ') from jsonb_each_text(config_params)
  ), '')
from jsonb_to_record($1) as new(
  name text, schema text, args jsonb, definition text, return_type text, language text, behavior text,
  security_definer boolean, config_params jsonb
)",
            "r.id = (
  select oid from pg_proc
  where xmin = pg_current_xact_id()::xid and proname = $1->>'name' and pronamespace::regnamespace = to_regnamespace(quote_ident(coalesce($1->>'schema', 'public')))
  order by oid desc limit 1
)",
        ),
        update: one!(
            "select concat_ws(E'\\n',
  -- All that PostgreSQL knows of it but its body, which comes last.
  (
    select case when right(whole, length(body)) = body then left(whole, -length(body)) || format('as %L;', new.definition)
      else format('do %L;', 'begin raise ''the definition of this function cannot be changed here''; end') end
    from pg_proc p, pg_get_functiondef(p.oid) whole, lateral (
      select coalesce(
        pg_get_function_sqlbody(p.oid),
        'AS ' || tag || p.prosrc || tag
      ) || E'\n' as body from substring(whole from '[$]functionx*[$](?=\n$)') tag
    ) as its
    where p.oid = old.id and new.definition is not null
  ),
  format('alter function %I.%I(%s) rename to ', old.schema, old.name, old.identity_argument_types)
    || quote_ident(nullif(new.name, old.name)) || ';',
  format('alter function %I.%I(%s) set schema ', old.schema, coalesce(new.name, old.name), old.identity_argument_types)
    || quote_ident(nullif(new.schema, old.schema)) || ';'
)
from jsonb_to_record($1) as new(name text, schema text, definition text),
  jsonb_to_record($2) as old(id oid, schema text, name text, identity_argument_types text)",
            SAME,
        ),
        remove: Some(
            "select format('drop function %I.%I(%s) %s', $2->>'schema', $2->>'name', $2->>'identity_argument_types',
  case when $1->>'cascade' = 'true' then 'cascade' end)",
        ),
        words: &[("behavior", &["IMMUTABLE", "STABLE", "VOLATILE"])],
        ..NOTHING
    },
    Kind {
        path: "policies",
        noun: "policy",
        all: "
select
  p.oid::bigint as id, n.nspname as schema, c.relname as table, c.oid::bigint as table_id, p.polname as name,
  case when p.polpermissive then 'PERMISSIVE' else 'RESTRICTIVE' end as action,
  case when p.polroles = '{0}' then array['public']
    else array(select rolname from pg_roles where oid = any (p.polroles) order by rolname) end as roles,
  case p.polcmd when 'r' then 'SELECT' when 'a' then 'INSERT' when 'w' then 'UPDATE' when 'd' then 'DELETE' else 'ALL' end as command,
  pg_get_expr(p.polqual, p.polrelid) as definition,
  pg_get_expr(p.polwithcheck, p.polrelid) as check
from pg_policy p join pg_class c on c.oid = p.polrelid join pg_namespace n on n.oid = c.relnamespace",
        scope: IN_SCHEMA,
        create: one!(
            "select format('create policy %I on %I.%I as %s for %s to %s', name, coalesce(schema, 'public'), \"table\",
    coalesce(action, 'PERMISSIVE'), coalesce(command, 'ALL'),
    coalesce((select string_agg(quote_ident(value), ', ') from jsonb_array_elements_text(roles)), 'public'))
  || case when $1 ? 'definition' then format(' using (%s)', coalesce(definition, 'null')) else '' end
  || case when $1 ? 'check' then format(' with check (%s)', coalesce(\"check\", 'null')) else '' end
from jsonb_to_record($1) as new(
  name text, schema text, \"table\" text, action text, command text, roles jsonb, definition text, \"check\" text
)",
            "r.schema = coalesce($1->>'schema', 'public') and r.table = $1->>'table' and r.name = $1->>'name'",
        ),
        update: one!(
            "select concat_ws(E'\\n',
  case when $1 ? 'definition' then format('%s using (%s);', the, coalesce(definition, 'null')) end,
  case when $1 ? 'check' then format('%s with check (%s);', the, coalesce(\"check\", 'null')) end,
  the || ' to ' || (select string_agg(quote_ident(value), ', ') from jsonb_array_elements_text(roles)) || ';',
  the || ' rename to ' || quote_ident(nullif(new.name, was)) || ';'
)
from jsonb_to_record($1) as new(name text, definition text, \"check\" text, roles jsonb), (
  select name as was, format('alter policy %I on %I.%I', name, schema, \"table\") as the
  from jsonb_to_record($2) as policy(name text, schema text, \"table\" text)
) as old",
            SAME,
        ),
        remove: Some(
            "select format('drop policy %I on %I.%I', $2->>'name', $2->>'schema', $2->>'table')",
        ),
        words: &[
            ("action", &["PERMISSIVE", "RESTRICTIVE"]),
            ("command", &["SELECT", "INSERT", "UPDATE", "DELETE", "ALL"]),
        ],
        nulls: &["check", "definition"],
        ..NOTHING
    },
    Kind {
        path: "triggers",
        noun: "trigger",
        all: "
select
  t.oid::bigint as id,
  c.oid::bigint as table_id,
  case t.tgenabled when 'D' then 'DISABLED' when 'O' then 'ORIGIN' when 'R' then 'REPLICA' else 'ALWAYS' end as enabled_mode,
  (string_to_array(encode(t.tgargs, 'escape'), '\\000'))[:t.tgnargs] as function_args,
  t.tgname as name,
  c.relname as table,
  n.nspname as schema,
  substring(pg_get_triggerdef(t.oid) from ' WHEN \\((.+)\\) EXECUTE FUNCTION') as condition,
  case t.tgtype & 1 when 1 then 'ROW' else 'STATEMENT' end as orientation,
  case t.tgtype & 66 when 2 then 'BEFORE' when 64 then 'INSTEAD OF' else 'AFTER' end as activation,
  array(
    select event from (values (4, 'INSERT'), (8, 'DELETE'), (16, 'UPDATE'), (32, 'TRUNCATE')) e (bit, event)
    where t.tgtype & bit <> 0
  ) as events,
  p.proname as function_name,
  f.nspname as function_schema
from pg_trigger t
join pg_class c on c.oid = t.tgrelid
join pg_namespace n on n.oid = c.relnamespace
join pg_proc p on p.oid = t.tgfoid
join pg_namespace f on f.oid = p.pronamespace
where not t.tgisinternal",
        scope: IN_SCHEMA,
        create: one!(
            "select format('create trigger %I %s %s on %I.%I for each %s', name, activation,
    (select string_agg(value, ' or ') from jsonb_array_elements_text(events)),
    coalesce(schema, 'public'), \"table\", coalesce(orientation, 'STATEMENT'))
  || coalesce(' when (' || condition || ')', '')
  || format(' execute function %I.%I(%s)', coalesce(function_schema, 'public'), function_name,
    (select string_agg(quote_literal(value), ', ') from jsonb_array_elements_text(function_args)))
from jsonb_to_record($1) as new(
  name text, schema text, \"table\" text, function_schema text, function_name text, function_args jsonb, activation text,
  events jsonb, orientation text, condition text
)",
            "r.schema = coalesce($1->>'schema', 'public') and r.table = $1->>'table' and r.name = $1->>'name'",
        ),
        update: one!(
            "select concat_ws(E'\\n',
  format('alter table %I.%I %s trigger %I;', old.schema, old.table, case new.enabled_mode
    when 'ORIGIN' then 'enable' when 'DISABLED' then 'disable' else 'enable ' || new.enabled_mode end, old.name)
    || case when $1 ? 'enabled_mode' then '' end,
  format('alter trigger %I on %I.%I rename to ', old.name, old.schema, old.table) || quote_ident(nullif(new.name, old.name)) || ';'
)
from jsonb_to_record($1) as new(name text, enabled_mode text), jsonb_to_record($2) as old(name text, schema text, \"table\" text)",
            SAME,
        ),
        remove: Some(
            "select format('drop trigger %I on %I.%I %s', $2->>'name', $2->>'schema', $2->>'table',
  case when $1->>'cascade' = 'true' then 'cascade' end)",
        ),
        words: &[
            ("activation", &["BEFORE", "AFTER", "INSTEAD OF"]),
            ("orientation", &["ROW", "STATEMENT"]),
            ("enabled_mode", &["ORIGIN", "REPLICA", "ALWAYS", "DISABLED"]),
        ],
        nulls: &["condition", "function_args", "orientation"],
        ..NOTHING
    },
    Kind {
        path: "indexes",
        noun: "index",
        all: "
select
  i.indexrelid::bigint as id,
  i.indrelid::bigint as table_id,
  n.nspname as schema,
  i.indnatts as number_of_attributes,
  i.indnkeyatts as number_of_key_attributes,
  i.indisunique as is_unique,
  i.indisprimary as is_primary,
  i.indisexclusion as is_exclusion,
  i.indimmediate as is_immediate,
  i.indisclustered as is_clustered,
  i.indisvalid as is_valid,
  i.indcheckxmin as check_xmin,
  i.indisready as is_ready,
  i.indislive as is_live,
  i.indisreplident as is_replica_identity,
  i.indkey::smallint[] as key_attributes,
  i.indcollation::bigint[] as collation,
  i.indclass::bigint[] as class,
  i.indoption::smallint[] as options,
  i.indpred::text as index_predicate,
  obj_description(i.indexrelid, 'pg_class') as comment,
  pg_get_indexdef(i.indexrelid) as index_definition,
  m.amname as access_method,
  (
    select coalesce(jsonb_agg(jsonb_build_object(
      'attribute_number', a.attnum, 'attribute_name', a.attname, 'data_type', format_type(a.atttypid, a.atttypmod)
    ) order by a.attnum), '[]')
    from pg_attribute a where a.attrelid = i.indexrelid and a.attnum > 0
  ) as index_attributes
from pg_index i
join pg_class c on c.oid = i.indexrelid
join pg_namespace n on n.oid = c.relnamespace
join pg_am m on m.oid = c.relam",
        scope: IN_SCHEMA,
        ..NOTHING
    },
    Kind {
        path: "publications",
        noun: "publication",
        all: "
select
  p.oid::bigint as id, p.pubname as name, p.pubowner::regrole::text as owner, p.pubinsert as publish_insert,
  p.pubupdate as publish_update, p.pubdelete as publish_delete, p.pubtruncate as publish_truncate,
  case when not p.puballtables then (
    select coalesce(jsonb_agg(jsonb_build_object('id', c.oid::bigint, 'name', c.relname, 'schema', n.nspname) order by c.oid), '[]')
    from pg_publication_rel r join pg_class c on c.oid = r.prrelid join pg_namespace n on n.oid = c.relnamespace
    where r.prpubid = p.oid
  ) end as tables
from pg_publication p",
        create: one!(
            "select format('create publication %I %s with (publish = %L)', name,
  case when listed is null then 'for all tables' else 'for table ' || (
    select string_agg(case strpos(value, '.') when 0 then quote_ident(value)
      else format('%I.%I', split_part(value, '.', 1), substr(value, strpos(value, '.') + 1)) end, ', ')
    from jsonb_array_elements_text(listed)
  ) end,
  concat_ws(', ', case when publish_insert then 'insert' end, case when publish_update then 'update' end,
    case when publish_delete then 'delete' end, case when publish_truncate then 'truncate' end))
from jsonb_to_record($1) as body(
  name text, publish_insert boolean, publish_update boolean, publish_delete boolean, publish_truncate boolean, tables jsonb
), lateral (select nullif(body.tables, 'null')) as given(listed)",
            "r.name = $1->>'name'",
        ),
        update: one!(
            "with wanted as (
  select named, to_regclass(named)::oid as id from (
    select case strpos(value, '.') when 0 then quote_ident(value)
      else format('%I.%I', split_part(value, '.', 1), substr(value, strpos(value, '.') + 1)) end as named
    from jsonb_array_elements_text(nullif($1->'tables', 'null'))
  ) as names
)
select concat_ws(E'\\n',
  -- One for all tables cannot become one for some, nor the other way.
  case when $1 ? 'tables' and (given.tables is null) <> (listed is null) then format(
    'drop publication %1$I; create publication %1$I %2$s with (publish_via_partition_root = %3$s);', was,
    case when given.tables is null then 'for all tables' end,
    (select case when pubviaroot then 'true' else 'false' end from pg_publication where pubname = was)
  ) end,
  -- Those that stay keep the rows and columns they are published with.
  (
    select format('alter publication %I drop table %s;', was, string_agg(format('%I.%I', each->>'schema', each->>'name'), ', '))
    from jsonb_array_elements(listed) each
    where given.tables is not null and (each->>'id')::oid not in (select coalesce(id, 0) from wanted) having count(*) > 0
  ),
  (
    select format('alter publication %I add table %s;', was, string_agg(named, ', ')) from wanted
    where id is null or id not in (select (each->>'id')::oid from jsonb_array_elements(listed) each) having count(*) > 0
  ),
  format('alter publication %I set (publish = %L);', was, concat_ws(', ',
    case when coalesce(new.publish_insert, old.publish_insert) then 'insert' end,
    case when coalesce(new.publish_update, old.publish_update) then 'update' end,
    case when coalesce(new.publish_delete, old.publish_delete) then 'delete' end,
    case when coalesce(new.publish_truncate, old.publish_truncate) then 'truncate' end)),
  format('alter publication %I owner to %s;', was, coalesce(quote_ident(new.owner), old.owner)),
  format('alter publication %I rename to ', was) || quote_ident(nullif(new.name, was)) || ';'
)
from jsonb_to_record($1) as new(
  name text, owner text, publish_insert boolean, publish_update boolean, publish_delete boolean, publish_truncate boolean,
  tables jsonb
), lateral (select nullif(new.tables, 'null')) as given(tables), jsonb_to_record($2) as old(
  name text, owner text, publish_insert boolean, publish_update boolean, publish_delete boolean, publish_truncate boolean,
  tables jsonb
), lateral (select old.name, nullif(old.tables, 'null')) as before(was, listed)",
            "r.name = coalesce($1->>'name', $2->>'name')",
        ),
        remove: Some("select format('drop publication %I', $2->>'name')"),
        nulls: &["publish_insert", "publish_update", "publish_delete", "publish_truncate", "tables"],
        ..NOTHING
    },
    Kind {
        path: "extensions",
        noun: "extension",
        all: "
select e.name, n.nspname as schema, e.default_version, x.extversion as installed_version, e.comment
from pg_available_extensions e
left join pg_extension x on x.extname = e.name
left join pg_namespace n on n.oid = x.extnamespace",
        order: "r.name",
        key: "name",
        create: one!(
            "select format('create extension %I', name) || coalesce(' schema ' || quote_ident(schema), '')
  || coalesce(' version ' || quote_literal(version), '') || case when \"cascade\" then ' cascade' else '' end
from jsonb_to_record($1) as new(name text, schema text, version text, \"cascade\" boolean)",
            "r.name = $1->>'name'",
        ),
        update: one!(
            "select concat_ws(E'\\n',
  case when update then format('alter extension %I update', $2->>'name') || coalesce(' to ' || quote_literal(version), '') || ';' end,
  format('alter extension %I set schema ', $2->>'name') || quote_ident(schema) || ';'
) from jsonb_to_record($1) as new(update boolean, version text, schema text)",
            "r.name = $2->>'name'",
        ),
        remove: Some(
            "select format('drop extension %I %s', $2->>'name', case when $1->>'cascade' = 'true' then 'cascade' end)",
        ),
        ..NOTHING
    },
    Kind {
        path: "roles",
        noun: "role",
        all: "
select
  oid::bigint as id, rolname as name, rolsuper as is_superuser, rolcreatedb as can_create_db,
  rolcreaterole as can_create_role, rolinherit as inherit_role, rolcanlogin as can_login,
  rolreplication as is_replication_role, rolbypassrls as can_bypass_rls,
  (select count(*) from pg_stat_activity where usename = rolname) as active_connections,
  case rolconnlimit when -1 then current_setting('max_connections')::integer else rolconnlimit end as connection_limit,
  rolpassword as password, rolvaliduntil::text as valid_until,
  (
    select jsonb_object_agg(split_part(setting, '=', 1), substr(setting, strpos(setting, '=') + 1))
    from unnest(rolconfig) setting
  ) as config
from pg_roles",
        scope: NOT_RESERVED,
        create: one!(
            "select format('create role %I with', name)
  || case when is_superuser then ' superuser' else '' end
  || case when can_create_db then ' createdb' else '' end
  || case when can_create_role then ' createrole' else '' end
  || case when inherit_role = false then ' noinherit' else '' end
  || case when can_login then ' login' else '' end
  || case when is_replication_role then ' replication' else '' end
  || case when can_bypass_rls then ' bypassrls' else '' end
  || format(' connection limit %s', coalesce(connection_limit, -1))
  || coalesce(' password ' || quote_literal(password), '')
  || coalesce(' valid until ' || quote_literal(valid_until), '')
  || coalesce(' in role ' || (select string_agg(quote_ident(value), ', ') from jsonb_array_elements_text(member_of)), '')
  || coalesce(' role ' || (select string_agg(quote_ident(value), ', ') from jsonb_array_elements_text(members)), '')
  || coalesce(' admin ' || (select string_agg(quote_ident(value), ', ') from jsonb_array_elements_text(admins)), '')
  || ';'
  || coalesce((
    select string_agg(format('alter role %I set %s = %s;', name, quote_ident(key), (
      select string_agg(quote_literal(trim(part)), ', ') from string_to_table(value, ',') part
    )), '') from jsonb_each_text(config)
  ), '')
from jsonb_to_record($1) as new(
  name text, is_superuser boolean, can_create_db boolean, can_create_role boolean, inherit_role boolean, can_login boolean,
  is_replication_role boolean, can_bypass_rls boolean, connection_limit integer, password text, valid_until text,
  member_of jsonb, members jsonb, admins jsonb, config jsonb
)",
            "r.name = $1->>'name'",
        ),
        update: one!(
            "select concat_ws(E'\\n',
  format('alter role %I with', $2->>'name')
    || case when is_superuser then ' superuser' when not is_superuser then ' nosuperuser' else '' end
    || case when can_create_db then ' createdb' when not can_create_db then ' nocreatedb' else '' end
    || case when can_create_role then ' createrole' when not can_create_role then ' nocreaterole' else '' end
    || case when inherit_role then ' inherit' when not inherit_role then ' noinherit' else '' end
    || case when can_login then ' login' when not can_login then ' nologin' else '' end
    || case when is_replication_role then ' replication' when not is_replication_role then ' noreplication' else '' end
    || case when can_bypass_rls then ' bypassrls' when not can_bypass_rls then ' nobypassrls' else '' end
    || coalesce(' connection limit ' || connection_limit, '')
    || case when $1 ? 'password' then format(' password %L', password) else '' end
    || coalesce(' valid until ' || quote_literal(valid_until), '')
    || ';',
  (
    select string_agg(format('alter role %I %s %s;', $2->>'name',
      -- Any other word leaves a statement that is none.
      case when op = 'remove' then 'reset' when op in ('add', 'replace') then 'set' end,
      format('%I', path) || case op when 'remove' then '' else ' = ' || (
        select string_agg(quote_literal(trim(part)), ', ') from string_to_table(value, ',') part
      ) end
    ), E'\\n') from jsonb_to_recordset(config) as each(op text, path text, value text)
  ),
  format('alter role %I rename to ', $2->>'name') || quote_ident(nullif(name, $2->>'name')) || ';'
)
from jsonb_to_record($1) as new(
  name text, is_superuser boolean, can_create_db boolean, can_create_role boolean, inherit_role boolean, can_login boolean,
  is_replication_role boolean, can_bypass_rls boolean, connection_limit integer, password text, valid_until text, config jsonb
)",
            SAME,
        ),
        remove: Some("select format('drop role %I', $2->>'name')"),
        nulls: &["password"],
        ..NOTHING
    },
    Kind {
        path: "types",
        noun: "type",
        all: "
select
  t.oid::bigint as id,
  t.typname as name,
  n.nspname as schema,
  format_type(t.oid, null) as format,
  array(select enumlabel from pg_enum where enumtypid = t.oid order by enumsortorder) as enums,
  (
    select coalesce(jsonb_agg(jsonb_build_object('name', attname, 'type_id', atttypid::bigint) order by attnum), '[]')
    from pg_attribute where attrelid = t.typrelid and attnum > 0 and not attisdropped
  ) as attributes,
  obj_description(t.oid, 'pg_type') as comment,
  nullif(t.typrelid, 0)::bigint as type_relation_id
from pg_type t join pg_namespace n on n.oid = t.typnamespace
where t.typrelid = 0 or (select relkind from pg_class where oid = t.typrelid) = 'c'",
        scope: "($4::boolean or not exists (select from pg_type e where e.typarray = r.id))
  and case when cardinality($1::text[]) > 0 then r.schema = any ($1)
  else r.schema <> all ($2::text[]) and ($3::boolean or r.schema not in ('information_schema', 'pg_catalog', 'pg_toast')) end",
        key: "",
        ..NOTHING
    },
    Kind {
        path: "table-privileges",
        noun: "relation",
        all: "
select
  c.oid::bigint as relation_id, n.nspname as schema, c.relname as name,
  case c.relkind when 'r' then 'table' when 'v' then 'view' when 'm' then 'materialized_view' when 'f' then 'foreign_table'
    else 'partitioned_table' end as kind,
  (
    select coalesce(jsonb_agg(jsonb_build_object(
      'grantor', acl.grantor::regrole::name, 'grantee', case acl.grantee when 0 then 'PUBLIC' else grantee.rolname end,
      'privilege_type', acl.privilege_type, 'is_grantable', acl.is_grantable
    )), '[]')
    from aclexplode(coalesce(c.relacl, acldefault('r', c.relowner))) acl left join pg_roles grantee on grantee.oid = acl.grantee
  ) as privileges
from pg_class c join pg_namespace n on n.oid = c.relnamespace
where c.relkind in ('r', 'v', 'm', 'f', 'p') and not pg_is_other_temp_schema(n.oid) and (
  pg_has_role(c.relowner, 'usage')
  or has_table_privilege(c.oid, 'select, insert, update, delete, truncate, references, trigger')
  or has_any_column_privilege(c.oid, 'select, insert, update, references')
)",
        scope: IN_SCHEMA,
        key: "",
        order: "r.relation_id",
        create: Some(Change {
            script: "select string_agg(format('grant %s on table %s to %s %s;', privilege_type, relation_id::regclass,
  case lower(grantee) when 'public' then 'public' else quote_ident(grantee) end,
  case when is_grantable then 'with grant option' end), E'\\n')
from jsonb_to_recordset($1) as each(relation_id oid, grantee text, privilege_type text, is_grantable boolean)",
            result: "r.relation_id in (select (each->>'relation_id')::bigint from jsonb_array_elements($1) each)",
            many: true,
        }),
        update: Some(Change {
            script: "select string_agg(format('revoke %s on table %s from %s;', privilege_type, relation_id::regclass,
  case lower(grantee) when 'public' then 'public' else quote_ident(grantee) end), E'\\n')
from jsonb_to_recordset($1) as each(relation_id oid, grantee text, privilege_type text)",
            result: "r.relation_id in (select (each->>'relation_id')::bigint from jsonb_array_elements($1) each)",
            many: true,
        }),
        words: &[(
            "privilege_type",
            &[
                "ALL", "SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER",
                "MAINTAIN",
            ],
        )],
        ..NOTHING
    },
    Kind {
        path: "column-privileges",
        noun: "column",
        all: "
select
  c.oid || '.' || a.attnum as column_id, n.nspname as relation_schema, c.relname as relation_name, a.attname as column_name,
  (
    select jsonb_agg(jsonb_build_object(
      'grantor', grantor.rolname, 'grantee', coalesce(grantee.rolname, 'PUBLIC'),
      'privilege_type', acl.privilege_type, 'is_grantable', acl.is_grantable
    ))
    from (
      select * from aclexplode(coalesce(c.relacl, acldefault('r', c.relowner)))
      union select * from aclexplode(a.attacl)
    ) acl
    join pg_roles grantor on grantor.oid = acl.grantor
    left join pg_roles grantee on grantee.oid = acl.grantee
    where acl.privilege_type in ('SELECT', 'INSERT', 'UPDATE', 'REFERENCES')
  ) as privileges
from pg_attribute a join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace
where c.relkind in ('r', 'v', 'm', 'f', 'p') and a.attnum > 0 and not a.attisdropped",
        scope: "case when cardinality($1::text[]) > 0 then r.relation_schema = any ($1)
  else r.relation_schema <> all ($2::text[]) and ($3::boolean or r.relation_schema not in ('information_schema', 'pg_catalog', 'pg_toast')) end",
        key: "",
        order: "split_part(r.column_id, '.', 1)::bigint, split_part(r.column_id, '.', 2)::integer",
        create: Some(Change {
            script: "select string_agg(format('grant %s (%I) on %s to %s %s;', privilege_type, attname, attrelid::regclass,
  case lower(grantee) when 'public' then 'public' else quote_ident(grantee) end,
  case when is_grantable then 'with grant option' end), E'\\n')
from jsonb_to_recordset($1) as each(column_id text, grantee text, privilege_type text, is_grantable boolean)
left join pg_attribute on attrelid = split_part(column_id, '.', 1)::oid and attnum = split_part(column_id, '.', 2)::smallint",
            result: "r.column_id in (select each->>'column_id' from jsonb_array_elements($1) each)",
            many: true,
        }),
        update: Some(Change {
            script: "select string_agg(format('revoke %s (%I) on %s from %s;', privilege_type, attname, attrelid::regclass,
  case lower(grantee) when 'public' then 'public' else quote_ident(grantee) end), E'\\n')
from jsonb_to_recordset($1) as each(column_id text, grantee text, privilege_type text)
left join pg_attribute on attrelid = split_part(column_id, '.', 1)::oid and attnum = split_part(column_id, '.', 2)::smallint",
            result: "r.column_id in (select each->>'column_id' from jsonb_array_elements($1) each)",
            many: true,
        }),
        words: &[("privilege_type", &["ALL", "SELECT", "INSERT", "UPDATE", "REFERENCES"])],
        ..NOTHING
    },
    Kind {
        path: "config",
        noun: "setting",
        all: "
select
  name, setting, category, trim(split_part(category, '/', 1)) as group, trim(split_part(category, '/', 2)) as subgroup,
  unit, short_desc, extra_desc, context, vartype, source, min_val, max_val, enumvals, boot_val, reset_val, sourcefile,
  sourceline, pending_restart
from pg_settings",
        order: "r.category, r.name",
        key: "",
        ..NOTHING
    },
];

pub const VERSION: &str = "
select version(), current_setting('server_version_num')::integer as version_number,
  (select count(*) from pg_stat_activity) as active_connections, current_setting('max_connections')::integer as max_connections";
