-- The overview shows every list and how much is left on it.
comment on schema public is '@graphql({"max_rows": 1000})';
comment on table public.tasks is '@graphql({"totalCount": {"enabled": true}})';
