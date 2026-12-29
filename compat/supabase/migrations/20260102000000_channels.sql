-- Private channels. A topic `may:<what>:…` says itself what whoever is signed in may do there: `b` and `p` to hear
-- broadcasts and presence, `B` and `P` to speak, `K` to have that kept. A topic `own:<user>` is that user's.
create function public.may(what text) returns boolean
language sql stable
as $$ select realtime.topic() like 'may:%' and strpos(split_part(realtime.topic(), ':', 2), what) > 0 $$;
create policy "hear" on realtime.messages for select to authenticated using (
  realtime.topic() = 'own:' || auth.uid()
  or case extension when 'broadcast' then public.may('b') when 'presence' then public.may('p') end
);
create policy "speak" on realtime.messages for insert to authenticated with check (
  case extension when 'broadcast' then public.may('B') when 'presence' then public.may('P')
    when 'persistence' then public.may('K') end
);
grant execute on function public.may(text) to anon, authenticated, service_role;

create table public.notes (id bigint generated always as identity primary key, topic text not null, body text);
alter table public.notes enable row level security;
grant all on public.notes to service_role;
create function public.tell_of_note() returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  perform realtime.broadcast_changes(coalesce(new.topic, old.topic), tg_op, tg_op, tg_table_name, tg_table_schema, new, old);
  return null;
end;
$$;
create trigger tell_of_note after insert or update or delete on public.notes
  for each row execute function public.tell_of_note();

create function public.announce(topic text, event text, payload jsonb, private boolean) returns void
language sql security definer set search_path = ''
as $$ select realtime.send(payload, event, topic, private) $$;
create function public.announce_bytes(topic text, event text, payload bytea) returns void
language sql security definer set search_path = ''
as $$ select realtime.send_binary(payload, event, topic) $$;
revoke all on function public.announce(text, text, jsonb, boolean), public.announce_bytes(text, text, bytea), public.tell_of_note()
  from public, anon, authenticated;
grant execute on function public.announce(text, text, jsonb, boolean), public.announce_bytes(text, text, bytea) to service_role;
