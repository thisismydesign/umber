-- A photo goes with its task, whoever or whatever removes that. The file is Storage's to remove, so it is asked to, and
-- asked again until the photo is gone. What to ask, and with which key, the server put in the vault.
select pgmq.create('photos');

create function public.let_photo_go() returns trigger
language plpgsql security definer set search_path = pg_catalog, pg_temp
as $$
begin
  perform pgmq.send('photos', jsonb_build_object('name', old.photo));
  return null;
end $$;
create trigger let_photo_go after delete on public.tasks
  for each row when (old.photo is not null) execute function public.let_photo_go();

create function public.remove_photos() returns void
language plpgsql set search_path = pg_catalog, pg_temp
as $$
declare
  url text := (select decrypted_secret from vault.decrypted_secrets where name = 'huddle url');
  key text := (select decrypted_secret from vault.decrypted_secrets where name = 'huddle key');
  headers jsonb := jsonb_build_object('apikey', key, 'authorization', 'Bearer ' || key);
  due record;
begin
  -- Nobody else has it for five minutes; then its answer is long there, or lost.
  for due in select msg_id, message ->> 'name' as photo from pgmq.read('photos', 300, 50) loop
    if exists (select from storage.objects where bucket_id = 'photos' and name = due.photo) then
      perform net.http_delete(url || '/storage/v1/object/photos/' || replace(due.photo, '?', '%3F'), headers => headers);
    else
      perform pgmq.delete('photos', due.msg_id);
    end if;
  end loop;
end $$;
revoke all on function public.let_photo_go(), public.remove_photos() from public, anon, authenticated;

select cron.schedule('photos', '* * * * *', 'select public.remove_photos()');
select cron.schedule('tidy', '0 3 * * *', $$
  delete from public.tasks where done_at < now() - interval '90 days'
$$);
drop index public.tasks_done_at_idx;
create index on public.tasks (done_at);
