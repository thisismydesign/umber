-- What was done long ago goes by itself, every night. A task with a photo stays: its file is Storage's to remove.
alter table public.tasks add column done_at timestamptz;
update public.tasks set done_at = now() where done;
create index on public.tasks (done_at) where photo is null;

create function public.note_done() returns trigger
language plpgsql set search_path = ''
as $$
begin
  new.done_at := case when new.done then coalesce(case when tg_op = 'UPDATE' then old.done_at end, now()) end;
  return new;
end $$;
create trigger note_done before insert or update on public.tasks for each row execute function public.note_done();

select cron.schedule('tidy', '0 3 * * *', $$
  delete from public.tasks where done_at < now() - interval '90 days' and photo is null
$$);
