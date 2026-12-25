-- For accounts that came from GoTrue: takes an address that was confirmed after a mail went to it for one that its owner
-- has shown to be theirs, so that signing in with a provider joins the account. GoTrue did not say so before 2.166, nor
-- does it since for a reset link. It cannot tell every case; docs/deploy.md, "Moving from Supabase", has those it gets
-- wrong. For databases of this server there is no reason to run it.
update auth.identities i set identity_data = i.identity_data || '{"email_verified": true}'
from auth.users u
where u.id = i.user_id and i.provider = 'email' and i.email = u.email
  and i.identity_data->>'email_verified' is distinct from 'true'
  -- At the same moment nobody can have opened it.
  and u.email_confirmed_at > coalesce(u.confirmation_sent_at, u.invited_at);
