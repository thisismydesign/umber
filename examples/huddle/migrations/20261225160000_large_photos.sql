-- Photos that go up in pieces may be larger; past 25 MB no small square could be cut from them.
update storage.buckets set file_size_limit = 25000000 where id = 'photos';
