//! What has arrived of files sent in pieces, kept on disk until they are whole: `.uploads/<id>`, and beside it what
//! was said about it, so that a restart loses nothing.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use axum::body::{Body, Bytes};
use chrono::Utc;
use futures_util::{Stream, StreamExt};
use serde::{Deserialize, Serialize};
use tokio::fs;
use tokio::io::{AsyncSeekExt, AsyncWriteExt, SeekFrom};
use tokio::sync::{OwnedRwLockReadGuard, OwnedRwLockWriteGuard, watch};
use uuid::Uuid;

use super::error::StorageError;
use super::resumable::Refusal;

/// Under a name no bucket may have.
const DIRECTORY: &str = ".uploads";
/// How long a request waits for the one before it to let go.
const PATIENCE: Duration = Duration::from_secs(10);
/// How long a client may say nothing in the middle of a piece.
pub const SILENCE: Duration = Duration::from_secs(60);
/// Room is given in steps ahead of what arrives, so that it need not be counted for every chunk.
const STEP: u64 = 64 * 1024;
/// Unfinished uploads take memory whether or not anything has arrived: how many of one caller, and how many in all.
const UPLOADS_EACH: usize = 100;
const UPLOADS: u64 = 4000;
/// Seconds without a byte after which an upload may make way for another: its own caller's, who may have lost sight of
/// it; one that has contents, for the contents of others; and one that never had any.
const IDLE: i64 = 60;
const FORSAKEN: i64 = 3600;
const EMPTY: i64 = 10;
/// Bytes below which an upload counts as empty.
const LITTLE: u64 = 1024 * 1024;
/// Notes of what became an object: for how many seconds, how many of one caller, and how many in all.
const NOTED: i64 = 3600;
const NOTES_EACH: usize = 100;
const NOTES: usize = 2000;

/// Whose room an upload takes. Each has its own, so none can use up another's.
#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
pub enum Pool {
    /// The application itself.
    Secret,
    /// Those with an account.
    People,
    /// Whoever comes without one, or with a link.
    Others,
}

impl Pool {
    pub fn of(self, room: u64) -> u64 {
        match self {
            Self::People => room / 2,
            Self::Secret | Self::Others => room / 4,
        }
    }

    /// What one caller may take, unless it is with a single file.
    fn each(self, room: u64) -> u64 {
        match self {
            Self::Secret => self.of(room),
            Self::People => room / 10,
            Self::Others => room / 20,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Info {
    pub bucket: String,
    pub name: String,
    /// Unless it is said later.
    pub length: Option<u64>,
    /// Said later.
    #[serde(default)]
    pub late_length: Option<u64>,
    pub pool: Pool,
    pub who: String,
    /// Unix seconds: when it started, or became an object.
    pub since: i64,
    /// The object it became.
    pub object: Option<Uuid>,
    /// Sent in numbered parts, as S3 has it, rather than from the first byte to the last.
    #[serde(default)]
    pub parts: bool,
    /// Said beside the metadata.
    #[serde(default)]
    pub robots: Option<String>,
}

/// What is on disk about an upload.
#[derive(Serialize, Deserialize)]
struct Note {
    #[serde(flatten)]
    info: Info,
    /// What was said of the file. Not in memory, where it would add up.
    metadata: String,
}

pub struct Upload {
    pub id: Uuid,
    pub info: Info,
    /// What the client said only as it sent the end.
    late_length: OnceLock<u64>,
    /// One request at a time, or any number that send parts.
    turn: Arc<tokio::sync::RwLock<()>>,
    /// The parts there have been. Held to put one in place of another.
    pub numbers: tokio::sync::Mutex<HashSet<u16>>,
    /// Counts the requests that asked for a turn.
    asked: watch::Sender<u64>,
    /// Bytes it takes: what has arrived, and a little ahead of that while more does.
    taken: AtomicU64,
    /// Unix seconds.
    moved: AtomicI64,
    /// Finished, cancelled or forgotten.
    gone: AtomicBool,
}

/// What a part takes while it comes. All of it is given back unless it is kept, however that ends.
#[must_use]
pub struct Room {
    upload: Arc<Upload>,
    size: u64,
}

impl Room {
    pub fn of(upload: &Arc<Upload>) -> Self {
        Self { upload: upload.clone(), size: 0 }
    }

    /// Goes on being taken by a part of `size`, in place of others that took `replaced`.
    pub fn keep(mut self, size: u64, replaced: u64) {
        self.upload.taken.fetch_add(on_disk(size), Relaxed);
        self.size = self.size.saturating_add(replaced);
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        self.upload.taken.fetch_sub(self.size, Relaxed);
        self.upload.moved.store(Utc::now().timestamp(), Relaxed);
    }
}

/// What a part takes on disk, however small it is.
pub fn on_disk(size: u64) -> u64 {
    size.max(4096)
}

/// The right to change an upload, until another request asks for it.
pub struct Turn {
    _held: OwnedRwLockWriteGuard<()>,
    number: u64,
    asked: watch::Receiver<u64>,
}

impl Upload {
    fn new(id: Uuid, info: Info, arrived: u64, moved: i64, numbers: HashSet<u16>) -> Arc<Self> {
        Arc::new(Self {
            id,
            late_length: info.late_length.map(OnceLock::from).unwrap_or_default(),
            info,
            turn: Arc::default(),
            numbers: tokio::sync::Mutex::new(numbers),
            asked: watch::Sender::new(0),
            taken: AtomicU64::new(arrived),
            moved: AtomicI64::new(moved),
            gone: AtomicBool::new(false),
        })
    }

    /// Of the whole file, once it is known.
    pub fn length(&self) -> Option<u64> {
        self.info.length.or_else(|| self.late_length.get().copied())
    }

    /// A client that comes back does not know that its last request still hangs, so the newest goes first.
    pub async fn turn(&self) -> Result<Turn, Refusal> {
        let mut number = 0;
        self.asked.send_modify(|asked| {
            *asked += 1;
            number = *asked;
        });
        let held = tokio::time::timeout(PATIENCE, self.turn.clone().write_owned()).await;
        let held = held.map_err(|_| Refusal::busy())?;
        Ok(Turn { _held: held, number, asked: self.asked.subscribe() })
    }

    /// The right to add a part, beside others that do.
    pub async fn share(&self) -> OwnedRwLockReadGuard<()> {
        self.turn.clone().read_owned().await
    }

    /// Bytes, those of parts under way included.
    pub fn takes(&self) -> u64 {
        self.taken.load(Relaxed)
    }

    /// To be asked again once the turn has come: whoever had it before may have ended the upload.
    pub fn is_gone(&self) -> bool {
        self.gone.load(Relaxed)
    }

    /// Nobody is at it, nor was for some seconds.
    fn idle_for(&self, seconds: i64) -> bool {
        let since = Utc::now().timestamp().saturating_sub(self.moved.load(Relaxed));
        since >= seconds && self.turn.try_write().is_ok()
    }
}

#[derive(Default)]
struct Known {
    under_way: HashMap<Uuid, Arc<Upload>>,
    /// Oldest first.
    noted: VecDeque<(Uuid, Arc<Info>)>,
    /// Those that came to nothing since the last [`Uploads::sweep`].
    ended: Vec<Arc<Upload>>,
}

impl Known {
    fn end(&mut self, id: Uuid) {
        self.ended.extend(self.under_way.remove(&id));
    }
}

/// What an id stands for.
pub enum Found {
    UnderWay(Arc<Upload>),
    Finished(Uuid, Arc<Info>),
}

pub struct Uploads {
    directory: PathBuf,
    /// Seconds.
    lasts: i64,
    /// Bytes for all that is unfinished.
    room: u64,
    known: Mutex<Known>,
}

impl Uploads {
    /// Finds what was under way when the last process stopped.
    pub fn new(root: &Path, lasts: u32, room: u64) -> Self {
        let directory = root.join(DIRECTORY);
        let known = Mutex::new(found(&directory));
        Self { directory, lasts: lasts.into(), room, known }
    }

    fn known(&self) -> MutexGuard<'_, Known> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn path(&self, id: Uuid) -> PathBuf {
        self.directory.join(id.to_string())
    }

    pub fn expires(&self, info: &Info) -> i64 {
        let lasts = if info.object.is_some() { self.lasts.min(NOTED) } else { self.lasts };
        info.since.saturating_add(lasts)
    }

    fn is_over(&self, info: &Info) -> bool {
        self.expires(info) <= Utc::now().timestamp()
    }

    pub async fn start(&self, info: Info, metadata: String) -> Result<Arc<Upload>, Refusal> {
        if info.length > Some(info.pool.of(self.room)) {
            return Err(Refusal::too_large());
        }
        let upload = Upload::new(Uuid::new_v4(), info, 0, Utc::now().timestamp(), HashSet::new());
        let forgotten = {
            let mut known = self.known();
            let forgotten = make_way(&mut known, &upload)?;
            known.under_way.insert(upload.id, upload.clone());
            forgotten
        };
        if let Some(id) = forgotten {
            self.discard(id).await;
        }
        if let Err(error) = self.write(upload.id, upload.info.clone(), metadata).await {
            self.remove(&upload).await;
            return Err(error.into());
        }
        Ok(upload)
    }

    /// Lets an upload come to `size`, if need be in place of others nobody has touched for long.
    async fn make_room(&self, upload: &Upload, size: impl Fn(u64) -> u64) -> Result<(), Refusal> {
        let mut forgotten = vec![];
        let made = {
            let mut known = self.known();
            let taken = upload.taken.load(Relaxed);
            let size = size(taken);
            loop {
                let Some(own) = self.short(&known, upload, size) else {
                    // Parts of the same upload may be giving some back at this moment.
                    upload.taken.fetch_add(size.wrapping_sub(taken), Relaxed);
                    break Ok(());
                };
                let idle = idlest(&known, upload, |it| match it.info.who == upload.info.who {
                    // Its going would make none.
                    _ if it.taken.load(Relaxed) == 0 => None,
                    true => Some(IDLE),
                    false => (!own).then_some(FORSAKEN),
                });
                match idle.and_then(|idle| forget(&mut known, &idle)) {
                    Some(id) => forgotten.push(id),
                    None => break Err(Refusal::full()),
                }
            }
        };
        for id in forgotten {
            self.discard(id).await;
        }
        made
    }

    /// Whether something keeps an upload from coming to `size`, and if so whether that is its own caller's share.
    fn short(&self, known: &Known, upload: &Upload, size: u64) -> Option<bool> {
        let Info { pool, who, .. } = &upload.info;
        let (mut all, mut own) = (size, size);
        for other in known.under_way.values().filter(|it| it.id != upload.id) {
            let taken = other.taken.load(Relaxed);
            let counts = |ours: bool| if ours { taken } else { 0 };
            all = all.saturating_add(counts(other.info.pool == *pool));
            own = own.saturating_add(counts(other.info.pool == *pool && other.info.who == *who));
        }
        // A single file may take more than a share.
        let past_own = own > pool.each(self.room) && own > size;
        (past_own || all > pool.of(self.room)).then_some(past_own)
    }

    pub fn find(&self, id: Uuid) -> Result<Found, Refusal> {
        let known = self.known();
        if let Some(upload) = known.under_way.get(&id).filter(|upload| !self.is_over(&upload.info))
        {
            return Ok(Found::UnderWay(upload.clone()));
        }
        drop(known);
        self.finished(id).map(|info| Found::Finished(id, info))
    }

    /// What became of an upload, if it became an object.
    pub fn finished(&self, id: Uuid) -> Result<Arc<Info>, Refusal> {
        let known = self.known();
        let mut noted = known.noted.iter().filter(|(_, info)| !self.is_over(info));
        noted.find(|(it, _)| *it == id).map(|(_, info)| info.clone()).ok_or_else(Refusal::unknown)
    }

    /// Uploads in parts to a bucket that are under way.
    pub fn in_parts(&self, bucket: &str) -> Vec<Arc<Upload>> {
        let known = self.known();
        let ours = known.under_way.values().filter(|it| it.info.parts && it.info.bucket == bucket);
        ours.filter(|it| !self.is_over(&it.info)).cloned().collect()
    }

    /// Contents of a part, with room made for them as they come. Broken off for good once the upload is over, or
    /// somebody who sends a byte now and then would hold it past its time.
    pub fn counted<'a>(
        &'a self,
        room: &'a mut Room,
        length: u64,
        contents: impl Stream<Item = Result<Bytes, StorageError>> + 'a,
    ) -> impl Stream<Item = Result<Bytes, StorageError>> + 'a {
        let state = (Box::pin(contents), room, 0_u64);
        futures_util::stream::try_unfold(state, move |(mut contents, room, arrived)| async move {
            let Some(chunk) = contents.next().await.transpose()? else { return Ok(None) };
            let arrived = arrived + chunk.len() as u64;
            if self.is_over(&room.upload.info) {
                return Err(Refusal::unknown().into());
            }
            if arrived > room.size {
                let more = arrived.next_multiple_of(STEP).min(length.max(arrived)) - room.size;
                self.make_room(&room.upload, |taken| taken.saturating_add(more)).await?;
                room.size += more;
            }
            room.upload.moved.store(Utc::now().timestamp(), Relaxed);
            Ok(Some((chunk, (contents, room, arrived))))
        })
    }

    async fn size(&self, upload: &Upload) -> u64 {
        fs::metadata(self.path(upload.id)).await.map_or(0, |file| file.len())
    }

    /// Whether all of it has come, though nothing says that it became an object.
    pub async fn is_whole(&self, upload: &Upload) -> bool {
        !upload.info.parts
            && upload.length() != Some(0)
            && upload.length() == Some(self.size(upload).await)
    }

    /// How much there is, and of how much. Whole but not yet an object, it lacks something, for the client to ask again
    /// for what went wrong at the end: its last byte, or if the length came late, that. By then a client that sends as it
    /// reads has no byte left to send.
    pub async fn received(&self, upload: &Upload) -> (u64, Option<u64>) {
        let (size, length) = (self.size(upload).await, upload.length());
        match upload.info.length {
            Some(length) => (size.min(length.saturating_sub(1)), Some(length)),
            None => (size, length.filter(|length| *length != size)),
        }
    }

    /// Notes how long an upload is that did not say so when it began. A half of it would not be made up for later.
    pub async fn declare(&self, upload: &Upload, length: u64) -> Result<(), Refusal> {
        let metadata = self.metadata(upload.id).await?;
        let info = Info { late_length: Some(length), ..upload.info.clone() };
        self.write(upload.id, info, metadata).await?;
        upload.late_length.get_or_init(|| length);
        Ok(())
    }

    /// The most an upload may take, if nothing else limits it.
    pub fn most(&self, upload: &Upload) -> u64 {
        upload.info.pool.of(self.room)
    }

    /// Adds what a request brings from `offset` on, up to `most`, and says how much there is then. What came before it
    /// broke off counts.
    pub async fn append(
        &self,
        upload: &Upload,
        turn: &mut Turn,
        (offset, most): (u64, u64),
        contents: Body,
    ) -> Result<u64, Refusal> {
        let whole = |reached| upload.length() == Some(reached);
        let path = self.path(upload.id);
        let mut file =
            fs::OpenOptions::new().write(true).create(true).truncate(false).open(path).await?;
        file.seek(SeekFrom::Start(offset)).await?;
        let mut contents = contents.into_data_stream();
        let mut reached = offset;
        let number = turn.number;
        let ended = loop {
            // With all of it there, nobody is served by making way.
            if whole(reached) {
                break Ok(());
            }
            let next = tokio::time::timeout(SILENCE, contents.next());
            let chunk = tokio::select! {
                _ = turn.asked.wait_for(|asked| *asked > number) => break Err(Refusal::overtaken()),
                chunk = next => chunk,
            };
            let chunk = match chunk {
                Err(_) => break Err(Refusal::silent()),
                Ok(None) => break Ok(()),
                Ok(Some(Err(_))) => break Err(Refusal::broken_off()),
                Ok(Some(Ok(chunk))) => chunk,
            };
            let reaches = reached + chunk.len() as u64;
            if reaches > most {
                file.flush().await?;
                file.set_len(offset).await?;
                reached = offset;
                break Err(Refusal::past(upload));
            }
            // Somebody who sends a byte now and then would hold it past its time.
            if self.is_over(&upload.info) {
                break Err(Refusal::unknown());
            }
            if reaches > upload.taken.load(Relaxed) {
                let size = reaches.next_multiple_of(STEP).min(most);
                if let Err(full) = self.make_room(upload, |_| size).await {
                    break Err(full);
                }
            }
            file.write_all(&chunk).await?;
            upload.moved.store(Utc::now().timestamp(), Relaxed);
            reached = reaches;
        };
        file.flush().await?;
        upload.taken.store(reached, Relaxed);
        if whole(reached) {
            file.sync_all().await?;
        }
        ended.map(|()| reached)
    }

    /// Keeps a note for a while, for a client that did not hear of it. What it said about the file is with the object.
    pub async fn finish(&self, upload: &Upload, object: Uuid) -> Arc<Info> {
        let info = Info {
            since: Utc::now().timestamp(),
            object: Some(object),
            length: upload.length(),
            ..upload.info.clone()
        };
        // Whoever looks before it is known as finished still needs what was said of the file.
        let metadata = self.metadata(upload.id).await.unwrap_or_default();
        if let Err(error) = self.write(upload.id, info.clone(), metadata).await {
            tracing::warn!(upload = %upload.id, %error, "not noted as finished");
        }
        let info = Arc::new(info);
        let forgotten = {
            let mut known = self.known();
            known.under_way.remove(&upload.id);
            known.noted.push_back((upload.id, info.clone()));
            upload.gone.store(true, Relaxed);
            one_too_many(&mut known.noted, &info.who)
        };
        self.discard_contents(upload.id).await;
        if let Some(id) = forgotten {
            self.discard(id).await;
        }
        info
    }

    pub async fn remove(&self, upload: &Upload) {
        self.known().end(upload.id);
        upload.gone.store(true, Relaxed);
        self.discard(upload.id).await;
    }

    async fn discard(&self, id: Uuid) {
        self.discard_contents(id).await;
        for extension in ["json", "new"] {
            // Gone already is as good.
            let _ = fs::remove_file(self.path(id).with_extension(extension)).await;
        }
    }

    async fn discard_contents(&self, id: Uuid) {
        let _ = fs::remove_file(self.path(id)).await;
        let _ = fs::remove_dir_all(self.path(id)).await;
    }

    /// Forgets what nobody finished in time, and notes that are old. Says which uploads came to nothing lately.
    pub async fn sweep(&self) -> Vec<Arc<Upload>> {
        let (over, ended): (Vec<Uuid>, _) = {
            let mut known = self.known();
            let over = known.under_way.values().filter(|it| self.is_over(&it.info));
            let idle =
                |it: &Arc<Upload>| Some((it.clone(), it.turn.clone().try_write_owned().ok()?));
            let uploads: Vec<_> = over.filter_map(idle).collect();
            for (upload, _) in &uploads {
                known.end(upload.id);
                upload.gone.store(true, Relaxed);
            }
            let old = known.noted.iter().take_while(|(_, info)| self.is_over(info)).count();
            let notes = known.noted.drain(..old).map(|(id, _)| id);
            let over = uploads.iter().map(|(upload, _)| upload.id).chain(notes).collect();
            (over, std::mem::take(&mut known.ended))
        };
        for id in over {
            self.discard(id).await;
        }
        ended
    }

    /// What was said of an upload's file.
    pub async fn metadata(&self, id: Uuid) -> Result<String, Refusal> {
        // It is gone with the upload.
        let note = fs::read(self.path(id).with_extension("json")).await;
        let note = note.map_err(|_| Refusal::unknown())?;
        let note: Note = serde_json::from_slice(&note).map_err(|_| Refusal::unknown())?;
        Ok(note.metadata)
    }

    async fn write(&self, id: Uuid, info: Info, metadata: String) -> std::io::Result<()> {
        let note = serde_json::to_vec(&Note { info, metadata }).expect("plain fields");
        let path = self.path(id);
        fs::create_dir_all(&self.directory).await?;
        // Whole or not at all.
        fs::write(path.with_extension("new"), note).await?;
        fs::rename(path.with_extension("new"), path.with_extension("json")).await
    }
}

/// The upload that has waited longest, empty ones first, of those that have for as many seconds as `after` says.
fn idlest(
    known: &Known,
    upload: &Upload,
    after: impl Fn(&Upload) -> Option<i64>,
) -> Option<Arc<Upload>> {
    let others = known.under_way.values();
    let others = others.filter(|it| it.id != upload.id && it.info.pool == upload.info.pool);
    let idle = others.filter(|it| after(it).is_some_and(|seconds| it.idle_for(seconds)));
    let order = |it: &&Arc<Upload>| {
        let empty = it.taken.load(Relaxed) < LITTLE;
        (it.info.who != upload.info.who, !empty, it.moved.load(Relaxed))
    };
    idle.min_by_key(order).cloned()
}

/// Takes an upload out unless somebody has just come back to it.
fn forget(known: &mut Known, upload: &Upload) -> Option<Uuid> {
    // Held until it is gone, so that nobody takes it up in between.
    let _held = upload.turn.try_write().ok()?;
    known.end(upload.id);
    upload.gone.store(true, Relaxed);
    Some(upload.id)
}

/// Sees to it that one more upload is not one too many, and says which had to go for that. Of somebody else's one that
/// has hardly begun, since it takes next to nothing to hold a place that way, or one left alone for long.
fn make_way(known: &mut Known, upload: &Upload) -> Result<Option<Uuid>, Refusal> {
    let Info { pool, who, .. } = &upload.info;
    let count = |own: bool| {
        let ours = known.under_way.values().filter(|it| it.info.pool == *pool);
        ours.filter(|it| !own || it.info.who == *who).count()
    };
    let too_many_own = *pool != Pool::Secret && count(true) >= UPLOADS_EACH;
    if !too_many_own && (count(false) as u64) < pool.of(UPLOADS) {
        return Ok(None);
    }
    let idle = idlest(known, upload, |it| match it.info.who == *who {
        true => Some(IDLE),
        false if too_many_own => None,
        false => Some(if it.taken.load(Relaxed) < LITTLE { EMPTY } else { FORSAKEN }),
    });
    idle.and_then(|idle| forget(known, &idle)).map(Some).ok_or_else(Refusal::full)
}

/// Takes the oldest note out when the newest, of `who`, was one too many.
fn one_too_many(noted: &mut VecDeque<(Uuid, Arc<Info>)>, who: &str) -> Option<Uuid> {
    let own = |(_, info): &&(Uuid, Arc<Info>)| info.who == who;
    let oldest = if noted.iter().filter(own).count() > NOTES_EACH {
        noted.iter().position(|note| own(&note))
    } else {
        (noted.len() > NOTES).then_some(0)
    };
    noted.remove(oldest?).map(|(id, _)| id)
}

/// The uploads of a directory; whatever else is in it was left by a crash and goes.
fn found(directory: &Path) -> Known {
    let Ok(entries) = std::fs::read_dir(directory) else { return Known::default() };
    let files: Vec<PathBuf> = entries.flatten().map(|entry| entry.path()).collect();
    let id = |path: &PathBuf| path.file_stem()?.to_str()?.parse::<Uuid>().ok();
    let mut known = Known::default();
    let mut noted = vec![];
    for path in files.iter().filter(|path| path.extension().is_some_and(|it| it == "json")) {
        let note = std::fs::read(path).ok().and_then(|text| serde_json::from_slice(&text).ok());
        let (Some(id), Some(Note { info, .. })) = (id(path), note) else { continue };
        if info.object.is_some() {
            noted.push((id, Arc::new(info)));
            continue;
        }
        let contents = std::fs::metadata(path.with_extension("")).ok();
        let moved = contents.as_ref().and_then(|file| file.modified().ok());
        let moved = moved.map_or(info.since, |at| chrono::DateTime::<Utc>::from(at).timestamp());
        let mut numbers = HashSet::new();
        let mut arrived = contents.filter(|it| it.is_file()).map_or(0, |file| file.len());
        for part in std::fs::read_dir(path.with_extension("")).into_iter().flatten().flatten() {
            let name = part.file_name().to_string_lossy().into_owned();
            numbers.extend(name.split('-').next().and_then(|number| number.parse::<u16>().ok()));
            arrived += part.metadata().map_or(0, |file| on_disk(file.len()));
        }
        known.under_way.insert(id, Upload::new(id, info, arrived, moved, numbers));
    }
    noted.sort_by_key(|(_, info)| info.since);
    known.noted = noted.split_off(noted.len().saturating_sub(NOTES)).into();
    let notes: HashSet<Uuid> = known.noted.iter().map(|(id, _)| *id).collect();
    for path in &files {
        let kept = id(path).is_some_and(|id| match path.extension().and_then(|it| it.to_str()) {
            None => known.under_way.contains_key(&id),
            Some("json") => known.under_way.contains_key(&id) || notes.contains(&id),
            Some(_) => false,
        });
        if !kept {
            let _ = std::fs::remove_file(path);
            let _ = std::fs::remove_dir_all(path);
        }
    }
    known
}

#[cfg(test)]
mod tests {
    use futures_util::stream;

    use super::*;

    const LARGE: u64 = 20 * STEP;

    fn info(who: &str, length: u64) -> Info {
        Info {
            robots: None,
            late_length: None,
            bucket: "bucket".into(),
            name: "name".into(),
            length: Some(length),
            pool: Pool::People,
            who: who.into(),
            since: Utc::now().timestamp(),
            object: None,
            parts: false,
        }
    }

    fn uploads(room: u64) -> (tempfile::TempDir, Uploads) {
        let root = tempfile::tempdir().unwrap();
        let uploads = Uploads::new(root.path(), 86400, room);
        (root, uploads)
    }

    fn files(root: &tempfile::TempDir) -> usize {
        std::fs::read_dir(root.path().join(DIRECTORY)).unwrap().count()
    }

    #[tokio::test(start_paused = true)]
    async fn waits_for_nobody_for_ever() {
        let (_root, uploads) = uploads(LARGE);
        let upload = uploads.start(info("ada", 9), "a".into()).await.ok().unwrap();
        let mut turn = upload.turn().await.ok().unwrap();
        assert!(upload.turn().await.is_err());
        turn.number = u64::MAX;
        let said = stream::iter([Ok::<_, String>("abc")]).chain(stream::pending());
        let silent = uploads.append(&upload, &mut turn, (0, LARGE), Body::from_stream(said)).await;
        assert_eq!(silent.unwrap_err(), Refusal::silent());
        assert_eq!(uploads.received(&upload).await.0, 3);
    }

    #[tokio::test]
    async fn holds_nobody_past_their_time() {
        let (_root, mut uploads) = uploads(LARGE);
        uploads.lasts = 0;
        let upload = uploads.start(info("ada", 9), "a".into()).await.ok().unwrap();
        let mut turn = upload.turn().await.ok().unwrap();
        // Held, it is not swept; the next byte ends it.
        uploads.sweep().await;
        assert!(!upload.is_gone());
        let late = uploads.append(&upload, &mut turn, (0, LARGE), Body::from("abc")).await;
        assert_eq!(late.unwrap_err(), Refusal::unknown());
        drop(turn);
        uploads.sweep().await;
        assert!(upload.is_gone());
    }

    fn ago(upload: &Upload, seconds: i64) {
        upload.moved.store(Utc::now().timestamp() - seconds, Relaxed);
    }

    #[tokio::test]
    async fn makes_room_where_nobody_has_been_for_long() {
        let (root, uploads) = uploads(LARGE);
        let start =
            async |who: &str| uploads.start(info(who, LARGE / 2), "a".into()).await.ok().unwrap();
        let fill = async |upload: &Upload, steps| uploads.make_room(upload, |_| steps * STEP).await;
        // Half the room is people's, a tenth is one's.
        let (first, second) = (start("ada").await, start("ada").await);
        fill(&first, 1).await.unwrap();
        fill(&second, 1).await.unwrap();
        let third = start("ada").await;
        assert!(fill(&third, 1).await.is_err());
        ago(&first, IDLE + 9);
        ago(&second, IDLE);
        fill(&third, 1).await.unwrap();
        assert!(first.is_gone() && !second.is_gone());
        assert_eq!(files(&root), 2);

        for who in ["b", "c", "d", "e"] {
            let upload = start(who).await;
            fill(&upload, 2).await.unwrap();
        }
        // Another's may still go on for an hour, and one that somebody is at for longer.
        let new = start("f").await;
        ago(&second, FORSAKEN - 9);
        ago(&third, FORSAKEN - 9);
        assert!(fill(&new, 1).await.is_err());
        let held = second.turn().await.ok().unwrap();
        ago(&second, FORSAKEN + 9);
        ago(&third, FORSAKEN);
        fill(&new, 1).await.unwrap();
        assert!(third.is_gone() && !second.is_gone());
        assert!(fill(&new, 2).await.is_err());
        drop(held);
        fill(&new, 2).await.unwrap();
        assert!(second.is_gone());
    }

    #[tokio::test]
    async fn bounds_how_many_there_are() {
        let (_root, uploads) = uploads(LARGE);
        let start = async |who: &str| uploads.start(info(who, 9), "a".into()).await;
        let first = start("ada").await.ok().unwrap();
        first.taken.store(LITTLE, Relaxed);
        for _ in 2..UPLOADS_EACH {
            start("ada").await.ok().unwrap();
        }
        let empty = start("ada").await.ok().unwrap();
        assert_eq!(start("ada").await.err(), Some(Refusal::full()));
        // Of one's own the empty ones go first, however long the others have waited.
        ago(&first, FORSAKEN);
        ago(&empty, IDLE);
        start("ada").await.ok().unwrap();
        assert!(empty.is_gone() && !first.is_gone());
        start("ada").await.ok().unwrap();
        assert!(first.is_gone());

        // Starting takes nothing, so it does not cost another what they are at.
        let add = |who: String, taken| {
            let upload = Upload::new(Uuid::new_v4(), info(&who, 9), taken, 0, HashSet::new());
            uploads.known().under_way.insert(upload.id, upload.clone());
            upload
        };
        for n in UPLOADS_EACH as u64..Pool::People.of(UPLOADS) {
            ago(&add(n.to_string(), LITTLE), FORSAKEN - 9);
        }
        assert!(start("bo").await.is_err());
        let empty = add("cy".into(), LITTLE - 1);
        ago(&empty, EMPTY - 5);
        assert!(start("bo").await.is_err());
        ago(&empty, EMPTY);
        start("bo").await.ok().unwrap();
        assert!(empty.is_gone());
        let left = add("di".into(), LITTLE);
        ago(&left, FORSAKEN);
        start("bo").await.ok().unwrap();
        assert!(left.is_gone());
        // Those of the secret key are counted by themselves, and all together.
        for _ in 0..=UPLOADS_EACH {
            let info = Info { pool: Pool::Secret, ..info("service_role", 9) };
            uploads.start(info, "a".into()).await.ok().unwrap();
        }
    }

    #[tokio::test]
    async fn knows_after_a_restart_what_had_arrived_and_when() {
        let (root, uploads) = uploads(LARGE);
        let upload = uploads.start(info("ada", 9), "a".into()).await.ok().unwrap();
        let file = std::fs::File::create(uploads.path(upload.id)).unwrap();
        file.set_len(5).unwrap();
        let then = std::time::SystemTime::now() - Duration::from_secs(FORSAKEN as u64);
        file.set_modified(then).unwrap();
        let again = Uploads::new(root.path(), 86400, LARGE);
        let upload = again.known().under_way[&upload.id].clone();
        assert_eq!((upload.taken.load(Relaxed), again.received(&upload).await.0), (5, 5));
        assert!(upload.idle_for(FORSAKEN) && !upload.idle_for(FORSAKEN + 60));
    }

    #[tokio::test]
    async fn notes_what_was_finished_and_little_of_it() {
        let (root, uploads) = uploads(LARGE);
        let finish = async |who: &str| {
            let upload = uploads.start(info(who, 0), "a".into()).await.ok().unwrap();
            uploads.finish(&upload, upload.id).await;
            upload.id
        };
        let first = finish("ada").await;
        let other = finish("bo").await;
        for _ in 0..NOTES_EACH {
            finish("ada").await;
        }
        assert!(uploads.find(first).is_err());
        let noted = |note: &Info| note.object == Some(other);
        assert!(matches!(uploads.find(other), Ok(Found::Finished(_, note)) if noted(&note)));
        assert_eq!(uploads.metadata(other).await.as_deref(), Ok("a"));
        assert_eq!(files(&root), NOTES_EACH + 1);

        let note = |who: usize| (Uuid::new_v4(), Arc::new(info(&who.to_string(), 0)));
        let mut noted: VecDeque<_> = (0..NOTES).map(note).collect();
        let oldest = noted[0].0;
        assert_eq!(one_too_many(&mut noted, "1"), None);
        noted.push_back(note(NOTES));
        assert_eq!(one_too_many(&mut noted, &NOTES.to_string()), Some(oldest));

        // After a restart the newest are left of any number.
        let directory = root.path().join(DIRECTORY);
        let since = Utc::now().timestamp();
        for n in 0..NOTES as i64 {
            let info = Info { object: Some(other), since: since - n, ..info("cy", 0) };
            let note = Note { info, metadata: String::new() };
            let path = directory.join(Uuid::new_v4().to_string()).with_extension("json");
            std::fs::write(path, serde_json::to_vec(&note).unwrap()).unwrap();
        }
        let again = Uploads::new(root.path(), 60, LARGE);
        assert_eq!((again.known().noted.len(), files(&root)), (NOTES, NOTES));
        assert!(again.known().noted.iter().is_sorted_by_key(|(_, info)| info.since));
        // Notes end sooner than uploads that last a day.
        let mut old = Uploads::new(root.path(), 86400, LARGE);
        for (_, info) in &mut old.known.get_mut().unwrap().noted {
            Arc::make_mut(info).since -= NOTED;
        }
        old.sweep().await;
        assert_eq!(files(&root), 0);
    }

    #[tokio::test]
    async fn starts_nothing_it_cannot_write_down() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join(DIRECTORY);
        std::fs::write(&directory, "in the way").unwrap();
        let uploads = Uploads::new(root.path(), 60, LARGE);
        assert!(uploads.start(info("ada", 1), "a".into()).await.is_err());
        assert!(uploads.known().under_way.is_empty());
        // The object is there, whether that could be noted or not.
        let upload = Upload::new(Uuid::new_v4(), info("ada", 1), 0, 0, HashSet::new());
        let note = uploads.finish(&upload, upload.id).await;
        assert_eq!(note.object, Some(upload.id));

        // Nor does it leave what it began to write.
        std::fs::remove_file(&directory).unwrap();
        let blocked = Upload::new(Uuid::new_v4(), info("ada", 1), 0, 0, HashSet::new());
        std::fs::create_dir_all(uploads.path(blocked.id).with_extension("json")).unwrap();
        assert!(uploads.write(blocked.id, blocked.info.clone(), String::new()).await.is_err());
        std::fs::remove_dir(uploads.path(blocked.id).with_extension("json")).unwrap();
        uploads.remove(&blocked).await;
        assert_eq!(files(&root), 0);
    }
}
