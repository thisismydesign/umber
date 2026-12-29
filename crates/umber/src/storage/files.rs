//! Object contents, as storage-api lays them out: `<bucket>/<name>/<version>`, on local disk or in a bucket elsewhere.
//!
//! A version is written once and never changed, so a reader holds either the old contents or the new. Whatever comes is
//! on local disk until it is whole.

use std::io::{ErrorKind, Read, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

use axum::body::{Body, Bytes};
use axum::extract::Request;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::Response;
use futures_util::stream::BoxStream;
use futures_util::{Stream, StreamExt, TryStreamExt};
use md5::{Digest, Md5};
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio_util::io::ReaderStream;
use tower::ServiceExt;
use tower_http::services::ServeFile;
use uuid::Uuid;

use super::error::StorageError;
use super::remote::{self, Remote};

#[derive(Clone)]
pub struct Files {
    root: PathBuf,
    /// Where contents are kept instead of under `root`.
    remote: Option<Remote>,
}

/// Contents not yet part of an object; removed unless [`Files::keep`] takes them.
pub struct Draft {
    pub path: PathBuf,
    pub size: u64,
    pub etag: String,
    /// Made of what is still there, to be sent under the same version if it fails.
    again: bool,
}

/// A draft that is where its object will have it, or needs nothing but a new name to be there.
pub struct Sent<'a> {
    draft: &'a Draft,
    at: String,
    /// Where it is of no use to anybody unless it is kept.
    remote: Option<Remote>,
}

impl Sent<'_> {
    /// Takes the file away again, unless it was kept, before anybody tries again.
    pub async fn take_back(mut self) {
        if let Some(remote) = self.remote.take() {
            remove_from(&remote, &self.at).await;
        }
    }
}

/// For whoever left meanwhile.
impl Drop for Sent<'_> {
    fn drop(&mut self) {
        if let Some(remote) = self.remote.take().filter(|_| !self.draft.again) {
            let at = std::mem::take(&mut self.at);
            tokio::spawn(async move { remove_from(&remote, &at).await });
        }
    }
}

impl Drop for Draft {
    fn drop(&mut self) {
        // Already moved away when it was kept.
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Beside the buckets, on the same filesystem, under a name no bucket may have.
pub const DRAFTS: &str = ".drafts/";

impl Files {
    pub fn new(root: PathBuf, remote: Option<Remote>) -> Self {
        Self { root, remote }
    }

    pub fn are_elsewhere(&self) -> bool {
        self.remote.is_some()
    }

    /// Writes `contents`, refusing them once they pass `limit` bytes.
    pub async fn draft(
        &self,
        contents: impl Stream<Item = Result<Bytes, StorageError>>,
        limit: u64,
    ) -> Result<Draft, StorageError> {
        let mut draft = self.empty().await?;
        let mut file = fs::File::create(&draft.path).await?;
        let mut digest = Md5::new();
        let mut contents = std::pin::pin!(contents);
        while let Some(chunk) = contents.next().await {
            let chunk = chunk?;
            draft.size += chunk.len() as u64;
            if draft.size > limit {
                return Err(StorageError::too_large());
            }
            digest.update(&chunk);
            file.write_all(&chunk).await?;
        }
        file.sync_all().await?;
        let digest: String = digest.finalize().iter().map(|b| format!("{b:02x}")).collect();
        draft.etag = format!("\"{digest}\"");
        Ok(draft)
    }

    /// A draft of several files, one after the other.
    pub async fn join(&self, paths: Vec<PathBuf>) -> Result<Draft, StorageError> {
        let mut draft = self.empty().await?;
        draft.again = true;
        let target = draft.path.clone();
        // Gone with whoever asked, as at the end of a stop's grace, which a thread would not notice by itself.
        let wanted = Arc::new(());
        let still = Arc::downgrade(&wanted);
        let size = tokio::task::spawn_blocking(move || copy(&paths, &target, &still));
        draft.size = size.await.expect("copying does not panic")?;
        Ok(draft)
    }

    async fn empty(&self) -> Result<Draft, StorageError> {
        let directory = self.root.join(DRAFTS);
        fs::create_dir_all(&directory).await?;
        let path = directory.join(Uuid::new_v4().to_string());
        Ok(Draft { path, size: 0, etag: String::new(), again: false })
    }

    /// A draft of what is at `path`, which stays there too where the filesystem lets a file have two names.
    pub async fn adopt(&self, path: &Path) -> Result<Draft, StorageError> {
        let mut draft = self.empty().await?;
        draft.again = true;
        if fs::hard_link(path, &draft.path).await.is_err() {
            fs::rename(path, &draft.path).await?;
        }
        Ok(draft)
    }

    /// Does what takes long of making a draft an object's `version`: nobody MUST wait for a row that is held meanwhile.
    pub async fn send<'a>(
        &self,
        draft: &'a Draft,
        bucket: &str,
        name: &str,
        version: &str,
    ) -> Result<Sent<'a>, StorageError> {
        let sent = Sent { draft, at: at(bucket, name, version)?, remote: self.remote.clone() };
        if let Some(remote) = &self.remote {
            let size = fs::metadata(&draft.path).await?.len();
            if let Err(error) = remote.put(&sent.at, &draft.path, size).await {
                // Its answer may be all that is missing.
                sent.take_back().await;
                return Err(error);
            }
        }
        Ok(sent)
    }

    /// Leaves what was sent where it is, for the object that has it from now on.
    pub async fn keep(&self, sent: &mut Sent<'_>) -> Result<(), StorageError> {
        if sent.remote.take().is_some() {
            return Ok(());
        }
        let (draft, path) = (sent.draft, self.root.join(&sent.at));
        let folder = path.parent().unwrap_or(&self.root);
        // Removing the folder's last other object may take the folder away in between.
        let mut kept = Ok(());
        for _ in 0..5 {
            fs::create_dir_all(folder).await?;
            kept = fs::rename(&draft.path, &path).await;
            if !matches!(&kept, Err(e) if e.kind() == ErrorKind::NotFound) {
                break;
            }
        }
        Ok(kept?)
    }

    /// Reads an object's contents to write them again elsewhere, or as many of them as `range` says, from where it says.
    pub async fn open(
        &self,
        (bucket, name, version): (&str, &str, &str),
        range: Option<(u64, u64)>,
    ) -> Result<BoxStream<'static, Result<Bytes, StorageError>>, StorageError> {
        let at = at(bucket, name, version)?;
        let Some(remote) = &self.remote else {
            let mut file = self.on_disk(&at).await?;
            let (start, length) = range.unwrap_or((0, u64::MAX));
            file.seek(SeekFrom::Start(start)).await?;
            return Ok(ReaderStream::new(file.take(length)).map_err(StorageError::from).boxed());
        };
        let asked = range.map(|(start, length)| format!("bytes={start}-{}", start + length - 1));
        let asked = asked.map(|asked| HeaderValue::from_str(&asked).expect("plain digits"));
        let answer = remote.get(Method::GET, &at, asked.as_ref()).await?;
        let whole = if range.is_some() { StatusCode::PARTIAL_CONTENT } else { StatusCode::OK };
        match answer.status() {
            StatusCode::NOT_FOUND => Err(missing(&at)),
            status if status == whole => {
                Ok(remote::contents(answer.into_body()).map_err(StorageError::from).boxed())
            }
            _ => Err(remote::refusal(answer).await),
        }
    }

    async fn on_disk(&self, at: &str) -> Result<fs::File, StorageError> {
        fs::File::open(self.root.join(at)).await.map_err(|error| match error.kind() {
            ErrorKind::NotFound => missing(at),
            _ => error.into(),
        })
    }

    /// An object's contents, or the first `most` bytes of them, as a file to find one's way about in.
    pub async fn file(
        &self,
        place: (&str, &str, &str),
        range: Option<(u64, u64)>,
        most: u64,
    ) -> Result<std::fs::File, StorageError> {
        if self.remote.is_none() {
            let (bucket, name, version) = place;
            return Ok(self.on_disk(&at(bucket, name, version)?).await?.into_std().await);
        }
        let draft = self.draft(self.open(place, range).await?, most).await?;
        // It goes with whoever holds it.
        Ok(std::fs::File::open(&draft.path)?)
    }

    /// Answers with an object's contents, all `size` bytes or what the request has as its range.
    pub async fn serve(
        &self,
        (bucket, name, version): (&str, &str, &str),
        size: u64,
        request: Request,
    ) -> Result<Response, StorageError> {
        let at = at(bucket, name, version)?;
        let Some(remote) = &self.remote else {
            let served = ServeFile::new(self.root.join(&at)).oneshot(request).await;
            let response = served.unwrap_or_else(|never| match never {});
            if response.status() == StatusCode::NOT_FOUND {
                return Err(missing(&at));
            }
            return Ok(response.map(Body::new));
        };
        let range = request.headers().get(header::RANGE);
        let answer = remote.get(request.method().clone(), &at, range).await?;
        let mut response = Response::new(Body::empty());
        *response.status_mut() = answer.status();
        match answer.status() {
            StatusCode::NOT_FOUND => return Err(missing(&at)),
            StatusCode::RANGE_NOT_SATISFIABLE => {
                let all = HeaderValue::from_str(&format!("bytes */{size}")).expect("plain digits");
                response.headers_mut().insert(header::CONTENT_RANGE, all);
            }
            StatusCode::OK | StatusCode::PARTIAL_CONTENT => {
                for name in [header::CONTENT_LENGTH, header::CONTENT_RANGE] {
                    if let Some(value) = answer.headers().get(&name) {
                        response.headers_mut().insert(name, value.clone());
                    }
                }
                *response.body_mut() = Body::from_stream(remote::contents(answer.into_body()));
            }
            _ => return Err(remote::refusal(answer).await),
        }
        response.headers_mut().insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        Ok(response)
    }

    /// The row is gone by now, so contents that will not go are an operator's to clean up, not the caller's error.
    pub async fn remove(&self, bucket: &str, name: &str, version: &str) {
        let Ok(at) = at(bucket, name, version) else {
            return;
        };
        if let Some(remote) = &self.remote {
            return remove_from(remote, &at).await;
        }
        let path = self.root.join(at);
        if let Err(error) = fs::remove_file(&path).await {
            tracing::warn!(path = %path.display(), %error, "contents not removed");
        }
        // Up to the bucket, stopping at the first folder that still holds something.
        let folders = path.ancestors().skip(1);
        for folder in folders.take_while(|folder| *folder != self.root) {
            if fs::remove_dir(folder).await.is_err() {
                break;
            }
        }
    }
}

async fn remove_from(remote: &Remote, at: &str) {
    if remote.remove(at).await.is_err() {
        tracing::warn!(at, "contents not removed");
    }
}

/// Checked here too, since a row may come from SQL rather than an upload.
fn at(bucket: &str, name: &str, version: &str) -> Result<String, StorageError> {
    check_bucket_name(bucket)?;
    check_name(name)?;
    check_bucket_name(version)?;
    Ok(format!("{bucket}/{name}/{version}"))
}

fn missing(at: &str) -> StorageError {
    tracing::error!(at, "contents are missing");
    StorageError::no_object()
}

/// Copies files one after the other for as long as that is wanted, and says how much it came to.
fn copy(paths: &[PathBuf], target: &Path, wanted: &Weak<()>) -> std::io::Result<u64> {
    const STRIDE: u64 = 64 * 1024 * 1024;
    let mut whole = std::fs::File::create(target)?;
    for path in paths {
        let part = std::fs::File::open(path)?;
        while std::io::copy(&mut (&part).take(STRIDE), &mut whole)? > 0 {
            if wanted.strong_count() == 0 {
                return Err(ErrorKind::Interrupted.into());
            }
        }
    }
    whole.sync_all()?;
    Ok(whole.metadata()?.len())
}

/// storage-api's own alphabet, which its S3 heritage sets.
fn allowed(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_/!-.*'() &$@=;:+,?".contains(c)
}

const MAX_COMPONENT: usize = 255;

/// A name that stays inside its bucket and that any filesystem can hold.
pub fn check_name(name: &str) -> Result<(), StorageError> {
    let fits = |part: &str| !matches!(part, "" | "." | "..") && part.len() <= MAX_COMPONENT;
    if name.len() <= 1024 && name.chars().all(allowed) && name.split('/').all(fits) {
        Ok(())
    } else {
        Err(StorageError::invalid_key(name))
    }
}

pub fn check_bucket_name(name: &str) -> Result<(), StorageError> {
    if name.contains('/') || name.starts_with('.') || name.len() > 100 {
        return Err(StorageError::invalid("Bucket name invalid"));
    }
    check_name(name).map_err(|_| StorageError::invalid("Bucket name invalid"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn adopts_only_what_is_there() {
        let directory = tempfile::tempdir().unwrap();
        let files = Files::new(directory.path().into(), None);
        let path = directory.path().join("whole");
        assert!(files.adopt(&path).await.is_err());
        fs::write(&path, "x").await.unwrap();
        drop(files.adopt(&path).await.unwrap());
        assert_eq!(fs::read(&path).await.unwrap(), b"x");
    }

    #[test]
    fn copies_only_while_it_is_wanted() {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name);
        std::fs::write(path("a"), "hello ").unwrap();
        std::fs::write(path("b"), "world").unwrap();
        let parts = [path("a"), path("b")];
        let wanted = Arc::new(());
        let still = Arc::downgrade(&wanted);
        assert_eq!(copy(&parts, &path("whole"), &still).unwrap(), 11);
        assert_eq!(std::fs::read(path("whole")).unwrap(), b"hello world");
        drop(wanted);
        let stopped = copy(&parts, &path("whole"), &still);
        assert_eq!(stopped.unwrap_err().kind(), ErrorKind::Interrupted);
        assert_eq!(std::fs::read(path("whole")).unwrap(), b"hello ");
    }

    #[tokio::test]
    async fn gives_up_on_contents_that_are_gone() {
        let directory = tempfile::tempdir().unwrap();
        let files = Files::new(directory.path().into(), None);
        let contents = futures_util::stream::iter([Ok(Bytes::from_static(b"x"))]);
        let draft = files.draft(contents, 10).await.unwrap();
        let mut sent = files.send(&draft, "bucket", "name", "version").await.unwrap();
        fs::remove_file(&draft.path).await.unwrap();
        let kept = files.keep(&mut sent).await;
        assert_eq!(kept.unwrap_err().status, 500);
    }

    #[test]
    fn keeps_names_inside_their_bucket() {
        for good in ["a.png", "u/b c/(1).png", "..a/b..", "a/.hidden"] {
            assert_eq!(check_name(good), Ok(()), "{good}");
        }
        let long = "a".repeat(256);
        let deep = "a/".repeat(600);
        for bad in [
            "", "/a", "a/", "a//b", "..", "a/../b", "./a", "a\\b", "a\0", "é", "a%2e", &long, &deep,
        ] {
            assert!(check_name(bad).is_err(), "{bad}");
        }
        assert_eq!(check_bucket_name("images"), Ok(()));
        for bad in ["", "a/b", "..", ".drafts", &long, "a\\b"] {
            assert!(check_bucket_name(bad).is_err(), "{bad}");
        }
    }
}
