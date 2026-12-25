//! Object contents on local disk, laid out as storage-api's file backend does: `<bucket>/<name>/<version>`.
//!
//! A version is written once and never changed, so a reader holds either the old contents or the new.

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use axum::body::Bytes;
use futures_util::{Stream, StreamExt};
use md5::{Digest, Md5};
use tokio::fs;
use tokio::io::AsyncWriteExt;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use super::error::StorageError;

#[derive(Clone)]
pub struct Files {
    root: PathBuf,
}

/// Contents not yet part of an object; removed unless [`Files::keep`] takes them.
pub struct Draft {
    pub path: PathBuf,
    pub size: u64,
    pub etag: String,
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
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Checked here too, since a row may come from SQL rather than an upload.
    pub fn path(&self, bucket: &str, name: &str, version: &str) -> Result<PathBuf, StorageError> {
        check_bucket_name(bucket)?;
        check_name(name)?;
        check_bucket_name(version)?;
        Ok(self.root.join(bucket).join(name).join(version))
    }

    /// Writes `contents`, refusing them once they pass `limit` bytes.
    pub async fn draft<E: std::fmt::Display>(
        &self,
        contents: impl Stream<Item = Result<Bytes, E>>,
        limit: u64,
    ) -> Result<Draft, StorageError> {
        let directory = self.root.join(DRAFTS);
        fs::create_dir_all(&directory).await?;
        let mut draft = Draft {
            path: directory.join(Uuid::new_v4().to_string()),
            size: 0,
            etag: String::new(),
        };
        let mut file = fs::File::create(&draft.path).await?;
        let mut digest = Md5::new();
        let mut contents = std::pin::pin!(contents);
        while let Some(chunk) = contents.next().await {
            let chunk = chunk.map_err(|e| StorageError::invalid(e.to_string()))?;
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

    /// A draft of what is at `path`, which stays there too where the filesystem lets a file have two names.
    pub async fn adopt(&self, path: &Path) -> Result<Draft, StorageError> {
        let directory = self.root.join(DRAFTS);
        fs::create_dir_all(&directory).await?;
        let draft = Draft {
            path: directory.join(Uuid::new_v4().to_string()),
            size: 0,
            etag: String::new(),
        };
        if fs::hard_link(path, &draft.path).await.is_err() {
            fs::rename(path, &draft.path).await?;
        }
        Ok(draft)
    }

    /// Makes a draft an object's `version`.
    pub async fn keep(
        &self,
        draft: &Draft,
        bucket: &str,
        name: &str,
        version: &str,
    ) -> Result<(), StorageError> {
        let path = self.path(bucket, name, version)?;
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

    /// Reads an object's contents, to write them again elsewhere.
    pub async fn open(
        &self,
        bucket: &str,
        name: &str,
        version: &str,
    ) -> Result<ReaderStream<fs::File>, StorageError> {
        let path = self.path(bucket, name, version)?;
        Ok(ReaderStream::new(fs::File::open(path).await?))
    }

    /// The row is gone by now, so contents that will not go are an operator's to clean up, not the caller's error.
    pub async fn remove(&self, bucket: &str, name: &str, version: &str) {
        let Ok(path) = self.path(bucket, name, version) else {
            return;
        };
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
        let files = Files::new(directory.path().into());
        let path = directory.path().join("whole");
        assert!(files.adopt(&path).await.is_err());
        fs::write(&path, "x").await.unwrap();
        drop(files.adopt(&path).await.unwrap());
        assert_eq!(fs::read(&path).await.unwrap(), b"x");
    }

    #[tokio::test]
    async fn gives_up_on_contents_that_are_gone() {
        let directory = tempfile::tempdir().unwrap();
        let files = Files::new(directory.path().into());
        let contents = futures_util::stream::iter([Ok::<_, String>(Bytes::from_static(b"x"))]);
        let draft = files.draft(contents, 10).await.unwrap();
        fs::remove_file(&draft.path).await.unwrap();
        let kept = files.keep(&draft, "bucket", "name", "version").await;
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
