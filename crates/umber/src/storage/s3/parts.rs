//! Uploads in parts, kept where resumable ones are and under the same limits: a directory for each, with a file for
//! each part named after its number and digest, so that nothing else has to be remembered.

use std::path::PathBuf;
use std::slice;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use chrono::{DateTime, Utc};
use futures_util::{StreamExt, TryStreamExt};
use md5::{Digest, Md5};
use tokio::fs;
use tokio::io::{AsyncReadExt, AsyncSeekExt, SeekFrom};
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use super::super::Storage;
use super::super::error::StorageError;
use super::super::files::{Draft, check_name};
use super::super::objects::{Description, shown};
use super::super::resumable::{Refusal, standing};
use super::super::uploads::{Found, Info, Pool, Room, Upload, on_disk};
use super::xml::{self, Xml};
use super::{Ask, IF_MATCH, contents, document, moment, signature};

const MAX_PARTS: usize = 10_000;
const COMPLETE: &str = "storage.s3.upload.complete_multipart";

struct Part {
    number: usize,
    digest: String,
    size: u64,
    at: DateTime<Utc>,
    path: PathBuf,
}

fn no_upload() -> StorageError {
    Refusal::unknown().into()
}

/// `<number>-<digest>`, the number padded so that names sort as numbers do.
fn file_name(number: usize, digest: &str) -> String {
    format!("{number:05}-{digest}")
}

impl Storage {
    /// The upload a request names, if it is one of this object.
    fn s3_upload(
        &self,
        ask: &Ask,
        bucket: &str,
        name: &str,
    ) -> Result<(Uuid, Found), StorageError> {
        let id =
            ask.query("uploadId").and_then(|id| id.parse::<Uuid>().ok()).ok_or_else(no_upload)?;
        let found = self.uploads.find(id)?;
        let info = match &found {
            Found::UnderWay(upload) => &upload.info,
            Found::Finished(_, info) => info,
        };
        let ours = info.parts && info.bucket == bucket && info.name == name;
        if ours { Ok((id, found)) } else { Err(no_upload()) }
    }

    fn s3_under_way(
        &self,
        ask: &Ask,
        bucket: &str,
        name: &str,
    ) -> Result<Arc<Upload>, StorageError> {
        match self.s3_upload(ask, bucket, name)?.1 {
            Found::UnderWay(upload) => Ok(upload),
            Found::Finished(..) => Err(no_upload()),
        }
    }

    /// Fails as writing the object would, and says how large it may be.
    async fn s3_may_write(
        &self,
        ask: &Ask,
        info: &Info,
        metadata: &str,
        operation: &'static str,
    ) -> Result<(Description, u64), StorageError> {
        let about: Description = serde_json::from_str(metadata).unwrap_or_default();
        let shown = shown(&about.mime, None, about.encoding.as_deref());
        let target = ask.target(&info.bucket, &info.name, operation);
        let rules = self.rehearse(&target, &shown, about.user_metadata.as_ref()).await?;
        rules.check_mime(&about.mime)?;
        Ok((about, rules.size_limit(self.file_size_limit)))
    }

    /// As [`Self::s3_may_write`], for an upload under way.
    async fn s3_may_add(
        &self,
        ask: &Ask,
        upload: &Upload,
        operation: &'static str,
    ) -> Result<(Description, u64), StorageError> {
        let metadata = self.uploads.metadata(upload.id).await?;
        self.s3_may_write(ask, &upload.info, &metadata, operation).await
    }

    pub(super) async fn s3_begin(
        &self,
        ask: &Ask,
        bucket: &str,
        name: &str,
    ) -> Result<Response, StorageError> {
        ask.only(&["uploads"])?;
        check_name(name)?;
        let (pool, who) = standing(&ask.caller, &ask.parts);
        let info = Info {
            bucket: bucket.into(),
            name: name.into(),
            // Nobody knows yet; where there is no room at all, that is too much.
            length: Some(1),
            late_length: None,
            pool,
            who,
            since: Utc::now().timestamp(),
            object: None,
            parts: true,
            robots: None,
        };
        let metadata = serde_json::to_string(&ask.description()?).expect("plain fields");
        self.s3_may_write(ask, &info, &metadata, "storage.s3.upload.create_multipart").await?;
        let upload = self.uploads.start(info, metadata).await?;
        let mut xml = Xml::new("InitiateMultipartUploadResult");
        xml.tag("Bucket", bucket).tag("Key", name).tag("UploadId", upload.id);
        Ok(document(xml.end("InitiateMultipartUploadResult")).into_response())
    }

    async fn parts(&self, id: Uuid) -> Result<Vec<Part>, StorageError> {
        let mut parts = vec![];
        // Before the first there is no directory.
        let Ok(mut entries) = fs::read_dir(self.uploads.path(id)).await else { return Ok(parts) };
        while let Some(entry) = entries.next_entry().await? {
            let name = entry.file_name().to_string_lossy().into_owned();
            let (number, digest) = name.split_once('-').unwrap_or_default();
            let file = entry.metadata().await?;
            parts.push(Part {
                number: number.parse().unwrap_or_default(),
                digest: digest.into(),
                size: file.len(),
                at: file.modified()?.into(),
                path: entry.path(),
            });
        }
        parts.sort_by_key(|part| part.number);
        Ok(parts)
    }

    pub(super) async fn s3_put_part(
        &self,
        ask: Ask,
        bucket: &str,
        name: &str,
        body: Body,
    ) -> Result<Response, StorageError> {
        ask.only(&["uploadId", "partNumber"])?;
        let number = ask.number("partNumber")?.filter(|number| (1..=MAX_PARTS).contains(number));
        let number = number.ok_or_else(|| {
            let message =
                format!("Part number must be an integer between 1 and {MAX_PARTS}, inclusive");
            StorageError::s3(400, "InvalidArgument", message)
        })?;
        let upload = self.s3_under_way(&ask, bucket, name)?;
        let copies = ask.header("x-amz-copy-source").is_some();
        let operation =
            if copies { "storage.s3.upload.part_copy" } else { "storage.s3.upload.part" };
        let (_, limit) = self.s3_may_add(&ask, &upload, operation).await?;
        let (contents, length) = if copies {
            let (from, source) = self.s3_source(&ask).await?;
            let size = source.size().unwrap_or_default();
            let (start, length) = range(ask.header("x-amz-copy-source-range"), size)?;
            let path = self.files.path(&from, &source.name, source.version())?;
            let mut file = fs::File::open(path).await?;
            file.seek(SeekFrom::Start(start)).await?;
            (ReaderStream::new(file.take(length)).map_err(StorageError::from).boxed(), length)
        } else {
            let length = contents::length(&ask.parts.headers)?;
            (
                contents::read(&ask.parts.headers, &ask.claim, ask.signer.clone(), body)?.boxed(),
                length,
            )
        };
        let _turn = upload.share().await;
        if upload.is_gone() {
            return Err(no_upload());
        }
        // What the upload takes is no less than its parts come to, so most need no look at them.
        if upload.takes().saturating_add(length) > limit {
            let others = self.parts(upload.id).await?;
            let others = others.iter().filter(|part| part.number != number).map(|part| part.size);
            if others.fold(length, u64::saturating_add) > limit {
                return Err(StorageError::too_large());
            }
        }
        let mut room = Room::of(&upload);
        let contents = self.uploads.counted(&mut room, length, contents);
        let draft = self.files.draft(contents, length).await?;
        let digest = draft.etag.trim_matches('"').to_owned();
        let replaced = self.s3_keep_part(&upload, number, &digest, &draft).await?;
        room.keep(draft.size, replaced);
        let etag = format!("\"{digest}\"");
        if !copies {
            return Ok([(header::ETAG, etag)].into_response());
        }
        let mut xml = Xml::new("CopyPartResult");
        xml.tag("ETag", etag).tag("LastModified", moment(Some(Utc::now())));
        Ok(document(xml.end("CopyPartResult")).into_response())
    }

    /// Puts a part in its place, and says what went with those that were there.
    async fn s3_keep_part(
        &self,
        upload: &Upload,
        number: usize,
        digest: &str,
        draft: &Draft,
    ) -> Result<u64, StorageError> {
        let directory = self.uploads.path(upload.id);
        let path = directory.join(file_name(number, digest));
        fs::create_dir_all(&directory).await?;
        // A client that did not hear of a part sends it again, maybe while the first still comes.
        let mut numbers = upload.numbers.lock().await;
        let first = numbers.insert(number as u16);
        let before = if first { vec![] } else { self.parts(upload.id).await? };
        fs::rename(&draft.path, &path).await?;
        let mut replaced = 0;
        for part in before.iter().filter(|part| part.number == number) {
            replaced += on_disk(part.size);
            if part.path != path {
                fs::remove_file(&part.path).await?;
            }
        }
        Ok(replaced)
    }

    pub(super) async fn s3_parts(
        &self,
        ask: &Ask,
        bucket: &str,
        name: &str,
    ) -> Result<Response, StorageError> {
        ask.only(&["uploadId", "max-parts", "part-number-marker"])?;
        let upload = self.s3_under_way(ask, bucket, name)?;
        self.s3_may_add(ask, &upload, "storage.s3.upload.list_parts").await?;
        let (after, limit) = (
            ask.number("part-number-marker")?.unwrap_or(0),
            ask.number("max-parts")?.unwrap_or(1000).min(1000),
        );
        let mut parts = self.parts(upload.id).await?;
        parts.retain(|part| part.number > after);
        let more = parts.len() > limit;
        parts.truncate(limit);
        let mut xml = Xml::new("ListPartsResult");
        xml.tag("Bucket", bucket).tag("Key", name).tag("UploadId", upload.id);
        xml.tag("PartNumberMarker", after).tag("MaxParts", limit).tag("IsTruncated", more);
        if let Some(last) = parts.last().filter(|_| more) {
            xml.tag("NextPartNumberMarker", last.number);
        }
        for part in &parts {
            xml.open("Part")
                .tag("PartNumber", part.number)
                .tag("LastModified", moment(Some(part.at)));
            xml.tag("ETag", format!("\"{}\"", part.digest)).tag("Size", part.size).close("Part");
        }
        Ok(document(xml.end("ListPartsResult")).into_response())
    }

    /// The caller's own, or for a secret key everybody's.
    pub(super) async fn s3_uploads(
        &self,
        ask: &Ask,
        bucket: &str,
    ) -> Result<Response, StorageError> {
        ask.only(&["uploads", "prefix", "max-uploads", "key-marker", "upload-id-marker"])?;
        self.rules(bucket).await?;
        let standing = standing(&ask.caller, &ask.parts);
        let all = ask.caller.role == "service_role";
        let asked = |name| ask.query(name).unwrap_or_default();
        let limit = ask.number("max-uploads")?.unwrap_or(1000).clamp(1, 1000);
        let mut uploads = self.uploads.in_parts(bucket);
        uploads.retain(|upload| {
            let info = &upload.info;
            info.name.starts_with(asked("prefix"))
                && (all
                    || info.pool == Pool::People
                        && (info.pool, &info.who) == (standing.0, &standing.1))
        });
        let place = |upload: &Arc<Upload>| (upload.info.name.clone(), upload.id.to_string());
        uploads.sort_by_key(place);
        let marker = (asked("key-marker").to_owned(), asked("upload-id-marker").to_owned());
        uploads.retain(|upload| match marker.1.as_str() {
            // Without an id, all of that name are over.
            "" => upload.info.name > marker.0,
            _ => place(upload) > marker,
        });
        let more = uploads.len() > limit;
        uploads.truncate(limit);
        let mut xml = Xml::new("ListMultipartUploadsResult");
        xml.tag("Bucket", bucket).tag("Prefix", asked("prefix")).tag("KeyMarker", &marker.0);
        xml.tag("UploadIdMarker", &marker.1).tag("MaxUploads", limit).tag("IsTruncated", more);
        if let Some(last) = uploads.last().filter(|_| more) {
            xml.tag("NextKeyMarker", &last.info.name).tag("NextUploadIdMarker", last.id);
        }
        for upload in &uploads {
            xml.open("Upload").tag("Key", &upload.info.name).tag("UploadId", upload.id);
            xml.tag("Initiated", moment(DateTime::from_timestamp(upload.info.since, 0)));
            xml.tag("StorageClass", "STANDARD").close("Upload");
        }
        Ok(document(xml.end("ListMultipartUploadsResult")).into_response())
    }

    pub(super) async fn s3_abort(
        &self,
        ask: &Ask,
        bucket: &str,
        name: &str,
    ) -> Result<Response, StorageError> {
        ask.only(&["uploadId"])?;
        let upload = self.s3_under_way(ask, bucket, name)?;
        self.s3_may_add(ask, &upload, "storage.s3.upload.abort_multipart").await?;
        // Those that are still sending parts come first.
        let _turn = upload.turn().await?;
        if let Found::Finished(..) = self.outcome(upload.id).await? {
            return Err(no_upload());
        }
        self.uploads.remove(&upload).await;
        Ok(StatusCode::NO_CONTENT.into_response())
    }

    pub(super) async fn s3_complete(
        &self,
        mut ask: Ask,
        bucket: &str,
        name: &str,
        body: Body,
    ) -> Result<Response, StorageError> {
        ask.only(&["uploadId", IF_MATCH])?;
        // These are of the object, and not of the request that says them.
        let mut sums = vec![];
        for name in contents::CHECKSUMS {
            let sum = ask.parts.headers.remove(name);
            sums.extend(sum.map(|sum| (name, String::from_utf8_lossy(sum.as_bytes()).into())));
        }
        let ask = &ask;
        let asked = ask.body(body).await?;
        let (id, found) = self.s3_upload(ask, bucket, name)?;
        let etag = match found {
            Found::Finished(..) => self.s3_completed(ask, bucket, name, id).await?,
            Found::UnderWay(upload) => {
                let (about, limit) = self.s3_may_add(ask, &upload, COMPLETE).await?;
                let _turn = upload.turn().await?;
                // Whoever did not hear of it asks again, maybe while the first is still at it.
                match self.outcome(id).await? {
                    Found::Finished(..) => self.s3_completed(ask, bucket, name, id).await?,
                    Found::UnderWay(_) => {
                        self.s3_put_together(ask, &upload, about, (&asked, &sums), limit).await?
                    }
                }
            }
        };
        let mut xml = Xml::new("CompleteMultipartUploadResult");
        xml.tag("Location", format!("{bucket}/{name}"))
            .tag("Bucket", bucket)
            .tag("Key", name)
            .tag("ETag", etag);
        Ok(document(xml.end("CompleteMultipartUploadResult")).into_response())
    }
}

impl Storage {
    /// The entity tag of the object an upload became, for as long as it is that.
    async fn s3_completed(
        &self,
        ask: &Ask,
        bucket: &str,
        name: &str,
        id: Uuid,
    ) -> Result<String, StorageError> {
        let object = self.find(&ask.caller, COMPLETE, (bucket, name), None).await?;
        if object.version() == id.to_string() {
            Ok(object.etag().to_owned())
        } else {
            Err(no_upload())
        }
    }

    async fn s3_put_together(
        &self,
        ask: &Ask,
        upload: &Upload,
        about: Description,
        (asked, whole): (&[u8], &[(&str, String)]),
        limit: u64,
    ) -> Result<String, StorageError> {
        let (parts, sums) = chosen(self.parts(upload.id).await?, asked)?;
        for (place, kind, expected) in sums {
            let part = &parts[place];
            if STANDARD.encode(sum(kind, slice::from_ref(part)).await?) != expected {
                return Err(invalid_part(part.number));
            }
        }
        for (name, expected) in whole {
            let kind = || contents::Kind::of(name).ok_or_else(|| super::not_implemented(name));
            // Either of all the bytes, or of the parts' checksums, and then it says how many these are.
            let composite = expected.contains('-');
            let said = ask.header("x-amz-checksum-type").map(|kind| kind == "COMPOSITE");
            if said.is_some_and(|said| said != composite) {
                let message = "The checksum is not of the type the request says.";
                return Err(StorageError::s3(400, "InvalidRequest", message));
            }
            let found = if composite {
                let mut all = kind()?;
                for part in &parts {
                    all.update(&sum(kind()?, slice::from_ref(part)).await?);
                }
                format!("{}-{}", STANDARD.encode(all.finish()), parts.len())
            } else {
                STANDARD.encode(sum(kind()?, &parts).await?)
            };
            if found != *expected {
                let message = "The parts do not come to the checksum the request says.";
                return Err(StorageError::s3(400, "BadDigest", message));
            }
        }
        let size = parts.iter().map(|part| part.size).fold(0, u64::saturating_add);
        if size > limit {
            return Err(StorageError::too_large());
        }
        if ask.header("x-amz-mp-object-size").is_some_and(|said| said != size.to_string()) {
            let message = "The parts do not come to the size the request says.";
            return Err(StorageError::s3(400, "InvalidRequest", message));
        }
        let digests = parts.iter().filter_map(|part| signature::from_hex(&part.digest));
        let digest = Md5::digest(digests.collect::<Vec<_>>().concat());
        let etag = format!("\"{}-{}\"", signature::hex(&digest), parts.len());
        let draft = self.files.join(parts.into_iter().map(|part| part.path).collect()).await?;
        let metadata = about.stored(&etag, draft.size);
        let target = ask.target(&upload.info.bucket, &upload.info.name, COMPLETE);
        let (version, own) = (upload.id.to_string(), about.user_metadata.as_ref());
        let object = self.publish(&target, &draft, &version, &metadata, own).await?;
        self.uploads.finish(upload, object).await;
        Ok(etag)
    }
}

async fn sum(mut kind: contents::Kind, parts: &[Part]) -> Result<Vec<u8>, StorageError> {
    for part in parts {
        let mut contents = ReaderStream::new(fs::File::open(&part.path).await?);
        while let Some(chunk) = contents.next().await {
            kind.update(&chunk?);
        }
    }
    Ok(kind.finish())
}

fn invalid_part(number: usize) -> StorageError {
    let message = format!("Part {number} was not found, or is not what the request says it is");
    StorageError::s3(400, "InvalidPart", message)
}

/// The place of a part, and the checksum it is to have.
type Sum = (usize, contents::Kind, String);

/// The parts a client puts its object together from, each as it was told of it.
fn chosen(parts: Vec<Part>, asked: &[u8]) -> Result<(Vec<Part>, Vec<Sum>), StorageError> {
    let (_, asked) = xml::read(asked, "CompleteMultipartUpload", "Part")?;
    if asked.is_empty() {
        let message = "You must specify at least one part";
        return Err(StorageError::s3(400, "MalformedXML", message));
    }
    let mut parts = parts.into_iter().peekable();
    let mut chosen: Vec<Part> = vec![];
    let mut sums = vec![];
    for wanted in asked {
        let field =
            |name| wanted.iter().find(|(field, _)| field == name).map(|(_, value)| value.trim());
        let number =
            field("PartNumber").and_then(|number| number.parse::<usize>().ok()).unwrap_or(0);
        if chosen.last().is_some_and(|last| last.number >= number) {
            let message = "The list of parts was not in ascending order. Parts must be ordered by part number.";
            return Err(StorageError::s3(400, "InvalidPartOrder", message));
        }
        let part = parts.find(|part| part.number == number);
        let same =
            |part: &Part| field("ETag").is_some_and(|etag| etag.trim_matches('"') == part.digest);
        for (name, sum) in &wanted {
            let Some(kind) = name.strip_prefix("Checksum") else { continue };
            let kind = contents::Kind::named(kind).ok_or_else(|| super::not_implemented(name))?;
            sums.push((chosen.len(), kind, sum.trim().to_owned()));
        }
        chosen.push(part.filter(same).ok_or_else(|| invalid_part(number))?);
    }
    Ok((chosen, sums))
}

/// Where the bytes asked for begin, and how many they are.
fn range(asked: Option<&str>, size: u64) -> Result<(u64, u64), StorageError> {
    let Some(asked) = asked else { return Ok((0, size)) };
    let ends = asked.strip_prefix("bytes=").and_then(|range| range.split_once('-'));
    let ends =
        ends.and_then(|(first, last)| Some((first.parse().ok()?, last.parse::<u64>().ok()?)));
    match ends {
        Some((first, last)) if first <= last && last < size => Ok((first, last - first + 1)),
        _ => {
            let message = "The x-amz-copy-source-range value must be of the form bytes=first-last, within the source";
            Err(StorageError::s3(400, "InvalidArgument", message))
        }
    }
}
