//! Object contents in a bucket elsewhere that is spoken to as S3 is, under the names storage-api gives them there.

use std::io::{self, SeekFrom};
use std::path::Path;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, Method, Request, Response, StatusCode, header};
use chrono::Utc;
use futures_util::stream::{self, BoxStream};
use futures_util::{StreamExt, TryStreamExt};
use http_body_util::{BodyDataStream, BodyExt, Limited};
use hyper::body::Incoming;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use percent_encoding::percent_decode_str;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::time::{sleep, timeout};
use tokio_util::io::ReaderStream;
use url::Url;

use super::error::StorageError;
use super::s3::{signature, xml};
use crate::background::trusting;
use crate::config::{ConfigError, S3Key};

/// Somebody else's bucket. Holds a secret, so it has no `Debug`.
#[derive(Clone)]
pub struct Remote {
    client: Client<HttpsConnector<HttpConnector>, Body>,
    /// Scheme, host and port.
    origin: String,
    host: String,
    /// What the path of every object begins with, encoded.
    folder: String,
    key: S3Key,
    region: String,
}

/// What is larger goes in parts of this size, or in as many as there may be.
const PART: u64 = 16 << 20;
const MAX_PARTS: u64 = 10_000;
/// Of one file, at a time.
const PARALLEL: usize = 4;
const TRIES: u32 = 4;
/// Doubles with each try.
const PAUSE: Duration = Duration::from_millis(100);
/// Until an answer begins, and between two pieces of it.
const PATIENCE: Duration = Duration::from_secs(30);
/// Until a file is made of its parts, of which an answer may already have begun to tell.
const PUTTING_TOGETHER: Duration = Duration::from_secs(600);
/// Bytes a second that contents go out with at the least.
const SLOWEST: u64 = 64 << 10;
const CHUNK: usize = 64 << 10;

impl Remote {
    /// Reads `UMBER_STORAGE_S3_…`, over any lookup.
    pub fn from_vars(lookup: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, ConfigError> {
        const URL: &str = "UMBER_STORAGE_S3_URL";
        const REGION: &str = "UMBER_STORAGE_S3_REGION";
        // A secret from a file may bring the end of its line.
        let var =
            |name: &str| lookup(name).map(|it| it.trim().to_owned()).filter(|it| !it.is_empty());
        let Some(url) = var(URL) else { return Ok(None) };
        // It goes into a header.
        let plain = |name, value: String| match value.chars().all(|c| c.is_ascii_graphic()) {
            true => Ok(value),
            false => Err(ConfigError::Invalid(name, "want letters, digits and signs".into())),
        };
        let required = |name| var(name).ok_or(ConfigError::Missing(name));
        const ID: &str = "UMBER_STORAGE_S3_ACCESS_KEY_ID";
        let key = S3Key {
            id: plain(ID, required(ID)?)?,
            secret: required("UMBER_STORAGE_S3_SECRET_ACCESS_KEY")?,
        };
        let region = plain(REGION, var(REGION).unwrap_or_else(|| "us-east-1".into()))?;
        let url = Url::parse(&url).ok().filter(|url| {
            let bare = url.query().or(url.fragment()).is_none() && url.username().is_empty();
            matches!(url.scheme(), "http" | "https") && bare
        });
        let url = url.ok_or_else(|| {
            let problem = "want an http or https URL of a bucket, without a query";
            ConfigError::Invalid(URL, problem.into())
        })?;
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        let roots = rustls_native_certs::load_native_certs().certs;
        let connector = HttpsConnectorBuilder::new().with_tls_config(trusting(roots));
        let connector = connector.https_or_http().enable_http1().wrap_connector(http);
        let origin = url.origin().ascii_serialization();
        let path = percent_decode_str(url.path().trim_end_matches('/')).collect::<Vec<_>>();
        Ok(Some(Self {
            client: Client::builder(TokioExecutor::new()).build(connector),
            host: origin.split("://").nth(1).unwrap_or_default().into(),
            origin,
            folder: signature::path(&path),
            key,
            region,
        }))
    }

    /// Puts the `size` bytes at `path` under this name.
    pub async fn put(&self, name: &str, path: &Path, size: u64) -> Result<(), StorageError> {
        if size <= PART {
            self.ask(Method::PUT, name, "", Contents::File { path, start: 0, size }).await?;
            return Ok(());
        }
        let begun = self.ask(Method::POST, name, "uploads=", Contents::Text("")).await?;
        let begun = read(begun, "InitiateMultipartUploadResult").await?;
        let id = begun.within.into_iter().find(|it| it.name == "UploadId").unwrap_or_default().text;
        let query = format!("uploadId={}", signature::encoded(&id));
        let mut upload = Upload { remote: self, name, query, is_whole: false };
        self.put_parts(name, path, size, &upload.query).await?;
        upload.is_whole = true;
        Ok(())
    }

    async fn put_parts(
        &self,
        name: &str,
        path: &Path,
        size: u64,
        upload: &str,
    ) -> Result<(), StorageError> {
        let length = PART.max(size.div_ceil(MAX_PARTS));
        let parts = stream::iter(0..size.div_ceil(length)).map(|index| async move {
            let query = format!("partNumber={}&{upload}", index + 1);
            let start = index * length;
            let contents = Contents::File { path, start, size: length.min(size - start) };
            let done = self.ask(Method::PUT, name, &query, contents).await?;
            let etag = done.headers().get(header::ETAG).and_then(|etag| etag.to_str().ok());
            Ok::<_, StorageError>(etag.unwrap_or_default().to_owned())
        });
        let etags: Vec<_> = parts.buffered(PARALLEL).try_collect().await?;
        let mut whole = xml::Xml::new("CompleteMultipartUpload");
        for (index, etag) in etags.iter().enumerate() {
            whole.open("Part").tag("PartNumber", index + 1).tag("ETag", etag).close("Part");
        }
        let whole = whole.end("CompleteMultipartUpload");
        let done = self.ask(Method::POST, name, upload, Contents::Text(&whole)).await?;
        // It may have said yes before it had tried.
        read(done, "CompleteMultipartUploadResult").await.map(drop)
    }

    /// What is under this name, or `range` of it, as HTTP answers: it may not be there, or not have so much.
    pub async fn get(
        &self,
        method: Method,
        name: &str,
        range: Option<&HeaderValue>,
    ) -> Result<Response<Incoming>, StorageError> {
        self.send(method, name, "", range, Contents::Text("")).await
    }

    pub async fn remove(&self, name: &str) -> Result<(), StorageError> {
        self.ask(Method::DELETE, name, "", Contents::Text("")).await.map(drop)
    }

    /// Asks for something that has to succeed.
    async fn ask(
        &self,
        method: Method,
        name: &str,
        query: &str,
        contents: Contents<'_>,
    ) -> Result<Response<Incoming>, StorageError> {
        let gone = method == Method::DELETE;
        let done = self.send(method, name, query, None, contents).await?;
        match done.status() {
            status if status.is_success() || gone && status == StatusCode::NOT_FOUND => Ok(done),
            _ => Err(refusal(done).await),
        }
    }
    /// Again and again while the other side has trouble, and as long as that may pass.
    async fn send(
        &self,
        method: Method,
        name: &str,
        query: &str,
        range: Option<&HeaderValue>,
        contents: Contents<'_>,
    ) -> Result<Response<Incoming>, StorageError> {
        let path = format!("{}/{}", self.folder, signature::path(name.as_bytes()));
        let mut tries = 0;
        loop {
            tries += 1;
            let request = self.request(&method, &path, query, range, contents.body().await?);
            let answer = timeout(contents.patience(), self.client.request(request)).await;
            let answer = match answer {
                Ok(Ok(answer)) => Ok(answer),
                Ok(Err(error)) => Err(format!("{error:?}")),
                Err(_) => Err("no answer in time".to_owned()),
            };
            let trouble = |status: StatusCode| {
                status.is_server_error() || status == StatusCode::TOO_MANY_REQUESTS
            };
            match answer {
                Ok(answer) if !trouble(answer.status()) => return Ok(answer),
                Ok(answer) if tries == TRIES => return Err(refusal(answer).await),
                Err(problem) if tries == TRIES => return Err(failed(&problem)),
                _ => sleep(PAUSE * 2_u32.pow(tries)).await,
            }
        }
    }

    fn request(
        &self,
        method: &Method,
        path: &str,
        query: &str,
        range: Option<&HeaderValue>,
        (size, body): (u64, Body),
    ) -> Request<Body> {
        let separator = if query.is_empty() { "" } else { "?" };
        let uri = format!("{}{path}{separator}{query}", self.origin);
        let signed = signature::Outgoing { method: method.as_str(), host: &self.host, path, query };
        let (at, authorization) = signed.sign(&self.key, &self.region, Utc::now());
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, &self.host)
            .header(header::CONTENT_LENGTH, size)
            .header("x-amz-content-sha256", signature::UNSIGNED)
            .header("x-amz-date", at)
            .header(header::AUTHORIZATION, authorization);
        if let Some(range) = range {
            request = request.header(header::RANGE, range);
        }
        request.body(body).expect("names are encoded, and keys were looked at")
    }
}

/// Parts, which cost money and are in no listing until they are a file.
struct Upload<'a> {
    remote: &'a Remote,
    name: &'a str,
    query: String,
    is_whole: bool,
}

impl Drop for Upload<'_> {
    fn drop(&mut self) {
        if !self.is_whole {
            let (remote, name) = (self.remote.clone(), self.name.to_owned());
            let query = std::mem::take(&mut self.query);
            let end = async move {
                let _ = remote.ask(Method::DELETE, &name, &query, Contents::Text("")).await;
            };
            tokio::spawn(end);
        }
    }
}

/// What goes along with a request, as often as it is tried.
#[derive(Clone, Copy)]
enum Contents<'a> {
    Text(&'a str),
    File { path: &'a Path, start: u64, size: u64 },
}

impl Contents<'_> {
    async fn body(self) -> Result<(u64, Body), StorageError> {
        match self {
            Self::Text(text) => Ok((text.len() as u64, text.to_owned().into())),
            Self::File { path, start, size } => {
                let mut file = File::open(path).await?;
                file.seek(SeekFrom::Start(start)).await?;
                Ok((size, Body::from_stream(ReaderStream::with_capacity(file.take(size), CHUNK))))
            }
        }
    }

    fn patience(self) -> Duration {
        match self {
            Self::Text("") => PATIENCE,
            Self::Text(_) => PUTTING_TOGETHER,
            Self::File { size, .. } => PATIENCE + Duration::from_secs(size / SLOWEST),
        }
    }
}

/// An answer's contents, as they come.
pub fn contents(answer: Incoming) -> BoxStream<'static, io::Result<Bytes>> {
    let next = |mut answer: BodyDataStream<Incoming>| async move {
        let late = |_| io::Error::new(io::ErrorKind::TimedOut, "the bucket stopped in between");
        let bytes = timeout(PATIENCE, answer.next()).await.map_err(late)?.transpose();
        Ok(bytes.map_err(io::Error::other)?.map(|bytes| (bytes, answer)))
    };
    stream::try_unfold(answer.into_data_stream(), next).boxed()
}

/// The little a bucket says in XML.
async fn read(answer: Response<Incoming>, root: &str) -> Result<xml::Node, StorageError> {
    let said = said(answer).await;
    xml::tree(&said, root).map_err(|_| failed(&String::from_utf8_lossy(&said)))
}

/// Nothing, where it is too long or does not come.
async fn said(answer: Response<Incoming>) -> Bytes {
    let said = Limited::new(answer.into_body(), 64 << 10).collect();
    let said = timeout(PUTTING_TOGETHER, said).await.ok().and_then(Result::ok);
    said.map(|said| said.to_bytes()).unwrap_or_default()
}

pub async fn refusal(answer: Response<Incoming>) -> StorageError {
    let status = answer.status();
    failed(&format!("{status}: {}", String::from_utf8_lossy(&said(answer).await)))
}

/// For the log; whoever asked did nothing wrong.
fn failed(problem: &str) -> StorageError {
    let problem: String = problem.chars().take(500).collect();
    io::Error::other(format!("the bucket for files: {problem}")).into()
}

#[cfg(test)]
mod tests {
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    use super::*;

    /// Speaks to a server that says `said` to whoever comes, and nothing more.
    async fn beside(said: &'static str) -> Remote {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut open = vec![];
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.write_all(said.as_bytes()).await.unwrap();
                open.push(stream);
            }
        });
        Remote::from_vars(|name| Some(if name.ends_with("URL") { &*url } else { "x" }.into()))
            .unwrap()
            .unwrap()
    }

    #[tokio::test]
    async fn waits_only_so_long() {
        let remote = beside("").await;
        tokio::time::pause();
        assert_eq!(remote.remove("a").await.unwrap_err().status, 500);
        tokio::time::resume();
        let remote = beside("HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\nhalf").await;
        let answer = remote.get(Method::GET, "a", None).await.unwrap();
        tokio::time::pause();
        let mut contents = contents(answer.into_body());
        assert_eq!(contents.next().await.unwrap().unwrap(), "half");
        let late = contents.next().await.unwrap().unwrap_err();
        assert_eq!(late.kind(), io::ErrorKind::TimedOut);
    }

    #[tokio::test]
    async fn says_when_nobody_is_there() {
        let remote = Remote::from_vars(|name| {
            Some(if name.ends_with("URL") { "http://127.0.0.1:1" } else { "x" }.into())
        });
        assert_eq!(remote.unwrap().unwrap().remove("a").await.unwrap_err().status, 500);
    }
}
