use axum::Router;
use axum::body::Body;
use axum::http::{HeaderValue, Request, StatusCode};
use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, KeyInit, Mac};
use md5::Md5;
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use umber::sqlx::{Connection, PgConnection};
use umber::{Config, S3Key, Umber};
use umber_testing::{Answer, App, PUBLISHABLE_KEY, SECRET_KEY, answer, config, sign};
use uuid::Uuid;

use crate::storage::StorageCalls;

pub const ID: &str = "key/with/slashes";
pub const SECRET: &str = "a secret for tests";
const S3: &str = "/storage/v1/s3";
const ENCODED: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');

fn hex(bytes: impl AsRef<[u8]>) -> String {
    bytes.as_ref().iter().map(|byte| format!("{byte:02x}")).collect()
}

fn mac(key: &[u8], text: &str) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(text.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// A client of its own, so that the server is not held against itself.
#[derive(Clone)]
pub struct Client<'a> {
    app: &'a App,
    id: String,
    secret: String,
    session: Option<String>,
    at: DateTime<Utc>,
    host: &'a str,
    /// As the server's proxy has it.
    path: &'a str,
    /// Another server than the application's own.
    server: Option<Router>,
}

struct Signed {
    request: Request<Body>,
    signature: String,
    scope: String,
    at: String,
    key: Vec<u8>,
}

impl<'a> Client<'a> {
    pub fn new(app: &'a App) -> Self {
        let (id, secret) = (ID.into(), SECRET.into());
        Self {
            app,
            id,
            secret,
            session: None,
            at: Utc::now(),
            host: "localhost",
            path: "",
            server: None,
        }
    }

    fn with_session(app: &'a App, token: &str) -> Self {
        let secret = PUBLISHABLE_KEY.into();
        Self { id: "any".into(), secret, session: Some(token.into()), ..Self::new(app) }
    }

    fn key(&self) -> (Vec<u8>, String, String) {
        let day = self.at.format("%Y%m%d").to_string();
        let key = mac(format!("AWS4{}", self.secret).as_bytes(), &day);
        let key = ["eu-west-1", "s3", "aws4_request"].iter().fold(key, |key, it| mac(&key, it));
        let scope = format!("{day}/eu-west-1/s3/aws4_request");
        (key, scope, self.at.format("%Y%m%dT%H%M%SZ").to_string())
    }

    fn signature(
        &self,
        method: &str,
        path: &str,
        query: &str,
        headers: &[(String, String)],
        payload: &str,
    ) -> String {
        let (key, scope, at) = self.key();
        let mut query: Vec<_> = query
            .split('&')
            .filter(|it| !it.is_empty())
            .map(|it| it.split_once('=').unwrap_or((it, "")))
            .collect();
        query.sort();
        let query: Vec<_> = query.iter().map(|(name, value)| format!("{name}={value}")).collect();
        let said: String = headers.iter().map(|(name, it)| format!("{name}:{it}\n")).collect();
        let names: Vec<_> = headers.iter().map(|(name, _)| name.as_str()).collect();
        let request = format!(
            "{method}\n{}{S3}{path}\n{}\n{said}\n{}\n{payload}",
            self.path,
            query.join("&"),
            names.join(";")
        );
        let request = hex(Sha256::digest(request));
        hex(mac(&key, &format!("AWS4-HMAC-SHA256\n{at}\n{scope}\n{request}")))
    }

    fn signed(
        &self,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        payload: &str,
    ) -> Signed {
        let (path, query) = target.split_once('?').unwrap_or((target, ""));
        let (key, scope, at) = self.key();
        let mut all = vec![("host", self.host), ("x-amz-date", &at)];
        all.push(("x-amz-content-sha256", payload));
        all.extend(self.session.as_deref().map(|token| ("x-amz-security-token", token)));
        all.extend(headers);
        let mut all: Vec<_> =
            all.iter().map(|(name, it)| (name.to_string(), it.to_string())).collect();
        all.sort();
        let signature = self.signature(method, path, query, &all, payload);
        let names: Vec<_> = all.iter().map(|(name, _)| name.as_str()).collect();
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={}, Signature={signature}",
            self.id,
            names.join(";")
        );
        let request = Request::builder().method(method).uri(format!("{S3}{target}"));
        let request =
            all.iter().fold(request, |request, (name, it)| request.header(name, it.as_bytes()));
        let request = request.header("authorization", authorization).body(Body::empty()).unwrap();
        Signed { request, signature, scope, at, key }
    }

    async fn send(&self, request: Request<Body>) -> Answer {
        if let Some(server) = &self.server {
            return answer(server.clone(), request).await;
        }
        let (parts, body) = request.into_parts();
        let call = self.app.call(parts.method.as_str(), &parts.uri.to_string());
        let headers = parts.headers.iter();
        let call =
            headers.fold(call, |call, (name, it)| call.header_value(name.as_str(), it.clone()));
        call.body(body).send().await
    }

    pub async fn ask(
        &self,
        method: &str,
        target: &str,
        headers: &[(&str, &str)],
        body: impl Into<Vec<u8>>,
    ) -> Answer {
        let body = body.into();
        let length = body.len().to_string();
        let mut headers = headers.to_vec();
        headers.push(("content-length", &length));
        let signed = self.signed(method, target, &headers, &hex(Sha256::digest(&body)));
        self.send(signed.request.map(|_| body.into())).await
    }

    pub async fn get(&self, target: &str) -> Answer {
        self.ask("GET", target, &[], "").await
    }

    async fn put(&self, target: &str, body: impl Into<Vec<u8>>) -> Answer {
        self.ask("PUT", target, &[], body).await
    }

    /// Where a request may be made by whoever has the address.
    fn address(&self, method: &str, path: &str, seconds: i64, more: &str) -> String {
        let (_, scope, at) = self.key();
        let credential = utf8_percent_encode(&format!("{}/{scope}", self.id), ENCODED).to_string();
        let mut query = format!(
            "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={credential}&X-Amz-Date={at}\
             &X-Amz-Expires={seconds}&X-Amz-SignedHeaders=host{more}"
        );
        if let Some(token) = &self.session {
            query += &format!("&X-Amz-Security-Token={token}");
        }
        let host = [("host".to_owned(), self.host.to_owned())];
        let signature = self.signature(method, path, &query, &host, "UNSIGNED-PAYLOAD");
        format!("{S3}{path}?{query}&X-Amz-Signature={signature}")
    }

    async fn open(&self, method: &str, address: &str, body: &str) -> Answer {
        let request = Request::builder().method(method).uri(address).header("host", self.host);
        let request = request.header("content-length", body.len());
        self.send(request.body(body.to_owned().into()).unwrap()).await
    }
}

async fn app() -> App {
    app_with(|_| {}).await
}

async fn app_with(configure: impl FnOnce(&mut Config)) -> App {
    let key = S3Key { id: ID.into(), secret: SECRET.into() };
    App::with(
        |config| {
            config.s3_key = Some(key);
            configure(config);
        },
        |app| app,
    )
    .await
}

fn text(answer: &Answer) -> &str {
    std::str::from_utf8(&answer.bytes).unwrap()
}

/// What is between a tag and its end, each time.
fn tags<'a>(answer: &'a Answer, name: &str) -> Vec<&'a str> {
    let begin = format!("<{name}>");
    let parts = text(answer).split(&begin).skip(1);
    parts.map(|part| part.split(&format!("</{name}>")).next().unwrap()).collect()
}

pub fn tag<'a>(answer: &'a Answer, name: &str) -> &'a str {
    tags(answer, name).first().copied().unwrap_or_default()
}

#[track_caller]
fn refused(answer: &Answer, status: u16, code: &str) {
    assert_eq!((answer.status.as_u16(), tag(answer, "Code")), (status, code), "{}", text(answer));
    assert_eq!(answer.header("content-type"), "application/xml; charset=utf-8");
}

#[track_caller]
fn fine(answer: &Answer) {
    assert!(answer.status.is_success(), "{} {}", answer.status, text(answer));
}

#[tokio::test]
async fn believes_only_what_is_signed() {
    let app = app().await;
    let client = Client::new(&app);
    fine(&client.put("/open/a", "hello").await);
    let nothing = hex(Sha256::digest(""));

    let wrong = Client { secret: "another".into(), ..client.clone() };
    refused(&wrong.get("/open/a").await, 403, "SignatureDoesNotMatch");
    let unknown = Client { id: "another".into(), ..client.clone() };
    refused(&unknown.get("/open/a").await, 403, "InvalidAccessKeyId");
    for minutes in [-16, 16] {
        let at = Utc::now() + Duration::minutes(minutes);
        let skewed = Client { at, ..client.clone() };
        refused(&skewed.get("/open/a").await, 403, "RequestTimeTooSkewed");
    }
    let bare = app.call("GET", &format!("{S3}/open/a")).key(SECRET_KEY).send().await;
    refused(&bare, 403, "AccessDenied");

    // Anything changed on the way.
    let signed = || client.signed("GET", "/open/a", &[], &nothing).request;
    let mut other = signed();
    *other.uri_mut() = format!("{S3}/open/b").parse().unwrap();
    refused(&client.send(other).await, 403, "SignatureDoesNotMatch");
    let mut other = signed();
    *other.method_mut() = "DELETE".parse().unwrap();
    refused(&client.send(other).await, 403, "SignatureDoesNotMatch");
    for name in ["x-amz-copy-source", "x-amz-meta-a"] {
        let mut other = signed();
        other.headers_mut().insert(name, HeaderValue::from_static("/open/a"));
        refused(&client.send(other).await, 403, "AccessDenied");
    }
    let mut added = signed();
    added.headers_mut().insert("x-amz-cf-id", HeaderValue::from_static("x"));
    fine(&client.send(added).await);

    // Anything missing or odd.
    let whole = signed().headers()["authorization"].to_str().unwrap().to_owned();
    let day = Utc::now().format("%Y%m%d").to_string();
    for (from, to) in [
        ("Credential=", "Other="),
        ("SignedHeaders=", "Other="),
        ("Signature=", "Other="),
        ("Signature=", "Signature=x"),
        // Each is written out before anything is known of the caller, so none may be there again and again.
        ("SignedHeaders=host;", "SignedHeaders=host;host;"),
        ("SignedHeaders=host;x-amz-content-sha256", "SignedHeaders=x-amz-content-sha256;host"),
        ("/s3/", "/ec2/"),
        (&format!("{ID}/{day}"), &day),
        (&format!("/{day}/"), "/20200101/"),
        (&format!("/{day}/"), "/2/"),
    ] {
        let mut odd = signed();
        let value = whole.replace(from, to).parse().unwrap();
        odd.headers_mut().insert("authorization", value);
        refused(&client.send(odd).await, 400, "AuthorizationHeaderMalformed");
    }
    let mut odd = signed();
    odd.headers_mut().remove("x-amz-content-sha256");
    refused(&client.send(odd).await, 400, "InvalidRequest");
    let mut odd = signed();
    odd.headers_mut().remove("x-amz-date");
    refused(&client.send(odd).await, 400, "AuthorizationHeaderMalformed");
    let mut odd = signed();
    odd.headers_mut().insert("x-amz-date", format!("{day}T").parse().unwrap());
    refused(&client.send(odd).await, 400, "AuthorizationHeaderMalformed");
}

#[tokio::test]
async fn is_off_without_a_key_pair() {
    let app = App::start().await;
    let (_, token) = app.user().await;
    for client in [Client::new(&app), Client::with_session(&app, &token)] {
        let refusal = client.get("/").await;
        refused(&refusal, 501, "NotImplemented");
        assert!(tag(&refusal, "Message").contains("UMBER_S3_ACCESS_KEY_ID"));
    }
}

#[tokio::test]
async fn gives_sessions_their_own_rights() {
    let app = app().await;
    let (id, token) = app.user().await;
    let own = Client::with_session(&app, &token);
    let place = format!("/images/{id}/a.png");
    let png = [("content-type", "image/png")];
    fine(&own.ask("PUT", &place, &png, "x").await);
    assert_eq!(&*own.get(&place).await.bytes, b"x");
    let owner = app.database.scalar("select owner_id from storage.objects").await;
    assert_eq!(owner, json!(id));
    let address = own.address("GET", &place, 60, "");
    assert_eq!(&*own.open("GET", &address, "").await.bytes, b"x");

    let (_, token) = app.user().await;
    let other = Client::with_session(&app, &token);
    refused(&other.get(&place).await, 404, "NoSuchKey");
    refused(&other.ask("PUT", &place, &png, "y").await, 403, "AccessDenied");
    refused(&other.ask("DELETE", &place, &[], "").await, 403, "AccessDenied");
    fine(&other.ask("DELETE", &format!("/images/{id}/none.png"), &[], "").await);
    let one = format!("<Delete><Object><Key>{id}/a.png</Key></Object></Delete>");
    let kept = other.ask("POST", "/images?delete", &[], one).await;
    assert_eq!((tags(&kept, "Deleted").len(), tag(&kept, "Code")), (0, "AccessDenied"));
    fine(&own.get(&place).await);

    let expired = sign(json!({ "sub": id, "role": "authenticated", "exp": 1 }));
    for token in ["a.b.c", &expired] {
        refused(&Client::with_session(&app, token).get("/").await, 400, "ExpiredToken");
    }
    let forged = Client { secret: "x".into(), ..Client::with_session(&app, &expired) };
    refused(&forged.get("/").await, 403, "SignatureDoesNotMatch");
}

#[tokio::test]
async fn takes_signed_addresses() {
    let app = app().await;
    let client = Client::new(&app);
    let put = client.address(
        "PUT",
        "/open/a",
        60,
        "&x-amz-checksum-crc32=AAAAAA%3D%3D&x-amz-meta-by=ada",
    );
    fine(&client.open("PUT", &put, "<b>").await);
    let get = client.address(
        "GET",
        "/open/a",
        60,
        "&response-content-type=text%2Fhtml&response-expires=%0A",
    );
    let got = client.open("GET", &get, "").await;
    assert_eq!((&*got.bytes, got.header("content-type")), (&b"<b>"[..], "text/html"));
    assert_eq!(got.header("content-security-policy"), "sandbox");
    assert_eq!(got.header("x-amz-meta-by"), "ada");
    refused(
        &client.open("GET", &get.replace("html", "css"), "").await,
        403,
        "SignatureDoesNotMatch",
    );
    refused(&client.open("DELETE", &get, "").await, 403, "SignatureDoesNotMatch");

    let old = Client { at: Utc::now() - Duration::hours(2), ..client.clone() };
    let late = old.open("GET", &old.address("GET", "/open/a", 60, ""), "").await;
    assert_eq!(tag(&late, "Message"), "Request has expired");
    fine(&old.open("GET", &old.address("GET", "/open/a", 3 * 3600, ""), "").await);
    for seconds in [0, 7 * 24 * 3600 + 1] {
        let address = client.address("GET", "/open/a", seconds, "");
        refused(&client.open("GET", &address, "").await, 400, "AuthorizationHeaderMalformed");
    }
    // One name goes on where another ends.
    let two = "&x-amz-meta-file=1&x-amz-meta-file-name=2&x-amz-meta-file2=3";
    fine(&client.open("PUT", &client.address("PUT", "/open/b", 60, two), "x").await);
    assert_eq!(client.get("/open/b").await.header("x-amz-meta-file-name"), "2");
    let broken = client.address("PUT", "/open/a", 60, "&x-amz-meta-by=%0A");
    refused(&client.open("PUT", &broken, "x").await, 400, "InvalidArgument");
    let odd = get.replace("Credential=", "Credential=x&a=");
    refused(&client.open("GET", &odd, "").await, 400, "AuthorizationHeaderMalformed");
    let odd = get.replace("HMAC-SHA256&", "ECDSA-P256-SHA256&");
    refused(&client.open("GET", &odd, "").await, 400, "AuthorizationHeaderMalformed");
}

#[tokio::test]
async fn is_found_behind_a_proxy() {
    let app = app_with(|config| config.public_url = "https://api.example/base".into()).await;
    // One that says its own name to the server, or the client's.
    let client = Client { host: "api.example", path: "/base", ..Client::new(&app) };
    fine(&client.get("/").await);
    let mut renamed = client.signed("GET", "/", &[], &hex(Sha256::digest(""))).request;
    renamed.headers_mut().insert("host", HeaderValue::from_static("10.0.0.1:8000"));
    fine(&client.send(renamed).await);
    refused(&Client { path: "", ..client }.get("/").await, 403, "SignatureDoesNotMatch");
}

/// Contents in Amazon's own framing, as a client that signs every piece has them.
fn framed(signed: &Signed, pieces: &[&str], trailer: Option<(&str, &str)>) -> String {
    let nothing = hex(Sha256::digest(""));
    let mut before = signed.signature.clone();
    let mut next = |kind: &str, rest: &str| {
        let text = format!("{kind}\n{}\n{}\n{before}\n{rest}", signed.at, signed.scope);
        before = hex(mac(&signed.key, &format!("AWS4-HMAC-SHA256-{text}")));
        before.clone()
    };
    let mut body = String::new();
    for piece in pieces.iter().chain(&[""]) {
        let hash = hex(Sha256::digest(piece));
        let signature = next("PAYLOAD", &format!("{nothing}\n{hash}"));
        body += &format!("{:x};chunk-signature={signature}\r\n{piece}", piece.len());
        body += if piece.is_empty() { "" } else { "\r\n" };
    }
    if let Some((name, value)) = trailer {
        let signature = next("TRAILER", &hex(Sha256::digest(format!("{name}:{value}\n"))));
        body += &format!("{name}:{value}\r\nx-amz-trailer-signature:{signature}\r\n");
    }
    body + "\r\n"
}

#[tokio::test]
async fn takes_contents_in_signed_pieces() {
    let app = app().await;
    let client = Client::new(&app);
    let send =
        async |target: &str, trailer: Option<(&str, &str)>, change: &dyn Fn(String) -> String| {
            let kind = if trailer.is_some() { "-TRAILER" } else { "" };
            let payload = format!("STREAMING-AWS4-HMAC-SHA256-PAYLOAD{kind}");
            let mut headers =
                vec![("x-amz-decoded-content-length", "11"), ("content-encoding", "aws-chunked")];
            headers.extend(trailer.map(|(name, _)| ("x-amz-trailer", name)));
            let signed = client.signed("PUT", target, &headers, &payload);
            let body = change(framed(&signed, &["hello ", "world"], trailer));
            client.send(signed.request.map(|_| body.into())).await
        };
    let as_is = |body| body;
    fine(&send("/open/a", None, &as_is).await);
    let got = client.get("/open/a").await;
    assert_eq!((&*got.bytes, got.header("content-encoding")), (&b"hello world"[..], ""));
    let sha1 = ("x-amz-checksum-sha1", "Kq5sNclPz7QV2+lfQIuc6R7oRu0=");
    fine(&send("/open/b", Some(sha1), &as_is).await);
    let wrong = ("x-amz-checksum-sha1", "AAAA");
    refused(&send("/open/c", Some(wrong), &as_is).await, 400, "BadDigest");
    let unknown = ("x-amz-checksum-md4", "AAAA");
    refused(&send("/open/c", Some(unknown), &as_is).await, 400, "InvalidRequest");

    let mismatch = [
        ("hello", "jello"),
        ("chunk-signature", "chunk"),
        ("0;chunk-signature=", "0;chunk-signature=0"),
        ("trailer-signature:", "trailer-signature:0"),
    ];
    for (from, to) in mismatch {
        let changed = send("/open/c", Some(sha1), &|body| body.replace(from, to)).await;
        refused(&changed, 403, "SignatureDoesNotMatch");
    }
    let broken: [(&dyn Fn(String) -> String, &str); 8] = [
        (&|body| body.replace("6;", "x;"), "InvalidRequest"),
        (&|body| body.replace("6;", "7;"), "IncompleteBody"),
        (&|body| body[..body.len() / 2].to_owned(), "IncompleteBody"),
        (&|body| body[..100].to_owned(), "IncompleteBody"),
        (&|_| "a".repeat(5000), "IncompleteBody"),
        (&|body| body.replace("x-amz-checksum", "x-other"), "IncompleteBody"),
        (&|body| body.replace("x-amz-ch", &"a: b\r\n".repeat(1000)), "IncompleteBody"),
        (&|_| String::new(), "IncompleteBody"),
    ];
    for (at, (change, code)) in broken.into_iter().enumerate() {
        let answer = send("/open/c", Some(sha1), change).await;
        assert_eq!((answer.status, tag(&answer, "Code")), (StatusCode::BAD_REQUEST, code), "{at}");
    }
    refused(&client.get("/open/c").await, 404, "NoSuchKey");

    // More or less than the head says, which nobody signs.
    let framed = |body: &'static str| {
        let headers = [("x-amz-decoded-content-length", "3")];
        let signed =
            client.signed("PUT", "/open/d", &headers, "STREAMING-UNSIGNED-PAYLOAD-TRAILER");
        client.send(signed.request.map(|_| body.into()))
    };
    refused(&framed("4\r\nabcd\r\n0\r\n\r\n").await, 400, "IncompleteBody");
    refused(&framed("2\r\nab\r\n0\r\n\r\n").await, 400, "IncompleteBody");
    fine(&framed("3\r\nabc\r\n0\r\n\r\n").await);
    let headers =
        [("x-amz-decoded-content-length", "5"), ("x-amz-trailer", "x-amz-checksum-crc32")];
    let signed = client.signed("PUT", "/open/d", &headers, "STREAMING-UNSIGNED-PAYLOAD-TRAILER");
    let body = "5\r\nhello\r\n0\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n";
    fine(&client.send(signed.request.map(|_| body.into())).await);
}

#[tokio::test]
async fn holds_contents_against_what_is_said_of_them() {
    let app = app().await;
    let client = Client::new(&app);
    let payload = hex(Sha256::digest("hello"));
    let send = async |headers: &[(&str, &str)], payload: &str, body: &'static str| {
        let mut headers = headers.to_vec();
        headers.push(("content-length", "5"));
        let signed = client.signed("PUT", "/open/a", &headers, payload);
        client.send(signed.request.map(|_| body.into())).await
    };
    refused(&send(&[], &payload, "jello").await, 400, "XAmzContentSHA256Mismatch");
    refused(&send(&[], "abcd", "hello").await, 400, "InvalidRequest");
    refused(&send(&[], &payload, "hell").await, 400, "IncompleteBody");
    fine(&send(&[], "UNSIGNED-PAYLOAD", "hello").await);
    for (name, value) in [
        ("content-md5", "XUFAKrxLKna5cZ2REBfFkg=="),
        ("x-amz-checksum-crc32", "NhCmhg=="),
        ("x-amz-checksum-crc32c", "mnG7TA=="),
        ("x-amz-checksum-crc64nvme", "M3eFcAZSQlc="),
        ("x-amz-checksum-sha256", "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ="),
    ] {
        fine(&send(&[(name, value)], &payload, "hello").await);
        refused(&send(&[(name, "AAAA")], &payload, "hello").await, 400, "BadDigest");
        refused(&send(&[(name, "?")], &payload, "hello").await, 400, "InvalidDigest");
    }
    let kind = |kind| [("x-amz-sdk-checksum-algorithm", kind)];
    fine(&send(&kind("CRC32"), &payload, "hello").await);
    for header in [("x-amz-sdk-checksum-algorithm", "MD5"), ("x-amz-checksum-sha512", "AAAA")] {
        refused(&send(&[header], &payload, "hello").await, 501, "NotImplemented");
    }
    let mode = [("x-amz-checksum-mode", "ENABLED")];
    fine(&client.ask("GET", "/open/a", &mode, "").await);
    assert_eq!(client.ask("HEAD", "/open/a", &mode, "").await.status, 501);
    let algorithm = [("x-amz-checksum-algorithm", "CRC32")];
    fine(&client.ask("POST", "/open/b?uploads", &algorithm, "").await);
    let signed = client.signed("PUT", "/open/a", &[], &payload);
    refused(&client.send(signed.request).await, 411, "MissingContentLength");
    let broken = futures_util::stream::iter([Ok("he"), Err(std::io::Error::other("gone"))]);
    let signed = client.signed("PUT", "/open/a", &[("content-length", "5")], &payload);
    let broken = client.send(signed.request.map(|_| Body::from_stream(broken))).await;
    refused(&broken, 400, "InvalidRequest");
}

#[tokio::test]
async fn keeps_what_is_said_of_an_object() {
    let app = app().await;
    let client = Client::new(&app);
    let said = [
        ("content-type", "text/csv"),
        ("cache-control", "max-age=5"),
        ("content-encoding", "gzip"),
        ("x-amz-meta-by", "ada"),
        ("x-amz-acl", "private"),
        ("x-amz-storage-class", "STANDARD"),
    ];
    let put = client.ask("PUT", "/open/a%20b", &said, "hello").await;
    fine(&put);
    let etag = put.header("etag").to_owned();
    assert_eq!(etag, "\"5d41402abc4b2a76b9719d911017c592\"");
    let odd = r#"update storage.objects set user_metadata = user_metadata || '{"é": "x", "n": 1, "é2": "é"}'"#;
    app.database.run(odd).await;
    let head = client.ask("HEAD", "/open/a%20b", &[], "").await;
    for (name, value) in &said[..4] {
        assert_eq!(head.header(name), *value);
    }
    assert_eq!((head.header("content-length"), head.header("x-amz-missing-meta")), ("5", "3"));

    let ask = async |headers: &[(&str, &str)]| client.ask("GET", "/open/a%20b", headers, "").await;
    let part = ask(&[("range", "bytes=1-2")]).await;
    assert_eq!((part.status.as_u16(), &*part.bytes), (206, &b"el"[..]));
    refused(&ask(&[("range", "bytes=9-")]).await, 416, "InvalidRange");
    assert_eq!(ask(&[("if-none-match", &etag)]).await.status, StatusCode::NOT_MODIFIED);
    let (past, future) = ("Mon, 01 Jan 2024 00:00:00 GMT", "Fri, 01 Jan 2100 00:00:00 GMT");
    fine(&ask(&[("if-match", &etag), ("if-unmodified-since", past)]).await);
    fine(&ask(&[("if-match", "*")]).await);
    assert_eq!(ask(&[("if-modified-since", future)]).await.status, StatusCode::NOT_MODIFIED);
    fine(&ask(&[("if-modified-since", past)]).await);
    fine(&ask(&[("if-modified-since", future), ("if-none-match", "\"x\"")]).await);
    fine(&ask(&[("if-unmodified-since", future)]).await);
    refused(&ask(&[("if-match", "\"x\"")]).await, 412, "PreconditionFailed");
    refused(&ask(&[("if-unmodified-since", past)]).await, 412, "PreconditionFailed");
    let new = [("if-none-match", "*")];
    refused(&client.ask("PUT", "/open/a%20b", &new, "x").await, 412, "PreconditionFailed");
    fine(&client.ask("PUT", "/open/new", &new, "x").await);

    let tagging = client.get("/open/new?tagging").await;
    assert_eq!(tags(&tagging, "TagSet"), [""]);
    refused(&client.get("/open/none?tagging").await, 404, "NoSuchKey");
    refused(&client.put("/none/a", "x").await, 404, "NoSuchBucket");
    refused(&client.put("/open/a//b", "x").await, 400, "InvalidKey");
    refused(&client.put("/.x/a", "x").await, 400, "InvalidRequest");
    fine(&client.put("/open/folder/", "").await);
    let folder = client.get("/open?prefix=folder%2F").await;
    assert_eq!(tags(&folder, "Key"), ["folder/.emptyFolderPlaceholder"]);
}

#[tokio::test]
async fn copies() {
    let app = app().await;
    let client = Client::new(&app);
    let said = [("content-type", "text/csv"), ("x-amz-meta-by", "ada")];
    let etag = client.ask("PUT", "/open/a%20b", &said, "hello").await.header("etag").to_owned();
    let copy = async |target: &str, headers: &[(&str, &str)]| {
        let mut all = vec![("x-amz-copy-source", "/open/a%20b")];
        all.extend(headers);
        client.ask("PUT", target, &all, "").await
    };
    let done = copy("/open/b", &[("x-amz-tagging-directive", "COPY")]).await;
    assert_eq!(tag(&done, "ETag"), etag);
    let got = client.get("/open/b").await;
    assert_eq!((got.header("content-type"), got.header("x-amz-meta-by")), ("text/csv", "ada"));
    let replaced = [("x-amz-metadata-directive", "REPLACE"), ("content-type", "text/plain")];
    fine(&copy("/open/a%20b", &replaced).await);
    let got = client.get("/open/a%20b").await;
    assert_eq!((got.header("content-type"), got.header("x-amz-meta-by")), ("text/plain", ""));

    refused(&copy("/open/a%20b", &[]).await, 400, "InvalidRequest");
    refused(&copy("/open/b", &[("x-amz-metadata-directive", "x")]).await, 400, "InvalidArgument");
    refused(&copy("/open/b", &[("if-none-match", "*")]).await, 412, "PreconditionFailed");
    for (name, fits) in [("if-match", true), ("if-none-match", false)] {
        let name = format!("x-amz-copy-source-{name}");
        let status = copy("/open/b", &[(&name, &etag)]).await.status;
        assert_eq!(status == StatusCode::OK, fits, "{name}");
    }
    for (source, status, code) in [
        ("open/none", 404, "NoSuchKey"),
        ("open", 400, "InvalidArgument"),
        ("open/b?versionId=x", 501, "NotImplemented"),
        ("../b", 400, "InvalidRequest"),
    ] {
        let copied = client.ask("PUT", "/open/c", &[("x-amz-copy-source", source)], "").await;
        refused(&copied, status, code);
    }
}

#[tokio::test]
async fn lists() {
    let app = app().await;
    let client = Client::new(&app);
    for name in ["a%20b", "a%26", "c/1", "c/2", "d"] {
        fine(&client.put(&format!("/open/{name}"), "hello").await);
    }
    let first = client.get("/open?list-type=2&max-keys=2&encoding-type=url&fetch-owner=true").await;
    assert_eq!(tags(&first, "Key"), ["a%20b", "a%26"]);
    assert_eq!((tag(&first, "KeyCount"), tag(&first, "IsTruncated")), ("2", "true"));
    assert_eq!((tag(&first, "Size"), tag(&first, "EncodingType")), ("5", "url"));
    let token = tag(&first, "NextContinuationToken");
    let rest = client.get(&format!("/open?list-type=2&continuation-token={token}")).await;
    assert_eq!(tags(&rest, "Key"), ["c/1", "c/2", "d"]);
    assert_eq!(tag(&rest, "ContinuationToken"), token);
    let plain = client.get("/open?max-keys=1&marker=a%20b&delimiter=%2F").await;
    assert_eq!((tag(&plain, "Key"), tag(&plain, "NextMarker")), ("a&amp;", "a&amp;"));
    let folders = client.get("/open?list-type=2&delimiter=%2F&start-after=c%2F1").await;
    assert_eq!((tags(&folders, "Key"), tag(&folders, "StartAfter")), (vec!["d"], "c/1"));
    assert_eq!(tags(&folders, "CommonPrefixes"), ["<Prefix>c/</Prefix>"]);
    assert_eq!(tag(&client.get("/open?max-keys=0").await, "IsTruncated"), "false");

    let odd = client.get("/open?prefix=%0D%26%3C%01").await;
    assert!(text(&odd).contains("<Prefix>&#13;&amp;&lt;</Prefix>"));

    refused(&client.get("/open?max-keys=x").await, 400, "InvalidArgument");
    refused(&client.get("/open?encoding-type=x").await, 400, "InvalidArgument");
    refused(&client.get("/open?list-type=2&continuation-token=x").await, 400, "InvalidParameter");
    refused(&client.get("/none").await, 404, "NoSuchBucket");
}

#[tokio::test]
async fn deletes_many() {
    let app = app().await;
    let client = Client::new(&app);
    for name in ["a%26%27", "b"] {
        fine(&client.put(&format!("/open/{name}"), "x").await);
    }
    let delete = async |body: &str| client.ask("POST", "/open?delete", &[], body).await;
    let head = r#"<?xml version="1.0"?><!-- x --><Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">"#;
    let two = format!(
        "{head}\n<Object>\n<Key>a&amp;&#39;</Key></Object><Object><Key>none</Key><Deeper><Yet/></Deeper></Object></Delete>"
    );
    refused(&delete(&two).await, 501, "NotImplemented");
    let two = two.replace("<Deeper><Yet/></Deeper>", "");
    let gone = delete(&two).await;
    assert_eq!(tags(&gone, "Key"), ["a&amp;'", "none"]);
    let quiet = "<Delete><Quiet>true</Quiet><Object><Key>b</Key></Object></Delete>";
    assert_eq!(tags(&delete(quiet).await, "Deleted").len(), 0);
    assert_eq!(app.database.scalar("select count(*) from storage.objects").await, json!(0));

    let many = format!("<Delete>{}</Delete>", "<Object><Key>a</Key></Object>".repeat(1001));
    for bad in [
        "",
        "<Delete/>",
        "<Delete>",
        "<Other/>",
        "<Delete><Object><Key>&none;</Key></Object></Delete>",
        "<Delete><Object><Key>&#xffffffff;</Key></Object></Delete>",
        "<Delete><![CDATA[x]]></Delete>",
        "<!DOCTYPE x><Delete/>",
        &many,
    ] {
        refused(&delete(bad).await, 400, "MalformedXML");
    }
    let bytes = client.ask("POST", "/open?delete", &[], [0xff]).await;
    refused(&bytes, 400, "MalformedXML");
    refused(&delete(&" ".repeat(2 * 1024 * 1024 + 1)).await, 413, "EntityTooLarge");
    refused(&client.ask("POST", "/none?delete", &[], quiet).await, 404, "NoSuchBucket");
    refused(&client.ask("DELETE", "/none/a", &[], "").await, 404, "NoSuchBucket");
}

#[tokio::test]
async fn keeps_buckets() {
    let app = app_with(|config| config.s3_region = "eu".into()).await;
    let client = Client::new(&app);
    let made = client.ask("PUT", "/new", &[], "<CreateBucketConfiguration/>").await;
    assert_eq!((made.status, made.header("location")), (StatusCode::OK, "/new"));
    refused(&client.put("/new", "").await, 409, "BucketAlreadyExists");
    let configured =
        |inner: &str| format!("<CreateBucketConfiguration>{inner}</CreateBucketConfiguration>");
    let tagged = configured("<LocationConstraint>eu</LocationConstraint><Tags><Tag/></Tags>");
    refused(&client.ask("PUT", "/tagged", &[], tagged).await, 501, "NotImplemented");
    let placed = configured("<LocationConstraint>eu</LocationConstraint>");
    fine(&client.ask("PUT", "/placed", &[], placed).await);
    let service = sign(json!({ "role": "service_role" }));
    let versioning = async |status: &str| {
        if !status.is_empty() {
            let body = json!({ "versioning_status": status });
            app.storage("PUT", "/bucket/placed", &service, body).await;
        }
        tags(&client.get("/placed?versioning").await, "Status").join("")
    };
    assert_eq!(versioning("").await, "");
    assert_eq!(versioning("ENABLED").await, "Enabled");
    assert_eq!(versioning("SUSPENDED").await, "Suspended");
    assert!(tags(&client.get("/").await, "Name").contains(&"new"));
    assert!(tags(&client.get("").await, "Name").contains(&"new"));
    let head = client.ask("HEAD", "/new/", &[], "").await;
    assert_eq!(head.header("x-amz-bucket-region"), "eu");
    assert!(text(&client.get("/new?location").await).ends_with(">eu</LocationConstraint>"));
    refused(&client.get("/none?versioning").await, 404, "NoSuchBucket");
    fine(&client.put("/new/a", "x").await);
    refused(&client.ask("DELETE", "/new", &[], "").await, 409, "BucketNotEmpty");
    fine(&client.ask("DELETE", "/new/a", &[], "").await);
    fine(&client.ask("DELETE", "/new", &[], "").await);
    assert_eq!(client.ask("HEAD", "/new", &[], "").await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn keeps_lifecycles() {
    let app = app().await;
    let client = Client::new(&app);
    let target = "/open?lifecycle";
    refused(&client.get(target).await, 404, "NoSuchLifecycleConfiguration");
    let rules = |rules: &str| format!("<LifecycleConfiguration>{rules}</LifecycleConfiguration>");
    let days = "<NoncurrentVersionExpiration><NoncurrentDays>3</NoncurrentDays></NoncurrentVersionExpiration>";
    let usual = format!("<Status>Enabled</Status><Filter/>{days}");
    let of = |rule: &str| rules(&format!("<Rule>{rule}</Rule>"));
    let newer = usual.replace(
        "</NoncurrentDays>",
        "</NoncurrentDays><NewerNoncurrentVersions>2</NewerNoncurrentVersions>",
    );
    let two = format!("<Rule><ID>a &amp; b</ID>{newer}</Rule><Rule>{usual}</Rule>");
    fine(&client.ask("PUT", target, &[], rules(&two)).await);
    let kept = client.get(target).await;
    assert_eq!(tags(&kept, "NoncurrentDays"), ["3", "3"]);
    assert_eq!(tags(&kept, "NewerNoncurrentVersions"), ["2"]);
    assert_eq!(tags(&kept, "ID")[0], "a &amp; b");
    for (asked, code) in [
        (rules(""), "MalformedXML"),
        (rules("<Rules/>"), "MalformedXML"),
        (of(&format!("{usual}{days}")), "MalformedXML"),
        (of(&format!("{usual}<Extra/>")), "MalformedXML"),
        (of(&format!("{usual}<É><Deep><Deeper/></Deep></É>")), "MalformedXML"),
        (of(&usual.replace("<Filter/>", "")), "MalformedXML"),
        (of(&usual.replace("Enabled", "On")), "MalformedXML"),
        (
            of(&usual
                .replace(days, "<NoncurrentVersionExpiration>x</NoncurrentVersionExpiration>")),
            "MalformedXML",
        ),
        (of(&usual.replace(days, "")), "InvalidRequest"),
        (of(&format!("{usual}<Expiration><Days>1</Days></Expiration>")), "InvalidRequest"),
        (of(&usual.replace("<Filter/>", "<Filter><Prefix>a</Prefix></Filter>")), "InvalidRequest"),
        (of(&usual.replace('3', "soon")), "InvalidArgument"),
    ] {
        refused(&client.ask("PUT", target, &[], asked).await, 400, code);
    }
    refused(&client.ask("PUT", "/none?lifecycle", &[], of(&usual)).await, 404, "NoSuchBucket");
    refused(&client.get("/none?lifecycle").await, 404, "NoSuchBucket");
    assert_eq!(client.ask("DELETE", target, &[], "").await.status, StatusCode::NO_CONTENT);
    refused(&client.get(target).await, 404, "NoSuchLifecycleConfiguration");
}

#[tokio::test]
async fn names_what_it_does_not_do() {
    let app = app().await;
    let client = Client::new(&app);
    fine(&client.put("/open/a", "x").await);
    for target in ["/open?acl", "/open/a?versionId=1", "/open/a?acl", "/open?uploads&delimiter=%2F"]
    {
        refused(&client.get(target).await, 501, "NotImplemented");
    }
    for header in [
        ("x-amz-server-side-encryption", "AES256"),
        ("x-amz-acl", "public-read"),
        ("x-amz-tagging", "a=b"),
        ("if-none-match", "\"x\""),
        ("content-disposition", "attachment"),
    ] {
        refused(&client.ask("PUT", "/open/a", &[header], "y").await, 501, "NotImplemented");
    }
    for (method, target) in [("POST", "/"), ("POST", "/open"), ("POST", "/open/a")] {
        refused(&client.ask(method, target, &[], "").await, 405, "MethodNotAllowed");
    }
    assert_eq!(&*client.get("/open/a").await.bytes, b"x");
}

#[tokio::test]
async fn replaces_only_what_was_seen() {
    let app = app().await;
    let client = Client::new(&app);
    let (id, token) = app.user().await;
    let user = Client::with_session(&app, &token);
    app.database
        .run("update storage.buckets set versioning_status = 'ENABLED' where id = 'kept'")
        .await;
    for bucket in ["open", "kept"] {
        let target = format!("/{bucket}/{id}/a");
        let over =
            async |etag: &str| client.ask("PUT", &target, &[("if-match", etag)], "new").await;
        refused(&over("*").await, 404, "NoSuchKey");
        let etag = client.put(&target, "old").await.header("etag").to_owned();
        refused(&over("\"x\"").await, 412, "PreconditionFailed");
        assert_eq!(&*client.get(&target).await.bytes, b"old");
        refused(&over("\"é\"").await, 400, "InvalidArgument");
        let bare = etag.trim_matches('"').to_owned();
        fine(&over(if bucket == "open" { &etag } else { &bare }).await);
        refused(&over(&etag).await, 412, "PreconditionFailed");
        let source = format!("{bucket}/{id}/a");
        let headers = [("x-amz-copy-source", &*source), ("if-match", &etag)];
        let copy = client.ask("PUT", &format!("{target}2"), &headers, "").await;
        refused(&copy, 404, "NoSuchKey");
    }
    // Whoever may not write does not hear whether it would have been the one.
    let theirs = "/images/theirs.png";
    let png = [("content-type", "image/png")];
    fine(&client.ask("PUT", theirs, &png, "x").await);
    let guess = [png[0], ("if-match", "\"x\"")];
    refused(&user.ask("PUT", theirs, &guess, "x").await, 403, "AccessDenied");
}

/// A form and its policy, which allows just what the form has, and `more`.
async fn post(
    client: &Client<'_>,
    bucket: &str,
    fields: &[(&str, &str)],
    more: Value,
    file: Option<(&str, &str)>,
) -> Answer {
    let (key, scope, at) = client.key();
    let mut conditions = vec![json!({ "bucket": bucket })];
    conditions.extend(fields.iter().map(|(name, value)| json!(["eq", format!("${name}"), value])));
    conditions.extend(more.as_array().unwrap().clone());
    let policy = json!({ "expiration": "2100-01-01T00:00:00Z", "conditions": conditions });
    let policy = base64::engine::general_purpose::STANDARD.encode(policy.to_string());
    let credential = format!("{}/{scope}", client.id);
    let signature = hex(mac(&key, &policy));
    let signing = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
        ("X-Amz-Credential", &credential),
        ("X-Amz-Date", &at),
        ("Policy", &policy),
        ("X-Amz-Signature", &signature),
    ];
    let mut form = String::new();
    for (name, value) in fields.iter().chain(&signing) {
        form +=
            &format!("--x\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n");
    }
    if let Some((name, contents)) = file {
        form += &format!(
            "--x\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{name}\"\r\n\r\n{contents}\r\n"
        );
    }
    form += "--x--\r\n";
    let request = Request::builder().method("POST").uri(format!("{S3}/{bucket}"));
    let request = request.header("content-type", "multipart/form-data; boundary=x");
    client.send(request.body(form.into()).unwrap()).await
}

#[tokio::test]
async fn takes_forms() {
    let app = app().await;
    let client = Client::new(&app);
    let sent = async |fields: &[(&str, &str)]| {
        let whole = r"C:\files\a.txt";
        post(&client, "open", fields, json!([]), Some((whole, "hello"))).await
    };
    let sum = ("x-amz-checksum-crc32", "NhCmhg==");
    let done = sent(&[("key", "a/${filename}"), sum]).await;
    // The policy is held against the name that comes of it.
    refused(&done, 403, "AccessDenied");
    let any = json!([["starts-with", "$key", "a/"]]);
    let named = async |fields: &[(&str, &str)]| {
        let mut all = vec![("key", "a/a.txt"), sum];
        all.extend(fields);
        post(&client, "open", &all, any.clone(), Some(("a.txt", "hello"))).await
    };
    let done = named(&[("acl", "private")]).await;
    assert_eq!((done.status, done.bytes.len()), (StatusCode::OK, 0));
    let done = named(&[("success_action_status", "201")]).await;
    assert_eq!((done.status, tag(&done, "Key")), (StatusCode::CREATED, "a/a.txt"));
    assert_eq!(done.header("etag"), tag(&done, "ETag"));
    assert_eq!(&*client.get("/open/a/a.txt").await.bytes, b"hello");
    assert_eq!(named(&[("success_action_status", "204")]).await.status, StatusCode::NO_CONTENT);
    let on = named(&[("redirect", "https://example.com/?a=b")]).await;
    assert_eq!(on.status, StatusCode::SEE_OTHER);
    let place = "https://example.com/?a=b&bucket=open&key=a%2Fa.txt&etag=%22";
    assert!(on.header("location").starts_with(place), "{}", on.header("location"));

    for (fields, status, code) in [
        (vec![("redirect", "nowhere")], 400, "InvalidArgument"),
        (vec![("tagging", "<Tagging/>")], 501, "NotImplemented"),
        (vec![("expires", "x")], 501, "NotImplemented"),
        (vec![("cache-control", "a\nb")], 400, "InvalidArgument"),
        (vec![("a b", "x")], 400, "InvalidArgument"),
        (vec![("x-amz-checksum-crc32c", "AAAAAA==")], 400, "BadDigest"),
        (vec![("x-amz-checksum-crc32c", "?")], 400, "InvalidDigest"),
        (vec![("key", "b")], 400, "InvalidSignature"),
    ] {
        refused(&named(&fields).await, status, code);
    }
    let long = "x".repeat(40_000);
    let long = [("x-ignore-a", &*long), ("x-ignore-b", &*long)];
    refused(&named(&long).await, 400, "InvalidArgument");
    refused(&sent(&[]).await, 400, "InvalidArgument");
    refused(&sent(&[("key", "a//b")]).await, 400, "InvalidKey");
    let none = post(&client, "open", &[("key", "a")], json!([]), None).await;
    refused(&none, 400, "InvalidArgument");
    let small = json!([["content-length-range", 6, 9]]);
    let small = post(&client, "open", &[("key", "small")], small, Some(("a", "hello"))).await;
    refused(&small, 400, "EntityTooSmall");
    let large = json!([["content-length-range", 0, 4]]);
    let large = post(&client, "open", &[("key", "small")], large, Some(("a", "hello"))).await;
    refused(&large, 413, "EntityTooLarge");
    refused(&client.get("/open/small").await, 404, "NoSuchKey");

    let form = async |headers: &[(&str, &str)], body: &'static str| {
        let request = Request::builder().method("POST").uri(format!("{S3}/open"));
        let request = headers.iter().fold(request, |it, (name, value)| it.header(*name, *value));
        client.send(request.body(body.into()).unwrap()).await
    };
    refused(&form(&[("content-type", "multipart/form-data")], "").await, 400, "InvalidArgument");
    let kind = ("content-type", "multipart/form-data; boundary=x");
    refused(&form(&[kind], "--x\r\n").await, 400, "InvalidArgument");
    let unsigned = "--x\r\nContent-Disposition: form-data; name=\"key\"\r\n\r\na\r\n\
                    --x\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\nb\r\n--x--\r\n";
    refused(&form(&[kind], unsigned).await, 400, "AuthorizationHeaderMalformed");

    let photo = "x".repeat(3_000_000);
    let sent = post(&client, "open", &[("key", "photo")], json!([]), Some(("a", &photo))).await;
    fine(&sent);
    assert_eq!(client.get("/open/photo").await.bytes.len(), photo.len());
}

/// An upload in parts that has begun, and the address of its parts.
pub async fn begin(client: &Client<'_>, target: &str) -> String {
    let headers =
        [("content-type", "text/csv"), ("x-amz-meta-by", "ada"), ("content-encoding", "gzip")];
    let begun = client.ask("POST", &format!("{target}?uploads"), &headers, "").await;
    fine(&begun);
    format!("{target}?uploadId={}", tag(&begun, "UploadId"))
}

pub async fn part(client: &Client<'_>, upload: &str, number: usize, body: &str) -> String {
    let sent = client.put(&format!("{upload}&partNumber={number}"), body).await;
    fine(&sent);
    sent.header("etag").to_owned()
}

pub fn whole(parts: &[(usize, &str)]) -> String {
    let part = |(number, etag): &(usize, &str)| {
        format!("<Part><ETag>{etag}</ETag><PartNumber>{number}</PartNumber></Part>")
    };
    let parts: String = parts.iter().map(part).collect();
    format!("<CompleteMultipartUpload>{parts}</CompleteMultipartUpload>")
}

fn in_pieces(app: &App) -> usize {
    std::fs::read_dir(app.storage.path().join(".uploads")).map_or(0, Iterator::count)
}

#[tokio::test]
async fn puts_parts_together() {
    let app = app().await;
    let client = Client::new(&app);
    let upload = begin(&client, "/open/a%20b").await;
    let empty = client.get(&upload).await;
    assert_eq!((tag(&empty, "Part"), tag(&empty, "IsTruncated")), ("", "false"));
    part(&client, &upload, 10, "gone").await;
    let last = part(&client, &upload, 10, "world").await;
    let first = part(&client, &upload, 2, "hello ").await;
    assert_eq!(part(&client, &upload, 2, "hello ").await, first);
    part(&client, &upload, 3, "left out").await;
    let some = client.get(&format!("{upload}&max-parts=1&part-number-marker=2")).await;
    assert_eq!((tag(&some, "PartNumber"), tag(&some, "NextPartNumberMarker")), ("3", "3"));
    assert_eq!((tag(&some, "Size"), tag(&some, "IsTruncated")), ("8", "true"));

    let complete = async |parts: &[(usize, &str)]| {
        client.ask("POST", &upload, &[("x-amz-mp-object-size", "11")], whole(parts)).await
    };
    refused(&complete(&[]).await, 400, "MalformedXML");
    refused(&complete(&[(10, &last), (2, &first)]).await, 400, "InvalidPartOrder");
    refused(&complete(&[(2, &last)]).await, 400, "InvalidPart");
    refused(&complete(&[(4, &last)]).await, 400, "InvalidPart");
    refused(&complete(&[(2, &first)]).await, 400, "InvalidRequest");

    // Without a word about it, a client would take the parts for checked.
    let summed = async |kind: &str, sum: &str| {
        let sum = format!("<Checksum{kind}>{sum}</Checksum{kind}><PartNumber>2");
        let body = whole(&[(2, &first), (10, &last)]).replace("<PartNumber>2", &sum);
        client.ask("POST", &upload, &[("x-amz-mp-object-size", "12")], body).await
    };
    refused(&summed("SHA512", "AAAA").await, 501, "NotImplemented");
    refused(&summed("CRC32", "AAAAAA==").await, 400, "InvalidPart");
    // One that is right gets as far as the size, which is not.
    refused(&summed("CRC32", "7YH59g==").await, 400, "InvalidRequest");

    let parts = [(2, &*first), (10, first.trim_matches('"'))];
    refused(&complete(&parts).await, 400, "InvalidPart");
    // Of the parts' checksums, but of one more than there are.
    let of_three = "Zhie15keHg/OBlOZxcoF/BXCgYZaeimRvdZnwUZqkaQ=-3";
    for (name, sum, kind, code) in [
        ("x-amz-checksum-crc32", "AAAAAA==", "FULL_OBJECT", "BadDigest"),
        ("x-amz-checksum-crc32", "DUoRhQ==", "COMPOSITE", "InvalidRequest"),
        ("x-amz-checksum-sha256", of_three, "COMPOSITE", "BadDigest"),
        ("x-amz-checksum-sha256", of_three, "FULL_OBJECT", "InvalidRequest"),
    ] {
        let headers = [(name, sum), ("x-amz-checksum-type", kind)];
        let parts = whole(&[(2, &first), (10, &last)]);
        refused(&client.ask("POST", &upload, &headers, parts).await, 400, code);
    }
    let parts = whole(&[(2, &first), (10, &last)]);
    let stale = client.ask("POST", &upload, &[("if-match", "\"x\"")], parts).await;
    refused(&stale, 404, "NoSuchKey");
    let headers = [
        ("x-amz-checksum-crc32", "DUoRhQ=="),
        ("x-amz-checksum-sha256", "Zhie15keHg/OBlOZxcoF/BXCgYZaeimRvdZnwUZqkaQ=-2"),
        ("x-amz-mp-object-size", "11"),
    ];
    let parts = whole(&[(2, &first), (10, &last)]);
    let done = client.ask("POST", &upload, &headers, parts).await;
    let digests = [&b"hello "[..], b"world"].map(|part| Md5::digest(part).to_vec()).concat();
    let etag = format!("\"{}-2\"", hex(Md5::digest(digests)));
    assert_eq!((tag(&done, "ETag"), tag(&done, "Key")), (&*etag, "a b"));
    let got = client.get("/open/a%20b").await;
    assert_eq!((&*got.bytes, got.header("etag")), (&b"hello world"[..], &*etag));
    assert_eq!((got.header("content-type"), got.header("x-amz-meta-by")), ("text/csv", "ada"));
    assert_eq!(got.header("content-encoding"), "gzip");
    // Only the note that it is done is left.
    assert_eq!(in_pieces(&app), 1);

    // Whoever did not hear of it asks again, and for as long as it is so.
    assert_eq!(tag(&complete(&[(2, &first), (10, &last)]).await, "ETag"), etag);
    refused(&client.put(&format!("{upload}&partNumber=1"), "x").await, 404, "NoSuchUpload");
    fine(&client.put("/open/a%20b", "x").await);
    refused(&complete(&[(2, &first), (10, &last)]).await, 404, "NoSuchUpload");
}

#[tokio::test]
async fn keeps_parts_across_a_restart() {
    let app = app().await;
    let mut client = Client::new(&app);
    let upload = begin(&client, "/open/a").await;
    let first = part(&client, &upload, 1, "12345").await;
    let mut config = config(app.database.service_url.as_str());
    config.storage_dir = app.storage.path().into();
    config.s3_key = Some(S3Key { id: ID.into(), secret: SECRET.into() });
    // As much as has arrived takes on disk, so that it can be seen to be counted.
    config.resumable_limit = 4 * 4096;
    client.server = Some(Umber::new(config).unwrap().router());
    refused(&client.put(&format!("{upload}&partNumber=2"), "6").await, 503, "SlowDown");
    fine(&client.ask("POST", &upload, &[], whole(&[(1, &first)])).await);
    assert_eq!(&*client.get("/open/a").await.bytes, b"12345");
}

#[tokio::test]
async fn ends_an_upload_once() {
    let app = app().await;
    let client = Client::new(&app);
    let upload = begin(&client, "/open/a").await;
    let first = part(&client, &upload, 1, "x").await;
    let (sender, slow) = tokio::sync::mpsc::channel::<Result<&str, std::io::Error>>(1);
    let slow = futures_util::stream::unfold(slow, async |mut it| Some((it.recv().await?, it)));
    let length = [("content-length", "4")];
    let slow = Body::from_stream(slow);
    let signed =
        client.signed("PUT", &format!("{upload}&partNumber=2"), &length, "UNSIGNED-PAYLOAD");
    let later = async |tenths: u64| {
        tokio::time::sleep(std::time::Duration::from_millis(tenths * 100)).await;
    };
    // Each waits for the one before.
    let (sent, given_up, late, done, ()) = tokio::join!(
        client.send(signed.request.map(|_| slow)),
        async {
            later(3).await;
            client.ask("DELETE", &upload, &[], "").await
        },
        async {
            later(6).await;
            client.put(&format!("{upload}&partNumber=3"), "x").await
        },
        async {
            later(6).await;
            client.ask("POST", &upload, &[], whole(&[(1, &first)])).await
        },
        async {
            later(9).await;
            sender.send(Ok("slow")).await.unwrap();
            drop(sender)
        },
    );
    fine(&sent);
    fine(&given_up);
    refused(&late, 404, "NoSuchUpload");
    refused(&done, 404, "NoSuchUpload");
    refused(&client.get("/open/a").await, 404, "NoSuchKey");
}

#[tokio::test]
async fn says_when_there_is_no_place_for_parts() {
    let app = app().await;
    std::fs::write(app.storage.path().join(".uploads"), "in the way").unwrap();
    let begun = Client::new(&app).ask("POST", "/open/a?uploads", &[], "").await;
    refused(&begun, 500, "InternalError");
}

#[tokio::test]
async fn takes_parts_from_objects() {
    let app = app().await;
    let client = Client::new(&app);
    fine(&client.put("/open/a", "hello world").await);
    let upload = begin(&client, "/open/b").await;
    let copy = async |number: usize, range: &str| {
        let mut headers = vec![("x-amz-copy-source", "open/a")];
        headers.extend((!range.is_empty()).then_some(("x-amz-copy-source-range", range)));
        client.ask("PUT", &format!("{upload}&partNumber={number}"), &headers, "").await
    };
    let (all, some) = (copy(1, "").await, copy(2, "bytes=0-4").await);
    for bad in ["bytes=0-11", "bytes=3-2", "0-1", "bytes=x-1"] {
        refused(&copy(3, bad).await, 400, "InvalidArgument");
    }
    let parts = whole(&[(1, tag(&all, "ETag")), (2, tag(&some, "ETag"))]);
    fine(&client.ask("POST", &upload, &[], parts).await);
    assert_eq!(&*client.get("/open/b").await.bytes, b"hello worldhello");
}

#[tokio::test]
async fn lists_and_gives_up_uploads() {
    let app = app().await;
    let client = Client::new(&app);
    let (id, token) = app.user().await;
    let user = Client::with_session(&app, &token);
    let png = [("content-type", "image/png")];
    let own = user.ask("POST", &format!("/images/{id}/a.png?uploads"), &png, "").await;
    fine(&own);
    let theirs = client.ask("POST", "/images/b.png?uploads", &png, "").await;
    fine(&theirs);
    fine(&client.ask("POST", "/images/b.png?uploads", &png, "").await);
    assert_eq!(tags(&user.get("/images?uploads").await, "UploadId"), [tag(&own, "UploadId")]);
    // Guests at one address share the room there is, and nothing else.
    let guest = |name: &str| {
        let claims = json!({ "sub": name, "role": "authenticated", "is_anonymous": true });
        Client::with_session(&app, &sign(claims))
    };
    let (one, other) = (Uuid::new_v4().to_string(), Uuid::new_v4().to_string());
    let policy = "create policy anyone on storage.objects for all to authenticated
      using (bucket_id = 'inbox' and owner_id = auth.uid()::text) with check (bucket_id = 'inbox')";
    app.database.run(policy).await;
    fine(&guest(&one).ask("POST", "/inbox/mine?uploads", &[], "").await);
    for guest in [guest(&one), guest(&other)] {
        assert_eq!(tags(&guest.get("/inbox?uploads").await, "Upload").len(), 0);
    }
    let mut seen = vec![];
    let mut next = String::new();
    loop {
        let page = client.get(&format!("/images?uploads&max-uploads=1{next}")).await;
        seen.extend(tags(&page, "UploadId").iter().map(|id| id.to_string()));
        let (key, id) = (tag(&page, "NextKeyMarker"), tag(&page, "NextUploadIdMarker"));
        if key.is_empty() {
            break;
        }
        next = format!("&key-marker={}&upload-id-marker={id}", utf8_percent_encode(key, ENCODED));
    }
    assert_eq!(seen.len(), 3);
    let after = client.get("/images?uploads&prefix=b.&key-marker=b.png").await;
    assert_eq!(tags(&after, "Upload").len(), 0);
    assert_eq!(tags(&client.get("/images?uploads&prefix=b.").await, "Upload").len(), 2);

    refused(&client.get("/none?uploads").await, 404, "NoSuchBucket");

    let upload = format!("/images/b.png?uploadId={}", tag(&theirs, "UploadId"));
    refused(&user.ask("DELETE", &upload, &[], "").await, 403, "AccessDenied");
    refused(&user.put(&format!("{upload}&partNumber=1"), "x").await, 403, "AccessDenied");
    refused(&client.put(&format!("{upload}&partNumber=0"), "x").await, 400, "InvalidArgument");
    refused(&client.put(&upload, "x").await, 400, "InvalidArgument");
    part(&client, &upload, 1, "x").await;
    let before = in_pieces(&app);
    fine(&client.ask("DELETE", &upload, &[], "").await);
    assert_eq!(in_pieces(&app), before - 2);
    refused(&client.get(&upload).await, 404, "NoSuchUpload");
    let elsewhere = upload.replace("b.png", "c.png");
    refused(&client.get(&elsewhere).await, 404, "NoSuchUpload");
    refused(&client.get("/images/b.png?uploadId=x").await, 404, "NoSuchUpload");
    // It is none of the other protocol's.
    let resumable = format!("/storage/v1/upload/resumable/{}", tag(&own, "UploadId"));
    let head = app.call("HEAD", &resumable).token(&token).header("tus-resumable", "1.0.0");
    assert_eq!(head.send().await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn limits_what_parts_come_to() {
    let app =
        app_with(|config| (config.file_size_limit, config.resumable_limit) = (10, 4 * 8192)).await;
    let client = Client::new(&app);
    let upload = begin(&client, "/open/a").await;
    let first = part(&client, &upload, 1, "12345678").await;
    refused(&client.put(&format!("{upload}&partNumber=2"), "123").await, 413, "EntityTooLarge");
    // In its own place it is not one more.
    part(&client, &upload, 1, "1234567890").await;
    let first_again = whole(&[(1, &first)]);
    refused(&client.ask("POST", &upload, &[], first_again).await, 400, "InvalidPart");
    // What was promised and did not come takes no room.
    let short = client.signed(
        "PUT",
        &format!("{upload}&partNumber=1"),
        &[("content-length", "9")],
        "UNSIGNED-PAYLOAD",
    );
    refused(&client.send(short.request.map(|_| "x".into())).await, 400, "IncompleteBody");
    let other = begin(&client, "/open/b").await;
    let last = part(&client, &other, 1, "1234567890").await;
    let third = begin(&client, "/open/c").await;
    refused(&client.put(&format!("{third}&partNumber=1"), "x").await, 503, "SlowDown");
    fine(&client.ask("DELETE", &upload, &[], "").await);
    part(&client, &third, 1, "x").await;
    app.database.run("update storage.buckets set file_size_limit = 5 where id = 'open'").await;
    let done = whole(&[(1, &last)]);
    refused(&client.ask("POST", &other, &[], done).await, 413, "EntityTooLarge");
}

/// A body that goes on for as long as the sender is there.
fn body() -> (tokio::sync::mpsc::Sender<Result<Vec<u8>, std::io::Error>>, Body) {
    let (sender, receiver) = tokio::sync::mpsc::channel(1);
    let next = async |mut it: tokio::sync::mpsc::Receiver<_>| Some((it.recv().await?, it));
    (sender, Body::from_stream(futures_util::stream::unfold(receiver, next)))
}

#[tokio::test]
async fn completes_again_after_a_crash() {
    let app = app().await;
    let mut client = Client::new(&app);
    let upload = begin(&client, "/open/a").await;
    let first = part(&client, &upload, 1, "hello").await;
    let uploads = app.storage.path().join(".uploads");
    let before = app.storage.path().join("before");
    let copy = |from: &std::path::Path, to: &std::path::Path| {
        let copied = std::process::Command::new("cp").arg("-r").args([from, to]).status();
        assert!(copied.unwrap().success());
    };
    copy(&uploads, &before);
    let done = client.ask("POST", &upload, &[], whole(&[(1, &first)])).await;
    fine(&done);
    // It is an object, and nobody lived to note it.
    std::fs::remove_dir_all(&uploads).unwrap();
    std::fs::rename(&before, &uploads).unwrap();
    let mut config = config(app.database.service_url.as_str());
    config.storage_dir = app.storage.path().into();
    config.s3_key = Some(S3Key { id: ID.into(), secret: SECRET.into() });
    client.server = Some(Umber::new(config).unwrap().router());
    // Too late to give it up, even for whoever does not know.
    refused(&client.ask("DELETE", &upload, &[], "").await, 404, "NoSuchUpload");
    for _ in 0..2 {
        let again = client.ask("POST", &upload, &[], whole(&[(1, &first)])).await;
        assert_eq!(tag(&again, "ETag"), tag(&done, "ETag"));
        assert_eq!(&*client.get("/open/a").await.bytes, b"hello");
    }
    assert_eq!(in_pieces(&app), 1);
}

#[tokio::test]
async fn completes_once_for_whoever_asks_twice() {
    let app = app().await;
    let client = Client::new(&app);
    let upload = begin(&client, "/open/a").await;
    let first = part(&client, &upload, 1, "hello").await;
    let ask = || client.ask("POST", &upload, &[], whole(&[(1, &first)]));
    let (one, two, three) = tokio::join!(ask(), ask(), ask());
    for done in [&one, &two, &three] {
        fine(done);
        assert_eq!(tag(done, "ETag"), tag(&one, "ETag"));
    }
    assert_eq!(&*client.get("/open/a").await.bytes, b"hello");
}

#[tokio::test]
async fn finishes_a_part_whose_client_has_left() {
    let app = app().await;
    let client = Client::new(&app);
    let upload = begin(&client, "/open/a").await;
    let (sender, slow) = body();
    let length = [("content-length", "4")];
    let target = format!("{upload}&partNumber=1");
    let signed = client.signed("PUT", &target, &length, "UNSIGNED-PAYLOAD");
    tokio::select! {
        _ = client.send(signed.request.map(|_| slow)) => panic!("it is not all there"),
        () = async {
            sender.send(Ok(b"sl".into())).await.unwrap();
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        } => {}
    }
    sender.send(Ok(b"ow".into())).await.unwrap();
    for _ in 0..500 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        if tag(&client.get(&upload).await, "Size") == "4" {
            return;
        }
    }
    panic!("the part is gone");
}

#[tokio::test]
async fn completes_for_a_client_that_has_left() {
    let app = app().await;
    let client = Client::new(&app);
    let upload = begin(&client, "/open/a").await;
    let first = part(&client, &upload, 1, "hello").await;
    // Somebody else is at the object, so that the client can leave in the middle.
    let mut other = PgConnection::connect(&app.database.admin_url).await.unwrap();
    let mut held = other.begin().await.unwrap();
    let lock = "select pg_advisory_xact_lock(hashtextextended('open/a', 0))";
    umber::sqlx::raw_sql(lock).execute(&mut *held).await.unwrap();
    let complete = client.ask("POST", &upload, &[], whole(&[(1, &first)]));
    let left = tokio::time::timeout(std::time::Duration::from_millis(500), complete).await;
    assert!(left.is_err());
    held.commit().await.unwrap();
    for _ in 0..500 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        if client.get("/open/a").await.status == StatusCode::OK {
            return;
        }
    }
    panic!("there is no object");
}

#[tokio::test]
async fn counts_what_arrives_and_not_what_is_said() {
    const MIB: usize = 1024 * 1024;
    // A quarter is the secret key's.
    let app =
        app_with(|config| (config.resumable_limit, config.resumable_expiry) = (4 * MIB as u64, 10))
            .await;
    let client = Client::new(&app);
    let upload = begin(&client, "/open/a").await;
    part(&client, &upload, 1, "x").await;
    // Any sum with this is another number.
    let much = [("x-amz-decoded-content-length", "18446744073709551615")];
    let target = format!("{upload}&partNumber=2");
    let signed = client.signed("PUT", &target, &much, "STREAMING-UNSIGNED-PAYLOAD-TRAILER");
    refused(&client.send(signed.request).await, 413, "EntityTooLarge");

    let (sender, slow) = body();
    let length = [("content-length", "900000")];
    let signed = client.signed("PUT", &target, &length, "UNSIGNED-PAYLOAD");
    let dripping = client.send(signed.request.map(|_| slow));
    let beside = async {
        sender.send(Ok(b"x".into())).await.unwrap();
        let other = begin(&client, "/open/b").await;
        let large = "x".repeat(900_000);
        part(&client, &other, 1, &large).await;
        refused(&client.put(&format!("{other}&partNumber=2"), large).await, 503, "SlowDown");
        // What was refused is given back.
        part(&client, &other, 2, "x").await;
        // Now and then a byte does not hold it past its time.
        tokio::time::sleep(std::time::Duration::from_secs(10)).await;
        sender.send(Ok(b"x".into())).await.unwrap();
        drop(sender);
    };
    let (dripped, ()) = tokio::join!(dripping, beside);
    refused(&dripped, 404, "NoSuchUpload");
}

#[tokio::test]
async fn counts_small_parts_as_what_they_take() {
    let app = app_with(|config| config.resumable_limit = 4 * 4 * 4096).await;
    let client = Client::new(&app);
    let upload = begin(&client, "/open/a").await;
    for number in 1..=4 {
        part(&client, &upload, number, "x").await;
    }
    refused(&client.put(&format!("{upload}&partNumber=5"), "x").await, 503, "SlowDown");
}

#[tokio::test]
async fn keeps_heads_short() {
    let app = app().await;
    let client = Client::new(&app);
    let long = "a".repeat(8 * 1024);
    let said = [("x-amz-meta-long", &*long)];
    refused(&client.ask("PUT", "/open/a", &said, "x").await, 400, "MetadataTooLarge");
    refused(&client.ask("POST", "/open/a?uploads", &said, "").await, 400, "MetadataTooLarge");

    // It may get there another way.
    fine(&client.put("/open/a", "x").await);
    app.database
        .run(
            "update storage.objects set
               user_metadata = (select jsonb_object_agg('key-' || n, n::text) from generate_series(1, 40000) n),
               metadata = metadata || jsonb_build_object('cacheControl', repeat('a', 5000))",
        )
        .await;
    let got = client.get("/open/a").await;
    fine(&got);
    let size: usize =
        got.headers.iter().map(|(name, value)| name.as_str().len() + value.len()).sum();
    assert!(size < 13_000, "{size}");
    assert!(!got.headers.contains_key("cache-control"));
    let kept = got.headers.keys().filter(|name| name.as_str().starts_with("x-amz-meta-")).count();
    assert_eq!(got.header("x-amz-missing-meta"), (40_000 - kept).to_string());
    assert_eq!(kept, 64);
}

#[tokio::test]
async fn takes_no_parts_where_there_is_no_room() {
    let app = app_with(|config| config.resumable_limit = 0).await;
    let begun = Client::new(&app).ask("POST", "/open/a?uploads", &[], "").await;
    refused(&begun, 413, "EntityTooLarge");
}

#[tokio::test]
async fn lists_with_a_cursor() {
    let app = App::start().await;
    let service = sign(json!({ "role": "service_role" }));
    for name in ["b", "a", "c/1", "c/2"] {
        let path = format!("/storage/v1/object/open/{name}");
        fine(&app.call("POST", &path).token(&service).body("x").send().await);
    }
    let list =
        async |body: Value| app.storage("POST", "/object/list-v2/open", &service, body).await;
    let names = |page: &Value, kind: &str| -> Vec<String> {
        let entries = page[kind].as_array().unwrap().iter();
        entries.map(|entry| entry["name"].as_str().unwrap().to_owned()).collect()
    };
    let folders = list(json!({ "with_delimiter": true })).await.json();
    assert_eq!(
        (names(&folders, "folders"), names(&folders, "objects")),
        (vec!["c/".into()], vec!["a".into(), "b".into()])
    );
    assert_eq!((&folders["hasNext"], &folders["objects"][0]["key"]), (&json!(false), &json!("a")));
    for column in ["name", "created_at", "updated_at"] {
        for order in ["asc", "desc"] {
            let sort = json!({ "column": column, "order": order });
            let all = names(&list(json!({ "sortBy": sort })).await.json(), "objects");
            let first = list(json!({ "limit": 3, "sortBy": sort })).await.json();
            // The order is the cursor's, not the request's.
            let rest = list(json!({ "cursor": first["nextCursor"], "exactMatch": false })).await;
            let paged = [names(&first, "objects"), names(&rest.json(), "objects")].concat();
            assert_eq!((all.len(), &all), (4, &paged), "{column} {order}");
        }
    }
    let exact = json!({ "prefix": "a", "exactMatch": true, "with_delimiter": true });
    let exact = list(exact).await.json();
    assert_eq!(
        (names(&exact, "objects"), &exact["objects"][0]["key"]),
        (vec!["a".into()], &json!(null))
    );
    assert_eq!(
        names(&list(json!({ "prefix": "c", "exactMatch": true })).await.json(), "objects"),
        [""; 0]
    );
    let first = &list(json!({ "limit": 1 })).await.json()["nextCursor"];
    for (wrong, message) in [
        (json!({ "limit": 0 }), "body/limit must be >= 1"),
        (json!({ "limit": "a" }), "body/limit must be integer"),
        (json!({ "cursor": "x" }), "Invalid Parameter continuation token"),
        (
            json!({ "sortBy": { "column": "x" } }),
            "body/sortBy/column must be equal to one of the allowed values",
        ),
        (
            json!({ "sortBy": { "order": "x" } }),
            "body/sortBy/order must be equal to one of the allowed values",
        ),
        (
            json!({ "exactMatch": true, "cursor": first }),
            "exactMatch must match the value used to obtain this continuation token (expected \"false\")",
        ),
        (
            json!({ "deleteMarkers": "only", "cursor": first }),
            "deleteMarkers must match the value used to obtain this continuation token (expected \"exclude\")",
        ),
        (
            json!({ "noncurrentVersions": "some" }),
            "body/noncurrentVersions must be equal to one of the allowed values",
        ),
    ] {
        assert_eq!(list(wrong).await.json()["message"], message);
    }
    let none = app.storage("POST", "/object/list-v2/none", &service, json!({})).await.json();
    assert_eq!(none["objects"], json!([]));
}

#[tokio::test]
async fn removes_folders() {
    let app = app().await;
    let client = Client::new(&app);
    let folder = async || fine(&client.put("/open/f/", "").await);
    let left = async || app.database.scalar("select count(*) from storage.objects").await;
    folder().await;
    fine(&client.ask("DELETE", "/open/f/", &[], "").await);
    assert_eq!(left().await, json!(0));
    folder().await;
    let many = "<Delete><Object><Key>f/</Key></Object></Delete>";
    assert_eq!(tags(&client.ask("POST", "/open?delete", &[], many).await, "Key"), ["f/"]);
    assert_eq!(left().await, json!(0));
}
