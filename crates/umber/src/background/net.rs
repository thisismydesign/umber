//! Sends the requests SQL puts in the queue, and writes down what came back.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use percent_encoding::percent_decode_str;
use serde_json::{Map, Value};
use sqlx::{Connection, PgPool};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, lookup_host};
use tokio::sync::{Mutex, Notify, Semaphore, SemaphorePermit};
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::{
    ClientConfig, RootCertStore,
    crypto::ring,
    pki_types::{CertificateDer, ServerName},
};
use tokio_util::task::AbortOnDropHandle;
use url::{Host, Url};

use super::{Stopping, asked_to_stop, finish, is_absent, wait};

/// Requests at a time, for the whole database.
const AT_ONCE: usize = 100;
const RETRY: Duration = Duration::from_secs(1);
/// Bytes of what is being sent, unless one alone has more.
const MAX_BODIES: usize = 16 * 1024 * 1024;
/// Bytes of an answer that is kept.
const MAX_ANSWER: usize = 10 * 1024 * 1024;
/// Bytes of what comes before the contents, and of what is read ahead.
const MAX_HEAD: usize = 64 * 1024;
/// Bytes from which an answer is large. So many of those are in memory at a time, and each has so long from when its
/// turn came, or a few that hardly say anything would keep all others waiting.
const LARGE: usize = 128 * 1024;
const LARGE_AT_ONCE: usize = 4;
const LARGE_TAKES: Duration = Duration::from_secs(60);
const REDIRECTS: usize = 30;
/// As long as a request without a limit may take, since one that never ends would hold its place for good.
const LONGEST: Duration = Duration::from_secs(3600);
const AGENT: &str = concat!("umber/", env!("CARGO_PKG_VERSION"));

pub struct Net {
    pool: PgPool,
    sender: Arc<Sender>,
}

#[derive(sqlx::FromRow)]
struct Asked {
    id: i64,
    method: String,
    url: String,
    headers: Option<Value>,
    body: Option<Vec<u8>>,
    timeout_milliseconds: i32,
}

#[derive(Debug, Default)]
struct Answered<'a> {
    status: Option<i32>,
    kind: Option<String>,
    headers: Option<Value>,
    held: Option<Held<'a>>,
    timed_out: bool,
    error: Option<String>,
}

impl Net {
    pub fn new(pool: PgPool, private_addresses: bool) -> Self {
        let turns = Semaphore::new(LARGE_AT_ONCE);
        let tls = OnceLock::new();
        let sender = Sender { private_addresses, turns, writing: Mutex::default(), tls };
        Self { pool, sender: Arc::new(sender) }
    }

    pub async fn work(self, asked: Arc<Notify>, mut stopping: Stopping) {
        let mut sending = Sending::default();
        // Nothing to wait for before the first notice, which comes with the connection.
        let mut sweep = None;
        loop {
            tokio::select! {
                () = asked.notified() => {}
                () = sending.ended(), if sending.waiting => {}
                () = wait(sweep) => {}
                () = asked_to_stop(&mut stopping) => break,
            }
            sweep = match self.turn(&mut sending).await {
                Ok(next) => next,
                Err(error) if is_absent(&error) => None,
                Err(error) => {
                    tracing::warn!(%error, "cannot look for requests to send; trying again");
                    Some(RETRY)
                }
            };
        }
        finish(sending.tasks).await;
    }

    /// Sends what there is room for, and says when to come back if nobody asks before.
    async fn turn(&self, sending: &mut Sending) -> Result<Option<Duration>, sqlx::Error> {
        while let Some(ended) = sending.tasks.try_join_next() {
            sending.bytes -= ended.unwrap_or_default();
        }
        let asked: Vec<Asked> = sqlx::query_as("select * from umber.net_take($1, $2, $3)")
            .bind((AT_ONCE - sending.tasks.len()) as i32)
            .bind(MAX_BODIES.saturating_sub(sending.bytes) as i64)
            .bind(sending.tasks.is_empty())
            .fetch_all(&self.pool)
            .await?;
        for asked in asked {
            let (pool, sender) = (self.pool.clone(), self.sender.clone());
            let bytes = asked.body.as_ref().map_or(0, Vec::len);
            sending.bytes += bytes;
            sending.tasks.spawn(async move {
                let id = asked.id;
                let answered = sender.ask(asked).await;
                if let Err(error) = sender.write(&pool, id, answered).await {
                    tracing::error!(id, %error, "the answer to a request was lost");
                }
                bytes
            });
        }
        let (next, waiting): (Option<f64>, bool) =
            sqlx::query_as("select * from umber.net_sweep()").fetch_one(&self.pool).await?;
        sending.waiting = waiting && !sending.tasks.is_empty();
        // A little later, so that it is surely due.
        Ok(next.map(|seconds| Duration::from_secs_f64(seconds.max(0.0) + 1.0)))
    }
}

/// Requests under way.
#[derive(Default)]
struct Sending {
    tasks: JoinSet<usize>,
    /// Of their bodies.
    bytes: usize,
    /// There were more in the queue than there was room for.
    waiting: bool,
}

impl Sending {
    async fn ended(&mut self) {
        let ended = self.tasks.join_next().await;
        self.bytes -= ended.and_then(Result::ok).unwrap_or_default();
    }
}

struct Sender {
    private_addresses: bool,
    /// For large answers, from when they turn out to be until they are written down.
    turns: Semaphore,
    /// For one of them at a time, since the way to the database takes several times as much.
    writing: Mutex<()>,
    /// Made once it is needed.
    tls: OnceLock<TlsConnector>,
}

/// An answer's contents, and its turn if they are large.
#[derive(Debug, Default)]
struct Held<'a> {
    content: Vec<u8>,
    turn: Option<SemaphorePermit<'a>>,
}

/// Why there is no answer, in curl's words where it has some.
type Failure = std::borrow::Cow<'static, str>;

impl Sender {
    async fn ask(&self, asked: Asked) -> Answered<'_> {
        let milliseconds = asked.timeout_milliseconds;
        let patience = match u64::try_from(milliseconds) {
            Ok(milliseconds @ 1..) => Duration::from_millis(milliseconds).min(LONGEST),
            _ => LONGEST,
        };
        match tokio::time::timeout(patience, self.follow(asked)).await {
            Ok(Ok(answered)) => answered,
            Ok(Err(error)) => Answered { error: Some(error.into()), ..Answered::default() },
            Err(_) => {
                let error = Some(format!("Timeout of {} ms reached", patience.as_millis()));
                Answered { timed_out: true, error, ..Answered::default() }
            }
        }
    }

    async fn write(
        &self,
        pool: &PgPool,
        id: i64,
        answered: Answered<'_>,
    ) -> Result<(), sqlx::Error> {
        let held = answered.held;
        let large = held.as_ref().is_some_and(|held| held.turn.is_some());
        let _alone = if large { Some(self.writing.lock().await) } else { None };
        let (content, _turn) = held.map(|held| (text(held.content), held.turn)).unzip();
        let mut connection = pool.acquire().await?;
        sqlx::query("select umber.net_answer($1, $2, $3, $4, $5, $6, $7)")
            .bind(id)
            .bind(answered.status)
            .bind(answered.kind)
            .bind(answered.headers)
            .bind(content)
            .bind(answered.timed_out)
            .bind(answered.error)
            .execute(&mut *connection)
            .await?;
        // It keeps what it needed for the largest it ever sent.
        connection.shrink_buffers();
        Ok(())
    }

    /// Goes where it is sent, too.
    async fn follow(&self, asked: Asked) -> Result<Answered<'_>, Failure> {
        let mut url =
            Url::parse(&asked.url).map_err(|_| "URL using bad/illegal format or missing URL")?;
        let method = asked.method.to_uppercase();
        let mut method = Method::try_from(method.as_str()).expect("the table takes three");
        let mut headers = headers(asked.headers)?;
        let mut body = Bytes::from(asked.body.unwrap_or_default());
        if !url.username().is_empty() {
            let decoded = |text| percent_decode_str(text).decode_utf8_lossy();
            let pair = [decoded(url.username()), decoded(url.password().unwrap_or_default())];
            let value = format!("Basic {}", STANDARD.encode(pair.join(":")));
            let value = HeaderValue::try_from(value).expect("base64 is plain");
            headers.entry(header::AUTHORIZATION).or_insert(value);
        }
        for _ in 0..=REDIRECTS {
            let mut request = Request::new(Full::new(body.clone()));
            *request.method_mut() = method.clone();
            *request.headers_mut() = headers.clone();
            let (status, answer, held) = self.send(&url, request).await?;
            let next = answer.get(header::LOCATION).filter(|_| status.is_redirection());
            let next = next.and_then(|next| url.join(next.to_str().ok()?).ok());
            let Some(next) = next else {
                return Ok(answered(status, &answer, held));
            };
            if status == StatusCode::SEE_OTHER
                || method == Method::POST && [301, 302].contains(&status.as_u16())
            {
                method = Method::GET;
                body = Bytes::new();
                headers.remove(header::CONTENT_TYPE);
            }
            if next.origin() != url.origin() {
                for private in [header::AUTHORIZATION, header::COOKIE, header::HOST] {
                    headers.remove(private);
                }
            }
            url = next;
        }
        Err("Number of redirects hit maximum amount".into())
    }

    async fn send(
        &self,
        url: &Url,
        request: Request<Full<Bytes>>,
    ) -> Result<(StatusCode, HeaderMap, Held<'_>), Failure> {
        let secure = match url.scheme() {
            "http" => false,
            "https" => true,
            _ => return Err("Unsupported protocol".into()),
        };
        let stream = self.connect(url).await?;
        if !secure {
            return self.exchange(stream, url, request).await;
        }
        let host = url.host_str().unwrap_or_default().trim_matches(['[', ']']);
        let name =
            ServerName::try_from(host.to_owned()).map_err(|_| "Couldn't resolve host name")?;
        let tls = self.tls.get_or_init(|| tls(rustls_native_certs::load_native_certs().certs));
        let stream = tls.connect(name, stream).await;
        let stream = stream.map_err(|error| format!("SSL connect error: {error}"))?;
        self.exchange(stream, url, request).await
    }

    /// Looks a name up once, and connects to an address it found in order: checked before, it could be another then.
    async fn connect(&self, url: &Url) -> Result<TcpStream, Failure> {
        let port = url.port_or_known_default().unwrap_or_default();
        let host = url.host().ok_or("Couldn't resolve host name")?;
        let addresses: Vec<SocketAddr> = match host {
            Host::Ipv4(address) => vec![(address, port).into()],
            Host::Ipv6(address) => vec![(address, port).into()],
            Host::Domain(name) => {
                lookup_host((name, port)).await.map_err(|_| "Couldn't resolve host name")?.collect()
            }
        };
        let mut failure = "Couldn't connect to server";
        for address in addresses {
            if !may_reach(address.ip(), self.private_addresses) {
                failure = "Couldn't connect to server: the address is not allowed";
            } else if let Ok(stream) = TcpStream::connect(address).await {
                return Ok(stream);
            }
        }
        Err(failure.into())
    }

    async fn exchange(
        &self,
        stream: impl AsyncRead + AsyncWrite + Send + Unpin + 'static,
        url: &Url,
        mut request: Request<Full<Bytes>>,
    ) -> Result<(StatusCode, HeaderMap, Held<'_>), Failure> {
        let broken = |error: hyper::Error| {
            Failure::from(format!("Failure when receiving data from the peer: {error}"))
        };
        let place = &url[url::Position::BeforePath..url::Position::AfterQuery];
        *request.uri_mut() =
            place.parse().map_err(|_| "URL using bad/illegal format or missing URL")?;
        let host = &url[url::Position::BeforeHost..url::Position::AfterPort];
        let host = HeaderValue::from_str(host).map_err(|_| "Couldn't resolve host name")?;
        let headers = request.headers_mut();
        headers.entry(header::HOST).or_insert(host);
        headers.entry(header::ACCEPT).or_insert(HeaderValue::from_static("*/*"));
        headers.entry(header::USER_AGENT).or_insert(HeaderValue::from_static(AGENT));

        let (mut sender, connection) = http1::Builder::new()
            .max_buf_size(MAX_HEAD)
            .max_headers(1000)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(broken)?;
        let _connection = AbortOnDropHandle::new(tokio::spawn(connection));
        let (head, mut body) = sender.send_request(request).await.map_err(broken)?.into_parts();
        let mut held = Held::default();
        let mut until = Instant::now() + LONGEST;
        while let Some(frame) =
            timeout_at(until, body.frame()).await.map_err(|_| "Too slow for a large answer")?
        {
            let frame = frame.map_err(|_| "Transferred a partial file")?;
            let Ok(chunk) = frame.into_data() else { continue };
            let size = held.content.len() + chunk.len();
            if size > MAX_ANSWER {
                return Err("Maximum file size exceeded".into());
            }
            if size > LARGE && held.turn.is_none() {
                held.turn = Some(self.turns.acquire().await.expect("it is never closed"));
                until = Instant::now() + LARGE_TAKES;
            }
            held.content.extend_from_slice(&chunk);
        }
        Ok((head.status, head.headers, held))
    }
}

pub fn trusting(trusted: Vec<CertificateDer<'static>>) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    // Without any, every certificate is refused, and the answer says so.
    roots.add_parsable_certificates(trusted);
    // Post-quantum key exchange would take another cryptographic library.
    #[allow(deprecated)]
    let provider = ring::default_provider();
    ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .expect("the provider has what they need")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

fn tls(trusted: Vec<CertificateDer<'static>>) -> TlsConnector {
    Arc::new(trusting(trusted)).into()
}

/// Where cloud machines are given credentials of their own: Amazon's, Google's and Alibaba's, beside the link-local ones
/// that all use.
fn gives_credentials(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(it) => it.is_link_local() || it.octets() == [100, 100, 100, 200],
        IpAddr::V6(it) => {
            let segments = it.segments();
            let amazons = segments[..2] == [0xfd00, 0xec2];
            it.is_unicast_link_local()
                || amazons
                || segments == [0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254]
        }
    }
}

/// Such addresses never, and others that are not public only where that is allowed.
pub fn may_reach(address: IpAddr, private_addresses: bool) -> bool {
    let address = address.to_canonical();
    let private = match address {
        IpAddr::V4(it) => {
            let [first, second, ..] = it.octets();
            let shared = first == 100 && (64..128).contains(&second);
            let own = it.is_private() || it.is_loopback() || first == 0;
            own || shared || it.is_multicast() || first >= 240
        }
        IpAddr::V6(it) => {
            // An IPv4 address by way of a translator.
            if it.segments()[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
                let [.., a, b, c, d] = it.octets();
                return may_reach(IpAddr::from([a, b, c, d]), private_addresses);
            }
            let own = it.is_unique_local() || it.is_loopback() || it.is_unspecified();
            own || it.is_multicast()
        }
    };
    !gives_credentials(address) && (private_addresses || !private)
}

fn answered<'a>(status: StatusCode, headers: &HeaderMap, held: Held<'a>) -> Answered<'a> {
    let said = |value: &HeaderValue| text(value.as_bytes().to_vec());
    let all = headers.iter().map(|(name, value)| (name.to_string(), said(value).into()));
    Answered {
        status: Some(status.as_u16().into()),
        kind: headers.get(header::CONTENT_TYPE).map(said),
        headers: Some(Value::Object(all.collect::<Map<_, _>>())),
        held: Some(held),
        ..Answered::default()
    }
}

/// With a sign in place of what a column of text cannot hold.
fn text(bytes: Vec<u8>) -> String {
    let odd = match String::from_utf8(bytes) {
        Ok(text) if !text.contains('\0') => return text,
        odd => odd,
    };
    let bytes = odd.map_or_else(|error| error.into_bytes(), String::into_bytes);
    let mut text = String::with_capacity(bytes.len());
    push_text(&mut text, &bytes);
    text
}

fn push_text(text: &mut String, bytes: &[u8]) {
    for chunk in bytes.utf8_chunks() {
        for (nth, part) in chunk.valid().split('\0').enumerate() {
            text.push_str(if nth == 0 { "" } else { "\u{fffd}" });
            text.push_str(part);
        }
        text.push_str(if chunk.invalid().is_empty() { "" } else { "\u{fffd}" });
    }
}

/// How the message is framed is for this side to say.
const FRAMING: [HeaderName; 5] = [
    header::CONNECTION,
    header::CONTENT_LENGTH,
    header::TRANSFER_ENCODING,
    header::TE,
    header::UPGRADE,
];

fn headers(asked: Option<Value>) -> Result<HeaderMap, Failure> {
    let mut headers = HeaderMap::new();
    let asked = asked.as_ref().and_then(Value::as_object);
    for (name, value) in asked.into_iter().flatten() {
        let value = match value {
            Value::Null => continue,
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        let bad = || Failure::from(format!("The header {name:?} is not valid"));
        let name = HeaderName::try_from(name).map_err(|_| bad())?;
        let value = HeaderValue::try_from(value).map_err(|_| bad())?;
        if !FRAMING.contains(&name) {
            headers.insert(name, value);
        }
    }
    Ok(headers)
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::extract::Query;
    use axum::response::{IntoResponse, Redirect};
    use axum::routing::{any, get};
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer;

    use super::*;

    fn sender() -> Sender {
        Sender {
            private_addresses: true,
            turns: Semaphore::new(LARGE_AT_ONCE),
            writing: Mutex::default(),
            tls: OnceLock::new(),
        }
    }

    fn asked(method: &str, url: &str) -> Asked {
        let (method, url) = (method.to_owned(), url.to_owned());
        Asked { id: 1, method, url, headers: None, body: None, timeout_milliseconds: 5000 }
    }

    /// Says what it was asked, and goes elsewhere when told to.
    async fn server() -> String {
        async fn echo(request: axum::extract::Request) -> impl IntoResponse {
            let (parts, body) = request.into_parts();
            let body = axum::body::to_bytes(body, 1000).await.unwrap();
            let headers = parts.headers.iter().map(|(name, value)| format!("{name}: {value:?}"));
            let headers = headers.collect::<Vec<_>>().join("\n");
            let body = String::from_utf8_lossy(&body).into_owned();
            format!("{} {}\n{headers}\n\n{body}", parts.method, parts.uri)
        }
        let to = async |Query(to): Query<Vec<(String, String)>>| Redirect::to(&to[0].1);
        let router = Router::new()
            .route("/found", any(async || (StatusCode::FOUND, [(header::LOCATION, "/echo")])))
            .route("/other", any(async || Redirect::to("/echo")))
            .route("/kept", any(async || Redirect::temporary("/echo")))
            .route("/round", any(async || Redirect::to("/round")))
            .route("/to", any(to))
            .route("/odd", get(async || ([("x-odd", "1"), ("x-odd", "2")], "a\0b\u{e9}")))
            .route("/much", get(async || vec![b'a'; LARGE + 1]))
            .route(
                "/drips",
                get(async || {
                    let drips = futures_util::stream::unfold(LARGE + 1, async |size| {
                        tokio::time::sleep(Duration::from_secs(1)).await;
                        Some((Ok::<_, std::io::Error>("a".repeat(size)), 1))
                    });
                    axum::body::Body::from_stream(drips)
                }),
            )
            .route(
                "/heads",
                get(async || {
                    let named = |n: usize| {
                        (HeaderName::try_from(format!("x-{n}")).unwrap(), HeaderValue::from(n))
                    };
                    (0..500).map(named).collect::<HeaderMap>()
                }),
            )
            .route("/large", get(async || vec![b'a'; MAX_ANSWER + 1]))
            .route("/silent", get(async || std::future::pending::<()>().await))
            .fallback(echo);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, router).await });
        address
    }

    fn content(answered: Answered) -> String {
        assert_eq!((answered.error, answered.timed_out), (None, false));
        text(answered.held.unwrap().content)
    }

    fn error(answered: Answered) -> String {
        assert!(answered.status.is_none() && answered.held.is_none());
        answered.error.unwrap()
    }

    #[tokio::test]
    async fn sends_what_it_is_given() {
        let server = server().await;
        let headers = json!({ "X-One": "1", "x-two": 2, "x-none": null, "content-length": "99" });
        let ask = Asked {
            headers: Some(headers),
            body: Some(b"{}".into()),
            ..asked("post", &format!("{}/a?b=c%20d#e", server.replace("//", "//me:p%40@")))
        };
        let said = content(sender().ask(ask).await);
        let (head, body) = said.split_once("\n\n").unwrap();
        assert!(head.starts_with("POST /a?b=c%20d\n") && body == "{}", "{said}");
        for line in [
            "x-one: \"1\"",
            "x-two: \"2\"",
            "content-length: \"2\"",
            "accept: \"*/*\"",
            "authorization: \"Basic bWU6cEA=\"",
        ] {
            assert!(head.contains(line), "{line} in {head}");
        }
        assert!(head.contains("user-agent: \"umber/") && !head.contains("x-none"), "{head}");
        let bad = Asked { headers: Some(json!({ "a b": "" })), ..asked("GET", &server) };
        assert_eq!(error(sender().ask(bad).await), "The header \"a b\" is not valid");

        let usual = sender();
        let odd = usual.ask(asked("GET", &format!("{server}/odd"))).await;
        assert_eq!(text(odd.held.unwrap().content), "a\u{fffd}b\u{e9}");
        assert_eq!(odd.kind.as_deref(), Some("text/plain; charset=utf-8"));
        assert_eq!(odd.headers.unwrap()["x-odd"], "2");
    }

    #[tokio::test]
    async fn goes_where_it_is_sent() {
        let server = server().await;
        let usual = sender();
        let go = async |method: &str, path: &str| {
            let headers = json!({ "authorization": "secret", "content-type": "application/json" });
            let url = format!("{server}{path}");
            let ask =
                Asked { headers: Some(headers), body: Some(b"{}".into()), ..asked(method, &url) };
            usual.ask(ask).await
        };
        for (method, path, arrived, body) in [
            ("POST", "/found", "GET", ""),
            ("DELETE", "/found", "DELETE", "{}"),
            ("DELETE", "/other", "GET", ""),
            ("POST", "/kept", "POST", "{}"),
        ] {
            let said = content(go(method, path).await);
            assert!(said.starts_with(&format!("{arrived} /echo\n")), "{said}");
            assert!(said.ends_with(&format!("\n\n{body}")), "{said}");
            assert_eq!(said.contains("content-type"), !body.is_empty());
            assert!(said.contains("authorization"));
        }
        // What was meant for one server is not for another.
        let other = server.replace("127.0.0.1", "localhost");
        assert!(!content(go("GET", &format!("/to?to={other}/echo")).await).contains("secret"));
        assert_eq!(error(go("GET", "/round").await), "Number of redirects hit maximum amount");
        let file = error(go("GET", "/to?to=file:///etc/passwd").await);
        assert_eq!(file, "Unsupported protocol");
    }

    #[tokio::test]
    async fn gives_up_on_what_does_not_answer() {
        let server = server().await;
        let get = |path: &str| asked("GET", &format!("{server}{path}"));
        let usual = sender();
        let late = usual.ask(Asked { timeout_milliseconds: 50, ..get("/silent") }).await;
        assert!(late.timed_out);
        assert_eq!(late.error.as_deref(), Some("Timeout of 50 ms reached"));
        let patient = usual.ask(Asked { timeout_milliseconds: 0, ..get("/echo") }).await;
        assert_eq!(patient.status, Some(200));
        assert_eq!(error(sender().ask(get("/large")).await), "Maximum file size exceeded");

        for (url, said) in [
            ("http://nowhere.invalid", "Couldn't resolve host name"),
            ("http://127.0.0.1:1", "Couldn't connect to server"),
            ("http://[::1]:1", "Couldn't connect to server"),
            ("http://[", "URL using bad/illegal format or missing URL"),
            ("mailto:a@b.test", "Unsupported protocol"),
        ] {
            assert_eq!(error(sender().ask(asked("GET", url)).await), said, "{url}");
        }
        let broken = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", broken.local_addr().unwrap());
        tokio::spawn(async move {
            for answer in ["HTTP/1.1 200 OK\r\ncontent-length: 9\r\n\r\npart", "nonsense\r\n\r\n"] {
                let (mut stream, _) = broken.accept().await.unwrap();
                let _ = stream.read(&mut [0; 1000]).await.unwrap();
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        let said = [(); 2].map(|()| asked("GET", &address));
        let [part, nonsense] = said.map(|ask| async { error(sender().ask(ask).await) });
        assert_eq!(part.await, "Transferred a partial file");
        let nonsense = nonsense.await;
        assert!(nonsense.starts_with("Failure when receiving data from the peer"), "{nonsense}");
    }

    #[tokio::test(start_paused = true)]
    async fn has_large_answers_take_turns() {
        let server = server().await;
        let usual = sender();
        let get = |path: &str| asked("GET", &format!("{server}{path}"));
        let heads = usual.ask(get("/heads")).await.headers.unwrap();
        assert_eq!(heads["x-499"], "499");
        let mut kept = vec![];
        for _ in 0..LARGE_AT_ONCE {
            kept.push(usual.ask(get("/much")).await);
        }
        assert_eq!(usual.turns.available_permits(), 0);
        // Others do not wait, and a large one no longer than it was given.
        assert_eq!(usual.ask(get("/echo")).await.status, Some(200));
        assert!(usual.ask(get("/much")).await.timed_out);
        let (next, ()) = tokio::join!(usual.ask(get("/much")), async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            kept.pop();
        });
        assert_eq!(content(next).len(), LARGE + 1);
        kept.clear();
        assert_eq!(usual.turns.available_permits(), LARGE_AT_ONCE);
        // Whoever has a turn is to use it.
        let slow = Asked { timeout_milliseconds: 0, ..get("/drips") };
        assert_eq!(error(usual.ask(slow).await), "Too slow for a large answer");
        assert_eq!(usual.turns.available_permits(), LARGE_AT_ONCE);
    }

    #[tokio::test]
    async fn trusts_only_certificates_it_knows() {
        let own = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
        let certificate = own.cert.der().clone();
        let key = PrivatePkcs8KeyDer::from(own.signing_key.serialize_der()).into();
        #[allow(deprecated)]
        let provider = Arc::new(ring::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![certificate.clone()], key)
            .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let acceptor = TlsAcceptor::from(Arc::new(config));
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let Ok(mut stream) = acceptor.accept(stream).await else { continue };
                let _ = stream.read(&mut [0; 1000]).await.unwrap();
                stream
                    .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 4\r\n\r\nsafe")
                    .await
                    .unwrap();
            }
        });
        let ask = |host: &str| asked("GET", &format!("https://{host}:{port}/"));
        let knowing = Sender { tls: OnceLock::from(tls(vec![certificate])), ..sender() };
        assert_eq!(content(knowing.ask(ask("localhost")).await), "safe");
        for (sender, host) in [(knowing, "127.0.0.1"), (sender(), "localhost")] {
            let refused = error(sender.ask(ask(host)).await);
            assert!(refused.starts_with("SSL connect error: "), "{refused}");
        }
    }

    #[tokio::test]
    async fn keeps_away_from_what_it_may_not_reach() {
        for (address, private, public) in [
            ("93.184.215.14", true, true),
            ("2606:4700::1", true, true),
            ("127.0.0.1", true, false),
            ("0.0.0.0", true, false),
            ("10.1.2.3", true, false),
            ("172.17.0.1", true, false),
            ("192.168.0.1", true, false),
            ("100.64.0.1", true, false),
            ("100.100.100.200", false, false),
            ("224.0.0.1", true, false),
            ("255.255.255.255", true, false),
            ("::1", true, false),
            ("::", true, false),
            ("fd00::1", true, false),
            ("ff02::1", true, false),
            ("::ffff:10.0.0.1", true, false),
            ("64:ff9b::a00:1", true, false),
            ("169.254.169.254", false, false),
            ("::ffff:169.254.169.254", false, false),
            ("64:ff9b::a9fe:a9fe", false, false),
            ("fe80::1", false, false),
            ("fd00:ec2::254", false, false),
            ("fd00:ec2::23", false, false),
            ("fd20:ce::254", false, false),
        ] {
            let it: IpAddr = address.parse().unwrap();
            assert_eq!((may_reach(it, true), may_reach(it, false)), (private, public), "{address}");
        }
        let server = server().await;
        let public = Sender { private_addresses: false, ..sender() };
        // However it is written, and by name.
        let port = server.rsplit(':').next().unwrap();
        for host in ["127.0.0.1", "0x7f.1", "2130706433", "localhost", "[::ffff:127.0.0.1]"] {
            let refused = error(public.ask(asked("GET", &format!("http://{host}:{port}/"))).await);
            assert_eq!(refused, "Couldn't connect to server: the address is not allowed", "{host}");
        }
    }
}
