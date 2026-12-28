//! What Auth asks of other servers.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::{Request, Response, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use http_body_util::{BodyExt, Full, Limited};
use hyper_rustls::builderstates::WantsSchemes;
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::client::legacy::connect::dns::Name;
use hyper_util::rt::TokioExecutor;
use rustls::pki_types::CertificateDer;
use serde_json::Value;
use tokio::net::lookup_host;
use tower::Service;

use crate::background::{may_reach, trusting};

/// Somebody is waiting for the page.
const PATIENCE: Duration = Duration::from_secs(10);
const LIMIT: usize = 1024 * 1024;

#[derive(Clone)]
pub struct Web {
    client: Client<HttpsConnector<HttpConnector<Names>>, Full<Bytes>>,
    reach: Reach,
}

/// Finds where a name leads, if that is somewhere this server may go.
#[derive(Clone, Copy)]
struct Names(Reach);

/// Where to go: wherever the operator says, or where anybody may send this server.
#[derive(Clone, Copy)]
pub enum Reach {
    Anywhere,
    /// Never where a cloud gives machines their credentials.
    Allowed {
        private_addresses: bool,
    },
}

impl Reach {
    fn has(self, address: IpAddr) -> bool {
        match self {
            Self::Anywhere => true,
            Self::Allowed { private_addresses } => may_reach(address, private_addresses),
        }
    }
}

const BARRED: &str = "the address is not allowed";

impl Service<Name> for Names {
    type Response = std::vec::IntoIter<SocketAddr>;
    type Error = std::io::Error;
    type Future = BoxFuture<'static, std::io::Result<Self::Response>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, name: Name) -> Self::Future {
        let reach = self.0;
        let find = async move {
            let mut found: Vec<_> = lookup_host((name.as_str(), 0)).await?.collect();
            found.retain(|address| reach.has(address.ip()));
            let barred = || std::io::Error::other(BARRED);
            (!found.is_empty()).then(|| found.into_iter()).ok_or_else(barred)
        };
        find.boxed()
    }
}

impl Web {
    /// Trusts whom the machine trusts.
    pub fn new() -> std::io::Result<Self> {
        #[expect(deprecated, reason = "the database and the mail server are reached with it too")]
        let ring = rustls::crypto::ring::default_provider();
        Ok(Self::with(
            HttpsConnectorBuilder::new().with_provider_and_native_roots(ring)?,
            Reach::Anywhere,
        ))
    }

    /// Trusts these as well. Without any at all, every certificate is refused.
    pub fn trusting(certificates: &[CertificateDer<'static>], reach: Reach) -> Self {
        let mut roots = rustls_native_certs::load_native_certs().certs;
        roots.extend_from_slice(certificates);
        let connector = HttpsConnectorBuilder::new().with_tls_config(trusting(roots));
        Self::with(connector, reach)
    }

    fn with(connector: HttpsConnectorBuilder<WantsSchemes>, reach: Reach) -> Self {
        let mut http = HttpConnector::new_with_resolver(Names(reach));
        http.enforce_http(false);
        let connector = connector.https_or_http().enable_http1().wrap_connector(http);
        Self { client: Client::builder(TokioExecutor::new()).build(connector), reach }
    }

    /// Whatever the answer is, once it begins. Callers MUST bound the time.
    pub async fn send(
        &self,
        request: Request<Full<Bytes>>,
    ) -> Result<Response<hyper::body::Incoming>, String> {
        // One that is no name is not looked up.
        let host = request.uri().host().unwrap_or_default();
        let address: Option<IpAddr> = host.trim_matches(['[', ']']).parse().ok();
        if address.is_some_and(|address| !self.reach.has(address)) {
            return Err(BARRED.into());
        }
        self.client.request(request).await.map_err(|e| format!("{e:?}"))
    }

    /// The answer, if it is one; otherwise what is wrong, for the log.
    async fn ask(&self, request: Request<Full<Bytes>>) -> Result<Value, String> {
        self.read(request, |body| serde_json::from_slice(&body).map_err(|e| e.to_string())).await
    }

    async fn read<T>(
        &self,
        request: Request<Full<Bytes>>,
        read: impl FnOnce(Bytes) -> Result<T, String>,
    ) -> Result<T, String> {
        let url = request.uri().clone();
        let answered = async {
            let response = self.send(request).await?;
            let status = response.status();
            let body = Limited::new(response.into_body(), LIMIT).collect().await;
            let body = body.map_err(|e| e.to_string())?.to_bytes();
            if !status.is_success() {
                // Everybody who asks finds it in the log again.
                let said: String = String::from_utf8_lossy(&body).chars().take(300).collect();
                return Err(format!("{status}: {said}"));
            }
            read(body)
        };
        let answered = tokio::time::timeout(PATIENCE, answered).await;
        let answered = answered.unwrap_or_else(|_| Err("no answer in time".into()));
        answered.map_err(|problem| {
            format!("{}{}: {problem}", url.host().unwrap_or_default(), url.path())
        })
    }

    pub async fn text(&self, url: &str, header: (&str, &str)) -> Result<String, String> {
        let request = Request::get(url).header(header.0, header.1);
        let read = |body: Bytes| String::from_utf8(body.into()).map_err(|e| e.to_string());
        self.read(finish(request, Bytes::new())?, read).await
    }

    pub async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<Value, String> {
        let mut request = Request::get(url);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        self.ask(finish(request, Bytes::new())?).await
    }

    /// Tells a server something, whose answer says no more than whether it heard.
    pub async fn tell(&self, url: &str, key: Option<&str>, what: &Value) -> Result<(), String> {
        let request = Request::post(url).header(header::CONTENT_TYPE, "application/json");
        let request = key.iter().fold(request, |request, key| {
            request.header(header::AUTHORIZATION, format!("Bearer {key}"))
        });
        self.read(finish(request, what.to_string().into())?, |_| Ok(())).await
    }

    /// Asks with nothing but who is asking, and gets fields as forms have them.
    pub async fn fields(
        &self,
        url: &str,
        authorization: &str,
    ) -> Result<HashMap<String, String>, String> {
        let request = Request::post(url).header(header::AUTHORIZATION, authorization);
        let read = |body: Bytes| Ok(url::form_urlencoded::parse(&body).into_owned().collect());
        self.read(finish(request, Bytes::new())?, read).await
    }

    /// `basic` is a name and a password.
    pub async fn post(
        &self,
        url: &str,
        form: &[(&str, &str)],
        basic: Option<(&str, &str)>,
    ) -> Result<Value, String> {
        let encode =
            |text: &str| url::form_urlencoded::byte_serialize(text.as_bytes()).collect::<String>();
        let basic = basic.map(|(name, password)| {
            let both = format!("{}:{}", encode(name), encode(password));
            format!("Basic {}", STANDARD.encode(both))
        });
        self.post_as(url, form, basic.as_deref()).await
    }

    pub async fn post_as(
        &self,
        url: &str,
        form: &[(&str, &str)],
        authorization: Option<&str>,
    ) -> Result<Value, String> {
        let body = url::form_urlencoded::Serializer::new(String::new()).extend_pairs(form).finish();
        let mut request =
            Request::post(url).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(authorization) = authorization {
            request = request.header(header::AUTHORIZATION, authorization);
        }
        self.ask(finish(request, body.into())?).await
    }
}

/// GitHub answers nobody who does not say who they are.
fn finish(
    request: axum::http::request::Builder,
    body: Bytes,
) -> Result<Request<Full<Bytes>>, String> {
    let request =
        request.header(header::ACCEPT, "application/json").header(header::USER_AGENT, "umber");
    request.body(Full::new(body)).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use tokio::net::TcpListener;

    use super::*;

    #[tokio::test]
    async fn repeats_little_of_what_went_wrong() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let answer = async || (StatusCode::SERVICE_UNAVAILABLE, "é".repeat(100_000));
        let router = axum::Router::new().fallback(answer);
        tokio::spawn(axum::serve(listener, router).into_future());
        let problem = Web::new().unwrap().get(&url, &[]).await.unwrap_err();
        assert!(problem.starts_with("127.0.0.1/: 503 Service Unavailable: éé"));
        assert!(problem.chars().count() < 400);
    }

    #[tokio::test]
    async fn goes_nowhere_it_may_not() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let router = axum::Router::new().fallback(async || "{}");
        tokio::spawn(axum::serve(listener, router).into_future());
        for host in ["127.0.0.1", "localhost", "0x7f.1", "[::ffff:127.0.0.1]"] {
            let url = format!("http://{host}:{port}/");
            let ask = async |reach| Web::trusting(&[], reach).get(&url, &[]).await;
            for reach in [Reach::Anywhere, Reach::Allowed { private_addresses: true }] {
                assert!(ask(reach).await.is_ok(), "{host}");
            }
            let barred = ask(Reach::Allowed { private_addresses: false }).await.unwrap_err();
            assert!(barred.contains(BARRED), "{barred}");
        }
        let web = Web::trusting(&[], Reach::Allowed { private_addresses: true });
        let cloud = web.get("http://169.254.169.254/", &[]).await.unwrap_err();
        assert!(cloud.ends_with(BARRED), "{cloud}");
    }
}
