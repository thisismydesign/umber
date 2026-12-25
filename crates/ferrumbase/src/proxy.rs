//! Hands a request to a service on a private address and streams the answer back.

use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::uri::PathAndQuery;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use http_body_util::BodyExt;
use hyper::body::{Frame, SizeHint};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::json;

const TIMEOUT: Duration = Duration::from_secs(150);

/// Meaningful between two peers only; RFC 9110, section 7.6.1.
const HOP_BY_HOP: [HeaderName; 6] = [
    header::CONNECTION,
    header::PROXY_AUTHENTICATE,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
    header::UPGRADE,
];

#[derive(Clone)]
pub struct Proxy {
    upstream: Uri,
    timeout: Duration,
    client: Client<HttpConnector, Body>,
}

/// Told how the answer goes, and dropped once it is out whole, or the WebSocket it opened is closed.
pub trait Held: Send + 'static {
    /// The answer is a WebSocket, which may stay open for as long as anybody likes.
    fn becomes_socket(&mut self) {}
    /// The upstream broke its answer off, and not because the caller broke off the request.
    fn breaks(&self) {}
}

impl Held for () {}

/// Why there is no answer.
pub enum Silence {
    /// It could not be reached, or broke off.
    Broken,
    Late,
    /// The caller did not send the whole request.
    Caller(StatusCode),
}

/// A request's body, and what last came of reading it.
struct Incoming {
    body: Body,
    last: Arc<AtomicU8>,
}

const ARRIVED: u8 = 0;
/// The caller has yet to send more.
const AWAITED: u8 = 1;
const BROKEN: u8 = 2;

impl hyper::body::Body for Incoming {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let frame = Pin::new(&mut self.body).poll_frame(context);
        let last = match &frame {
            Poll::Pending => AWAITED,
            Poll::Ready(Some(Err(_))) => BROKEN,
            Poll::Ready(_) => ARRIVED,
        };
        self.last.store(last, Ordering::Relaxed);
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl Proxy {
    pub fn new(upstream: Uri) -> Self {
        Self::within(upstream, TIMEOUT)
    }

    /// Gives up once the upstream has not begun to answer for `timeout`.
    pub fn within(upstream: Uri, timeout: Duration) -> Self {
        Self { upstream, timeout, client: Client::builder(TokioExecutor::new()).build_http() }
    }

    pub async fn forward(&self, request: Request<Body>) -> Response {
        self.send(request, ()).await.unwrap_or_else(|silence| match silence {
            Silence::Broken => unavailable(StatusCode::BAD_GATEWAY),
            Silence::Late => unavailable(StatusCode::GATEWAY_TIMEOUT),
            Silence::Caller(status) => {
                let message = "The request did not arrive whole";
                (status, axum::Json(json!({ "message": message }))).into_response()
            }
        })
    }

    /// The request's own path is kept, below the upstream's.
    pub async fn send(
        &self,
        mut request: Request<Body>,
        mut held: impl Held,
    ) -> Result<Response, Silence> {
        let websocket = is_websocket(request.headers());
        let client = websocket.then(|| hyper::upgrade::on(&mut request));
        *request.uri_mut() = self.address(request.uri());
        strip(request.headers_mut());
        request.headers_mut().remove(header::HOST);
        if websocket {
            upgrade(request.headers_mut());
        }
        let last = Arc::new(AtomicU8::new(ARRIVED));
        let request = request.map(|body| Body::new(Incoming { body, last: last.clone() }));
        let answer = tokio::time::timeout(self.timeout, self.client.request(request)).await;
        let mut response = match answer {
            Ok(Ok(response)) => response,
            Ok(Err(_)) if last.load(Ordering::Relaxed) == BROKEN => {
                return Err(Silence::Caller(StatusCode::BAD_REQUEST));
            }
            Ok(Err(error)) => {
                tracing::error!(upstream = %self.upstream, ?error, "upstream failed");
                return Err(Silence::Broken);
            }
            Err(_) if last.load(Ordering::Relaxed) == AWAITED => {
                return Err(Silence::Caller(StatusCode::REQUEST_TIMEOUT));
            }
            Err(_) => return Err(Silence::Late),
        };
        strip(response.headers_mut());
        if response.status() != StatusCode::SWITCHING_PROTOCOLS {
            // Through this since it leaves the length of the body known.
            return Ok(response.map(|body| {
                Body::new(body.map_err(move |error| {
                    if last.load(Ordering::Relaxed) != BROKEN {
                        held.breaks();
                    }
                    error
                }))
            }));
        }
        held.becomes_socket();
        upgrade(response.headers_mut());
        let upstream = hyper::upgrade::on(&mut response);
        tokio::spawn(async move {
            let _held = held;
            let ends = async { Some((client?.await.ok()?, upstream.await.ok()?)) };
            let Some((client, upstream)) = ends.await else { return };
            let (mut client, mut upstream) = (TokioIo::new(client), TokioIo::new(upstream));
            // However it ends, both find out by theirs closing.
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });
        Ok(response.map(|_| Body::empty()))
    }

    fn address(&self, uri: &Uri) -> Uri {
        let base = self.upstream.path().trim_end_matches('/');
        let rest = uri.path_and_query().map_or("/", PathAndQuery::as_str);
        let mut parts = self.upstream.clone().into_parts();
        parts.path_and_query = format!("{base}{rest}").parse().ok();
        Uri::from_parts(parts).expect("both halves were valid addresses")
    }
}

fn strip(headers: &mut HeaderMap) {
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
}

pub fn is_websocket(headers: &HeaderMap) -> bool {
    headers.get(header::UPGRADE).is_some_and(|to| to.as_bytes().eq_ignore_ascii_case(b"websocket"))
}

fn upgrade(headers: &mut HeaderMap) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

fn unavailable(status: StatusCode) -> Response {
    let message = "The service behind this route did not answer";
    (status, axum::Json(json!({ "message": message }))).into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn gives_up_on_an_upstream_that_never_answers() {
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", silent.local_addr().unwrap());
        let proxy = Proxy::new(address.parse().unwrap());
        let answer = proxy.forward(Request::new(Body::empty())).await;
        assert_eq!(answer.status(), StatusCode::GATEWAY_TIMEOUT);
    }
}
