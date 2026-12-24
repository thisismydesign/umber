//! Hands a request to a service on a private address and streams the answer back.

use std::time::Duration;

use axum::body::Body;
use axum::http::uri::PathAndQuery;
use axum::http::{HeaderMap, HeaderName, Request, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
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
    client: Client<HttpConnector, Body>,
}

impl Proxy {
    pub fn new(upstream: Uri) -> Self {
        Self { upstream, client: Client::builder(TokioExecutor::new()).build_http() }
    }

    /// The request's own path is kept, below the upstream's.
    pub async fn forward(&self, mut request: Request<Body>) -> Response {
        *request.uri_mut() = self.address(request.uri());
        strip(request.headers_mut());
        request.headers_mut().remove(header::HOST);
        let answer = tokio::time::timeout(TIMEOUT, self.client.request(request)).await;
        match answer {
            Ok(Ok(response)) => {
                let mut response = response.map(Body::new);
                strip(response.headers_mut());
                response
            }
            Ok(Err(error)) => {
                tracing::error!(upstream = %self.upstream, ?error, "upstream failed");
                unavailable(StatusCode::BAD_GATEWAY)
            }
            Err(_) => unavailable(StatusCode::GATEWAY_TIMEOUT),
        }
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
