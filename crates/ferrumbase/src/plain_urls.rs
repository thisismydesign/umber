//! Takes URLs as people and agents type them, such as `/rest/v1/rows?data->>category=eq.Travel`.
//!
//! `>` and a few others should be percent-encoded, and curl does not. The gateways Supabase uses let them through;
//! hyper refuses the request before a handler sees it. So this encodes them in the request line on the way in.
//!
//! Only a request line may be touched: changing a body would change its length, and move where the next request
//! starts. A line is therefore rewritten only where one provably begins, which is at the start of a connection, and
//! after a request whose head and body, as hyper itself measured them, add up to exactly the bytes handed over. Once
//! hyper has seen more requests than lines were found, as when a client sends two at once, none is rewritten again.

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll, ready};

use axum::body::HttpBody;
use axum::extract::ConnectInfo;
use axum::extract::connect_info::Connected;
use axum::middleware::Next;
use axum::response::Response;
use axum::serve::{IncomingStream, Listener};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::proxy::is_websocket;
use crate::readers::{self, Own, Pace, counted};

pub struct PlainUrls {
    pub listener: TcpListener,
    /// Whether the server is to stop.
    pub stopping: Arc<AtomicBool>,
}

/// Who is at the other end, and where to report how long their request's body is and what is held for them.
#[derive(Clone)]
pub struct Peer {
    pub address: SocketAddr,
    seen: Arc<Seen>,
    own: Own,
}

/// What hyper has made of a connection so far.
#[derive(Default)]
struct Seen {
    requests: AtomicU64,
    /// Of the last request.
    body_length: AtomicU64,
}

impl Seen {
    fn request(&self, body_length: u64) {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.body_length.store(body_length, Ordering::Relaxed);
    }
}

/// For a body sent in chunks, and for what follows an upgrade, which is not requests.
const UNKNOWN: u64 = u64::MAX;

/// Reports every request before anything else can answer it, so it MUST be the outermost layer.
pub async fn measure(
    ConnectInfo(peer): ConnectInfo<Peer>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    // What follows a WebSocket's request is not another one.
    let length = request.body().size_hint().exact();
    let length = length.filter(|_| !is_websocket(request.headers()));
    peer.seen.request(length.unwrap_or(UNKNOWN));
    counted(next.run(request).await, peer.own)
}

impl Listener for PlainUrls {
    type Io = PlainUrlStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        let (stream, address) = Listener::accept(&mut self.listener).await;
        // Answers are written whole, so waiting to fill a packet only delays them.
        let _ = stream.set_nodelay(true);
        // Or the system would take megabytes ahead of a slow client, and not say for minutes that it reads.
        #[cfg(target_os = "linux")]
        let _ = socket2::SockRef::from(&stream).set_tcp_notsent_lowat(readers::UNSENT);
        (PlainUrlStream::new(stream, Pace::new(self.stopping.clone())), address)
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.listener.local_addr()
    }
}

impl Connected<IncomingStream<'_, PlainUrls>> for Peer {
    fn connect_info(stream: IncomingStream<'_, PlainUrls>) -> Self {
        let (seen, own) = (stream.io().seen.clone(), stream.io().pace.own.clone());
        Self { address: *stream.remote_addr(), seen, own }
    }
}

/// Longer than hyper takes, so a line that never ends is its to refuse.
const MAX_LINE: usize = 64 * 1024;

pub struct PlainUrlStream<S> {
    stream: S,
    pace: Pace,
    seen: Arc<Seen>,
    /// Requests whose first line was found.
    started: u64,
    /// The start of a request, held until its first line is complete.
    line: Option<Vec<u8>>,
    /// Read, and rewritten if need be, but not handed over yet.
    ready: Vec<u8>,
    handed: usize,
    /// Of the current request.
    delivered: u64,
    head_length: Option<u64>,
    /// How much of the blank line that ends a head the last bytes were.
    matched: usize,
}

impl<S> PlainUrlStream<S> {
    fn new(stream: S, pace: Pace) -> Self {
        Self {
            stream,
            pace,
            seen: Arc::default(),
            started: 1,
            line: Some(vec![]),
            ready: vec![],
            handed: 0,
            delivered: 0,
            head_length: None,
            matched: 0,
        }
    }

    /// Whether the last request has been handed over entirely, and nothing after it.
    fn between_requests(&self) -> bool {
        let body = self.seen.body_length.load(Ordering::Relaxed);
        let current = self.seen.requests.load(Ordering::Relaxed) == self.started;
        self.head_length
            .filter(|_| current)
            .and_then(|head| head.checked_add(body))
            .is_some_and(|length| length == self.delivered)
    }

    fn start_request(&mut self) {
        self.line = Some(vec![]);
        self.delivered = 0;
        self.head_length = None;
        self.matched = 0;
        self.started += 1;
    }

    fn count(&mut self, bytes: &[u8]) {
        const BLANK_LINE: &[u8] = b"\r\n\r\n";
        if self.head_length.is_none() {
            for (at, byte) in bytes.iter().enumerate() {
                self.matched = match byte {
                    byte if *byte == BLANK_LINE[self.matched] => self.matched + 1,
                    b'\r' => 1,
                    _ => 0,
                };
                if self.matched == BLANK_LINE.len() {
                    self.head_length = Some(self.delivered + at as u64 + 1);
                    break;
                }
            }
        }
        self.delivered += bytes.len() as u64;
    }

    /// Takes more of a request's start; once the line is whole, or cannot become so, readies what there is.
    fn take(&mut self, bytes: &[u8]) {
        let mut line = self.line.take().unwrap_or_default();
        let searched = line.len();
        line.extend_from_slice(bytes);
        let end = line[searched..].iter().position(|byte| *byte == b'\n');
        let whole = end.is_some() || bytes.is_empty() || line.len() > MAX_LINE;
        if !whole {
            self.line = Some(line);
            return;
        }
        self.ready = match end {
            Some(end) => {
                let rest = line.split_off(searched + end);
                [encoded(line), rest].concat()
            }
            None => line,
        };
        self.handed = 0;
        let ready = std::mem::take(&mut self.ready);
        self.count(&ready);
        self.ready = ready;
    }
}

/// Percent-encodes what a request line's target may not hold; anything but a request line comes back as it was.
fn encoded(line: Vec<u8>) -> Vec<u8> {
    let allowed =
        |byte: u8| byte.is_ascii_alphanumeric() || b" -._~!$&'()*+,;=:@/?%[]#\r".contains(&byte);
    if line.iter().all(|byte| allowed(*byte)) || line.iter().filter(|b| **b == b' ').count() != 2 {
        return line;
    }
    let mut whole = Vec::with_capacity(line.len() + 32);
    for byte in line {
        if allowed(byte) || byte.is_ascii_control() {
            whole.push(byte);
        } else {
            whole.extend_from_slice(format!("%{byte:02X}").as_bytes());
        }
    }
    whole
}

impl<S: AsyncRead + Unpin> AsyncRead for PlainUrlStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        into: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.handed < this.ready.len() {
                let left = &this.ready[this.handed..];
                let some = &left[..left.len().min(into.remaining())];
                into.put_slice(some);
                this.handed += some.len();
                return Poll::Ready(Ok(()));
            }
            if this.line.is_none() && this.between_requests() {
                this.start_request();
            }
            if this.line.is_none() {
                let before = into.filled().len();
                ready!(Pin::new(&mut this.stream).poll_read(context, into))?;
                this.count(&into.filled()[before..]);
                return Poll::Ready(Ok(()));
            }
            let mut chunk = [0; 8192];
            let mut chunk = ReadBuf::new(&mut chunk);
            ready!(Pin::new(&mut this.stream).poll_read(context, &mut chunk))?;
            this.take(chunk.filled());
            if chunk.filled().is_empty() && this.ready.is_empty() {
                return Poll::Ready(Ok(()));
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PlainUrlStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write(context, bytes);
        self.pace.watch(context, written)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        slices: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let written = Pin::new(&mut self.stream).poll_write_vectored(context, slices);
        self.pace.watch(context, written)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(context)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    /// What hyper would read of `chunks`, reporting a body of `body` bytes for each head that has arrived.
    async fn read(chunks: &[&str], body: u64) -> String {
        let (mut client, server) = duplex(1 << 20);
        let mut server = PlainUrlStream::new(server, Pace::default());
        let mut all = String::new();
        let mut reported = 0;
        for chunk in chunks {
            client.write_all(chunk.as_bytes()).await.unwrap();
            let mut buffer = [0; 4096];
            let reading = server.read(&mut buffer);
            let some = tokio::time::timeout(std::time::Duration::from_millis(20), reading).await;
            if let Ok(some) = some {
                all.push_str(std::str::from_utf8(&buffer[..some.unwrap()]).unwrap());
            }
            let heads = all.matches(" HTTP/1.1\r\n").count();
            while reported < heads && server.head_length.is_some() {
                server.seen.request(body);
                reported += 1;
            }
        }
        drop(client);
        server.read_to_string(&mut all).await.unwrap();
        all
    }

    #[tokio::test]
    async fn encodes_what_a_request_line_may_not_hold() {
        let read = read(&["GET /r?data->>a=eq.\"é\"|{x} HTTP/1.1\r\nX: >\r\n\r\n"], 0).await;
        assert_eq!(read, "GET /r?data-%3E%3Ea=eq.%22%C3%A9%22%7C%7Bx%7D HTTP/1.1\r\nX: >\r\n\r\n");
    }

    #[tokio::test]
    async fn waits_for_a_line_that_comes_in_pieces() {
        let read = read(&["GET /a", ">b HT", "TP/1.1\r\n\r", "\n"], 0).await;
        assert_eq!(read, "GET /a%3Eb HTTP/1.1\r\n\r\n");
    }

    #[tokio::test]
    async fn encodes_each_request_of_a_connection() {
        let request = "GET /a>b HTTP/1.1\r\nX: \r\r\n\r\n";
        let twice = read(&[request, request], 0).await;
        assert_eq!(twice, request.replace("a>b", "a%3Eb").repeat(2));
        let post = "POST /a>b HTTP/1.1\r\nContent-Length: 3\r\n\r\n>>>";
        let twice = read(&[post, post], 3).await;
        assert_eq!(twice, post.replacen("a>b", "a%3Eb", 1).repeat(2));
    }

    #[tokio::test]
    async fn never_touches_a_body() {
        let head = "POST /a HTTP/1.1\r\nContent-Length: 40\r\n\r\n";
        let body = "GET /a>b HTTP/1.1\r\n\r\n";
        for (chunks, length) in [
            (vec![head, body], 40),
            (vec![head, body], UNKNOWN),
            // Sent ahead of the answer, so where it starts was never established.
            (vec!["GET /a HTTP/1.1\r\n\r\nPOST /a HTTP/1.1\r\n\r\n", body], 0),
        ] {
            assert_eq!(read(&chunks, length).await, chunks.concat());
        }
    }

    #[tokio::test]
    async fn gives_up_on_a_connection_that_ran_ahead() {
        // The second head comes with the first, and says its body is as long as itself: lengths alone would agree.
        let first = "GET /a HTTP/1.1\r\n\r\n";
        let second = "POST /b HTTP/1.1\r\nContent-Length: 40\r\n\r\n";
        assert_eq!(second.len(), 40);
        let both = [first, second].concat();
        let body = "GET /x>y HTTP/1.1\r\n\r\n";
        assert_eq!(read(&[&both, body], 40).await, [&both, body].concat());
    }

    #[tokio::test]
    async fn leaves_alone_what_is_not_a_request_line() {
        for odd in ["", "<", "<junk>\r\n", "a > b c\r\n\r\n", "\u{16}\u{3}\n"] {
            assert_eq!(read(&[odd], 0).await, odd);
        }
        let endless = "<".repeat(MAX_LINE + 1);
        assert_eq!(read(&[&endless], 0).await, endless);
    }

    #[tokio::test]
    async fn listens_where_it_was_told() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut listener = PlainUrls { listener, stopping: Arc::default() };
        assert_eq!(listener.local_addr().unwrap(), address);
        let _client = TcpStream::connect(address).await.unwrap();
        let (server, _) = listener.accept().await;
        #[cfg(target_os = "linux")]
        assert_eq!(
            socket2::SockRef::from(&server.stream).tcp_notsent_lowat().unwrap(),
            readers::UNSENT
        );
    }

    #[tokio::test]
    async fn writes_straight_through() {
        let (mut client, server) = duplex(64);
        let mut server = PlainUrlStream::new(server, Pace::default());
        server.write_all(b"one ").await.unwrap();
        let slices = [io::IoSlice::new(b"two")];
        let written = server.write_vectored(&slices).await.unwrap();
        assert!(written > 0 || !server.is_write_vectored());
        server.flush().await.unwrap();
        server.shutdown().await.unwrap();
        let mut all = String::new();
        client.read_to_string(&mut all).await.unwrap();
        assert_eq!(all, "one two");
    }
}
