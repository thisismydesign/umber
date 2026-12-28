//! Lets go of clients that ask and do not read. An answer from the database is held whole until its client has it, so
//! many of them together would take all memory there is, for as long as they like.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes, HttpBody};
use axum::response::Response;
use http_body_util::BodyExt;
use tokio::time::{Instant, Sleep, sleep};

/// How long the server waits for a client before it takes some more. The system says so only once it has room for 64 KiB
/// again, see [`UNSENT`]. nginx, which stands before Supabase, waits as long.
const PATIENCE: Duration = Duration::from_secs(60);
/// The same while more than [`MOST`] is in memory, for those who have more of it than others; the rest get twice that.
const HURRIED: Duration = Duration::from_secs(10);
/// The same for everybody once the server is to stop.
const STOPPING: Duration = Duration::from_secs(5);
/// How often to see which it is.
const LOOK: Duration = Duration::from_secs(1);
/// Bytes the system takes of an answer before the network has room for them. It takes more when half are gone.
#[cfg(target_os = "linux")]
pub const UNSENT: u32 = 128 * 1024;
/// Bytes of answers in memory, over all connections.
const MOST: usize = 128 * 1024 * 1024;
/// What comes in smaller pieces is read from somewhere as it goes, and not held.
const PIECE: usize = 256 * 1024;
/// How long to gather those who are cut off, to tell of them together.
const TELL: Duration = Duration::from_secs(10);

static HELD: AtomicUsize = AtomicUsize::new(0);
/// Pieces that [`HELD`] is made of.
static PIECES: AtomicUsize = AtomicUsize::new(0);

/// What one connection has in memory for its client.
pub type Own = Arc<AtomicUsize>;

struct Held {
    bytes: Bytes,
    own: Own,
}

impl Held {
    fn count(bytes: Bytes, own: &Own) -> Bytes {
        if bytes.len() < PIECE {
            return bytes;
        }
        PIECES.fetch_add(1, Ordering::Relaxed);
        HELD.fetch_add(bytes.len(), Ordering::Relaxed);
        own.fetch_add(bytes.len(), Ordering::Relaxed);
        Bytes::from_owner(Self { bytes, own: own.clone() })
    }
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        PIECES.fetch_sub(1, Ordering::Relaxed);
        HELD.fetch_sub(self.bytes.len(), Ordering::Relaxed);
        self.own.fetch_sub(self.bytes.len(), Ordering::Relaxed);
    }
}

/// Counts what is in memory of `response` until it is written.
pub fn counted(response: Response, own: Own) -> Response {
    if response.body().size_hint().upper().is_some_and(|size| size < PIECE as u64) {
        return response;
    }
    response.map(|body| {
        Body::new(body.map_frame(move |frame| frame.map_data(|bytes| Held::count(bytes, &own))))
    })
}

/// Whether the client of a connection reads what is written to it.
#[derive(Default)]
pub struct Pace {
    pub own: Own,
    stopping: Arc<AtomicBool>,
    /// Since when the server waits for it, and when to look again.
    waiting: Option<(Instant, Pin<Box<Sleep>>)>,
}

impl Pace {
    pub fn new(stopping: Arc<AtomicBool>) -> Self {
        Self { stopping, ..Self::default() }
    }

    /// What came of a write, or an error once the client has taken nothing for too long.
    pub fn watch(
        &mut self,
        context: &mut Context<'_>,
        written: Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if written.is_ready() {
            self.waiting = None;
            return written;
        }
        let (since, look) =
            self.waiting.get_or_insert_with(|| (Instant::now(), Box::pin(sleep(LOOK))));
        while look.as_mut().poll(context).is_ready() {
            if since.elapsed() >= patience(&self.own, &self.stopping) {
                tell();
                return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
            }
            look.as_mut().reset(Instant::now() + LOOK);
        }
        Poll::Pending
    }
}

fn patience(own: &Own, stopping: &AtomicBool) -> Duration {
    let [held, pieces, own] = [&HELD, &PIECES, &**own].map(|count| count.load(Ordering::Relaxed));
    match own {
        _ if stopping.load(Ordering::Relaxed) => STOPPING,
        0 => PATIENCE,
        _ if held <= MOST => PATIENCE,
        own if own >= held / pieces.max(1) => HURRIED,
        _ => HURRIED * 2,
    }
}

/// Of all together, since there may be many.
fn tell() {
    static CUT: AtomicUsize = AtomicUsize::new(0);
    if CUT.fetch_add(1, Ordering::Relaxed) > 0 {
        return;
    }
    let waiting_mib = HELD.load(Ordering::Relaxed) >> 20;
    tokio::spawn(async move {
        sleep(TELL).await;
        let clients = CUT.swap(0, Ordering::Relaxed);
        tracing::warn!(clients, waiting_mib, "cut off clients that did not read");
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::routing::get;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use crate::plain_urls::{Peer, PlainUrls, measure};

    const LONG: usize = 12_000_000;

    struct Whole(Vec<u8>, Own);

    impl AsRef<[u8]> for Whole {
        fn as_ref(&self) -> &[u8] {
            &self.0
        }
    }

    impl Drop for Whole {
        fn drop(&mut self) {
            self.1.store(0, Ordering::Relaxed);
        }
    }

    /// Asks for [`LONG`], and says whether the server still has it.
    async fn ask(stopping: &Arc<AtomicBool>) -> (TcpStream, Own) {
        let there = Own::default();
        let held = there.clone();
        let whole = async move || {
            held.store(1, Ordering::Relaxed);
            Bytes::from_owner(Whole(vec![b'x'; LONG], held))
        };
        let answer = Router::new()
            .route("/", get(whole))
            .layer(axum::middleware::from_fn(measure))
            .into_make_service_with_connect_info::<Peer>();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let listener = PlainUrls { listener, stopping: stopping.clone() };
        tokio::spawn(axum::serve(listener, answer).into_future());
        let request = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        client.write_all(request).await.unwrap();
        (client, there)
    }

    async fn cut_after(pace: &mut Pace) -> Duration {
        let since = Instant::now();
        let late = std::future::poll_fn(|context| pace.watch(context, Poll::Pending)).await;
        assert_eq!(late.unwrap_err().kind(), io::ErrorKind::TimedOut);
        since.elapsed()
    }

    /// What is held counts for all tests in the process, so these are one.
    #[tokio::test(start_paused = true)]
    async fn lets_go_of_clients_that_do_not_read() {
        let gone_after = async |(mut client, there): (TcpStream, Own)| {
            client.read_exact(&mut [0; 1000]).await.unwrap();
            assert_eq!(there.load(Ordering::Relaxed), 1);
            let since = Instant::now();
            while there.load(Ordering::Relaxed) == 1 {
                sleep(LOOK).await;
            }
            let mut all = vec![];
            let _ = client.read_to_end(&mut all).await;
            assert!(all.len() < LONG);
            since.elapsed()
        };
        let after = gone_after(ask(&Arc::default()).await).await;
        assert!(after >= PATIENCE - LOOK * 2, "{after:?}");

        // The larger ones go first, and those with nothing in memory not at all.
        let [mut large, mut small, mut none] = [(); 3].map(|()| Pace::default());
        let _own = [(&large, MOST / 2), (&large, MOST / 2), (&small, PIECE)]
            .map(|(pace, size)| Held::count(vec![0; size].into(), &pace.own));
        let _passing = Held::count(vec![0; PIECE - 1].into(), &none.own);
        assert_eq!(cut_after(&mut large).await, HURRIED);
        assert_eq!(cut_after(&mut small).await, HURRIED * 2);
        assert_eq!(cut_after(&mut none).await, PATIENCE);
        // What the answer to a request takes is told to its connection.
        let after = gone_after(ask(&Arc::default()).await).await;
        assert!(after < PATIENCE / 2, "{after:?}");
        drop(_own);
        assert_eq!(large.own.load(Ordering::Relaxed), 0);
        assert_eq!(cut_after(&mut Pace::default()).await, PATIENCE);

        // A server that is to stop waits for nobody who does not read.
        let stopping = Arc::new(AtomicBool::new(false));
        let asked = ask(&stopping).await;
        stopping.store(true, Ordering::Relaxed);
        let after = gone_after(asked).await;
        assert!(after <= STOPPING + LOOK * 2, "{after:?}");
        told().await;
    }

    /// Whoever is first to be cut off tells of the others too, in other tests as well, and has to live as long.
    async fn told() {
        sleep(TELL * 2).await;
    }

    #[tokio::test(start_paused = true)]
    async fn waits_anew_after_each_piece() {
        let mut pace = Pace::default();
        let context = &mut Context::from_waker(std::task::Waker::noop());
        for _ in 0..3 {
            let waiting = std::future::poll_fn(|context| pace.watch(context, Poll::Pending));
            assert!(tokio::time::timeout(PATIENCE - LOOK, waiting).await.is_err());
            assert!(pace.watch(context, Poll::Ready(Ok(1))).is_ready());
            // As between two events, or requests.
            sleep(PATIENCE * 2).await;
        }
        assert_eq!(cut_after(&mut pace).await, PATIENCE);
        told().await;
    }
}
