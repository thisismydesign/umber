//! One connection that hears what the database has to say, for whoever waits for it.

use std::sync::Arc;
use std::time::Duration;

use sqlx::postgres::PgListener;
use tokio::sync::Notify;
use tokio_util::task::AbortOnDropHandle;

const RETRY: Duration = Duration::from_secs(1);

/// Each is for one to wait on. It is also given whenever the connection is new, since something may have been missed.
#[derive(Clone)]
pub struct Notices {
    /// The schema changed. PostgREST listens to the same.
    pub schema: Arc<Notify>,
    /// There are requests to send.
    pub net: Arc<Notify>,
    /// Jobs changed.
    pub cron: Arc<Notify>,
    _listening: Arc<AbortOnDropHandle<()>>,
}

impl Notices {
    pub fn listen(url: String) -> Self {
        let [schema, net, cron] = [(); 3].map(|()| Arc::<Notify>::default());
        let channels = [
            ("pgrst", schema.clone()),
            ("ferrumbase_net", net.clone()),
            ("ferrumbase_cron", cron.clone()),
        ];
        let listening = tokio::spawn(async move {
            loop {
                if let Err(error) = follow(&url, &channels).await {
                    tracing::warn!(%error, "cannot listen to the database; trying again");
                }
                tokio::time::sleep(RETRY).await;
            }
        });
        let _listening = Arc::new(AbortOnDropHandle::new(listening));
        Self { schema, net, cron, _listening }
    }
}

/// Returns when the connection is lost.
async fn follow(url: &str, channels: &[(&str, Arc<Notify>)]) -> Result<(), sqlx::Error> {
    let mut listener = PgListener::connect(url).await?;
    listener.listen_all(channels.iter().map(|(channel, _)| *channel)).await?;
    channels.iter().for_each(|(_, waiting)| waiting.notify_one());
    while let Some(notice) = listener.try_recv().await? {
        let told = channels.iter().filter(|(channel, _)| *channel == notice.channel());
        told.for_each(|(_, waiting)| waiting.notify_one());
    }
    Ok(())
}
