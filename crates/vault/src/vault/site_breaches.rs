//! The breached-sites list for the password report: kept in memory and in `site-breaches.json`
//! under the data directory, fetched whole from Have I Been Pwned when the copy is a day old.
//! The list is public, so the file is not encrypted; it is still read as untrusted input.

use std::{
    io,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::{DateTime, Local, Utc};
use url::Url;
use vk_api::{SITE_BREACHES_BASE_URL, SiteBreachClient};

use super::{Inner, exposed::StopCheck, lock};
use crate::{
    site_breaches::{CachedList, Catalog, is_fresh, usable},
    store::write_atomic,
};

const FILE_NAME: &str = "site-breaches.json";
/// A saved list is about 1 MB; anything far larger is not ours and is not parsed.
const MAX_FILE_BYTES: u64 = 32 << 20;
const STOP_POLL: Duration = Duration::from_millis(50);

#[derive(Default)]
pub(crate) struct SiteBreachMemory {
    /// The file is read once, at the first report that wants the list.
    read_file: bool,
    list: Option<(DateTime<Utc>, Arc<Catalog>)>,
    last_failure: Option<Instant>,
}

/// The list a report matches against.
pub(super) struct SiteBreachList {
    pub catalog: Arc<Catalog>,
    /// `YYYY-MM-DD` of the copy when it is stale.
    pub as_of: Option<Arc<str>>,
}

enum Fetch {
    Done(Arc<Catalog>, DateTime<Utc>),
    Failed,
    Stopped,
}

impl Inner {
    /// A fresh copy, else a fetch, else the stale copy. `None` when there is no copy at all.
    /// Offline, or soon after a failed fetch, nothing is asked over the network.
    pub(super) async fn site_breach_list(&self, stop: StopCheck) -> Option<SiteBreachList> {
        self.read_site_breach_file().await;
        let (current, failed_recently) = {
            let memory = lock(&self.site_breaches);
            let failed = memory
                .last_failure
                .is_some_and(|at| at.elapsed() < self.config.timings.site_breaches_retry_after);
            (memory.list.clone(), failed)
        };
        if let Some((fetched_at, catalog)) = &current
            && is_fresh(
                *fetched_at,
                Utc::now(),
                self.config.timings.site_breaches_fresh_for,
            )
        {
            return Some(SiteBreachList {
                catalog: Arc::clone(catalog),
                as_of: None,
            });
        }
        if !self.is_offline() && !failed_recently {
            match self.fetch_site_breaches(stop).await {
                Fetch::Done(catalog, fetched_at) => {
                    lock(&self.site_breaches).list = Some((fetched_at, Arc::clone(&catalog)));
                    return Some(SiteBreachList {
                        catalog,
                        as_of: None,
                    });
                }
                Fetch::Failed => lock(&self.site_breaches).last_failure = Some(Instant::now()),
                Fetch::Stopped => {}
            }
        }
        current.map(|(fetched_at, catalog)| SiteBreachList {
            catalog,
            as_of: Some(Arc::from(
                fetched_at
                    .with_timezone(&Local)
                    .date_naive()
                    .format("%Y-%m-%d")
                    .to_string(),
            )),
        })
    }

    async fn fetch_site_breaches(&self, stop: StopCheck) -> Fetch {
        let client = match self.site_breach_client() {
            Ok(client) => client,
            Err(error) => {
                tracing::warn!(%error, "the breached-sites list is unavailable");
                return Fetch::Failed;
            }
        };
        let stopped = async {
            let mut poll = tokio::time::interval(STOP_POLL);
            loop {
                poll.tick().await;
                if stop() {
                    break;
                }
            }
        };
        let listed = tokio::select! {
            listed = client.list() => listed,
            () = stopped => return Fetch::Stopped,
        };
        let breaches = match listed {
            Ok(breaches) => usable(breaches),
            Err(error) => {
                tracing::warn!(%error, "fetching the breached-sites list failed");
                return Fetch::Failed;
            }
        };
        let fetched_at = Utc::now();
        let bytes = serde_json::to_vec(&CachedList::new(fetched_at, &breaches));
        let path = self.site_breach_path();
        let saved = match bytes {
            Ok(bytes) => self
                .config
                .runtime
                .spawn_blocking(move || write_atomic(&path, &bytes))
                .await
                .unwrap_or_else(|error| Err(io::Error::other(error))),
            Err(error) => Err(io::Error::other(error)),
        };
        if let Err(error) = saved {
            tracing::warn!(%error, "the breached-sites list was not saved; it stays in memory");
        }
        Fetch::Done(Arc::new(Catalog::new(breaches)), fetched_at)
    }

    /// A missing or corrupt file is no copy and is not read again; an unreadable one is tried
    /// again by the next report.
    async fn read_site_breach_file(&self) {
        if lock(&self.site_breaches).read_file {
            return;
        }
        let path = self.site_breach_path();
        let read = self
            .config
            .runtime
            .spawn_blocking(move || read_bounded(&path))
            .await
            .unwrap_or_else(|error| Err(io::Error::other(error)));
        let bytes = match read {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::warn!(%error, "the breached-sites file could not be read");
                return;
            }
        };
        let parsed = bytes.map(|bytes| {
            serde_json::from_slice::<CachedList>(&bytes)
                .ok()
                .and_then(CachedList::into_parts)
        });
        let mut memory = lock(&self.site_breaches);
        memory.read_file = true;
        match parsed {
            Some(Some((fetched_at, breaches))) if memory.list.is_none() => {
                memory.list = Some((fetched_at, Arc::new(Catalog::new(breaches))));
            }
            Some(None) => tracing::warn!("the breached-sites file is corrupt; it is ignored"),
            Some(Some(_)) | None => {}
        }
    }

    fn site_breach_path(&self) -> PathBuf {
        self.config.data_dir.join(FILE_NAME)
    }

    fn site_breach_client(&self) -> std::result::Result<SiteBreachClient, vk_api::Error> {
        let base = match &self.config.site_breaches_base {
            Some(base) => base.clone(),
            None => Url::parse(SITE_BREACHES_BASE_URL)?,
        };
        SiteBreachClient::new(base, self.config.timings.site_breaches_request)
    }
}

/// `None` when there is no file. One far larger than any saved list reads as a corrupt one
/// rather than being loaded into memory.
fn read_bounded(path: &std::path::Path) -> io::Result<Option<Vec<u8>>> {
    match std::fs::metadata(path) {
        Ok(meta) if meta.len() > MAX_FILE_BYTES => Ok(Some(Vec::new())),
        Ok(_) => std::fs::read(path).map(Some),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}
