use std::{
    collections::HashMap,
    sync::{Arc, atomic::Ordering},
};

use url::Url;
use vk_api::{PWNED_BASE_URL, PwnedClient};

use super::{
    Inner, exposed,
    exposed::{CacheKey, Exposure, StopCheck},
    lock,
};
use crate::{
    Error, Result,
    model::{PasswordReport, ReportChecks},
    report::{self, Scored},
};

impl Inner {
    /// One run at a time: a second caller waits and then, for the breach check, mostly reads
    /// the cache the first one filled.
    pub(crate) async fn password_report(
        self: &Arc<Self>,
        checks: ReportChecks,
    ) -> Result<PasswordReport> {
        // Read before waiting for the lock, so a cancel also ends a run that was still queued.
        let generation = self.report_cancel.load(Ordering::SeqCst);
        let _running = self.report_lock.lock().await;
        let (epoch, keys, ciphers) = {
            let state = self.read_state();
            let active = state.active.as_ref().ok_or(Error::LoggedOut)?;
            let unlocked = active.unlocked.as_ref().ok_or(Error::Locked)?;
            (
                state.epoch,
                Arc::clone(&unlocked.keys),
                report::candidates(&unlocked.data),
            )
        };
        let scored = self
            .config
            .runtime
            .spawn_blocking(move || report::scan(&keys, &ciphers))
            .await
            .map_err(Error::task)?;
        self.ensure_current(epoch)?;

        let inner = Arc::clone(self);
        let stop: StopCheck = Arc::new(move || {
            !inner.is_current(epoch) || inner.report_cancel.load(Ordering::SeqCst) != generation
        });
        let exposure = if checks.exposed && !self.is_offline() {
            self.exposure(epoch, &scored, Arc::clone(&stop)).await
        } else {
            None
        };
        self.ensure_current(epoch)?;
        let site_breaches = if checks.site_breaches {
            self.site_breach_list(stop).await
        } else {
            None
        };
        self.ensure_current(epoch)?;
        let counts = exposure
            .filter(|exposure| exposure.complete)
            .map(|exposure| exposure.counts);
        let exposed_checked = counts.is_some();
        let counts = counts.unwrap_or_default();
        let catalog = site_breaches.as_ref().map(|list| &*list.catalog);
        Ok(PasswordReport {
            items: report::build(&scored, &counts, catalog),
            exposed_checked,
            site_breaches_checked: site_breaches.is_some(),
            site_breaches_as_of: site_breaches.and_then(|list| list.as_of),
        })
    }

    /// Ends the network checks of the run in flight: its exposed part comes back unchecked and
    /// its breached-sites part uses the copy it already had, if any.
    pub(crate) fn cancel_password_report(&self) {
        self.report_cancel.fetch_add(1, Ordering::SeqCst);
    }

    fn ensure_current(&self, epoch: u64) -> Result<()> {
        if self.is_current(epoch) {
            Ok(())
        } else {
            Err(Error::Locked)
        }
    }

    /// `None` when no lookup could even start; the report then carries no exposure at all.
    async fn exposure(
        self: &Arc<Self>,
        epoch: u64,
        scored: &[Scored],
        stop: StopCheck,
    ) -> Option<Exposure> {
        let client = match self.pwned_client() {
            Ok(client) => client,
            Err(error) => {
                tracing::warn!(%error, "the breach check is unavailable");
                return None;
            }
        };
        let cached = self.cached_exposure(epoch, scored);
        let deadline = self.config.timings.pwned_deadline;
        let exposure = exposed::lookup(&client, scored, &cached, deadline, stop).await;
        self.remember_exposure(epoch, &exposure.fresh);
        Some(exposure)
    }

    fn pwned_client(&self) -> std::result::Result<PwnedClient, vk_api::Error> {
        let base = match &self.config.pwned_base {
            Some(base) => base.clone(),
            None => Url::parse(PWNED_BASE_URL)?,
        };
        PwnedClient::new(base, self.config.timings.pwned_request)
    }

    fn cached_exposure(&self, epoch: u64, scored: &[Scored]) -> HashMap<CacheKey, u32> {
        let state = self.read_state();
        let Some(unlocked) = state
            .active
            .as_ref()
            .and_then(|active| active.unlocked.as_ref())
            .filter(|_| state.epoch == epoch)
        else {
            return HashMap::new();
        };
        let cache = lock(&unlocked.exposure_cache);
        scored
            .iter()
            .filter_map(|item| {
                let key = (Arc::clone(&item.id), item.revision_date.clone());
                cache.get(&key).map(|count| (key, *count))
            })
            .collect()
    }

    /// Only into the session the scan came from: a lock during the round trip must not leave
    /// counts behind.
    fn remember_exposure(&self, epoch: u64, fresh: &HashMap<CacheKey, u32>) {
        let state = self.read_state();
        if state.epoch != epoch {
            return;
        }
        if let Some(unlocked) = state
            .active
            .as_ref()
            .and_then(|active| active.unlocked.as_ref())
        {
            lock(&unlocked.exposure_cache)
                .extend(fresh.iter().map(|(key, count)| (key.clone(), *count)));
        }
    }
}
