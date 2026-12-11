//! Batch writes from the manager's select mode: one bulk request per chunk of ids.

use std::{
    collections::HashSet,
    sync::{Arc, atomic::Ordering},
};

use vk_api::{BULK_LIMIT, BulkChange};

use super::{Ctx, Inner};
use crate::{
    Error, Result,
    model::{BatchAction, ItemId},
    util::now_rfc3339,
};

/// A bulk send that stopped: how many leading ids went through in whole chunks, and why.
struct Stopped {
    sent: usize,
    error: Error,
}

/// Holds background syncs for as long as it lives. Unless the batch's own sync ran, it asks for
/// one when it goes, so a sync requested meanwhile is never lost; that covers a cancelled batch.
struct Running<'a> {
    inner: &'a Inner,
    synced: bool,
}

impl<'a> Running<'a> {
    fn start(inner: &'a Inner) -> Self {
        inner.batches.fetch_add(1, Ordering::SeqCst);
        Self {
            inner,
            synced: false,
        }
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.inner.batches.fetch_sub(1, Ordering::SeqCst);
        if !self.synced {
            self.inner.request_sync();
        }
    }
}

impl Inner {
    pub(crate) fn batch_running(&self) -> bool {
        self.batches.load(Ordering::SeqCst) > 0
    }

    /// Applies `action` to the items among `ids` it changes and returns how many it changed.
    ///
    /// Background syncs wait while it runs; it syncs right after, so the caller sees the
    /// server's state once the call returns. A failed final sync leaves the local mirror and
    /// does not fail the batch.
    pub(crate) async fn batch(
        self: &Arc<Self>,
        ids: &[ItemId],
        action: &BatchAction,
    ) -> Result<usize> {
        let ctx = self.writable_ctx()?;
        let mut running = Running::start(self);
        let result = self.run_batch(&ctx, ids, action).await;
        match &result {
            // Nothing was sent, so nothing needs a sync.
            Ok(0) => running.synced = true,
            // The probe syncs once the server is back.
            Err(error) if error.is_offline() => {}
            _ => {
                let before = self.syncs.load(Ordering::Relaxed);
                if let Err(error) = self.sync_now(Some(ctx.epoch)).await {
                    tracing::debug!(%error, "sync after a batch failed");
                }
                // `sync_now` also returns Ok without syncing (asleep, another session).
                running.synced = self.syncs.load(Ordering::Relaxed) > before;
            }
        }
        result
    }

    /// The server stops a bulk request at the first item it refuses (one another device deleted,
    /// say) without saying which items it already changed. So after a refusal this syncs, sends
    /// the items that still need the change once more, and counts what the server state then
    /// shows.
    async fn run_batch(
        self: &Arc<Self>,
        ctx: &Ctx,
        ids: &[ItemId],
        action: &BatchAction,
    ) -> Result<usize> {
        let serial = self.sync_lock.lock().await;
        if !self.is_current(ctx.epoch) {
            return Err(Error::Locked);
        }
        let targets = self.batch_targets(ids, action)?;
        if targets.is_empty() {
            return Ok(0);
        }
        let refused = match self.send_batch(ctx, &targets, action).await {
            Ok(()) => {
                self.mirror_batch(ctx, &targets, action).await?;
                return Ok(targets.len());
            }
            Err(Stopped { sent, error }) if error.is_offline() => {
                // Whole chunks before the failure are on the server; the sync after reconnecting
                // settles the one that was cut off.
                let mirrored = self.mirror_batch(ctx, &targets[..sent], action).await;
                return Err(mirrored.err().unwrap_or(error));
            }
            Err(Stopped { error, .. }) => error,
        };
        drop(serial);
        tracing::info!(error = %refused, "bulk request refused; syncing and retrying the rest");
        self.sync_now(Some(ctx.epoch)).await?;

        let _serial = self.sync_lock.lock().await;
        // A lock or an account switch since the first try: its ids mean nothing now.
        if !self.is_current(ctx.epoch) {
            return Err(refused);
        }
        let remaining = self.batch_targets(ids, action)?;
        if !remaining.is_empty() {
            if let Err(Stopped { error, .. }) = self.send_batch(ctx, &remaining, action).await {
                return Err(error);
            }
            self.mirror_batch(ctx, &remaining, action).await?;
        }
        let first: HashSet<&Arc<str>> = targets.iter().collect();
        let added = remaining.iter().filter(|id| !first.contains(id)).cloned();
        let sent: Vec<Arc<str>> = targets.iter().cloned().chain(added).collect();
        self.read_unlocked(|_, unlocked| Ok(unlocked.data.batch_done(&sent, action)))
    }

    fn batch_targets(&self, ids: &[ItemId], action: &BatchAction) -> Result<Vec<Arc<str>>> {
        self.read_unlocked(|_, unlocked| {
            if let BatchAction::Move(Some(folder)) = action
                && !unlocked.data.has_folder(folder)
            {
                return Err(Error::NotFound);
            }
            Ok(unlocked.data.batch_targets(ids, action))
        })
    }

    async fn send_batch(
        self: &Arc<Self>,
        ctx: &Ctx,
        targets: &[Arc<str>],
        action: &BatchAction,
    ) -> std::result::Result<(), Stopped> {
        let mut sent = 0;
        for chunk in targets.chunks(BULK_LIMIT) {
            // Locked between chunks: the rest belongs to a session that is gone.
            if !self.is_current(ctx.epoch) {
                return Err(Stopped {
                    sent,
                    error: Error::Locked,
                });
            }
            let outcome = self
                .call(ctx, |client, token| async move {
                    let change = match action {
                        BatchAction::Move(folder) => {
                            return client.move_ciphers(&token, chunk, folder.as_deref()).await;
                        }
                        BatchAction::Trash => BulkChange::Trash,
                        BatchAction::Restore => BulkChange::Restore,
                        BatchAction::Archive => BulkChange::Archive,
                        BatchAction::Unarchive => BulkChange::Unarchive,
                        BatchAction::DeletePermanently => BulkChange::Delete,
                    };
                    client.change_ciphers(&token, change, chunk).await
                })
                .await;
            if let Err(error) = outcome {
                return Err(Stopped { sent, error });
            }
            sent += chunk.len();
        }
        Ok(())
    }

    /// Mirrors what the server took and stores it, so it survives a failed final sync.
    async fn mirror_batch(
        self: &Arc<Self>,
        ctx: &Ctx,
        targets: &[Arc<str>],
        action: &BatchAction,
    ) -> Result<()> {
        if targets.is_empty() {
            return Ok(());
        }
        let now = now_rfc3339();
        self.apply(ctx, |data, _| data.apply_batch(targets, action, &now));
        self.persist_vault(ctx).await
    }
}
