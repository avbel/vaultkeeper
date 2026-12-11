//! Batch writes from the manager's select mode: one bulk request per chunk of ids.

use std::{collections::HashSet, sync::Arc};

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

impl Inner {
    /// Applies `action` to the items among `ids` it changes and returns how many it changed.
    ///
    /// The server stops a bulk request at the first item it refuses (one another device deleted,
    /// say) without saying which items it already changed. So after a refusal the vault syncs,
    /// sends the items that still need the change once more, and counts what the server state
    /// then shows.
    pub(crate) async fn batch(
        self: &Arc<Self>,
        ids: &[ItemId],
        action: &BatchAction,
    ) -> Result<usize> {
        let ctx = self.writable_ctx()?;
        let serial = self.sync_lock.lock().await;
        let targets = self.batch_targets(ids, action)?;
        if targets.is_empty() {
            return Ok(0);
        }
        let refused = match self.send_batch(&ctx, &targets, action).await {
            Ok(()) => {
                let finished = self.mirror_batch(&ctx, &targets, action).await;
                drop(serial);
                return finished.map(|()| targets.len());
            }
            Err(Stopped { sent, error }) if error.is_offline() => {
                // Whole chunks before the failure are on the server; the sync after reconnecting
                // settles the one that was cut off.
                let mirrored = self.mirror_batch(&ctx, &targets[..sent], action).await;
                drop(serial);
                self.request_sync();
                return Err(mirrored.err().unwrap_or(error));
            }
            Err(Stopped { error, .. }) => error,
        };
        drop(serial);
        tracing::info!(error = %refused, "bulk request refused; syncing and retrying the rest");
        self.sync_now(Some(ctx.epoch)).await?;

        let serial = self.sync_lock.lock().await;
        // A lock or an account switch since the first try: its ids mean nothing now.
        if !self.is_current(ctx.epoch) {
            return Err(refused);
        }
        let remaining = self.batch_targets(ids, action)?;
        if !remaining.is_empty() {
            if let Err(Stopped { error, .. }) = self.send_batch(&ctx, &remaining, action).await {
                drop(serial);
                self.request_sync();
                return Err(error);
            }
            self.mirror_batch(&ctx, &remaining, action).await?;
        }
        drop(serial);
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
        self.finish_write(ctx).await
    }
}
