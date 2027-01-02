//! Upgrading the active account to V2 encryption on this device ([`crate::upgrade`] builds the
//! request), and switching the unlocked session to the new user key without a lock.
//!
//! The whole upgrade holds `sync_lock`, so no write or sync runs between the fresh sync it is
//! built from and the switch. A request prepared under the old key before the token is saved, or
//! before the switch, is refused by `call` (`key_generation`).
//!
//! The record keeps the upgrade token from before the request is sent. Vaultwarden saves the
//! rotated rows one by one and answers 400 both for a refusal before the first write and for a
//! database error after some. So the token goes only when the server holds no row under its key
//! after an answered failure (or a build refused on a retry); without an answer Vaultwarden may
//! still be writing, and it stays. Until the upgrade is settled, a V1 session holding a token is
//! "unfinished": writes are refused ([`UnsupportedEncryption::UpgradeUnfinished`]), a sync that
//! finds the server on the new keys switches to them ([`Inner::finish_own_upgrade`]), and a retry
//! reuses the token's key, so rows an interrupted attempt already rotated stay readable. A log out
//! keeps the token (`upgrades/<id>.json`) for the next login.

mod switch;
#[cfg(test)]
mod tests;

use std::sync::{Arc, atomic::Ordering};

use vk_api::{
    key_rotation::{FORCE_UPGRADE_V2_ENCRYPTION, V2UpgradeToken},
    models::Profile,
};
use vk_crypto::SymmetricKey;
use zeroize::Zeroizing;

use super::{Ctx, Inner};
use crate::{
    Error, Result, UnsupportedEncryption,
    account_state::verify_account_state,
    keys::parse,
    store::AccountRecord,
    upgrade::{self, Switch},
};

/// 409 from `rotate-user-keys`: the user key changed since the sync the request was built from.
const STALE_USER_KEY: u16 = 409;
/// How long the token stays after the switch, for a PIN or biometric unlock enrolled with the V1
/// key and not used since (each re-enrolls with the V2 key when used). Afterwards such an unlock
/// asks for the master password, as on the account's other devices.
const TOKEN_RETENTION_SECS: u64 = 30 * 24 * 60 * 60;

impl Inner {
    /// Upgrades the active V1 account to V2 encryption with the master password, or finishes an
    /// upgrade this device started; an account already on V2 is left as it is.
    pub(crate) async fn upgrade_encryption(
        self: &Arc<Self>,
        password: Zeroizing<String>,
    ) -> Result<()> {
        let _serial = self.sync_lock.lock().await;
        let error = match self.upgrade_locked(&password).await {
            Err(error) if is_stale_key(&error) => error,
            other => return other,
        };
        // The account is on another key than the request rotated. When it is this device's own
        // new key (an earlier attempt went through after all), the sync switches to it.
        if self.sync_settles_upgrade().await? {
            return Ok(());
        }
        // The 409 came before any write, though an earlier attempt with the same key may have
        // written some: its key goes only if the server holds nothing under it.
        tracing::info!(%error, "the account's key changed since the upgrade was built; once more");
        self.discard_unused_upgrade().await?;
        self.upgrade_locked(&password).await
    }

    async fn upgrade_locked(self: &Arc<Self>, password: &Zeroizing<String>) -> Result<()> {
        let ctx = self.unlocked_ctx()?;
        if ctx.keys.holds_retired() {
            // Switched, but the vault is still the one from before: the sync finishes it.
            return self.sync_locked(&ctx).await;
        }
        if ctx.keys.user().is_cose() {
            return Ok(());
        }
        if self.is_offline() {
            return Err(Error::Offline);
        }
        let pending = self.pending_upgrade_key(&ctx);
        if pending.is_some() && self.sync_settles_upgrade().await? {
            return Ok(());
        }
        let sync = self
            .call(
                &ctx,
                |client, token| async move { client.sync(&token).await },
            )
            .await?;
        let old_key = ctx.keys.user_key_copy()?;
        // An interrupted attempt may have saved the new signing keys already. The private key the
        // request rewraps is still checked (it has to open), and the new state once built.
        let server_keys = match pending {
            Some(_) => None,
            None => sync.profile.account_keys.as_ref(),
        };
        verify_account_state(
            &old_key,
            sync.profile.private_key.as_deref(),
            server_keys,
            ctx.keys.state(),
        )?;
        let rotation = self
            .call(&ctx, |client, token| async move {
                client.key_rotation_data(&token).await
            })
            .await?;
        // An earlier attempt that wrote nothing can't strand the account: a build that fails now
        // for a reason every retry meets (a blocker added since, an item grown too large) drops
        // its key.
        let pending_unused = pending
            .as_ref()
            .is_some_and(|key| !upgrade::holds_rows_under(key, &sync, &rotation));
        let password = password.clone();
        let built = self
            .config
            .runtime
            .spawn_blocking(move || {
                upgrade::build(&old_key, pending.as_ref(), &password, &sync, &rotation)
            })
            .await
            .map_err(Error::task)?;
        let built = match built {
            Ok(built) => built,
            Err(error) => {
                // A wrong password is the one failure a retry doesn't meet again; dropping the
                // key for it could lose one an earlier attempt without an answer still writes.
                // Any other (a blocker, an unreadable device key, the KDF) would strand the
                // account on every retry.
                if pending_unused && !matches!(error, Error::InvalidPassword) {
                    self.save_upgrade_token(&ctx, None).await?;
                }
                return Err(error);
            }
        };
        self.save_upgrade_token(&ctx, Some(built.switch.token.clone()))
            .await?;
        // Saving the token refused every request prepared before it under the old key; this one
        // is the upgrade's own.
        let ctx = self
            .unlocked_ctx()
            .ok()
            .filter(|fresh| fresh.epoch == ctx.epoch)
            .ok_or(Error::Locked)?;
        let body = &built.body;
        let sent = self
            .call(&ctx, |client, token| async move {
                client.rotate_user_keys(&token, body).await
            })
            .await;
        match sent {
            Ok(()) => {
                tracing::info!("the account was upgraded to the new encryption");
                self.complete_switch(&ctx, built.switch).await;
                Ok(())
            }
            Err(error) if is_stale_key(&error) => Err(error),
            Err(error) => {
                tracing::warn!(%error, "the V2 upgrade request failed");
                if self.sync_settles_upgrade().await? {
                    return Ok(());
                }
                // Without an answer Vaultwarden may still be writing: the token stays, and writes
                // wait until a sync finds the server on the new keys or a retry finishes it.
                if is_answered(&error) {
                    self.discard_unused_upgrade().await?;
                }
                Err(error)
            }
        }
    }

    /// Drops the pending upgrade's token when the server holds nothing under its key. Keeps it
    /// when that can't be read now.
    async fn discard_unused_upgrade(self: &Arc<Self>) -> Result<()> {
        // Locked by the sync before (the keys changed elsewhere): the next unlock decides.
        let Ok(ctx) = self.unlocked_ctx() else {
            return Ok(());
        };
        let Some(pending) = self.pending_upgrade_key(&ctx) else {
            return Ok(());
        };
        let fetched = async {
            let sync = self
                .call(
                    &ctx,
                    |client, token| async move { client.sync(&token).await },
                )
                .await?;
            let rotation = self
                .call(&ctx, |client, token| async move {
                    client.key_rotation_data(&token).await
                })
                .await?;
            Ok::<_, Error>((sync, rotation))
        }
        .await;
        match fetched {
            Ok((sync, rotation)) if !upgrade::holds_rows_under(&pending, &sync, &rotation) => {
                tracing::info!("the failed V2 upgrade changed nothing; its key is dropped");
                self.save_upgrade_token(&ctx, None).await
            }
            Ok(_) => Ok(()),
            Err(error) => {
                tracing::warn!(%error, "keeping the V2 upgrade's key: the server can't be read");
                Ok(())
            }
        }
    }

    /// Syncs, with `sync_lock` held; true when the session is on the new key afterwards.
    async fn sync_settles_upgrade(self: &Arc<Self>) -> Result<bool> {
        let ctx = self.unlocked_ctx()?;
        if let Err(error) = self.sync_locked(&ctx).await {
            tracing::warn!(%error, "the sync to settle the V2 upgrade failed");
        }
        Ok(self.unlocked_ctx()?.keys.user().is_cose())
    }

    /// After the server took the new keys: switches the session, then syncs. Nothing here undoes
    /// the upgrade, so a failure only logs; the stored token covers what was not switched yet.
    async fn complete_switch(self: &Arc<Self>, ctx: &Ctx, switch: Switch) {
        if let Err(error) = self.switch_to(ctx, switch).await {
            tracing::warn!(%error, "the session takes the new key at its next unlock or sync");
            return;
        }
        let Ok(ctx) = self.unlocked_ctx() else {
            return;
        };
        if let Err(error) = self.sync_locked(&ctx).await {
            tracing::warn!(%error, "the sync after the V2 upgrade failed; the next one catches up");
        }
    }

    /// After a password unlock: finishes this device's unfinished upgrade, or upgrades a V1
    /// account when the server asks every client to (`force-upgrade-v2-encryption`, as official
    /// clients' `V2KeyRotationMigration`). Runs in the background; a failure only logs.
    pub(super) fn upgrade_if_requested(self: &Arc<Self>, password: Zeroizing<String>) {
        let Ok(ctx) = self.unlocked_ctx() else {
            return;
        };
        if ctx.keys.user().is_cose() || self.auto_upgrade.swap(true, Ordering::SeqCst) {
            return;
        }
        let unfinished = self.pending_upgrade_key(&ctx).is_some();
        let inner = Arc::clone(self);
        self.config.runtime.spawn(async move {
            let requested = if unfinished {
                Ok(true)
            } else {
                ctx.client.feature_flag(FORCE_UPGRADE_V2_ENCRYPTION).await
            };
            let result = match requested {
                Ok(true) => inner.upgrade_encryption(password).await,
                Ok(false) => Ok(()),
                Err(error) => Err(error.into()),
            };
            inner.auto_upgrade.store(false, Ordering::SeqCst);
            match result {
                Ok(()) => {}
                Err(Error::UnsupportedEncryption(UnsupportedEncryption::UpgradeBlocked(blocker))) => {
                    tracing::info!(%blocker, "the server asks for the new encryption; not upgrading");
                }
                Err(error) => tracing::warn!(%error, "the automatic V2 upgrade failed"),
            }
        });
    }

    /// The new key of this device's upgrade while the session is still on the V1 key it was
    /// made from: the upgrade was sent, or about to be, and is not settled yet.
    pub(super) fn pending_upgrade_key(&self, ctx: &Ctx) -> Option<SymmetricKey> {
        if ctx.keys.user().is_cose() {
            return None;
        }
        let token = {
            let state = self.read_state();
            state
                .active
                .as_ref()
                .filter(|active| active.id == ctx.account_id)
                .and_then(|active| active.record.upgrade_token.clone())
        }?;
        upgraded_key(&ctx.keys.user_key_copy().ok()?, &token)
    }

    /// The sync found the account on keys the session's V1 key doesn't open. When they are the
    /// ones this device's own upgrade sent (the stored token opens them), the session switches to
    /// them instead of locking. Returns whether it did.
    pub(super) async fn finish_own_upgrade(
        self: &Arc<Self>,
        ctx: &Ctx,
        profile: &Profile,
    ) -> Result<bool> {
        let (Some(user_key), Some(key), Some(private_key)) = (
            self.pending_upgrade_key(ctx),
            profile.key.as_deref(),
            profile.private_key.as_deref(),
        ) else {
            return Ok(false);
        };
        let Some(token) = self.read_state().active.as_ref().and_then(|active| {
            (active.id == ctx.account_id)
                .then(|| active.record.upgrade_token.clone())
                .flatten()
        }) else {
            return Ok(false);
        };
        let Ok(verified) = verify_account_state(
            &user_key,
            Some(private_key),
            profile.account_keys.as_ref(),
            ctx.keys.state(),
        ) else {
            return Ok(false);
        };
        tracing::info!("finishing this device's upgrade to the new encryption");
        self.switch_to(
            ctx,
            Switch {
                user_key,
                master_key_wrapped: key.to_owned(),
                private_key: private_key.to_owned(),
                account_keys: profile.account_keys.clone().unwrap_or_default(),
                verified,
                token,
            },
        )
        .await?;
        Ok(true)
    }

    async fn save_upgrade_token(
        self: &Arc<Self>,
        ctx: &Ctx,
        token: Option<V2UpgradeToken>,
    ) -> Result<()> {
        let record = {
            let mut state = self.write_state();
            let active = state
                .active
                .as_mut()
                .filter(|active| active.id == ctx.account_id)
                .ok_or(Error::Locked)?;
            if token.is_some() {
                // A write prepared under the old key before this point would bypass the
                // unfinished-upgrade check in `writable_ctx`; `call` now refuses it.
                self.key_generation.fetch_add(1, Ordering::SeqCst);
            }
            active.record.upgrade_token = token;
            active.record.upgraded_at = None;
            active.record.clone()
        };
        let inner = Arc::clone(self);
        self.config
            .runtime
            .spawn_blocking(move || inner.store.save_account(&record))
            .await
            .map_err(Error::task)?
    }
}

/// A 4xx: the request is over on the server, refused before Vaultwarden's handler ran (a body
/// too large, a rate limit), refused by it before any write, or ended by a database error after
/// some (also 400). No answer, or a 5xx a proxy gives while Vaultwarden still works on it, is not.
pub(super) fn is_answered(error: &Error) -> bool {
    match error {
        Error::Api(vk_api::Error::Server { status, .. }) => (400..500).contains(status),
        Error::Api(vk_api::Error::Unauthorized) => true,
        _ => false,
    }
}

fn is_stale_key(error: &Error) -> bool {
    matches!(error, Error::Api(vk_api::Error::Server { status, .. }) if *status == STALE_USER_KEY)
}

/// The V1 user key this device upgraded the account from, for data sealed under it before.
pub(super) fn retired_user_key(
    record: &AccountRecord,
    current: &SymmetricKey,
) -> Option<SymmetricKey> {
    let token = record.upgrade_token.as_ref()?;
    parse(&token.wrapped_user_key1)
        .ok()?
        .unwrap_key(current)
        .ok()
}

/// The V2 key the upgrade token holds under `old_key`, if `old_key` is the V1 key it came from:
/// each half of the token has to open to the other's key (upstream `V2UpgradeToken::unwrap_v2`
/// checks the same).
pub(super) fn upgraded_key(old_key: &SymmetricKey, token: &V2UpgradeToken) -> Option<SymmetricKey> {
    if old_key.is_cose() {
        return None;
    }
    let new_key = parse(&token.wrapped_user_key2)
        .ok()?
        .unwrap_key(old_key)
        .ok()
        .filter(SymmetricKey::is_cose)?;
    let back = parse(&token.wrapped_user_key1)
        .ok()?
        .unwrap_key(&new_key)
        .ok()?;
    (back.to_bytes() == old_key.to_bytes()).then_some(new_key)
}

/// Drops the token of an upgrade switched to more than [`TOKEN_RETENTION_SECS`] ago. Returns
/// whether it did.
pub(super) fn retire_old_upgrade_token(record: &mut AccountRecord, now: u64) -> bool {
    let expired = record
        .upgraded_at
        .is_some_and(|at| now.saturating_sub(at) > TOKEN_RETENTION_SECS);
    if expired {
        record.upgrade_token = None;
        record.upgraded_at = None;
    }
    expired
}
