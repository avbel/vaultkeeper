//! Full sync, access tokens (refresh once on 401) and writing the cache.

use std::{future::Future, sync::Arc, sync::atomic::Ordering, time::SystemTime};

use tokio::time::Instant;
use vk_api::{
    Client,
    models::{Profile, SyncResponse},
};
use zeroize::Zeroizing;

use super::{AccessToken, Ctx, Inner, lock, secret_error, session::token_expiry};
use crate::{
    Error, Result, UnsupportedEncryption, account_state::verify_account_state, index::VaultData,
    keys::KeyRing, secrets::refresh_token_key, store::AccountRecord,
};

/// What a sync response turned into.
enum Synced {
    Fresh(Box<(KeyRing, VaultData)>),
    /// The in-memory user key no longer opens the account's keys: they changed elsewhere.
    KeysChanged(Box<Profile>),
}

impl Inner {
    /// One full sync of the active, unlocked account. `expected` drops a background request that
    /// was made for an earlier session.
    pub(crate) async fn sync_now(self: &Arc<Self>, expected: Option<u64>) -> Result<()> {
        if self.asleep() {
            return Ok(());
        }
        let _serial = self.sync_lock.lock().await;
        // Taken under the lock: a V2 upgrade that held it switched the user key meanwhile.
        let ctx = self.unlocked_ctx()?;
        if expected.is_some_and(|epoch| epoch != ctx.epoch) {
            return Ok(());
        }
        self.sync_locked(&ctx).await
    }

    /// [`Self::sync_now`] for a caller that holds `sync_lock`.
    pub(crate) async fn sync_locked(self: &Arc<Self>, ctx: &Ctx) -> Result<()> {
        let response = self
            .call(
                ctx,
                |client, token| async move { client.sync(&token).await },
            )
            .await?;
        // Locked while the request was in flight: don't decrypt a whole vault copy to drop it.
        if !self.is_current(ctx.epoch) {
            return Ok(());
        }
        let previous = Arc::clone(&ctx.keys);
        let synced = self
            .config
            .runtime
            .spawn_blocking(move || build_synced(response, &previous))
            .await
            .map_err(Error::task)??;
        let (keys, data) = match synced {
            Synced::Fresh(fresh) => *fresh,
            Synced::KeysChanged(profile) => {
                if self.finish_own_upgrade(ctx, &profile).await? {
                    let ctx = self.unlocked_ctx()?;
                    return Box::pin(self.sync_locked(&ctx)).await;
                }
                self.keys_changed_elsewhere(ctx, *profile).await?;
                return Err(UnsupportedEncryption::KeysChanged.into());
            }
        };
        if let Some(record) = self.install_synced(ctx, keys, data) {
            let inner = Arc::clone(self);
            self.config
                .runtime
                .spawn_blocking(move || inner.store.save_account(&record))
                .await
                .map_err(Error::task)??;
        }
        self.persist_vault(ctx).await?;
        self.syncs.fetch_add(1, Ordering::Relaxed);
        self.set_offline(false);
        // Catches requests the websocket did not announce (it may be down or blocked by a proxy).
        self.spawn_auth_request_refresh();
        Ok(())
    }

    /// The keys were rotated, or the account upgraded to V2, on another device: the vault locks,
    /// and the record takes the new protected keys, so the next unlock with the master password
    /// uses (and verifies) them. A PIN or biometric unlock with the old key then fails as
    /// `KeysChanged` and is turned off.
    async fn keys_changed_elsewhere(self: &Arc<Self>, ctx: &Ctx, profile: Profile) -> Result<()> {
        let record = {
            let mut state = self.write_state();
            if state.epoch != ctx.epoch {
                return Ok(());
            }
            let Some(active) = state.active.as_mut().filter(|a| a.id == ctx.account_id) else {
                return Ok(());
            };
            if let Some(key) = profile.key {
                active.record.key = key;
            }
            active.record.private_key = profile.private_key;
            active.record.account_keys = profile.account_keys;
            active.record.clone()
        };
        tracing::warn!("the account keys changed on another device; locking");
        let id = record.id.clone();
        let inner = Arc::clone(self);
        self.config
            .runtime
            .spawn_blocking(move || inner.store.save_account(&record))
            .await
            .map_err(Error::task)??;
        self.lock_session();
        // A PIN protects the old user key, which can never open the account again.
        self.forget_pin(&id).await
    }

    /// Swaps in the new data; returns the account record when the protected keys or the verified
    /// state changed (a password change elsewhere), so offline unlock keeps working with the new
    /// password and the next unlock verifies the new state.
    fn install_synced(&self, ctx: &Ctx, keys: KeyRing, data: VaultData) -> Option<AccountRecord> {
        let (previous, ssh_changed, record) = {
            let mut state = self.write_state();
            if state.epoch != ctx.epoch {
                return None;
            }
            let active = state.active.as_mut()?;
            let unlocked = active.unlocked.as_mut()?;
            let digest = data.ssh_digest();
            let ssh_changed = digest != unlocked.ssh_digest;
            unlocked.ssh_digest = digest;
            let verified = active.record.verified.merged(keys.state());
            unlocked.keys = Arc::new(keys);
            let profile = &data.profile;
            let record = match &profile.key {
                Some(key)
                    if *key != active.record.key
                        || profile.private_key != active.record.private_key
                        || profile.account_keys != active.record.account_keys
                        || verified != active.record.verified =>
                {
                    active.record.key.clone_from(key);
                    active.record.private_key.clone_from(&profile.private_key);
                    active.record.account_keys.clone_from(&profile.account_keys);
                    active.record.verified = verified;
                    Some(active.record.clone())
                }
                _ => None,
            };
            let previous = std::mem::replace(&mut unlocked.data, data);
            unlocked.revision = unlocked.revision.wrapping_add(1);
            (previous, ssh_changed, record)
        };
        drop(previous);
        // Before the bump, so whoever reacts to it (the UI's status line) reads the new time.
        lock(&self.last_sync).insert(Arc::clone(&ctx.account_id), SystemTime::now());
        self.bump();
        if ssh_changed {
            self.bump_ssh();
        }
        record
    }

    /// Writes `vault.json` from the current in-memory state. The snapshot is taken under the
    /// store's write lock, so concurrent persists can only ever leave the newest one on disk.
    pub(crate) async fn persist_vault(self: &Arc<Self>, ctx: &Ctx) -> Result<()> {
        let inner = Arc::clone(self);
        let epoch = ctx.epoch;
        let id = Arc::clone(&ctx.account_id);
        self.config
            .runtime
            .spawn_blocking(move || -> Result<()> {
                let _writes = inner.store.lock_writes();
                let bytes = {
                    let state = inner.read_state();
                    if state.epoch != epoch {
                        return Ok(());
                    }
                    let Some(unlocked) = state.active.as_ref().and_then(|a| a.unlocked.as_ref())
                    else {
                        return Ok(());
                    };
                    unlocked.data.to_json()?
                };
                inner.store.save_vault_locked(&id, &bytes)
            })
            .await
            .map_err(Error::task)?
    }

    /// Runs `op` with a valid access token; on 401 refreshes once and retries. A network failure
    /// switches the vault to offline mode.
    pub(crate) async fn call<T, F, Fut>(self: &Arc<Self>, ctx: &Ctx, op: F) -> Result<T>
    where
        F: Fn(Arc<Client>, Zeroizing<String>) -> Fut,
        Fut: Future<Output = vk_api::Result<T>>,
    {
        if ctx.key_generation != self.key_generation.load(Ordering::SeqCst) {
            // Encrypted under the user key this account had before its upgrade to V2; sending it
            // would leave data no key opens any more.
            return Err(Error::Conflict);
        }
        let result = self.call_once_refreshed(ctx, op).await;
        if let Err(error) = &result
            && error.is_offline()
        {
            self.went_offline(ctx);
        }
        result
    }

    async fn call_once_refreshed<T, F, Fut>(self: &Arc<Self>, ctx: &Ctx, op: F) -> Result<T>
    where
        F: Fn(Arc<Client>, Zeroizing<String>) -> Fut,
        Fut: Future<Output = vk_api::Result<T>>,
    {
        let token = self.access_token(ctx, None).await?;
        match op(Arc::clone(&ctx.client), token.clone()).await {
            Err(vk_api::Error::Unauthorized) => {
                let fresh = self.access_token(ctx, Some(&token)).await?;
                Ok(op(Arc::clone(&ctx.client), fresh).await?)
            }
            other => Ok(other?),
        }
    }

    fn current_token(&self, ctx: &Ctx) -> Option<Zeroizing<String>> {
        let state = self.read_state();
        let active = state.active.as_ref().filter(|a| a.id == ctx.account_id)?;
        let token = active.token.as_ref()?;
        let margin = self.config.timings.token_refresh_margin;
        (token.expires_at > Instant::now() + margin).then(|| token.value.clone())
    }

    /// A cached token unless it is about to expire or the server just `rejected` it.
    pub(crate) async fn access_token(
        self: &Arc<Self>,
        ctx: &Ctx,
        rejected: Option<&Zeroizing<String>>,
    ) -> Result<Zeroizing<String>> {
        if rejected.is_none()
            && let Some(token) = self.current_token(ctx)
        {
            return Ok(token);
        }
        let _refreshing = self.token_lock.lock().await;
        if let Some(token) = self.current_token(ctx)
            && rejected.is_none_or(|rejected| **rejected != *token)
        {
            return Ok(token);
        }
        self.refresh(ctx).await
    }

    /// Reads the sealed refresh token. A file the current user key cannot open is discarded, and
    /// a missing key means the session is gone: both send the caller down the log-in-again path.
    fn stored_refresh_token(&self, id: &str, key: &str) -> Result<Zeroizing<Vec<u8>>> {
        match self.secrets.get(key) {
            Ok(Some(stored)) => Ok(stored),
            Ok(None) => Err(Error::Api(vk_api::Error::Unauthorized)),
            Err(error) if error.is_undecryptable() => {
                if let Some(stored) = self.reseal_retired_refresh_token(id, key) {
                    return Ok(stored);
                }
                // The user key rotated elsewhere; nothing can read this file again.
                self.secrets.delete(key).map_err(secret_error)?;
                Err(Error::Api(vk_api::Error::Unauthorized))
            }
            Err(error) if error.is_unreadable() => {
                // Kept on disk: the wrapper may come back; logging in again overwrites the file.
                tracing::warn!(%error, "the stored refresh token cannot be read; log in again");
                Err(Error::Api(vk_api::Error::Unauthorized))
            }
            Err(error) if error.is_locked() => {
                // Refresh runs only while unlocked, so this is a bug; treat it like a rejected
                // token instead of leaving the session half alive.
                tracing::error!(%error, "the sealed token store lost its key while unlocked");
                Err(Error::Api(vk_api::Error::Unauthorized))
            }
            Err(error) => Err(secret_error(error)),
        }
    }

    /// A refresh token still sealed under the V1 key this device upgraded the account from (it
    /// stopped before re-sealing it), sealed again under the current key.
    fn reseal_retired_refresh_token(&self, id: &str, key: &str) -> Option<Zeroizing<Vec<u8>>> {
        let (record, current) = {
            let state = self.read_state();
            let active = state.active.as_ref().filter(|active| &*active.id == id)?;
            let current = active.unlocked.as_ref()?.keys.user_key_copy().ok()?;
            (active.record.clone(), current)
        };
        let retired = super::upgrade::retired_user_key(&record, &current)?;
        let _secrets = lock(&self.refresh_secret);
        self.secrets
            .provide_key(id, retired.to_bytes().as_slice())
            .ok()?;
        let stored = self.secrets.get(key);
        if let Err(error) = self.secrets.provide_key(id, current.to_bytes().as_slice()) {
            tracing::error!(%error, "the sealed token store kept the old key");
            return None;
        }
        let stored = stored.ok().flatten()?;
        if let Err(error) = self.secrets.set(key, &stored) {
            tracing::warn!(%error, "the refresh token stays sealed under the old key");
        }
        Some(stored)
    }

    /// A refresh token the server rejects is deleted: the user has to log in again.
    async fn refresh(self: &Arc<Self>, ctx: &Ctx) -> Result<Zeroizing<String>> {
        let key: Arc<str> = Arc::from(refresh_token_key(&ctx.account_id));
        let stored = {
            let key = Arc::clone(&key);
            let id = Arc::clone(&ctx.account_id);
            self.blocking(move |inner| inner.stored_refresh_token(&id, &key))
                .await??
        };
        let refresh = std::str::from_utf8(&stored)
            .map_err(|_| Error::protocol("the stored refresh token is not text"))?;
        let response = match ctx.client.refresh(refresh).await {
            Ok(response) => response,
            Err(vk_api::Error::Unauthorized) => {
                self.blocking(move |inner| inner.secrets.delete(&key))
                    .await?
                    .map_err(secret_error)?;
                return Err(Error::Api(vk_api::Error::Unauthorized));
            }
            Err(error) => return Err(error.into()),
        };
        let access = Zeroizing::new(response.access_token);
        if let Some(rotated) = response.refresh_token.map(Zeroizing::new)
            && rotated.as_bytes() != stored.as_slice()
        {
            let account_id = Arc::clone(&ctx.account_id);
            self.blocking(move |inner| inner.store_rotated(&account_id, &key, &stored, &rotated))
                .await??;
        }
        self.install_token(ctx, &access, response.expires_in);
        Ok(access)
    }

    /// Lock clears the token, so a refresh that was in flight when the vault locked (or the
    /// session changed) must not put a live bearer token back.
    pub(super) fn install_token(&self, ctx: &Ctx, access: &Zeroizing<String>, expires_in: u64) {
        let mut state = self.write_state();
        if state.epoch != ctx.epoch {
            return;
        }
        if let Some(active) = state
            .active
            .as_mut()
            .filter(|a| a.id == ctx.account_id && a.unlocked.is_some())
        {
            active.token = Some(AccessToken {
                value: access.clone(),
                expires_at: token_expiry(expires_in),
            });
        }
    }

    /// Log out drops the account from the index before it takes `refresh_secret` to wipe the
    /// secrets, and a new login stores a different token under that lock, so a refresh that raced
    /// either must not write its rotated token back. The state lock is held only for the index
    /// check, never across keychain calls.
    fn store_rotated(
        &self,
        account_id: &str,
        key: &str,
        used: &[u8],
        rotated: &Zeroizing<String>,
    ) -> Result<()> {
        let _secrets = lock(&self.refresh_secret);
        if self.read_state().index.find(account_id).is_none() {
            return Ok(());
        }
        let current = self.secrets.get(key).map_err(secret_error)?;
        if current.is_none_or(|current| current.as_slice() != used) {
            return Ok(());
        }
        self.secrets
            .set(key, rotated.as_bytes())
            .map_err(secret_error)
    }

    pub(crate) fn set_offline(&self, offline: bool) {
        let changed = self.offline.send_if_modified(|current| {
            let changed = *current != offline;
            *current = offline;
            changed
        });
        if changed {
            self.bump();
        }
    }

    pub(crate) fn went_offline(self: &Arc<Self>, ctx: &Ctx) {
        // The socket died with the network; the probe restarts it once the server answers.
        self.websocket_connected.store(false, Ordering::SeqCst);
        self.set_offline(true);
        self.ensure_probe(ctx.epoch, false);
    }
}

/// Verifies the account state of the response with the in-memory user key before anything is
/// built from it, so a key change elsewhere is recognised before an organization key fails to
/// open with the new private key.
fn build_synced(response: SyncResponse, previous: &KeyRing) -> Result<Synced> {
    let user_key = previous.user_key_copy()?;
    let profile = &response.profile;
    let verified = match verify_account_state(
        &user_key,
        profile.private_key.as_deref(),
        profile.account_keys.as_ref(),
        previous.state(),
    ) {
        Ok(verified) => verified,
        Err(Error::UnsupportedEncryption(UnsupportedEncryption::KeysChanged)) => {
            return Ok(Synced::KeysChanged(Box::new(response.profile)));
        }
        Err(error) => return Err(error),
    };
    let keys = KeyRing::build(
        user_key,
        profile.private_key.as_deref(),
        &profile.organizations,
        Some(previous),
    )?
    .with_state(verified);
    let data = VaultData::build(response, &keys);
    Ok(Synced::Fresh(Box::new((keys, data))))
}
