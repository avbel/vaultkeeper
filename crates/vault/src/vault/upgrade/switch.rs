//! Moving the unlocked session and the local record to the upgraded user key, and re-sealing
//! what this device keeps under the user key.

use std::sync::{Arc, atomic::Ordering};

use vk_crypto::SymmetricKey;

use super::super::{Ctx, Inner, lock, secret_error};
use crate::{
    Error, Result,
    keys::{KeyRing, copy_key, decrypt_text, encrypt_text},
    secrets::refresh_token_key,
    store::AccountRecord,
    upgrade::Switch,
    util::unix_now,
};

impl Inner {
    /// Puts the new key in the session and the record. Fails only before the session switched
    /// (it was locked meanwhile); once it did, re-sealing only logs a failure, as the stored
    /// token still opens what stayed under the old key. Holds `token_lock`, so no refresh reads
    /// the sealed refresh token half-way.
    pub(in crate::vault) async fn switch_to(
        self: &Arc<Self>,
        ctx: &Ctx,
        switch: Switch,
    ) -> Result<()> {
        let Switch {
            user_key,
            master_key_wrapped,
            private_key,
            account_keys,
            verified,
            token,
        } = switch;
        let old_key = ctx.keys.user_key_copy()?;
        let organizations =
            self.read_unlocked(|_, unlocked| Ok(unlocked.data.profile.organizations.clone()))?;
        let ring = KeyRing::build(
            copy_key(&user_key)?,
            Some(&private_key),
            &organizations,
            Some(&ctx.keys),
        )?
        .with_state(verified)
        // The vault in memory and in `vault.json` stays under the old key until the next sync.
        .with_retired(Some(copy_key(&old_key)?));
        let _refreshing = self.token_lock.lock().await;
        let record = {
            let mut state = self.write_state();
            if state.epoch != ctx.epoch {
                return Err(Error::Locked);
            }
            let active = state
                .active
                .as_mut()
                .filter(|active| active.id == ctx.account_id)
                .ok_or(Error::Locked)?;
            let unlocked = active.unlocked.as_mut().ok_or(Error::Locked)?;
            unlocked.keys = Arc::new(ring);
            unlocked.revision = unlocked.revision.wrapping_add(1);
            active.record.key = master_key_wrapped;
            active.record.private_key = Some(private_key);
            active.record.account_keys = Some(account_keys);
            active.record.verified = active.record.verified.merged(verified);
            active.record.upgrade_token = Some(token);
            active.record.upgraded_at = Some(unix_now());
            // The upgrade was built with the master password, which opened the old key: that
            // confirms a device login. Its commitment would never match the new key.
            active.record.unconfirmed_key = None;
            self.key_generation.fetch_add(1, Ordering::SeqCst);
            active.record.clone()
        };
        let inner = Arc::clone(self);
        let persisted = self
            .config
            .runtime
            .spawn_blocking(move || inner.persist_switch(&record, &old_key, &user_key))
            .await;
        if let Err(error) = persisted {
            tracing::warn!(%error, "saving the upgraded keys stopped");
        }
        self.bump();
        Ok(())
    }

    /// Each step on its own: what fails stays under the old key, which the token still opens.
    fn persist_switch(
        &self,
        record: &AccountRecord,
        old_key: &SymmetricKey,
        new_key: &SymmetricKey,
    ) {
        if let Err(error) = self.store.save_account(record) {
            tracing::warn!(%error, "the upgraded keys were not saved; the next unlock finishes it");
        }
        if let Err(error) = self.reseal_refresh_token(&record.id, new_key) {
            tracing::warn!(%error, "the refresh token stays sealed under the old key");
        }
        if let Err(error) = self.reseal_backup_password(&record.id, old_key, new_key) {
            tracing::warn!(%error, "the backup password stays sealed under the old key");
        }
    }

    fn reseal_refresh_token(&self, id: &str, new_key: &SymmetricKey) -> Result<()> {
        let _secrets = lock(&self.refresh_secret);
        let key = refresh_token_key(id);
        let refresh = self.secrets.get(&key).map_err(secret_error)?;
        self.secrets
            .provide_key(id, new_key.to_bytes().as_slice())
            .map_err(secret_error)?;
        if let Some(refresh) = refresh {
            self.secrets.set(&key, &refresh).map_err(secret_error)?;
        }
        Ok(())
    }

    /// A backup that runs right now may save its state over this one; reading the password
    /// falls back to the old key ([`super::retired_user_key`]) for that case.
    fn reseal_backup_password(
        &self,
        id: &str,
        old_key: &SymmetricKey,
        new_key: &SymmetricKey,
    ) -> Result<()> {
        let mut state = self.store.load_backup(id)?;
        let Some(sealed) = state.password.as_deref() else {
            return Ok(());
        };
        let password = decrypt_text(Some(sealed), old_key)?;
        state.password = Some(encrypt_text(&password, new_key)?);
        self.store.save_backup(id, &state)
    }
}
