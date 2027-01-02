//! Changing the account's master password, and asking a server for its hint.
//!
//! The user key stays as it is and is only wrapped again under the new master key, so the cached
//! vault, PIN and biometric unlock keep working. The server ends every session of the account
//! with the change, so this device signs in again with the new password right away.

use std::sync::Arc;

use vk_api::{
    Client, LoginOutcome, MasterPasswordChange as Request,
    key_rotation::MasterPasswordUnlockData,
    models::{KdfParams, SyncResponse},
};
use vk_crypto::{EncString, MasterKey, SymmetricKey};
use zeroize::Zeroizing;

use super::{Ctx, Inner, lock, secret_error, session::Grant, upgrade::is_answered};
use crate::{
    Error, Result, UnsupportedEncryption,
    account_state::verify_account_state,
    error::wrong_key_as_invalid_password,
    keys::parse,
    model::{MasterPasswordChange, PasswordChanged, PasswordHint},
    secrets::refresh_token_key,
    store::{AccountRecord, KdfRecord},
};

/// The change as the server gets it, and what this device keeps of it.
struct Prepared {
    current_hash: Zeroizing<String>,
    new_hash: Zeroizing<String>,
    salt: String,
    kdf: KdfRecord,
    wrapped_user_key: String,
    user_key_id: Option<String>,
}

impl Inner {
    /// Works in any session state and changes nothing.
    pub(crate) async fn request_password_hint(
        &self,
        server: url::Url,
        email: &str,
    ) -> Result<PasswordHint> {
        let client =
            Client::with_timeouts(server, self.config.device.clone(), self.config.timings.http)?;
        Ok(match client.request_password_hint(email.trim()).await? {
            Some(hint) => PasswordHint::Shown(hint),
            None => PasswordHint::Emailed,
        })
    }

    /// Holds `sync_lock`, so no sync or V2 upgrade replaces the user key while it is wrapped
    /// again, and `token_lock`, so no request that meets the ended session spends (and deletes)
    /// the old refresh token after the new one was stored.
    pub(crate) async fn change_master_password(
        self: &Arc<Self>,
        change: MasterPasswordChange,
    ) -> Result<PasswordChanged> {
        let _serial = self.sync_lock.lock().await;
        let ctx = self.writable_ctx()?;
        let sync = self
            .call(
                &ctx,
                |client, token| async move { client.sync(&token).await },
            )
            .await?;
        let prepared = self.prepare_password_change(&ctx, sync, &change).await?;
        let request = Request {
            current_hash: &prepared.current_hash,
            new_hash: &prepared.new_hash,
            hint: change.hint.trim(),
            unlock: MasterPasswordUnlockData {
                salt: prepared.salt.clone(),
                kdf: prepared.kdf.to_params(),
                master_key_wrapped_user_key: prepared.wrapped_user_key.clone(),
                contained_key_id: prepared.user_key_id.clone(),
            },
        };
        let token = self.access_token(&ctx, None).await?;
        let _refreshing = self.token_lock.lock().await;
        let sent = ctx.client.change_master_password(&token, &request).await;
        match sent.map_err(Error::from) {
            Ok(()) => {
                self.keep_new_password(&ctx, &prepared).await;
                let grant = self.sign_in_again(&ctx, &prepared.new_hash).await;
                Ok(self.session_after_change(&ctx, grant).await)
            }
            Err(error) if is_answered(&error) || never_sent(&error) => Err(error),
            Err(error) => {
                // No answer: the server may have saved the new password. Only it can tell.
                tracing::warn!(%error, "the password change was not answered; trying the new one");
                let grant = self.sign_in_again(&ctx, &prepared.new_hash).await;
                if grant.is_err() {
                    return Err(Error::PasswordChangeUnconfirmed);
                }
                self.keep_new_password(&ctx, &prepared).await;
                Ok(self.session_after_change(&ctx, grant).await)
            }
        }
    }

    /// Checks the current password against the key the server holds now, and derives what the
    /// change sends. Nothing is sent when the account's keys changed elsewhere: wrapping this
    /// session's key then would lock the account out of its own data.
    async fn prepare_password_change(
        &self,
        ctx: &Ctx,
        sync: SyncResponse,
        change: &MasterPasswordChange,
    ) -> Result<Prepared> {
        let user_key = ctx.keys.user_key_copy()?;
        verify_account_state(
            &user_key,
            sync.profile.private_key.as_deref(),
            sync.profile.account_keys.as_ref(),
            ctx.keys.state(),
        )?;
        let record = self.account_record(ctx)?;
        let unlock = sync
            .user_decryption
            .and_then(|decryption| decryption.master_password_unlock);
        let kdf = unlock
            .as_ref()
            .map_or(record.kdf, |unlock| KdfRecord::from_params(&unlock.kdf));
        if kdf.is_weaker_than(&record.kdf) {
            return Err(Error::KdfDowngrade);
        }
        let wrapped = unlock
            .as_ref()
            .and_then(|unlock| unlock.wrapped_user_key().map(str::to_owned))
            .or(sync.profile.key)
            .ok_or(Error::protocol("the server sent no user key"))?;
        let (current, new) = (change.current.clone(), change.new.clone());
        self.config
            .runtime
            .spawn_blocking(move || {
                prepare(&record.email, kdf, &wrapped, &user_key, &current, &new)
            })
            .await
            .map_err(Error::task)?
    }

    fn account_record(&self, ctx: &Ctx) -> Result<AccountRecord> {
        self.read_state()
            .active
            .as_ref()
            .filter(|active| active.id == ctx.account_id)
            .map(|active| active.record.clone())
            .ok_or(Error::Locked)
    }

    /// From here on the new password opens the cached vault. Also when the vault was locked
    /// meanwhile. A failed write only logs: the password is changed, and the next sync writes the
    /// record again.
    async fn keep_new_password(self: &Arc<Self>, ctx: &Ctx, prepared: &Prepared) {
        let record = {
            let mut state = self.write_state();
            let Some(active) = state
                .active
                .as_mut()
                .filter(|active| active.id == ctx.account_id)
            else {
                return;
            };
            active.record.key.clone_from(&prepared.wrapped_user_key);
            active.record.kdf = prepared.kdf;
            active.record.clone()
        };
        let saved = self
            .blocking(move |inner| inner.store.save_account(&record))
            .await;
        if let Err(error) = saved.flatten() {
            tracing::warn!(%error, "the new password's key was not saved on this device");
        }
    }

    /// `Ok` means the server took the new password, even when it asks for a second factor.
    async fn sign_in_again(self: &Arc<Self>, ctx: &Ctx, hash: &str) -> Result<Grant> {
        let record = self.account_record(ctx)?;
        let (factor, used_remembered, known_id) = self
            .remembered_factor(&record.server, &record.email, None)
            .await?;
        let outcome: LoginOutcome = ctx
            .client
            .login(&record.email, hash, factor.as_ref(), None)
            .await?;
        self.after_grant(outcome, used_remembered, known_id.as_deref())
            .await
    }

    async fn session_after_change(
        self: &Arc<Self>,
        ctx: &Ctx,
        grant: Result<Grant>,
    ) -> PasswordChanged {
        let kept = match grant {
            Ok(Grant::Tokens(tokens)) => {
                let stored = self
                    .store_new_refresh_token(ctx, tokens.refresh.clone())
                    .await;
                if stored.is_ok() {
                    self.install_token(ctx, &tokens.access, tokens.expires_in);
                }
                stored
            }
            Ok(Grant::Step(_)) => return PasswordChanged::LoginNeeded,
            Err(error) => Err(error),
        };
        match kept {
            Ok(()) => {
                self.request_sync();
                PasswordChanged::SignedIn
            }
            Err(error) => {
                tracing::warn!(%error, "the password changed, but this device must log in again");
                PasswordChanged::LoginNeeded
            }
        }
    }

    /// Nothing is stored for an account logged out meanwhile: the log out takes it from the index
    /// before it wipes the secrets under `refresh_secret`.
    async fn store_new_refresh_token(
        self: &Arc<Self>,
        ctx: &Ctx,
        refresh: Option<Zeroizing<String>>,
    ) -> Result<()> {
        let id = Arc::clone(&ctx.account_id);
        let refresh = refresh.ok_or(Error::protocol("the server sent no refresh token"))?;
        self.blocking(move |inner| {
            let _secrets = lock(&inner.refresh_secret);
            if inner.read_state().index.find(&id).is_none() {
                return Err(Error::LoggedOut);
            }
            inner
                .secrets
                .set(&refresh_token_key(&id), refresh.as_bytes())
                .map_err(secret_error)
        })
        .await?
    }
}

/// Runs the KDF for both passwords (blocking pool).
fn prepare(
    email: &str,
    kdf: KdfRecord,
    wrapped_user_key: &str,
    user_key: &SymmetricKey,
    current: &str,
    new: &str,
) -> Result<Prepared> {
    let params = kdf.to_kdf()?;
    let current_master = MasterKey::derive(current.as_bytes(), email, &params)?;
    let opened = current_master
        .decrypt_user_key(&parse(wrapped_user_key)?)
        .map_err(wrong_key_as_invalid_password)?;
    if opened.to_bytes() != user_key.to_bytes() {
        return Err(UnsupportedEncryption::KeysChanged.into());
    }
    let new_master = MasterKey::derive(new.as_bytes(), email, &params)?;
    Ok(Prepared {
        current_hash: Zeroizing::new(current_master.server_hash(current.as_bytes())),
        new_hash: Zeroizing::new(new_master.server_hash(new.as_bytes())),
        salt: email.trim().to_lowercase(),
        kdf,
        wrapped_user_key: EncString::wrap_key(user_key, &new_master.stretch())?.to_string(),
        user_key_id: user_key.key_id().map(ToString::to_string),
    })
}

/// The request never reached the server, so nothing changed.
fn never_sent(error: &Error) -> bool {
    match error {
        Error::Api(vk_api::Error::Http(error)) => error.is_connect() || error.is_builder(),
        Error::Api(vk_api::Error::Tls(_)) => true,
        _ => false,
    }
}

impl KdfRecord {
    fn from_params(params: &KdfParams) -> Self {
        Self {
            kind: params.kdf_type,
            iterations: params.iterations,
            memory_mib: params.memory,
            parallelism: params.parallelism,
        }
    }

    const fn to_params(self) -> KdfParams {
        KdfParams {
            kdf_type: self.kind,
            iterations: self.iterations,
            memory: self.memory_mib,
            parallelism: self.parallelism,
        }
    }
}
