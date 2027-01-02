//! Login, unlock, lock and account switching: the LoggedOut → Locked → Unlocked machine.

use std::{
    sync::Arc,
    time::{Duration, SystemTime},
};

use tokio::time::Instant;
use url::Url;
use vk_api::{
    Client, LoginOutcome, TwoFactorProvider, TwoFactorToken,
    models::{Cipher, Profile, SyncResponse, TokenResponse},
};
use vk_crypto::{MasterKey, SymmetricKey};
use zeroize::Zeroizing;

use super::{
    AccessToken, Active, Inner, Unlocked, lock, locked_active, secret_error,
    upgrade::{retire_old_upgrade_token, retired_user_key, upgraded_key},
};
use crate::{
    DeviceLoginProblem, Error, Result, UnsupportedEncryption,
    account_state::verify_account_state,
    error::wrong_key_as_invalid_password,
    index::VaultData,
    keys::{KeyRing, copy_key, decrypt_text, parse},
    model::{AccountView, LoginRequest, LoginStep, SessionState, TwoFactorAnswer},
    passthrough::is_keyed,
    secrets::{refresh_token_key, remember_token_key},
    store::{AccountRecord, IndexEntry, KdfRecord, KnownState, key_commitment, same_server},
    util::unix_now,
};

/// Vaultwarden and the official server both answer a wrong master password with this text.
const WRONG_PASSWORD_MESSAGE: &str = "username or password is incorrect";

/// How long the typed password and derived key wait for the 2FA / new-device round.
const PENDING_LOGIN_TTL: Duration = Duration::from_mins(10);

/// Kept between the password round and the 2FA / new-device round, so the KDF runs once.
pub(crate) struct PendingLogin {
    server: Url,
    email: String,
    password: Zeroizing<String>,
    hash: Zeroizing<String>,
    master_key: MasterKey,
    kdf: KdfRecord,
    client: Arc<Client>,
    created: Instant,
}

impl PendingLogin {
    fn expired(&self) -> bool {
        self.created.elapsed() >= PENDING_LOGIN_TTL
    }

    fn matches(&self, request: &LoginRequest) -> bool {
        self.server == request.server
            && self.email.eq_ignore_ascii_case(request.email.trim())
            && *self.password == *request.password
    }
}

/// Where a new login's account lives; the password and the device flow both supply it.
pub(super) struct NewAccount<'a> {
    pub server: &'a Url,
    pub kdf: KdfRecord,
    pub client: &'a Arc<Client>,
    /// The user key came from the approving device through the server, not from the password.
    pub approved_by_device: bool,
}

/// A password grant either produced tokens or needs another round.
pub(super) enum Grant {
    Tokens(LoginTokens),
    Step(LoginStep),
}

pub(super) struct LoginTokens {
    pub(super) access: Zeroizing<String>,
    pub(super) expires_in: u64,
    pub(super) refresh: Option<Zeroizing<String>>,
    key: Option<String>,
    private_key: Option<String>,
    remember: Option<Zeroizing<String>>,
}

impl From<TokenResponse> for LoginTokens {
    fn from(token: TokenResponse) -> Self {
        let TokenResponse {
            access_token,
            expires_in,
            refresh_token,
            key,
            private_key,
            two_factor_token,
        } = token;
        Self {
            access: Zeroizing::new(access_token),
            expires_in,
            refresh: refresh_token.map(Zeroizing::new),
            key,
            private_key,
            remember: two_factor_token.map(Zeroizing::new),
        }
    }
}

/// The server controls `expires_in`; an unbounded value would overflow `Instant` and abort.
const MAX_TOKEN_LIFETIME: Duration = Duration::from_hours(24);

pub(crate) fn token_expiry(expires_in: u64) -> Instant {
    let lifetime = Duration::from_secs(expires_in).min(MAX_TOKEN_LIFETIME);
    Instant::now() + lifetime
}

impl Inner {
    pub(crate) fn session_state(&self) -> SessionState {
        let state = self.read_state();
        match &state.active {
            None => SessionState::LoggedOut,
            Some(active) => {
                let server = active.record.server.clone();
                let email = active.record.email.clone();
                if active.unlocked.is_some() {
                    SessionState::Unlocked { server, email }
                } else {
                    SessionState::Locked { server, email }
                }
            }
        }
    }

    pub(crate) fn account_views(&self) -> Vec<AccountView> {
        let state = self.read_state();
        state
            .index
            .accounts
            .iter()
            .map(|entry| {
                let record = state
                    .active
                    .as_ref()
                    .filter(|active| *active.id == entry.id)
                    .map(|active| &active.record);
                AccountView {
                    id: Arc::from(entry.id.as_str()),
                    server: entry.server.clone(),
                    email: Arc::from(entry.email.as_str()),
                    active: record.is_some(),
                    logged_in: true,
                    pin_unlock: record.is_some_and(|record| record.pin_unlock),
                    encryption: record.map(|record| record.verified.into()),
                }
            })
            .collect()
    }

    /// The typed password and derived key outlive this call only while the server waits for a
    /// second round; after an error (often the real password with a typo) they are wiped at once.
    pub(crate) async fn login(
        self: &Arc<Self>,
        request: LoginRequest,
        two_factor: Option<TwoFactorAnswer>,
        new_device_otp: Option<String>,
    ) -> Result<LoginStep> {
        let step = self.login_round(request, two_factor, new_device_otp).await;
        if !matches!(
            step,
            Ok(LoginStep::TwoFactorRequired { .. } | LoginStep::NewDeviceOtpRequired)
        ) {
            self.clear_pending();
        }
        step
    }

    /// A remember token the current key cannot open (DPAPI profile reset, key rotation) is only a
    /// convenience: drop the file and fall back to a fresh two-factor prompt. One that is only
    /// unreadable for now (its wrapper is missing) is kept and skipped; the next successful
    /// two-factor login overwrites it.
    async fn read_remember_token(
        self: &Arc<Self>,
        user_id: &str,
    ) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let key = remember_token_key(user_id);
        self.blocking(move |inner| match inner.secrets.get(&key) {
            Err(error) if error.is_undecryptable() => {
                inner.secrets.delete(&key).map_err(secret_error)?;
                Ok(None)
            }
            Err(error) if error.is_unreadable() => {
                tracing::warn!(%error, "the remembered two-factor token cannot be read; asking again");
                Ok(None)
            }
            other => other.map_err(secret_error),
        })
        .await?
    }

    async fn login_round(
        self: &Arc<Self>,
        request: LoginRequest,
        two_factor: Option<TwoFactorAnswer>,
        new_device_otp: Option<String>,
    ) -> Result<LoginStep> {
        let pending = self.pending_login(&request).await?;
        let (factor, used_remembered, known_id) = self
            .remembered_factor(&request.server, &request.email, two_factor.as_ref())
            .await?;

        let outcome = pending
            .client
            .login(
                &pending.email,
                &pending.hash,
                factor.as_ref(),
                new_device_otp.as_deref().map(str::trim),
            )
            .await
            .map_err(login_error)?;
        match self
            .after_grant(outcome, used_remembered, known_id.as_deref())
            .await?
        {
            Grant::Tokens(tokens) => {
                let protected = tokens
                    .key
                    .clone()
                    .ok_or(Error::protocol("the server sent no user key"))?;
                let user_key = pending
                    .master_key
                    .decrypt_user_key(&parse(&protected)?)
                    .map_err(wrong_key_as_invalid_password)?;
                let account = NewAccount {
                    server: &pending.server,
                    kdf: pending.kdf,
                    client: &pending.client,
                    approved_by_device: false,
                };
                self.complete_login(&account, tokens, user_key).await?;
                self.upgrade_if_requested(pending.password.clone());
                Ok(LoginStep::Done)
            }
            Grant::Step(step) => Ok(step),
        }
    }

    /// The remembered two-factor token of a known account, unless the user answered a prompt.
    pub(super) async fn remembered_factor(
        self: &Arc<Self>,
        server: &Url,
        email: &str,
        two_factor: Option<&TwoFactorAnswer>,
    ) -> Result<(Option<TwoFactorToken>, bool, Option<String>)> {
        let known_id = {
            let state = self.read_state();
            state
                .index
                .find_by_login(server, email)
                .map(|entry| entry.id.clone())
        };
        let remembered = match (two_factor, &known_id) {
            (None, Some(id)) => self
                .read_remember_token(id)
                .await?
                .and_then(|token| String::from_utf8(token.to_vec()).ok())
                .map(Zeroizing::new),
            _ => None,
        };
        let factor = match (two_factor, &remembered) {
            (Some(answer), _) => Some(TwoFactorToken {
                provider: answer.provider,
                token: answer.code.trim().to_owned(),
                remember: answer.remember,
            }),
            (None, Some(token)) => Some(TwoFactorToken {
                provider: TwoFactorProvider::Remember,
                token: token.to_string(),
                remember: false,
            }),
            (None, None) => None,
        };
        Ok((factor, remembered.is_some(), known_id))
    }

    /// What a password grant's answer means for the login: tokens, or the next prompt.
    pub(super) async fn after_grant(
        self: &Arc<Self>,
        outcome: LoginOutcome,
        used_remembered: bool,
        known_id: Option<&str>,
    ) -> Result<Grant> {
        match outcome {
            LoginOutcome::Success(token) => Ok(Grant::Tokens((*token).into())),
            LoginOutcome::TwoFactorRequired {
                providers,
                webauthn,
                duo,
            } => {
                if used_remembered && let Some(id) = known_id {
                    // The server no longer honours it; asking again would loop.
                    let key = remember_token_key(id);
                    self.blocking(move |inner| inner.secrets.delete(&key))
                        .await?
                        .map_err(secret_error)?;
                }
                let offered = providers
                    .into_iter()
                    .filter(|provider| *provider != TwoFactorProvider::Remember)
                    .collect();
                Ok(Grant::Step(LoginStep::TwoFactorRequired {
                    providers: offered,
                    webauthn,
                    duo,
                }))
            }
            LoginOutcome::NewDeviceOtpRequired => Ok(Grant::Step(LoginStep::NewDeviceOtpRequired)),
        }
    }

    pub(crate) async fn send_email_code(&self) -> Result<()> {
        if let Some(sent) = self.send_device_email_code().await {
            return sent;
        }
        let pending = self.live_pending().ok_or(Error::LoggedOut)?;
        pending
            .client
            .send_email_login(&pending.email, &pending.hash)
            .await?;
        Ok(())
    }

    /// Reuses the KDF result of the previous round when server, email and password match.
    async fn pending_login(self: &Arc<Self>, request: &LoginRequest) -> Result<Arc<PendingLogin>> {
        if let Some(pending) = self.live_pending()
            && pending.matches(request)
        {
            return Ok(pending);
        }
        let client = Arc::new(Client::with_timeouts(
            request.server.clone(),
            self.config.device.clone(),
            self.config.timings.http,
        )?);
        let email = request.email.trim().to_owned();
        let prelogin = client.prelogin(&email).await?;
        let kdf = KdfRecord::from_prelogin(&prelogin);
        self.refuse_kdf_downgrade(&request.server, &email, &kdf)?;
        let password = request.password.clone();
        let (master_key, hash) = {
            let email = email.clone();
            let password = password.clone();
            self.config
                .runtime
                .spawn_blocking(move || -> Result<(MasterKey, Zeroizing<String>)> {
                    let master_key =
                        MasterKey::derive(password.as_bytes(), &email, &kdf.to_kdf()?)?;
                    let hash = Zeroizing::new(master_key.server_hash(password.as_bytes()));
                    Ok((master_key, hash))
                })
                .await
                .map_err(Error::task)??
        };
        let pending = Arc::new(PendingLogin {
            server: request.server.clone(),
            email,
            password,
            hash,
            master_key,
            kdf,
            client,
            created: Instant::now(),
        });
        self.remember_pending(Arc::clone(&pending), PENDING_LOGIN_TTL);
        Ok(pending)
    }

    /// `live_pending` only notices the TTL when asked, so a login abandoned at the 2FA prompt
    /// would keep the password and master key in memory until the next login, lock or exit.
    /// The timer holds only weak references: it must not keep either alive itself.
    fn remember_pending(self: &Arc<Self>, pending: Arc<PendingLogin>, ttl: Duration) {
        let deadline = pending.created + ttl;
        let stored = Arc::downgrade(&pending);
        *lock(&self.pending) = Some(pending);
        let inner = Arc::downgrade(self);
        self.config.runtime.spawn(async move {
            tokio::time::sleep_until(deadline).await;
            let Some(inner) = inner.upgrade() else {
                return;
            };
            let expired = {
                let mut current = lock(&inner.pending);
                // The weak reference keeps the allocation, so a newer login can't share its address.
                if current
                    .as_ref()
                    .is_some_and(|login| std::ptr::eq(Arc::as_ptr(login), stored.as_ptr()))
                {
                    current.take()
                } else {
                    None
                }
            };
            drop(expired);
        });
    }

    /// A hostile or compromised server could lower the KDF to make the hash it receives cheap to
    /// brute-force; the cached record of a known account is the reference.
    pub(super) fn refuse_kdf_downgrade(
        &self,
        server: &Url,
        email: &str,
        kdf: &KdfRecord,
    ) -> Result<()> {
        let known_id = {
            let state = self.read_state();
            state
                .index
                .find_by_login(server, email)
                .map(|entry| entry.id.clone())
        };
        let Some(id) = known_id else {
            return Ok(());
        };
        let cached = self.store.load_account(&id)?;
        if cached.is_some_and(|cached| kdf.is_weaker_than(&cached.kdf)) {
            return Err(Error::KdfDowngrade);
        }
        Ok(())
    }

    /// Saves the account a login produced and makes it the active, unlocked one. `user_key` came
    /// from the master key or from the approving device; `tokens.key` stays the master-key
    /// wrapped copy that later password unlocks read.
    pub(super) async fn complete_login(
        self: &Arc<Self>,
        account: &NewAccount<'_>,
        tokens: LoginTokens,
        user_key: SymmetricKey,
    ) -> Result<()> {
        let protected = tokens
            .key
            .clone()
            .ok_or(Error::protocol("the server sent no user key"))?;
        let sync = account.client.sync(&tokens.access).await?;
        // Canonicalize the id (lowercase, hyphenated) before it becomes a path or a secret-store
        // key, because APFS folds case and two spellings would otherwise be one account on disk.
        let id = canonical_user_id(&sync.profile.id)?;
        let existing = self.store.load_account(&id).ok().flatten();
        // A second server must not claim the user id of an account that belongs to another
        // server: it would take over that account's local record and, on macOS, its refresh
        // token. A legitimate email change on the same server keeps the id, so only the server
        // is compared.
        if let Some(known) = &existing
            && !same_server(&known.server, account.server)
        {
            return Err(Error::OtherServer(known.server.to_string()));
        }
        let kept_upgrade = self.store.kept_upgrade_token(&id).unwrap_or_else(|error| {
            tracing::warn!(%error, "the kept upgrade token can't be read");
            None
        });
        let unfinished_upgrade = existing
            .as_ref()
            .filter(|record| record.upgraded_at.is_none())
            .and_then(|record| record.upgrade_token.clone())
            .into_iter()
            .chain(kept_upgrade)
            .find(|token| upgraded_key(&user_key, token).is_some());
        let (settings, pin_unlock, known) =
            existing.map_or_default(|known| (known.settings, known.pin_unlock, known.verified));
        let private_key = tokens
            .private_key
            .clone()
            .or_else(|| sync.profile.private_key.clone());
        // Nothing is saved, and no key handed out, before the state the server sent checks out.
        let (user_key, verified) = {
            let private_key = private_key.clone();
            let account_keys = sync.profile.account_keys.clone();
            self.config
                .runtime
                .spawn_blocking(move || -> Result<(SymmetricKey, KnownState)> {
                    let verified = verify_account_state(
                        &user_key,
                        private_key.as_deref(),
                        account_keys.as_ref(),
                        known,
                    )
                    .map_err(login_state_error)?;
                    Ok((user_key, verified))
                })
                .await
                .map_err(Error::task)??
        };
        if account.approved_by_device && opens_no_personal_item(&user_key, &sync)? {
            return Err(Error::DeviceLogin(DeviceLoginProblem::WrongKey));
        }
        self.store.account_dir(&id)?;
        // The refresh token is sealed under the user key, so the store needs it before
        // `store_login_secrets` writes the token.
        self.secrets
            .provide_key(&id, user_key.to_bytes().as_slice())
            .map_err(secret_error)?;
        let record = AccountRecord {
            id: id.clone(),
            server: account.server.clone(),
            email: sync.profile.email.clone(),
            kdf: account.kdf,
            key: protected,
            private_key,
            settings,
            pin_unlock,
            account_keys: sync.profile.account_keys.clone(),
            verified: known.merged(verified),
            // Writes wait, and the upgrade retries after this login (`upgrade_if_requested`).
            upgrade_token: unfinished_upgrade,
            upgraded_at: None,
            unconfirmed_key: account
                .approved_by_device
                .then(|| key_commitment(&user_key)),
        };

        let (keys, data) = self
            .save_new_account(record.clone(), user_key, sync)
            .await?;
        if let Err(error) = self.store.forget_upgrade_token(&id) {
            tracing::warn!(%error, "the kept upgrade token stays on disk");
        }
        self.store_login_secrets(&id, &tokens).await?;
        let token = AccessToken {
            value: tokens.access,
            expires_at: token_expiry(tokens.expires_in),
        };
        // The login's own sync counts; set before the activation's bump, which the UI reacts to.
        lock(&self.last_sync).insert(Arc::from(id.as_str()), SystemTime::now());
        self.activate_logged_in(
            record,
            Arc::clone(account.client),
            token,
            Unlocked::new(keys, data),
        )
    }

    /// Decrypts the first sync and writes `account.json` + `vault.json` (blocking pool).
    async fn save_new_account(
        self: &Arc<Self>,
        record: AccountRecord,
        user_key: SymmetricKey,
        sync: SyncResponse,
    ) -> Result<(KeyRing, VaultData)> {
        let inner = Arc::clone(self);
        self.config
            .runtime
            .spawn_blocking(move || -> Result<(KeyRing, VaultData)> {
                let keys = KeyRing::build(
                    user_key,
                    record.private_key.as_deref(),
                    &sync.profile.organizations,
                    None,
                )?
                .with_state(record.verified);
                let data = VaultData::build(sync, &keys);
                inner.store.create_account(&record)?;
                let bytes = data.to_json()?;
                let _writes = inner.store.lock_writes();
                inner.store.save_vault_locked(&record.id, &bytes)?;
                Ok((keys, data))
            })
            .await
            .map_err(Error::task)?
    }

    async fn store_login_secrets(self: &Arc<Self>, id: &str, tokens: &LoginTokens) -> Result<()> {
        let id = id.to_owned();
        let refresh = tokens.refresh.clone();
        let remember = tokens.remember.clone();
        self.blocking(move |inner| -> Result<()> {
            if let Some(refresh) = &refresh {
                let _secrets = lock(&inner.refresh_secret);
                inner
                    .secrets
                    .set(&refresh_token_key(&id), refresh.as_bytes())
                    .map_err(secret_error)?;
            }
            if let Some(remember) = &remember {
                inner
                    .secrets
                    .set(&remember_token_key(&id), remember.as_bytes())
                    .map_err(secret_error)?;
            }
            Ok(())
        })
        .await?
    }

    /// Makes the freshly logged-in account the active, unlocked one; the previous account (if
    /// any) is locked by dropping its session.
    fn activate_logged_in(
        self: &Arc<Self>,
        record: AccountRecord,
        client: Arc<Client>,
        token: AccessToken,
        unlocked: Unlocked,
    ) -> Result<()> {
        let id = record.id.clone();
        let entry = IndexEntry {
            id: id.clone(),
            server: record.server.clone(),
            email: record.email.clone(),
        };
        let active = Active {
            id: Arc::from(id.as_str()),
            record,
            client,
            token: Some(token),
            unlocked: Some(unlocked),
        };
        let (previous, index, epoch) = {
            let mut state = self.write_state();
            state.epoch += 1;
            state.index.touch(entry);
            state
                .unlocked_at
                .insert(Arc::clone(&active.id), SystemTime::now());
            let previous = state.active.replace(active);
            (previous, state.index.clone(), state.epoch)
        };
        drop(self.stop_background());
        if let Some(previous) = previous {
            // Re-logging into the same account keeps the key just provided; another account's
            // sealed tokens must not stay readable behind its back.
            let forget = *previous.id != *id;
            let previous_id = Arc::clone(&previous.id);
            drop(previous);
            if forget {
                self.secrets.forget_key(&previous_id);
            }
        }
        self.clear_pending();
        self.set_offline(false);
        self.store.save_index(&index)?;
        self.bump();
        self.bump_ssh();
        self.start_background(epoch);
        Ok(())
    }

    pub(crate) async fn unlock_with_password(
        self: &Arc<Self>,
        password: Zeroizing<String>,
    ) -> Result<()> {
        let Some((epoch, record)) = self.locked_record()? else {
            return Ok(());
        };
        let user_key = self.derive_user_key(&record, password.clone()).await?;
        // Before the account-state check, which would report a server-made state as changed keys.
        confirm_key(&record, &user_key)?;
        let inner = Arc::clone(self);
        self.config
            .runtime
            .spawn_blocking(move || {
                inner.install_unlocked(epoch, &record, user_key)?;
                inner.key_confirmed(&record)
            })
            .await
            .map_err(Error::task)??;
        self.upgrade_if_requested(password);
        Ok(())
    }

    pub(crate) fn unlock_with_user_key(self: &Arc<Self>, user_key: &[u8]) -> Result<()> {
        let Some((epoch, record)) = self.locked_record()? else {
            return Ok(());
        };
        let key = SymmetricKey::from_bytes(user_key).map_err(|_| Error::InvalidPassword)?;
        self.install_unlocked(epoch, &record, key)
    }

    pub(crate) async fn verify_master_password(
        self: &Arc<Self>,
        password: Zeroizing<String>,
    ) -> Result<bool> {
        let (epoch, record) = {
            let state = self.read_state();
            let record = state
                .active
                .as_ref()
                .ok_or(Error::LoggedOut)?
                .record
                .clone();
            (state.epoch, record)
        };
        match self.derive_user_key(&record, password).await {
            Ok(user_key) => {
                if let Err(error) = confirm_key(&record, &user_key) {
                    self.lock_session();
                    return Err(error);
                }
                self.blocking(move |inner| inner.key_confirmed(&record))
                    .await??;
                *lock(&self.password_verified) = Some((epoch, Instant::now()));
                Ok(true)
            }
            Err(Error::InvalidPassword) => Ok(false),
            Err(other) => Err(other),
        }
    }

    /// The key for a PIN or biometric unlock to keep. An unconfirmed one is refused: it would
    /// outlive the password unlock that exposes it.
    pub(crate) fn user_key(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.refuse_unconfirmed_key()?;
        self.read_unlocked(|_, unlocked| Ok(unlocked.keys.user().to_bytes()))
    }

    /// Fails while the user key came from a device login and no master password confirmed it.
    pub(super) fn refuse_unconfirmed_key(&self) -> Result<()> {
        self.read_unlocked(|active, _| match active.record.unconfirmed_key {
            Some(_) => Err(Error::DeviceLogin(DeviceLoginProblem::Unconfirmed)),
            None => Ok(()),
        })
    }

    /// Lets the session write again after [`confirm_key`] accepted `checked`'s key.
    fn key_confirmed(&self, checked: &AccountRecord) -> Result<()> {
        if checked.unconfirmed_key.is_none() {
            return Ok(());
        }
        let record = {
            let mut state = self.write_state();
            let active = state.active.as_mut().ok_or(Error::LoggedOut)?;
            // A new login in the meantime brought a key of its own.
            if active.record.id != checked.id
                || active.record.unconfirmed_key != checked.unconfirmed_key
            {
                return Ok(());
            }
            active.record.unconfirmed_key = None;
            active.record.clone()
        };
        self.store.save_account(&record)
    }

    /// `None` when already unlocked.
    pub(super) fn locked_record(&self) -> Result<Option<(u64, AccountRecord)>> {
        let state = self.read_state();
        let active = state.active.as_ref().ok_or(Error::LoggedOut)?;
        if active.unlocked.is_some() {
            return Ok(None);
        }
        Ok(Some((state.epoch, active.record.clone())))
    }

    /// The KDF runs on the blocking pool: Argon2id with 64 MiB takes long enough to stall a worker.
    async fn derive_user_key(
        &self,
        record: &AccountRecord,
        password: Zeroizing<String>,
    ) -> Result<SymmetricKey> {
        let kdf = record.kdf.to_kdf()?;
        let protected = parse(&record.key)?;
        let email = record.email.clone();
        self.config
            .runtime
            .spawn_blocking(move || {
                let master_key = MasterKey::derive(password.as_bytes(), &email, &kdf)?;
                master_key
                    .decrypt_user_key(&protected)
                    .map_err(wrong_key_as_invalid_password)
            })
            .await
            .map_err(Error::task)?
    }

    /// Decrypts the cached vault with `user_key` and makes the session unlocked.
    pub(super) fn install_unlocked(
        self: &Arc<Self>,
        epoch: u64,
        record: &AccountRecord,
        user_key: SymmetricKey,
    ) -> Result<()> {
        // Checked offline against the cached state: a wrong or outdated key (Touch ID, a PIN set
        // before a key rotation elsewhere) fails here instead of as undecryptable rows.
        let (user_key, verified) = match verify_account_state(
            &user_key,
            record.private_key.as_deref(),
            record.account_keys.as_ref(),
            record.verified,
        ) {
            Ok(verified) => (user_key, verified),
            Err(error @ Error::UnsupportedEncryption(UnsupportedEncryption::KeysChanged)) => {
                // A PIN or biometric unlock enrolled before this device upgraded the account.
                let upgraded = record
                    .upgrade_token
                    .as_ref()
                    .and_then(|token| upgraded_key(&user_key, token))
                    .ok_or(error)?;
                let verified = verify_account_state(
                    &upgraded,
                    record.private_key.as_deref(),
                    record.account_keys.as_ref(),
                    record.verified,
                )?;
                (upgraded, verified)
            }
            Err(error) => return Err(error),
        };
        let state = record.verified.merged(verified);
        let cached = self.store.load_vault(&record.id)?;
        let profile = match &cached {
            Some(cached) => cached.sync.profile.clone(),
            None => empty_profile(record),
        };
        let user_key_bytes = user_key.to_bytes();
        // `vault.json` from before this device's upgrade, when no sync followed the switch.
        let retired = retired_user_key(record, &user_key).filter(|_| {
            cached
                .as_ref()
                .is_some_and(|cached| is_v1_profile(&cached.sync.profile))
        });
        let keys = KeyRing::build(
            user_key,
            record.private_key.as_deref(),
            &profile.organizations,
            None,
        )?
        .with_state(state)
        .with_retired(retired);
        let data = match cached {
            Some(cached) => VaultData::build(cached.sync, &keys).with_complete(cached.complete),
            None => VaultData::empty(profile),
        };
        // The cached vault decrypted with this key, so the sealed token store can read the
        // refresh token from here on.
        self.secrets
            .provide_key(&record.id, user_key_bytes.as_slice())
            .map_err(secret_error)?;
        let unlocked = Unlocked::new(keys, data);
        let epoch = {
            let mut state = self.write_state();
            let active = state.active.as_ref().ok_or(Error::LoggedOut)?;
            if *active.id == *record.id && active.unlocked.is_some() {
                // A concurrent unlock of the same account won the race.
                return Ok(());
            }
            if state.epoch != epoch || *active.id != *record.id {
                return Err(Error::Locked);
            }
            let active = state.active.as_mut().ok_or(Error::LoggedOut)?;
            active.unlocked = Some(unlocked);
            let merged = active.record.verified.merged(verified);
            let raised = merged != active.record.verified;
            active.record.verified = merged;
            let retired = retire_old_upgrade_token(&mut active.record, unix_now());
            let raised = (raised || retired).then(|| active.record.clone());
            let id = Arc::clone(&active.id);
            state.unlocked_at.insert(id, SystemTime::now());
            state.epoch += 1;
            (state.epoch, raised)
        };
        let (epoch, raised) = epoch;
        if let Some(record) = raised {
            self.store.save_account(&record)?;
        }
        self.bump();
        self.bump_ssh();
        self.start_background(epoch);
        self.request_sync();
        Ok(())
    }

    fn live_pending(&self) -> Option<Arc<PendingLogin>> {
        let mut pending = lock(&self.pending);
        if pending.as_ref().is_some_and(|login| login.expired()) {
            pending.take();
        }
        pending.clone()
    }

    pub(crate) fn lock_session(&self) {
        self.clear_pending();
        let (previous, id) = {
            let mut state = self.write_state();
            let state = &mut *state;
            match state.active.as_mut() {
                Some(active) if active.unlocked.is_some() => {
                    state.epoch += 1;
                    active.token = None;
                    (active.unlocked.take(), Some(Arc::clone(&active.id)))
                }
                _ => (None, None),
            }
        };
        drop(self.stop_background());
        if let Some(previous) = previous {
            drop(previous);
            if let Some(id) = id {
                self.secrets.forget_key(&id);
            }
            self.bump();
            self.bump_ssh();
        }
    }

    pub(crate) fn switch_account(&self, account_id: &str) -> Result<()> {
        let entry = {
            let state = self.read_state();
            state
                .index
                .find(account_id)
                .cloned()
                .ok_or(Error::NotFound)?
        };
        let active = locked_active(&self.store, &self.config, &entry)?;
        let (previous, index) = {
            let mut state = self.write_state();
            state.epoch += 1;
            state.index.touch(entry);
            (state.active.replace(active), state.index.clone())
        };
        drop(self.stop_background());
        if let Some(previous) = previous {
            let id = Arc::clone(&previous.id);
            drop(previous);
            self.secrets.forget_key(&id);
        }
        self.clear_pending();
        self.set_offline(false);
        self.bump();
        self.bump_ssh();
        self.store.save_index(&index)
    }

    pub(crate) fn begin_add_account(&self) {
        let previous = {
            let mut state = self.write_state();
            state.epoch += 1;
            state.active.take()
        };
        drop(self.stop_background());
        if let Some(previous) = previous {
            let id = Arc::clone(&previous.id);
            drop(previous);
            self.secrets.forget_key(&id);
        }
        self.clear_pending();
        self.set_offline(false);
        self.bump();
        self.bump_ssh();
    }
}

fn empty_profile(record: &AccountRecord) -> Profile {
    Profile {
        id: record.id.clone(),
        email: record.email.clone(),
        name: None,
        key: Some(record.key.clone()),
        private_key: record.private_key.clone(),
        organizations: Vec::new(),
        account_keys: record.account_keys.clone(),
    }
}

/// Compares the key a device login got through the server with the one the master password opens.
fn confirm_key(record: &AccountRecord, from_password: &SymmetricKey) -> Result<()> {
    match &record.unconfirmed_key {
        Some(known) if *known != key_commitment(from_password) => {
            Err(Error::DeviceLogin(DeviceLoginProblem::KeyMismatch))
        }
        _ => Ok(()),
    }
}

/// True when the vault has personal items and `user_key` opens none of them.
fn opens_no_personal_item(user_key: &SymmetricKey, sync: &SyncResponse) -> Result<bool> {
    let keys = KeyRing::build(copy_key(user_key)?, None, &[], None)?;
    let opens = |cipher: &Cipher| {
        keys.cipher_key(cipher)
            .is_ok_and(|key| is_keyed(cipher) || decrypt_text(cipher.name.as_deref(), &key).is_ok())
    };
    let mut personal = sync
        .ciphers
        .iter()
        .filter(|cipher| cipher.organization_id.is_none())
        .peekable();
    Ok(personal.peek().is_some() && !personal.any(opens))
}

/// The server's user id as the canonical lowercase hyphenated UUID, so two spellings of the same
/// id cannot become two account directories (or one, through APFS case folding).
fn canonical_user_id(id: &str) -> Result<String> {
    uuid::Uuid::parse_str(id)
        .map(|id| id.hyphenated().to_string())
        .map_err(|_| Error::protocol("account id is not a UUID"))
}

/// At login the server just sent the key and the private key together, so a key that doesn't
/// open the private key means the server sent an inconsistent state, not a change elsewhere.
fn login_state_error(error: Error) -> Error {
    match error {
        Error::UnsupportedEncryption(UnsupportedEncryption::KeysChanged) => {
            UnsupportedEncryption::KeysTampered.into()
        }
        other => other,
    }
}

fn login_error(error: vk_api::Error) -> Error {
    match &error {
        vk_api::Error::ClientOutdated { .. } => UnsupportedEncryption::ClientOutdated.into(),
        vk_api::Error::Server {
            status: 400,
            message,
        } if message
            .to_ascii_lowercase()
            .contains(WRONG_PASSWORD_MESSAGE) =>
        {
            Error::InvalidPassword
        }
        _ => Error::Api(error),
    }
}

#[cfg(test)]
mod tests;

/// A V1 account's private key is type 2 under the user key; a V2 account's is type 7.
fn is_v1_profile(profile: &Profile) -> bool {
    profile
        .private_key
        .as_deref()
        .and_then(|key| parse(key).ok())
        .is_some_and(|key| !matches!(key, vk_crypto::EncString::CoseEncrypt0 { .. }))
}
