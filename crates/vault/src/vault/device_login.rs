//! Login with device, requesting side: this device asks the account's other devices to approve
//! it, and the approving device sends the user key encrypted to a throwaway RSA key of ours.
//!
//! Vaultwarden accepts a request only from a device id it already knows for the account, so a
//! fresh installation needs one master password login first. An approved request must be used
//! within five minutes and only once; the server still asks for two-step login after it.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use tokio::time::Instant;
use url::Url;
use vk_api::{AuthRequestLogin, Client};
use vk_crypto::{PrivateKey, SymmetricKey};
use vk_gen::{
    fingerprint_phrase,
    generator::{PasswordOptions, generate_password},
};
use zeroize::Zeroizing;

use super::{
    Inner, lock,
    session::{Grant, NewAccount},
};
use crate::{
    Error, Result,
    keys::parse,
    model::{LoginStep, TwoFactorAnswer},
    store::KdfRecord,
};

/// The server forgets a request after 15 minutes.
const DEVICE_LOGIN_TTL: Duration = Duration::from_mins(15);
const ACCESS_CODE_LEN: u8 = 25;

const UNKNOWN_DEVICE: &str = "The server did not accept a login request from this device. It \
     allows one only from a device that has logged in to this account before: log in with your \
     master password once, and check the email address";
const DENIED: &str = "The login request was denied or has expired. Start a new one";
const EXPIRED: &str = "The login request has expired. Start a new one";
const OLD_APPROVER: &str = "The request was approved by an app too old for this login. Approve \
     it from an up-to-date Bitwarden app or web vault";

pub(crate) struct PendingDeviceLogin {
    server: Url,
    email: String,
    kdf: KdfRecord,
    client: Arc<Client>,
    private_key: PrivateKey,
    request_id: String,
    access_code: Zeroizing<String>,
    created: Instant,
    /// The user key the approving device sent; kept for the two-step rounds that follow.
    approved: Mutex<Option<Zeroizing<Vec<u8>>>>,
}

impl PendingDeviceLogin {
    fn expired(&self) -> bool {
        self.created.elapsed() >= DEVICE_LOGIN_TTL
    }

    fn credential(&self) -> AuthRequestLogin<'_> {
        AuthRequestLogin {
            id: &self.request_id,
            access_code: &self.access_code,
        }
    }
}

impl Inner {
    /// Creates the request and returns the fingerprint phrase to show next to it.
    pub(crate) async fn start_device_login(
        self: &Arc<Self>,
        server: Url,
        email: &str,
    ) -> Result<String> {
        self.clear_pending();
        let client = Arc::new(Client::with_timeouts(
            server.clone(),
            self.config.device.clone(),
            self.config.timings.http,
        )?);
        let email = email.trim().to_owned();
        let prelogin = client.prelogin(&email).await?;
        let kdf = KdfRecord::from_prelogin(&prelogin);
        self.refuse_kdf_downgrade(&server, &email, &kdf)?;
        kdf.to_kdf()?;
        let private_key = self
            .config
            .runtime
            .spawn_blocking(PrivateKey::generate)
            .await
            .map_err(Error::task)??;
        let public_key = private_key.public_key().to_spki_der()?;
        let access_code = generate_password(&PasswordOptions {
            length: ACCESS_CODE_LEN,
            special: false,
            ..PasswordOptions::default()
        })?;
        let request = client
            .create_auth_request(&email, &STANDARD.encode(&public_key), &access_code)
            .await
            .map_err(|error| match error {
                vk_api::Error::Server { status: 400, .. } => {
                    Error::DeviceLogin(UNKNOWN_DEVICE.to_owned())
                }
                other => Error::Api(other),
            })?;
        let fingerprint = fingerprint_phrase(&email.to_lowercase(), &public_key);
        let pending = Arc::new(PendingDeviceLogin {
            server,
            email,
            kdf,
            client,
            private_key,
            request_id: request.id,
            access_code,
            created: Instant::now(),
            approved: Mutex::new(None),
        });
        self.remember_device_login(pending);
        Ok(fingerprint)
    }

    /// One poll of the request; once approved, the password grant with the request, which may
    /// ask for two-step login like the password flow.
    pub(crate) async fn device_login(
        self: &Arc<Self>,
        two_factor: Option<TwoFactorAnswer>,
        new_device_otp: Option<String>,
    ) -> Result<LoginStep> {
        let pending = self
            .live_device_login()
            .ok_or(Error::DeviceLogin(EXPIRED.to_owned()))?;
        let step = self
            .device_round(&pending, two_factor, new_device_otp)
            .await;
        if ends_device_login(&step) {
            self.cancel_device_login();
        }
        step
    }

    pub(crate) fn cancel_device_login(&self) {
        lock(&self.device_login).take();
    }

    /// The emailed two-step code for an approved device login.
    pub(crate) async fn send_device_email_code(&self) -> Option<Result<()>> {
        let pending = self.live_device_login()?;
        lock(&pending.approved).as_ref()?;
        Some(
            pending
                .client
                .send_email_login_for_auth_request(&pending.email, &pending.credential())
                .await
                .map_err(Error::from),
        )
    }

    async fn device_round(
        self: &Arc<Self>,
        pending: &PendingDeviceLogin,
        two_factor: Option<TwoFactorAnswer>,
        new_device_otp: Option<String>,
    ) -> Result<LoginStep> {
        let Some(user_key) = self.approved_user_key(pending).await? else {
            return Ok(LoginStep::DeviceApprovalPending);
        };
        // A rejected two-step or new-device answer can be retried; a rejected bare grant cannot,
        // and retrying it every poll would hammer the server's failed-login limits.
        let answered = two_factor.is_some() || new_device_otp.is_some();
        let (factor, used_remembered, known_id) = self
            .remembered_factor(&pending.server, &pending.email, two_factor.as_ref())
            .await?;
        let outcome = pending
            .client
            .login_with_auth_request(
                &pending.email,
                &pending.credential(),
                factor.as_ref(),
                new_device_otp.as_deref().map(str::trim),
            )
            .await
            .map_err(|error| match error {
                vk_api::Error::Server {
                    status: 400,
                    message,
                } if !answered || message.to_ascii_lowercase().contains("access code") => {
                    Error::DeviceLogin(EXPIRED.to_owned())
                }
                vk_api::Error::ClientOutdated { .. } => {
                    crate::UnsupportedEncryption::ClientOutdated.into()
                }
                other => Error::Api(other),
            })?;
        match self
            .after_grant(outcome, used_remembered, known_id.as_deref())
            .await?
        {
            Grant::Tokens(tokens) => {
                let account = NewAccount {
                    server: &pending.server,
                    kdf: pending.kdf,
                    client: &pending.client,
                };
                self.complete_login(&account, tokens, user_key).await?;
                Ok(LoginStep::Done)
            }
            Grant::Step(step) => Ok(step),
        }
    }

    /// `None` while no device has answered. Vaultwarden deletes a denied request, so a missing
    /// one reads as denied.
    async fn approved_user_key(
        &self,
        pending: &PendingDeviceLogin,
    ) -> Result<Option<SymmetricKey>> {
        if let Some(bytes) = lock(&pending.approved).as_ref() {
            return Ok(Some(SymmetricKey::from_bytes(bytes)?));
        }
        let answer = pending
            .client
            .auth_request_response(&pending.request_id, &pending.access_code)
            .await
            .map_err(|error| match error {
                vk_api::Error::Server {
                    status: 400 | 404, ..
                } => Error::DeviceLogin(DENIED.to_owned()),
                other => Error::Api(other),
            })?;
        if answer.is_pending() {
            return Ok(None);
        }
        if answer.request_approved != Some(true) {
            // The official server keeps a denied request and answers it with `false`.
            return Err(Error::DeviceLogin(DENIED.to_owned()));
        }
        if answer.master_password_hash.is_some() {
            return Err(Error::DeviceLogin(OLD_APPROVER.to_owned()));
        }
        let key = answer
            .key
            .ok_or(Error::protocol("the approved request carries no key"))?;
        let bytes = parse(&key)?.decrypt_with_private_key(&pending.private_key)?;
        let user_key = SymmetricKey::from_bytes(&bytes)?;
        *lock(&pending.approved) = Some(bytes);
        Ok(Some(user_key))
    }

    fn live_device_login(&self) -> Option<Arc<PendingDeviceLogin>> {
        let mut pending = lock(&self.device_login);
        if pending.as_ref().is_some_and(|login| login.expired()) {
            pending.take();
        }
        pending.clone()
    }

    /// The approved user key must not outlive an abandoned request; the timer holds only weak
    /// references, as for the password flow's pending login.
    fn remember_device_login(self: &Arc<Self>, pending: Arc<PendingDeviceLogin>) {
        let deadline = pending.created + DEVICE_LOGIN_TTL;
        let stored = Arc::downgrade(&pending);
        *lock(&self.device_login) = Some(pending);
        let inner = Arc::downgrade(self);
        self.config.runtime.spawn(async move {
            tokio::time::sleep_until(deadline).await;
            let Some(inner) = inner.upgrade() else {
                return;
            };
            let expired = {
                let mut current = lock(&inner.device_login);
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
}

/// A network failure or a rejected two-step code (Vaultwarden answers a 400 without the access
/// code in it) leaves the approved request usable for another round; anything else ends it.
fn ends_device_login(step: &Result<LoginStep>) -> bool {
    match step {
        Ok(LoginStep::Done) => true,
        Ok(_) | Err(Error::Api(_)) => false,
        Err(_) => true,
    }
}
