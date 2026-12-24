//! Unlock with a PIN. The user key is encrypted under a key derived from the PIN with the
//! account's own KDF (email salt, as Bitwarden's `pinKeyEncryptedUserKey`) and kept in the secret
//! store as a machine-wrapped item, which the store can read while the vault is locked.
//!
//! A PIN is short, so the wrapped file is guessable offline by anyone who can read it and get
//! past the machine wrapper; online, five wrong PINs in a row delete it and the master password
//! is needed again.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use vk_crypto::{EncString, MasterKey, SymmetricKey};
use zeroize::Zeroizing;

use super::{Inner, secret_error};
use crate::{
    Error, Result, UnsupportedEncryption,
    keys::parse,
    secrets::pin_key,
    store::{AccountRecord, KdfRecord},
};

/// Wrong PINs in a row before the PIN is deleted.
pub(crate) const MAX_PIN_ATTEMPTS: u8 = 5;
const MIN_PIN_LEN: usize = 4;
const MAX_PIN_LEN: usize = 64;
/// Without a machine binding the stored envelope is readable from a disk copy, and a short PIN
/// falls to an offline search in which the attempt limit does not apply.
const NO_MACHINE_PROTECTION: &str = "PIN unlock needs the system's credential protection \
     (systemd-creds), which is not available here";

#[derive(Serialize, Deserialize)]
struct PinEnvelope {
    /// The KDF of the account when the PIN was set; a later KDF change must not orphan it.
    kdf: KdfRecord,
    /// Type 2 EncString of the user key under the stretched PIN key.
    key: String,
    #[serde(default)]
    failures: u8,
}

impl Inner {
    /// Wraps the unlocked vault's user key under `pin` for the active account, replacing an
    /// earlier PIN.
    pub(crate) async fn set_pin(self: &Arc<Self>, pin: Zeroizing<String>) -> Result<()> {
        validate(&pin)?;
        if !self.secrets.protects_offline() {
            return Err(Error::unsupported(NO_MACHINE_PROTECTION));
        }
        self.refuse_unconfirmed_key()?;
        let _attempt = self.pin_lock.lock().await;
        let (record, user_key) = self.read_unlocked(|active, unlocked| {
            Ok((active.record.clone(), unlocked.keys.user().to_bytes()))
        })?;
        let kdf = record.kdf;
        let email = record.email.clone();
        let envelope = self
            .config
            .runtime
            .spawn_blocking(move || -> Result<Zeroizing<Vec<u8>>> {
                let pin_key = stretched_pin_key(&pin, &email, kdf)?;
                let key = EncString::encrypt(&user_key, &pin_key)?.to_string();
                let envelope = PinEnvelope {
                    kdf,
                    key,
                    failures: 0,
                };
                Ok(Zeroizing::new(serde_json::to_vec(&envelope)?))
            })
            .await
            .map_err(Error::task)??;
        let key = pin_key(&record.id);
        self.blocking(move |inner| inner.secrets.set(&key, &envelope))
            .await?
            .map_err(secret_error)?;
        self.set_pin_flag(&record.id, true).await
    }

    /// Turns PIN unlock off for the active account, locked or not.
    pub(crate) async fn remove_pin(self: &Arc<Self>) -> Result<()> {
        let _attempt = self.pin_lock.lock().await;
        let id = {
            let state = self.read_state();
            state
                .active
                .as_ref()
                .ok_or(Error::LoggedOut)?
                .record
                .id
                .clone()
        };
        self.forget_pin(&id).await
    }

    pub(crate) async fn unlock_with_pin(self: &Arc<Self>, pin: Zeroizing<String>) -> Result<()> {
        let _attempt = self.pin_lock.lock().await;
        let Some((epoch, record)) = self.locked_record()? else {
            return Ok(());
        };
        if !record.pin_unlock {
            return Err(Error::PinUnavailable);
        }
        let Some(mut envelope) = self.read_pin(&record.id).await? else {
            self.set_pin_flag(&record.id, false).await?;
            return Err(Error::PinUnavailable);
        };
        let email = record.email.clone();
        let (kdf, key) = (envelope.kdf, envelope.key.clone());
        let opened = self
            .config
            .runtime
            .spawn_blocking(move || -> Result<(SymmetricKey, Option<SymmetricKey>)> {
                let pin_key = stretched_pin_key(&pin, &email, kdf)?;
                match parse(&key)?.decrypt(&pin_key) {
                    Ok(bytes) => Ok((pin_key, Some(SymmetricKey::from_bytes(&bytes)?))),
                    Err(vk_crypto::Error::MacMismatch | vk_crypto::Error::Decrypt) => {
                        Ok((pin_key, None))
                    }
                    Err(other) => Err(other.into()),
                }
            })
            .await
            .map_err(Error::task)??;
        let (pin_key, opened) = opened;
        let Some(user_key) = opened else {
            envelope.failures = envelope.failures.saturating_add(1);
            if envelope.failures >= MAX_PIN_ATTEMPTS {
                self.forget_pin(&record.id).await?;
                return Err(Error::PinUnavailable);
            }
            let attempts_left = MAX_PIN_ATTEMPTS - envelope.failures;
            self.write_pin(&record.id, &envelope).await?;
            return Err(Error::InvalidPin { attempts_left });
        };
        if envelope.failures > 0 {
            envelope.failures = 0;
            self.write_pin(&record.id, &envelope).await?;
        }
        let enrolled_key = user_key.to_bytes();
        let inner = Arc::clone(self);
        let install_record = record.clone();
        let installed = self
            .config
            .runtime
            .spawn_blocking(move || inner.install_unlocked(epoch, &install_record, user_key))
            .await
            .map_err(Error::task)?;
        if installed.is_ok() {
            self.reenroll_pin_after_upgrade(&record.id, envelope, &pin_key, &enrolled_key)
                .await;
        }
        match installed {
            // The account key changed since the PIN was set (a rotation or an upgrade to the
            // newer encryption elsewhere): this PIN can never open the vault again.
            Err(Error::InvalidPassword) => {
                self.forget_pin(&record.id).await?;
                Err(Error::PinUnavailable)
            }
            Err(error @ Error::UnsupportedEncryption(UnsupportedEncryption::KeysChanged)) => {
                self.forget_pin(&record.id).await?;
                Err(error)
            }
            other => other,
        }
    }

    /// The PIN opened the V1 key this device upgraded the account from, and the unlock went on
    /// with the V2 key: the envelope takes the V2 key, so the old one is needed no more. A failure
    /// only logs, as the upgrade token still opens the account the next time.
    async fn reenroll_pin_after_upgrade(
        self: &Arc<Self>,
        id: &str,
        envelope: PinEnvelope,
        pin_key: &SymmetricKey,
        enrolled_key: &[u8],
    ) {
        let Ok(current) = self.user_key() else {
            return;
        };
        if current.as_slice() == enrolled_key {
            return;
        }
        let rewrapped = EncString::encrypt(&current, pin_key).map(|key| PinEnvelope {
            key: key.to_string(),
            ..envelope
        });
        let result = match rewrapped {
            Ok(envelope) => self.write_pin(id, &envelope).await,
            Err(error) => Err(error.into()),
        };
        match result {
            Ok(()) => tracing::info!("the PIN now holds the upgraded user key"),
            Err(error) => tracing::warn!(%error, "the PIN could not take the upgraded user key"),
        }
    }

    async fn read_pin(self: &Arc<Self>, id: &str) -> Result<Option<PinEnvelope>> {
        let key = pin_key(id);
        let stored = self
            .blocking(move |inner| inner.secrets.get(&key))
            .await?
            .map_err(secret_error)?;
        stored
            .map(|bytes| serde_json::from_slice(&bytes).map_err(Error::from))
            .transpose()
    }

    async fn write_pin(self: &Arc<Self>, id: &str, envelope: &PinEnvelope) -> Result<()> {
        let key = pin_key(id);
        let bytes = Zeroizing::new(serde_json::to_vec(envelope)?);
        self.blocking(move |inner| inner.secrets.set(&key, &bytes))
            .await?
            .map_err(secret_error)
    }

    pub(super) async fn forget_pin(self: &Arc<Self>, id: &str) -> Result<()> {
        let key = pin_key(id);
        self.blocking(move |inner| inner.secrets.delete(&key))
            .await?
            .map_err(secret_error)?;
        self.set_pin_flag(id, false).await
    }

    /// Records the flag in `account.json`, so the UI knows without opening the secret store.
    async fn set_pin_flag(self: &Arc<Self>, id: &str, enabled: bool) -> Result<()> {
        let record: Option<AccountRecord> = {
            let mut state = self.write_state();
            state
                .active
                .as_mut()
                .filter(|active| *active.id == *id && active.record.pin_unlock != enabled)
                .map(|active| {
                    active.record.pin_unlock = enabled;
                    active.record.clone()
                })
        };
        let Some(record) = record else {
            return Ok(());
        };
        let inner = Arc::clone(self);
        self.config
            .runtime
            .spawn_blocking(move || inner.store.save_account(&record))
            .await
            .map_err(Error::task)??;
        self.bump();
        Ok(())
    }
}

fn validate(pin: &str) -> Result<()> {
    let len = pin.chars().count();
    if len < MIN_PIN_LEN {
        return Err(Error::unsupported("A PIN needs at least 4 characters"));
    }
    if len > MAX_PIN_LEN {
        return Err(Error::unsupported("A PIN can have at most 64 characters"));
    }
    Ok(())
}

/// The PIN goes through the account's KDF with the email as salt, then the same HKDF stretch as
/// the master key.
fn stretched_pin_key(pin: &str, email: &str, kdf: KdfRecord) -> Result<SymmetricKey> {
    Ok(MasterKey::derive(pin.as_bytes(), email, &kdf.to_kdf()?)?.stretch())
}
