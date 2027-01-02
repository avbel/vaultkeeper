use crate::{BackupProblem, DeviceLoginProblem, EmergencyProblem, LoginName};
use std::fmt;

use thiserror::Error;

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[derive(Debug, Error)]
pub enum Error {
    #[error("vault is locked")]
    Locked,
    #[error("not logged in")]
    LoggedOut,
    #[error("invalid master password")]
    InvalidPassword,
    #[error("item not found")]
    NotFound,
    #[error("item has no such field")]
    NoSuchField,
    #[error("item is read-only")]
    ReadOnly,
    /// A write refused because the server is unreachable; the cached vault stays readable.
    #[error("{OFFLINE_MESSAGE}")]
    Offline,
    /// The item changed elsewhere since the draft was read; nothing was saved.
    #[error("{CONFLICT_MESSAGE}")]
    Conflict,
    /// The server asked a known account for a weaker KDF than the cached one; no password hash
    /// was derived or sent.
    #[error("{KDF_DOWNGRADE_MESSAGE}")]
    KdfDowngrade,
    /// The server didn't answer a master password change, and then didn't accept the new
    /// password either: it may still save it.
    #[error("the server didn't confirm the new master password")]
    PasswordChangeUnconfirmed,
    /// The server reports the user id of an account this device holds under another address (the
    /// one here): the server moved, or it claims an account that isn't its own.
    #[error("this account is already on this device under another server address")]
    OtherServer(String),
    /// A login has a URI whose checksum is missing or wrong, which sharing and the V2 item format
    /// would turn into a verified one.
    #[error("a login has a web address that can't be verified")]
    UnverifiedAddress(LoginName),
    /// A wrong PIN; after the last attempt PIN unlock is turned off instead.
    #[error("Wrong PIN ({attempts_left} attempts left)")]
    InvalidPin { attempts_left: u8 },
    /// PIN unlock is off for this account (never set, too many wrong PINs, or its key is stale).
    #[error("{PIN_UNAVAILABLE_MESSAGE}")]
    PinUnavailable,
    /// Login with device: the server refused to start a request, or the request is gone.
    #[error("{0}")]
    DeviceLogin(DeviceLoginProblem),
    #[error(transparent)]
    Api(#[from] vk_api::Error),
    #[error(transparent)]
    Crypto(#[from] vk_crypto::Error),
    #[error(transparent)]
    Gen(#[from] vk_gen::Error),
    #[error("storage error: {0}")]
    Io(#[from] std::io::Error),
    #[error("corrupt cache: {0}")]
    Cache(#[from] serde_json::Error),
    /// Emergency access refused before or after a server call, with a message for the user.
    #[error("{0}")]
    Emergency(EmergencyProblem),
    /// A backup or export refused or failed, with a message for the user.
    #[error("{0}")]
    Backup(BackupProblem),
    /// Every step of a log out that failed; the other steps still ran.
    #[error(transparent)]
    Logout(LogoutErrors),
    /// Something about the account's encryption this client refuses or can't do (V2 accounts).
    #[error("{0}")]
    UnsupportedEncryption(UnsupportedEncryption),
}

/// Why an account or item with Bitwarden's newer (V2, COSE) encryption was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnsupportedEncryption {
    /// The server refused this client's version for the account (`invalid_client_version`).
    ClientOutdated,
    /// The user key is a COSE key of an algorithm this client does not support.
    KeyAlgorithm(i64),
    /// The account keys the server sent are inconsistent, or their signatures don't verify, or
    /// they are older than what this device verified before (a downgrade).
    KeysTampered,
    /// The user key no longer opens the account's private key: the keys were rotated, or the
    /// account was upgraded to V2, on another device.
    KeysChanged,
    /// A personal item of a V2 account holds a date that is not RFC 3339, which the blob format
    /// can't hold; nothing was saved.
    ItemDateInvalid,
    /// The account's verified security version is newer than this client understands.
    SecurityVersionNewer(u64),
    /// The item was sealed in a blob format newer than this client reads.
    ItemNewerFormat,
    /// Emergency takeover of a V2 grantor is not supported yet.
    EmergencyTakeoverV2,
    /// The account can't be upgraded to the new encryption; nothing was changed.
    UpgradeBlocked(UpgradeBlocker),
    /// This device's upgrade to the new encryption was sent but not confirmed: the server may
    /// hold some data under the new key already, so nothing is written until the upgrade is
    /// finished (Settings › General › Upgrade, or a sync that finds it done).
    UpgradeUnfinished,
    /// This device's upgrade went through, but the vault in memory is still the one from before
    /// it: nothing is written until the next sync replaces it.
    UpgradeSyncing,
}

/// Why a V1 account is not upgraded to V2: the cases official clients skip
/// (`V2KeyRotationMigration`), and items the new format can't hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpgradeBlocker {
    /// A personal item has an attachment from before attachment keys.
    OldAttachments,
    /// The account's private key is missing or doesn't open.
    PrivateKeyUnreadable,
    /// An item doesn't decrypt.
    ItemsUnreadable,
    /// The account unlocks without a master password.
    NoMasterPassword,
    /// The account is enrolled in an organization's account recovery.
    AccountRecovery,
    /// The account granted emergency access to someone.
    EmergencyAccess,
    /// A personal item holds something the new item format can't store.
    ItemNotConvertible,
}

impl fmt::Display for UpgradeBlocker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::OldAttachments => {
                "an item has an attachment saved in an older format; open the item in the \
                 official Bitwarden app and save the attachment again"
            }
            Self::PrivateKeyUnreadable => "the account's private key can't be opened",
            Self::ItemsUnreadable => "some items can't be decrypted",
            Self::NoMasterPassword => "the account has no master password",
            Self::AccountRecovery => {
                "the account is enrolled in an organization's account recovery"
            }
            Self::EmergencyAccess => "the account gives emergency access to someone",
            Self::ItemNotConvertible => {
                "an item holds data the new item format can't store, such as a date in an \
                 unusual form"
            }
        })
    }
}

impl fmt::Display for UnsupportedEncryption {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ClientOutdated => f.write_str(
                "Vaultkeeper can't open this account yet: it uses Bitwarden's newer account \
                 encryption. Update Vaultkeeper, or use the official Bitwarden apps for now",
            ),
            Self::KeyAlgorithm(alg) => write!(
                f,
                "This account's encryption key uses an algorithm Vaultkeeper doesn't support ({alg})"
            ),
            Self::KeysTampered => f.write_str(
                "The server sent account keys whose signature doesn't check out, so the vault \
                 was not unlocked. Contact your server administrator",
            ),
            Self::KeysChanged => f.write_str(
                "Your account's encryption keys changed on another device. Unlock again with \
                 your master password",
            ),
            Self::ItemDateInvalid => f.write_str(
                "This item holds a date in a form the new item format can't store, so it was not \
                 saved. Edit it in the official Bitwarden app",
            ),
            Self::SecurityVersionNewer(version) => write!(
                f,
                "This account's security level (version {version}) is newer than Vaultkeeper \
                 supports, so the vault is read-only"
            ),
            Self::ItemNewerFormat => f.write_str(
                "This item was saved in a newer format. Edit it in the official Bitwarden app",
            ),
            Self::EmergencyTakeoverV2 => f.write_str(
                "Taking over an account with the new encryption isn't supported yet. Use the \
                 official Bitwarden app",
            ),
            Self::UpgradeBlocked(blocker) => write!(
                f,
                "The account was not upgraded to the new encryption: {blocker}"
            ),
            Self::UpgradeUnfinished => f.write_str(
                "The upgrade to the new encryption didn't finish, so changes can't be saved yet",
            ),
            Self::UpgradeSyncing => f.write_str(
                "The upgrade to the new encryption is finishing; changes can be saved after the \
                 next sync",
            ),
        }
    }
}

impl From<UnsupportedEncryption> for Error {
    fn from(reason: UnsupportedEncryption) -> Self {
        Self::UnsupportedEncryption(reason)
    }
}

/// What [`Error::Conflict`] displays.
pub const CONFLICT_MESSAGE: &str =
    "This item was changed elsewhere since you opened it; your edits were not saved";

/// What [`Error::KdfDowngrade`] displays.
pub const KDF_DOWNGRADE_MESSAGE: &str = "The server asks for a weaker master password encryption \
     than this account used before, so the password was not sent. If you lowered it yourself, \
     log out of this account in vaultkeeper and log in again";

/// What [`Error::PinUnavailable`] displays.
pub const PIN_UNAVAILABLE_MESSAGE: &str = "PIN unlock is off for this account. Unlock with your master password and set a PIN in Settings";

/// What [`Error::Offline`] displays.
pub const OFFLINE_MESSAGE: &str = "Offline: the vault is read-only until the server is reachable";

impl Error {
    /// True for transport failures, gateway errors and writes refused while offline.
    #[must_use]
    pub fn is_offline(&self) -> bool {
        match self {
            Self::Offline => true,
            Self::Api(error) => error.is_offline(),
            _ => false,
        }
    }

    /// The server answered with data this client can't use (a missing key, a bad id).
    pub(crate) fn protocol(message: &'static str) -> Self {
        Self::Api(vk_api::Error::Decode(serde::de::Error::custom(message)))
    }

    /// A refusal that the UI shows verbatim, for operations this client does not offer.
    pub(crate) fn unsupported(message: &'static str) -> Self {
        Self::Api(vk_api::Error::Server {
            status: 400,
            message: message.to_owned(),
        })
    }

    pub(crate) fn task(error: tokio::task::JoinError) -> Self {
        Self::Io(std::io::Error::other(error))
    }
}

/// Every step of a log out that failed. The log out still ran all the other steps; the trait
/// method reports this as [`Error::Logout`].
#[derive(Debug)]
pub struct LogoutErrors(pub Vec<Error>);

impl fmt::Display for LogoutErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "log out finished with {} error(s)", self.0.len())?;
        for error in &self.0 {
            write!(f, "; {error}")?;
        }
        Ok(())
    }
}

impl std::error::Error for LogoutErrors {}

impl From<LogoutErrors> for Error {
    fn from(errors: LogoutErrors) -> Self {
        Self::Logout(errors)
    }
}

/// A master-key or user-key mismatch shows up as a failed MAC (type 2) or bad padding (type 0).
/// A user key that decrypted fine but is a COSE key of another algorithm is not a wrong password.
pub(crate) fn wrong_key_as_invalid_password(error: vk_crypto::Error) -> Error {
    match error {
        vk_crypto::Error::MacMismatch | vk_crypto::Error::Decrypt => Error::InvalidPassword,
        vk_crypto::Error::UnsupportedKeyAlgorithm(alg) => {
            UnsupportedEncryption::KeyAlgorithm(alg).into()
        }
        other => Error::Crypto(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refused_writes_are_offline_and_say_so() {
        assert!(Error::Offline.is_offline());
        assert_eq!(Error::Offline.to_string(), OFFLINE_MESSAGE);
    }

    #[test]
    fn gateway_statuses_from_the_api_are_offline() {
        let gateway = Error::Api(vk_api::Error::Server {
            status: 503,
            message: "Service Unavailable".to_owned(),
        });
        assert!(gateway.is_offline());
    }

    #[test]
    fn other_errors_are_not_offline() {
        assert!(!Error::Locked.is_offline());
        assert!(!Error::protocol("bad").is_offline());
        assert!(!Error::unsupported("no").is_offline());
        assert!(!Error::Api(vk_api::Error::Unauthorized).is_offline());
    }

    #[test]
    fn logout_errors_keep_every_failure() {
        let error: Error = LogoutErrors(vec![Error::NotFound, Error::Locked]).into();
        assert_eq!(
            error.to_string(),
            "log out finished with 2 error(s); item not found; vault is locked"
        );
        let Error::Logout(errors) = &error else {
            panic!("expected the collected log out errors, got {error:?}");
        };
        assert_eq!(errors.0.len(), 2);
        assert!(!error.is_offline());
    }

    #[test]
    fn mac_and_padding_failures_mean_a_wrong_password() {
        assert!(matches!(
            wrong_key_as_invalid_password(vk_crypto::Error::MacMismatch),
            Error::InvalidPassword
        ));
        assert!(matches!(
            wrong_key_as_invalid_password(vk_crypto::Error::Decrypt),
            Error::InvalidPassword
        ));
        assert!(matches!(
            wrong_key_as_invalid_password(vk_crypto::Error::InvalidKeyLength(3)),
            Error::Crypto(_)
        ));
        assert!(matches!(
            wrong_key_as_invalid_password(vk_crypto::Error::UnsupportedKeyAlgorithm(-70000)),
            Error::UnsupportedEncryption(UnsupportedEncryption::KeyAlgorithm(-70000))
        ));
        assert!(matches!(
            wrong_key_as_invalid_password(vk_crypto::Error::MalformedCose("x")),
            Error::Crypto(_)
        ));
    }
}
