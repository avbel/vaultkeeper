//! Wire mirror of `vk_vault::Error`.
//!
//! The UI matches on vault and API error variants and calls `is_offline()`, so the tree is
//! rebuilt on the client side variant for variant. Where an inner value cannot be rebuilt the
//! nearest equivalent is used:
//! - `Api(Http)`: `reqwest::Error` has no public constructor. A transport failure (the server is
//!   unreachable) becomes [`Error::Offline`], so `error.is_offline()` stays true in the UI
//!   process; any other `Http` error becomes `Api(Io(..))` with the original text.
//! - `&'static str` payloads (crypto and generator errors) are mapped back through tables of the
//!   messages those crates use; an unknown message becomes [`UNKNOWN_DETAIL`].
//! - `Io` errors keep their kind (for the common kinds) and their text, not their source chain.

use std::io;

use serde::{Deserialize, Serialize, de::Error as _};
use vk_vault::{
    BackupProblem, DeviceLoginProblem, EmergencyProblem, Error, LoginName, UnsupportedEncryption,
    UpgradeBlocker,
};

use crate::ConvertError;

/// Stands in for a `&'static str` detail that is not in the lookup tables.
pub const UNKNOWN_DETAIL: &str = "reported by the daemon";

const GEN_MESSAGES: &[&str] = &[
    "only otpauth://totp URIs are supported",
    "missing secret parameter",
    "unsupported algorithm",
    "digits must be 1..=10",
    "period must be a positive number of seconds",
    "empty secret",
    "secret is not valid base32",
    "password length must be 5..=128",
    "minimum counts must be 0..=9",
    "at least one character set must be enabled",
    "required characters exceed the password length",
    "passphrase must have 3..=20 words",
];

const URL_ERRORS: &[url::ParseError] = &[
    url::ParseError::EmptyHost,
    url::ParseError::IdnaError,
    url::ParseError::InvalidPort,
    url::ParseError::InvalidIpv4Address,
    url::ParseError::InvalidIpv6Address,
    url::ParseError::InvalidDomainCharacter,
    url::ParseError::RelativeUrlWithoutBase,
    url::ParseError::RelativeUrlWithCannotBeABaseBase,
    url::ParseError::SetHostOnCannotBeABaseUrl,
    url::ParseError::Overflow,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WireError {
    Locked,
    LoggedOut,
    InvalidPassword,
    NotFound,
    NoSuchField,
    ReadOnly,
    Api(ApiErrorDto),
    Crypto(CryptoErrorDto),
    Gen(GenErrorDto),
    Io(IoErrorDto),
    Cache(String),
    Offline,
    Conflict,
    KdfDowngrade,
    PasswordChangeUnconfirmed,
    OtherServer(String),
    UnverifiedAddress(LoginName),
    Logout(Vec<WireError>),
    InvalidPin { attempts_left: u8 },
    PinUnavailable,
    DeviceLogin(DeviceLoginProblem),
    Emergency(EmergencyProblem),
    Backup(BackupProblem),
    UnsupportedEncryption(UnsupportedEncryptionDto),
}

/// Mirror of `vk_vault::UnsupportedEncryption`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnsupportedEncryptionDto {
    ClientOutdated,
    KeyAlgorithm(i64),
    KeysTampered,
    KeysChanged,
    ItemDateInvalid,
    SecurityVersionNewer(u64),
    ItemNewerFormat,
    EmergencyTakeoverV2,
    UpgradeBlocked(UpgradeBlockerDto),
    UpgradeUnfinished,
    UpgradeSyncing,
}

/// Mirror of `vk_vault::UpgradeBlocker`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpgradeBlockerDto {
    OldAttachments,
    PrivateKeyUnreadable,
    ItemsUnreadable,
    NoMasterPassword,
    AccountRecovery,
    EmergencyAccess,
    ItemNotConvertible,
}

impl From<UpgradeBlocker> for UpgradeBlockerDto {
    fn from(blocker: UpgradeBlocker) -> Self {
        match blocker {
            UpgradeBlocker::OldAttachments => Self::OldAttachments,
            UpgradeBlocker::PrivateKeyUnreadable => Self::PrivateKeyUnreadable,
            UpgradeBlocker::ItemsUnreadable => Self::ItemsUnreadable,
            UpgradeBlocker::NoMasterPassword => Self::NoMasterPassword,
            UpgradeBlocker::AccountRecovery => Self::AccountRecovery,
            UpgradeBlocker::EmergencyAccess => Self::EmergencyAccess,
            UpgradeBlocker::ItemNotConvertible => Self::ItemNotConvertible,
        }
    }
}

impl From<UpgradeBlockerDto> for UpgradeBlocker {
    fn from(blocker: UpgradeBlockerDto) -> Self {
        match blocker {
            UpgradeBlockerDto::OldAttachments => Self::OldAttachments,
            UpgradeBlockerDto::PrivateKeyUnreadable => Self::PrivateKeyUnreadable,
            UpgradeBlockerDto::ItemsUnreadable => Self::ItemsUnreadable,
            UpgradeBlockerDto::NoMasterPassword => Self::NoMasterPassword,
            UpgradeBlockerDto::AccountRecovery => Self::AccountRecovery,
            UpgradeBlockerDto::EmergencyAccess => Self::EmergencyAccess,
            UpgradeBlockerDto::ItemNotConvertible => Self::ItemNotConvertible,
        }
    }
}

impl From<UnsupportedEncryption> for UnsupportedEncryptionDto {
    fn from(reason: UnsupportedEncryption) -> Self {
        match reason {
            UnsupportedEncryption::ClientOutdated => Self::ClientOutdated,
            UnsupportedEncryption::KeyAlgorithm(alg) => Self::KeyAlgorithm(alg),
            UnsupportedEncryption::KeysTampered => Self::KeysTampered,
            UnsupportedEncryption::KeysChanged => Self::KeysChanged,
            UnsupportedEncryption::ItemDateInvalid => Self::ItemDateInvalid,
            UnsupportedEncryption::SecurityVersionNewer(version) => {
                Self::SecurityVersionNewer(version)
            }
            UnsupportedEncryption::ItemNewerFormat => Self::ItemNewerFormat,
            UnsupportedEncryption::EmergencyTakeoverV2 => Self::EmergencyTakeoverV2,
            UnsupportedEncryption::UpgradeBlocked(blocker) => Self::UpgradeBlocked(blocker.into()),
            UnsupportedEncryption::UpgradeUnfinished => Self::UpgradeUnfinished,
            UnsupportedEncryption::UpgradeSyncing => Self::UpgradeSyncing,
        }
    }
}

impl From<UnsupportedEncryptionDto> for UnsupportedEncryption {
    fn from(reason: UnsupportedEncryptionDto) -> Self {
        match reason {
            UnsupportedEncryptionDto::ClientOutdated => Self::ClientOutdated,
            UnsupportedEncryptionDto::KeyAlgorithm(alg) => Self::KeyAlgorithm(alg),
            UnsupportedEncryptionDto::KeysTampered => Self::KeysTampered,
            UnsupportedEncryptionDto::KeysChanged => Self::KeysChanged,
            UnsupportedEncryptionDto::ItemDateInvalid => Self::ItemDateInvalid,
            UnsupportedEncryptionDto::SecurityVersionNewer(version) => {
                Self::SecurityVersionNewer(version)
            }
            UnsupportedEncryptionDto::ItemNewerFormat => Self::ItemNewerFormat,
            UnsupportedEncryptionDto::EmergencyTakeoverV2 => Self::EmergencyTakeoverV2,
            UnsupportedEncryptionDto::UpgradeBlocked(blocker) => {
                Self::UpgradeBlocked(blocker.into())
            }
            UnsupportedEncryptionDto::UpgradeUnfinished => Self::UpgradeUnfinished,
            UnsupportedEncryptionDto::UpgradeSyncing => Self::UpgradeSyncing,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApiErrorDto {
    Http { message: String, offline: bool },
    Url(String),
    Decode(String),
    Server { status: u16, message: String },
    Unauthorized,
    Io(IoErrorDto),
    UntrustedUrl(String),
    Tls(String),
    ClientOutdated(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CryptoErrorDto {
    KdfTooWeak(String),
    KdfOutOfRange(String),
    Kdf,
    UnsupportedKdf(u8),
    InvalidKeyLength(u64),
    MalformedEncString(String),
    UnsupportedEncType(u8),
    MacMismatch,
    MissingMacKey,
    MacRequired,
    Decrypt,
    InvalidUtf8,
    InvalidPrivateKey,
    Io(IoErrorDto),
    InvalidPublicKey,
    Rsa,
    WrongKeyType,
    WrongKeyId,
    UnsupportedKeyAlgorithm(i64),
    UnsupportedCoseAlgorithm(i64),
    MalformedCose(String),
    InvalidPadding,
    ContentFormatRequired,
    UnsupportedContentType,
    InvalidSignature,
    UnsupportedSignatureAlgorithm,
    SignatureNamespace,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GenErrorDto {
    InvalidTotp(String),
    InvalidOptions(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoErrorDto {
    pub kind: IoKind,
    pub message: String,
}

/// The `io::ErrorKind`s worth telling apart in the UI; the rest travel as `Other`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IoKind {
    NotFound,
    PermissionDenied,
    AlreadyExists,
    InvalidInput,
    InvalidData,
    TimedOut,
    UnexpectedEof,
    Interrupted,
    Unsupported,
    OutOfMemory,
    StorageFull,
    ConnectionRefused,
    ConnectionReset,
    ConnectionAborted,
    NotConnected,
    BrokenPipe,
    Other,
}

impl From<&Error> for WireError {
    fn from(error: &Error) -> Self {
        match error {
            Error::Locked => Self::Locked,
            Error::LoggedOut => Self::LoggedOut,
            Error::InvalidPassword => Self::InvalidPassword,
            Error::NotFound => Self::NotFound,
            Error::NoSuchField => Self::NoSuchField,
            Error::ReadOnly => Self::ReadOnly,
            Error::Api(api) => Self::Api(api.into()),
            Error::Crypto(crypto) => Self::Crypto(crypto.into()),
            Error::Gen(vk_gen::Error::InvalidTotp(detail)) => {
                Self::Gen(GenErrorDto::InvalidTotp((*detail).to_owned()))
            }
            Error::Gen(vk_gen::Error::InvalidOptions(detail)) => {
                Self::Gen(GenErrorDto::InvalidOptions((*detail).to_owned()))
            }
            Error::Io(io) => Self::Io(io.into()),
            Error::Cache(json) => Self::Cache(json.to_string()),
            Error::Offline => Self::Offline,
            Error::Conflict => Self::Conflict,
            Error::KdfDowngrade => Self::KdfDowngrade,
            Error::PasswordChangeUnconfirmed => Self::PasswordChangeUnconfirmed,
            Error::OtherServer(server) => Self::OtherServer(server.clone()),
            Error::UnverifiedAddress(login) => Self::UnverifiedAddress(login.clone()),
            Error::Logout(errors) => Self::Logout(errors.0.iter().map(Self::from).collect()),
            Error::InvalidPin { attempts_left } => Self::InvalidPin {
                attempts_left: *attempts_left,
            },
            Error::PinUnavailable => Self::PinUnavailable,
            Error::DeviceLogin(problem) => Self::DeviceLogin(*problem),
            Error::Emergency(problem) => Self::Emergency(*problem),
            Error::Backup(problem) => Self::Backup(problem.clone()),
            Error::UnsupportedEncryption(reason) => Self::UnsupportedEncryption((*reason).into()),
        }
    }
}

impl From<WireError> for Error {
    fn from(error: WireError) -> Self {
        match error {
            WireError::Locked => Self::Locked,
            WireError::LoggedOut => Self::LoggedOut,
            WireError::InvalidPassword => Self::InvalidPassword,
            WireError::NotFound => Self::NotFound,
            WireError::NoSuchField => Self::NoSuchField,
            WireError::ReadOnly => Self::ReadOnly,
            WireError::Conflict => Self::Conflict,
            WireError::KdfDowngrade => Self::KdfDowngrade,
            WireError::PasswordChangeUnconfirmed => Self::PasswordChangeUnconfirmed,
            WireError::OtherServer(server) => Self::OtherServer(server),
            WireError::UnverifiedAddress(login) => Self::UnverifiedAddress(login),
            WireError::InvalidPin { attempts_left } => Self::InvalidPin { attempts_left },
            WireError::PinUnavailable => Self::PinUnavailable,
            WireError::DeviceLogin(problem) => Self::DeviceLogin(problem),
            WireError::Emergency(problem) => Self::Emergency(problem),
            WireError::Backup(problem) => Self::Backup(problem),
            WireError::UnsupportedEncryption(reason) => Self::UnsupportedEncryption(reason.into()),
            WireError::Offline | WireError::Api(ApiErrorDto::Http { offline: true, .. }) => {
                Self::Offline
            }
            WireError::Api(api) => Self::Api(api.into()),
            WireError::Crypto(crypto) => Self::Crypto(crypto.into()),
            WireError::Gen(GenErrorDto::InvalidTotp(detail)) => {
                Self::Gen(vk_gen::Error::InvalidTotp(lookup(GEN_MESSAGES, &detail)))
            }
            WireError::Gen(GenErrorDto::InvalidOptions(detail)) => {
                Self::Gen(vk_gen::Error::InvalidOptions(lookup(GEN_MESSAGES, &detail)))
            }
            WireError::Io(io) => Self::Io(io.into()),
            WireError::Cache(message) => Self::Cache(serde_json::Error::custom(message)),
            WireError::Logout(errors) => Self::Logout(vk_vault::LogoutErrors(
                errors.into_iter().map(Self::from).collect(),
            )),
        }
    }
}

/// Server-side: a request whose DTO does not map onto the model.
impl From<ConvertError> for WireError {
    fn from(error: ConvertError) -> Self {
        match error {
            ConvertError::Url(url) => Self::Api(ApiErrorDto::Url(url.to_string())),
            other => Self::Io(IoErrorDto {
                kind: IoKind::InvalidInput,
                message: other.to_string(),
            }),
        }
    }
}

impl WireError {
    /// For daemon-side failures that are not vault errors, such as a panicked task.
    pub(crate) fn internal(message: String) -> Self {
        Self::Io(IoErrorDto {
            kind: IoKind::Other,
            message,
        })
    }
}

impl From<&vk_api::Error> for ApiErrorDto {
    fn from(error: &vk_api::Error) -> Self {
        match error {
            vk_api::Error::Http(_) => Self::Http {
                message: error.to_string(),
                offline: error.is_offline(),
            },
            vk_api::Error::Url(url) => Self::Url(url.to_string()),
            vk_api::Error::Decode(json) => Self::Decode(json.to_string()),
            vk_api::Error::Server { status, message } => Self::Server {
                status: *status,
                message: message.clone(),
            },
            vk_api::Error::Unauthorized => Self::Unauthorized,
            vk_api::Error::Io(io) => Self::Io(io.into()),
            vk_api::Error::UntrustedUrl(host) => Self::UntrustedUrl(host.clone()),
            vk_api::Error::Tls(detail) => Self::Tls(detail.clone()),
            vk_api::Error::ClientOutdated { message } => Self::ClientOutdated(message.clone()),
            vk_api::Error::InvalidServerUrl(_) => Self::Server {
                status: 400,
                message: error.to_string(),
            },
        }
    }
}

impl From<ApiErrorDto> for vk_api::Error {
    fn from(error: ApiErrorDto) -> Self {
        match error {
            ApiErrorDto::Http { message, offline } => {
                let kind = if offline {
                    io::ErrorKind::NotConnected
                } else {
                    io::ErrorKind::Other
                };
                Self::Io(io::Error::new(kind, message))
            }
            ApiErrorDto::Url(message) => Self::Url(
                URL_ERRORS
                    .iter()
                    .copied()
                    .find(|known| known.to_string() == message)
                    .unwrap_or(url::ParseError::EmptyHost),
            ),
            ApiErrorDto::Decode(message) => Self::Decode(serde_json::Error::custom(message)),
            ApiErrorDto::Server { status, message } => Self::Server { status, message },
            ApiErrorDto::Unauthorized => Self::Unauthorized,
            ApiErrorDto::Io(io) => Self::Io(io.into()),
            ApiErrorDto::UntrustedUrl(host) => Self::UntrustedUrl(host),
            ApiErrorDto::Tls(detail) => Self::Tls(detail),
            ApiErrorDto::ClientOutdated(message) => Self::ClientOutdated { message },
        }
    }
}

impl From<&vk_crypto::Error> for CryptoErrorDto {
    fn from(error: &vk_crypto::Error) -> Self {
        use vk_crypto::Error as E;
        match error {
            E::KdfTooWeak(detail) => Self::KdfTooWeak((*detail).to_owned()),
            E::KdfOutOfRange(detail) => Self::KdfOutOfRange((*detail).to_owned()),
            E::Kdf => Self::Kdf,
            E::UnsupportedKdf(kind) => Self::UnsupportedKdf(*kind),
            E::InvalidKeyLength(len) => {
                Self::InvalidKeyLength(u64::try_from(*len).unwrap_or(u64::MAX))
            }
            E::MalformedEncString(detail) => Self::MalformedEncString((*detail).to_owned()),
            E::UnsupportedEncType(kind) => Self::UnsupportedEncType(*kind),
            E::MacMismatch => Self::MacMismatch,
            E::MissingMacKey => Self::MissingMacKey,
            E::MacRequired => Self::MacRequired,
            E::Decrypt => Self::Decrypt,
            E::InvalidUtf8 => Self::InvalidUtf8,
            E::InvalidPrivateKey => Self::InvalidPrivateKey,
            E::InvalidPublicKey => Self::InvalidPublicKey,
            E::Rsa => Self::Rsa,
            E::Io(io) => Self::Io(io.into()),
            E::WrongKeyType => Self::WrongKeyType,
            E::WrongKeyId => Self::WrongKeyId,
            E::UnsupportedKeyAlgorithm(alg) => Self::UnsupportedKeyAlgorithm(*alg),
            E::UnsupportedCoseAlgorithm(alg) => Self::UnsupportedCoseAlgorithm(*alg),
            E::MalformedCose(detail) => Self::MalformedCose((*detail).to_owned()),
            E::InvalidPadding => Self::InvalidPadding,
            E::ContentFormatRequired => Self::ContentFormatRequired,
            E::UnsupportedContentType => Self::UnsupportedContentType,
            E::InvalidSignature => Self::InvalidSignature,
            E::UnsupportedSignatureAlgorithm => Self::UnsupportedSignatureAlgorithm,
            E::SignatureNamespace => Self::SignatureNamespace,
        }
    }
}

impl From<CryptoErrorDto> for vk_crypto::Error {
    fn from(error: CryptoErrorDto) -> Self {
        match error {
            CryptoErrorDto::KdfTooWeak(detail) => {
                Self::KdfTooWeak(lookup(vk_crypto::details::KDF_DETAILS, &detail))
            }
            CryptoErrorDto::KdfOutOfRange(detail) => {
                Self::KdfOutOfRange(lookup(vk_crypto::details::KDF_DETAILS, &detail))
            }
            CryptoErrorDto::Kdf => Self::Kdf,
            CryptoErrorDto::UnsupportedKdf(kind) => Self::UnsupportedKdf(kind),
            CryptoErrorDto::InvalidKeyLength(len) => {
                Self::InvalidKeyLength(usize::try_from(len).unwrap_or(usize::MAX))
            }
            CryptoErrorDto::MalformedEncString(detail) => {
                Self::MalformedEncString(lookup(vk_crypto::details::MALFORMED_DETAILS, &detail))
            }
            CryptoErrorDto::UnsupportedEncType(kind) => Self::UnsupportedEncType(kind),
            CryptoErrorDto::MacMismatch => Self::MacMismatch,
            CryptoErrorDto::MissingMacKey => Self::MissingMacKey,
            CryptoErrorDto::MacRequired => Self::MacRequired,
            CryptoErrorDto::Decrypt => Self::Decrypt,
            CryptoErrorDto::InvalidUtf8 => Self::InvalidUtf8,
            CryptoErrorDto::InvalidPrivateKey => Self::InvalidPrivateKey,
            CryptoErrorDto::InvalidPublicKey => Self::InvalidPublicKey,
            CryptoErrorDto::Rsa => Self::Rsa,
            CryptoErrorDto::Io(io) => Self::Io(io.into()),
            CryptoErrorDto::WrongKeyType => Self::WrongKeyType,
            CryptoErrorDto::WrongKeyId => Self::WrongKeyId,
            CryptoErrorDto::UnsupportedKeyAlgorithm(alg) => Self::UnsupportedKeyAlgorithm(alg),
            CryptoErrorDto::UnsupportedCoseAlgorithm(alg) => Self::UnsupportedCoseAlgorithm(alg),
            CryptoErrorDto::MalformedCose(detail) => {
                Self::MalformedCose(lookup(vk_crypto::details::MALFORMED_DETAILS, &detail))
            }
            CryptoErrorDto::InvalidPadding => Self::InvalidPadding,
            CryptoErrorDto::ContentFormatRequired => Self::ContentFormatRequired,
            CryptoErrorDto::UnsupportedContentType => Self::UnsupportedContentType,
            CryptoErrorDto::InvalidSignature => Self::InvalidSignature,
            CryptoErrorDto::UnsupportedSignatureAlgorithm => Self::UnsupportedSignatureAlgorithm,
            CryptoErrorDto::SignatureNamespace => Self::SignatureNamespace,
        }
    }
}

impl From<&io::Error> for IoErrorDto {
    fn from(error: &io::Error) -> Self {
        Self {
            kind: error.kind().into(),
            message: error.to_string(),
        }
    }
}

impl From<IoErrorDto> for io::Error {
    fn from(error: IoErrorDto) -> Self {
        Self::new(error.kind.into(), error.message)
    }
}

impl From<io::ErrorKind> for IoKind {
    fn from(kind: io::ErrorKind) -> Self {
        use io::ErrorKind as K;
        match kind {
            K::NotFound => Self::NotFound,
            K::PermissionDenied => Self::PermissionDenied,
            K::AlreadyExists => Self::AlreadyExists,
            K::InvalidInput => Self::InvalidInput,
            K::InvalidData => Self::InvalidData,
            K::TimedOut => Self::TimedOut,
            K::UnexpectedEof => Self::UnexpectedEof,
            K::Interrupted => Self::Interrupted,
            K::Unsupported => Self::Unsupported,
            K::OutOfMemory => Self::OutOfMemory,
            K::StorageFull => Self::StorageFull,
            K::ConnectionRefused => Self::ConnectionRefused,
            K::ConnectionReset => Self::ConnectionReset,
            K::ConnectionAborted => Self::ConnectionAborted,
            K::NotConnected => Self::NotConnected,
            K::BrokenPipe => Self::BrokenPipe,
            _ => Self::Other,
        }
    }
}

impl From<IoKind> for io::ErrorKind {
    fn from(kind: IoKind) -> Self {
        match kind {
            IoKind::NotFound => Self::NotFound,
            IoKind::PermissionDenied => Self::PermissionDenied,
            IoKind::AlreadyExists => Self::AlreadyExists,
            IoKind::InvalidInput => Self::InvalidInput,
            IoKind::InvalidData => Self::InvalidData,
            IoKind::TimedOut => Self::TimedOut,
            IoKind::UnexpectedEof => Self::UnexpectedEof,
            IoKind::Interrupted => Self::Interrupted,
            IoKind::Unsupported => Self::Unsupported,
            IoKind::OutOfMemory => Self::OutOfMemory,
            IoKind::StorageFull => Self::StorageFull,
            IoKind::ConnectionRefused => Self::ConnectionRefused,
            IoKind::ConnectionReset => Self::ConnectionReset,
            IoKind::ConnectionAborted => Self::ConnectionAborted,
            IoKind::NotConnected => Self::NotConnected,
            IoKind::BrokenPipe => Self::BrokenPipe,
            IoKind::Other => Self::Other,
        }
    }
}

fn lookup(table: &[&'static str], message: &str) -> &'static str {
    table
        .iter()
        .copied()
        .find(|known| *known == message)
        .unwrap_or(UNKNOWN_DETAIL)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{HEADER_LEN, decode, encode};

    /// Daemon error -> wire -> client error, as `RemoteVault` sees it.
    fn proxied(error: &Error) -> Error {
        let frame = encode(&WireError::from(error)).expect("encode");
        Error::from(decode::<WireError>(&frame[HEADER_LEN..]).expect("decode"))
    }

    #[test]
    fn plain_vault_variants_round_trip() {
        for error in [
            Error::Locked,
            Error::LoggedOut,
            Error::InvalidPassword,
            Error::NotFound,
            Error::NoSuchField,
            Error::ReadOnly,
            Error::KdfDowngrade,
            Error::PasswordChangeUnconfirmed,
        ] {
            let back = proxied(&error);
            assert_eq!(
                std::mem::discriminant(&back),
                std::mem::discriminant(&error)
            );
        }
    }

    #[test]
    fn errors_that_name_a_server_or_a_login_keep_the_name() {
        let server = proxied(&Error::OtherServer("https://old.example/".to_owned()));
        assert!(matches!(server, Error::OtherServer(name) if name == "https://old.example/"));
        let login = proxied(&Error::UnverifiedAddress(LoginName("Bank".to_owned())));
        assert!(matches!(login, Error::UnverifiedAddress(name) if name.0 == "Bank"));
    }

    #[test]
    fn pin_and_device_login_errors_round_trip_with_their_text() {
        for error in [
            Error::InvalidPin { attempts_left: 3 },
            Error::PinUnavailable,
            Error::DeviceLogin(DeviceLoginProblem::Denied),
            Error::Emergency(EmergencyProblem::NotApproved),
            Error::Backup(BackupProblem::FolderUnavailable("/Volumes/USB".to_owned())),
        ] {
            let back = proxied(&error);
            assert_eq!(
                std::mem::discriminant(&back),
                std::mem::discriminant(&error)
            );
            assert_eq!(back.to_string(), error.to_string());
        }
    }

    #[test]
    fn encryption_refusals_round_trip_with_their_reason() {
        for reason in [
            UnsupportedEncryption::ClientOutdated,
            UnsupportedEncryption::KeyAlgorithm(-70000),
            UnsupportedEncryption::KeysTampered,
            UnsupportedEncryption::KeysChanged,
            UnsupportedEncryption::ItemDateInvalid,
            UnsupportedEncryption::SecurityVersionNewer(3),
            UnsupportedEncryption::ItemNewerFormat,
            UnsupportedEncryption::EmergencyTakeoverV2,
        ] {
            let back = proxied(&Error::UnsupportedEncryption(reason));
            assert!(
                matches!(back, Error::UnsupportedEncryption(found) if found == reason),
                "{back:?}"
            );
        }
        let refused = proxied(&Error::Api(vk_api::Error::ClientOutdated {
            message: "Please update your app".to_owned(),
        }));
        assert!(matches!(
            &refused,
            Error::Api(vk_api::Error::ClientOutdated { message }) if message == "Please update your app"
        ));
    }

    #[test]
    fn edit_conflict_round_trips_with_its_message() {
        let back = proxied(&Error::Conflict);
        assert!(matches!(back, Error::Conflict), "{back:?}");
        assert_eq!(back.to_string(), vk_vault::CONFLICT_MESSAGE);
    }

    #[test]
    fn offline_write_refusal_round_trips() {
        let back = proxied(&Error::Offline);
        assert!(matches!(back, Error::Offline), "{back:?}");
        assert!(back.is_offline());
        assert_eq!(back.to_string(), vk_vault::OFFLINE_MESSAGE);
    }

    #[test]
    fn gateway_status_keeps_status_message_and_offline_flag() {
        let back = proxied(&Error::Api(vk_api::Error::Server {
            status: 502,
            message: "Bad Gateway".to_owned(),
        }));
        assert!(back.is_offline());
        assert!(matches!(
            &back,
            Error::Api(vk_api::Error::Server { status: 502, message }) if message == "Bad Gateway"
        ));
    }

    #[tokio::test]
    async fn an_unreachable_server_is_still_offline_after_the_trip() {
        // A real reqwest transport failure: nothing listens on the discard port.
        let failure = reqwest::Client::new()
            .get("http://127.0.0.1:9/alive")
            .send()
            .await
            .expect_err("nothing listens on port 9");
        let error = Error::Api(vk_api::Error::Http(failure));
        assert!(error.is_offline(), "precondition: {error:?}");
        let back = proxied(&error);
        assert!(matches!(back, Error::Offline), "{back:?}");
        assert!(back.is_offline());
    }

    #[test]
    fn logout_errors_keep_every_step() {
        let error = Error::Logout(vk_vault::LogoutErrors(vec![
            Error::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "keychain locked",
            )),
            Error::NotFound,
        ]));
        let back = proxied(&error);
        let Error::Logout(vk_vault::LogoutErrors(steps)) = &back else {
            panic!("expected Logout, got {back:?}");
        };
        assert_eq!(steps.len(), 2);
        assert!(matches!(&steps[0], Error::Io(io) if io.kind() == io::ErrorKind::PermissionDenied));
        assert!(matches!(steps[1], Error::NotFound));
        assert_eq!(back.to_string(), error.to_string());
    }

    #[test]
    fn server_unauthorized_untrusted_and_api_io_errors_round_trip() {
        let back = proxied(&Error::Api(vk_api::Error::Server {
            status: 400,
            message: "Username or password is incorrect".to_owned(),
        }));
        assert!(matches!(
            &back,
            Error::Api(vk_api::Error::Server { status: 400, message })
                if message == "Username or password is incorrect"
        ));
        assert!(!back.is_offline());
        assert!(matches!(
            proxied(&Error::Api(vk_api::Error::Unauthorized)),
            Error::Api(vk_api::Error::Unauthorized)
        ));
        assert!(matches!(
            proxied(&Error::Api(vk_api::Error::UntrustedUrl("evil.example".to_owned()))),
            Error::Api(vk_api::Error::UntrustedUrl(host)) if host == "evil.example"
        ));
        let tls = proxied(&Error::Api(vk_api::Error::Tls(
            "certificate expired".to_owned(),
        )));
        assert!(
            matches!(&tls, Error::Api(vk_api::Error::Tls(detail)) if detail == "certificate expired"),
            "{tls:?}"
        );
        assert!(!tls.is_offline(), "a bad certificate is not offline mode");
        let back = proxied(&Error::Api(vk_api::Error::Io(io::Error::new(
            io::ErrorKind::ConnectionReset,
            "reset by peer",
        ))));
        let Error::Api(vk_api::Error::Io(io)) = &back else {
            panic!("expected Api(Io), got {back:?}");
        };
        assert_eq!(io.kind(), io::ErrorKind::ConnectionReset);
        assert_eq!(back.to_string(), "i/o error: reset by peer");
    }

    #[test]
    fn offline_http_errors_become_offline_and_others_api_io_with_their_text() {
        let unreachable = WireError::Api(ApiErrorDto::Http {
            message: "network error: error sending request".to_owned(),
            offline: true,
        });
        let back = Error::from(unreachable);
        assert!(matches!(back, Error::Offline), "{back:?}");
        assert!(back.is_offline());
        let builder = WireError::Api(ApiErrorDto::Http {
            message: "network error: builder error".to_owned(),
            offline: false,
        });
        let back = Error::from(builder);
        let Error::Api(vk_api::Error::Io(io)) = &back else {
            panic!("expected Api(Io), got {back:?}");
        };
        assert_eq!(io.kind(), io::ErrorKind::Other);
        assert_eq!(back.to_string(), "i/o error: network error: builder error");
        assert!(!back.is_offline());
    }

    #[test]
    fn url_decode_and_cache_errors_keep_their_variant_and_text() {
        let back = proxied(&Error::Api(vk_api::Error::Url(
            url::ParseError::InvalidPort,
        )));
        assert!(matches!(
            back,
            Error::Api(vk_api::Error::Url(url::ParseError::InvalidPort))
        ));
        let json = serde_json::from_str::<u8>("x").expect_err("invalid JSON");
        let text = json.to_string();
        let back = proxied(&Error::Api(vk_api::Error::Decode(json)));
        assert_eq!(back.to_string(), format!("unexpected response: {text}"));
        let json = serde_json::from_str::<u8>("[").expect_err("invalid JSON");
        let text = json.to_string();
        let back = proxied(&Error::Cache(json));
        assert!(matches!(&back, Error::Cache(_)));
        assert_eq!(back.to_string(), format!("corrupt cache: {text}"));
    }

    #[test]
    fn crypto_errors_round_trip() {
        use vk_crypto::Error as C;
        let cases = [
            C::Kdf,
            C::UnsupportedKdf(9),
            C::InvalidKeyLength(17),
            C::MalformedEncString("invalid base64"),
            C::UnsupportedEncType(6),
            C::MacMismatch,
            C::MissingMacKey,
            C::MacRequired,
            C::Decrypt,
            C::InvalidUtf8,
            C::InvalidPrivateKey,
            C::InvalidPublicKey,
            C::Rsa,
            C::WrongKeyType,
            C::WrongKeyId,
            C::UnsupportedKeyAlgorithm(-70000),
            C::UnsupportedCoseAlgorithm(-70011),
            C::MalformedCose("COSE key id must be 16 bytes"),
            C::InvalidPadding,
            C::ContentFormatRequired,
            C::UnsupportedContentType,
            C::InvalidSignature,
            C::UnsupportedSignatureAlgorithm,
            C::SignatureNamespace,
        ];
        for error in cases {
            let text = error.to_string();
            let back = proxied(&Error::Crypto(error));
            assert!(matches!(back, Error::Crypto(_)));
            assert_eq!(back.to_string(), text);
        }
        let back = proxied(&Error::Crypto(C::Io(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "early eof",
        ))));
        assert_eq!(
            back.to_string(),
            "I/O error while streaming encrypted data: early eof"
        );
    }

    #[test]
    fn unknown_static_details_fall_back_to_a_generic_text() {
        let back = proxied(&Error::Crypto(vk_crypto::Error::KdfTooWeak(
            "PBKDF2 iterations below 600000",
        )));
        assert!(matches!(
            back,
            Error::Crypto(vk_crypto::Error::KdfTooWeak(UNKNOWN_DETAIL))
        ));
        let back = proxied(&Error::Crypto(vk_crypto::Error::MalformedEncString(
            "a message added later",
        )));
        assert!(matches!(
            back,
            Error::Crypto(vk_crypto::Error::MalformedEncString(UNKNOWN_DETAIL))
        ));
    }

    #[test]
    fn generator_errors_keep_known_messages() {
        let back = proxied(&Error::Gen(vk_gen::Error::InvalidTotp(
            "secret is not valid base32",
        )));
        assert_eq!(
            back.to_string(),
            "invalid TOTP secret or URI: secret is not valid base32"
        );
        let back = proxied(&Error::Gen(vk_gen::Error::InvalidOptions(
            "passphrase must have 3..=20 words",
        )));
        assert!(matches!(
            back,
            Error::Gen(vk_gen::Error::InvalidOptions(
                "passphrase must have 3..=20 words"
            ))
        ));
    }

    #[test]
    fn crypto_details_from_the_crypto_crate_survive_the_trip() {
        use vk_crypto::{EncString, Kdf};
        let kdf_errors = [
            Kdf::from_wire(1, 1, Some(64), Some(4)).and_then(|kdf| kdf.validate()),
            Kdf::from_wire(1, 3, Some(4096), Some(4)).and_then(|kdf| kdf.validate()),
            Kdf::from_wire(1, 3, None, Some(4)).map(|_| ()),
        ];
        let enc_string_errors = [
            "2.AAAA|AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAAAAAAAAAAAAAAAAAAAA==|AAAA",
            "2.AAAAAAAAAAAAAAAAAAAAAA==|AAAA|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        ]
        .map(|text| text.parse::<EncString>().map(|_| ()));
        let expected = [
            "KDF parameters are below the safe minimum: Argon2id needs at least 2 iterations",
            "KDF parameters are above the supported maximum: Argon2id allows at most 1024 MiB \
             of memory",
            "KDF parameters are below the safe minimum: Argon2id memory is missing or zero",
            "malformed EncString: IV must be 16 bytes",
            "malformed EncString: MAC must be 32 bytes",
            "malformed EncString: ciphertext must be a non-empty multiple of 16 bytes",
        ];
        for (result, expected) in kdf_errors
            .into_iter()
            .chain(enc_string_errors)
            .zip(expected)
        {
            let error = result.expect_err("invalid input");
            let back = proxied(&Error::Crypto(error));
            assert_eq!(back.to_string(), expected);
        }
    }

    #[test]
    fn totp_messages_from_the_generator_crate_are_all_known() {
        // Each of these inputs hits a different InvalidTotp message in vk-gen.
        for input in [
            "",
            "otpauth://hotp/x?secret=JBSWY3DP",
            "otpauth://totp/x",
            "!!!",
        ] {
            let error = vk_gen::totp::Totp::parse(input).expect_err("invalid secret");
            let wire = WireError::from(&Error::Gen(error));
            let back = Error::from(wire);
            assert!(
                !back.to_string().contains(UNKNOWN_DETAIL),
                "{input:?}: {back}"
            );
        }
    }

    #[test]
    fn storage_errors_keep_kind_and_text() {
        let error = Error::Io(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Permission denied (os error 13)",
        ));
        let back = proxied(&error);
        let Error::Io(io) = &back else {
            panic!("expected Io");
        };
        assert_eq!(io.kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(
            back.to_string(),
            "storage error: Permission denied (os error 13)"
        );
        let back = proxied(&Error::Io(io::Error::new(io::ErrorKind::Deadlock, "odd")));
        let Error::Io(io) = &back else {
            panic!("expected Io");
        };
        assert_eq!(io.kind(), io::ErrorKind::Other);
    }

    #[test]
    fn convert_errors_become_request_errors() {
        assert_eq!(
            WireError::from(ConvertError::Url(url::ParseError::EmptyHost)),
            WireError::Api(ApiErrorDto::Url("empty host".to_owned()))
        );
        assert_eq!(
            WireError::from(ConvertError::UnknownProvider(4)),
            WireError::Io(IoErrorDto {
                kind: IoKind::InvalidInput,
                message: "unknown two-factor provider 4".to_owned(),
            })
        );
    }

    #[test]
    fn every_io_kind_maps_to_its_own_variant_and_back() {
        use io::ErrorKind as K;
        for (kind, wire) in [
            (K::NotFound, IoKind::NotFound),
            (K::PermissionDenied, IoKind::PermissionDenied),
            (K::AlreadyExists, IoKind::AlreadyExists),
            (K::InvalidInput, IoKind::InvalidInput),
            (K::InvalidData, IoKind::InvalidData),
            (K::TimedOut, IoKind::TimedOut),
            (K::UnexpectedEof, IoKind::UnexpectedEof),
            (K::Interrupted, IoKind::Interrupted),
            (K::Unsupported, IoKind::Unsupported),
            (K::OutOfMemory, IoKind::OutOfMemory),
            (K::StorageFull, IoKind::StorageFull),
            (K::ConnectionRefused, IoKind::ConnectionRefused),
            (K::ConnectionReset, IoKind::ConnectionReset),
            (K::ConnectionAborted, IoKind::ConnectionAborted),
            (K::NotConnected, IoKind::NotConnected),
            (K::BrokenPipe, IoKind::BrokenPipe),
        ] {
            assert_eq!(IoKind::from(kind), wire, "{kind:?}");
            assert_eq!(io::ErrorKind::from(wire), kind, "{wire:?}");
        }
        assert_eq!(IoKind::from(K::AddrInUse), IoKind::Other);
    }
}
