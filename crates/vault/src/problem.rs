//! Why a backup, a login with device or an emergency access step was refused. Typed so the app can
//! say it in the user's language; `Display` is the English text for the CLI and the logs.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum BackupProblem {
    #[error("A backup or restore is already running")]
    AlreadyRunning,
    #[error("Set a backup password in Settings first")]
    NoPassword,
    #[error("The backup password can't be empty")]
    EmptyPassword,
    #[error(
        "The stored backup password can't be read any more (the account key changed); set it again in Settings"
    )]
    UnreadablePassword,
    /// The folder as shown to the user; it may no longer be a path this system can name.
    #[error("The backup folder {0} is not available")]
    FolderUnavailable(String),
    #[error("The written backup did not read back the same")]
    ReadBackDiffers,
    #[error("This is not a password-protected export")]
    NotPasswordProtected,
    #[error("Choose a backup file")]
    NotAFile,
    #[error(
        "This file is not a Bitwarden or Vaultkeeper backup, a KeePass database or a CSV export"
    )]
    NotAnExport,
    #[error("This file is too large")]
    TooLarge,
    #[error(
        "This zip is not a Bitwarden export. For a Vaultkeeper backup choose its .json file: the attachments zip is found next to it"
    )]
    OwnZip,
    #[error(
        "Vaultkeeper can't read this file. With the app sandbox on (Linux), choose a file in the backup folder"
    )]
    UnreadableFile,
    #[error(
        "This encrypted export can't be opened by this account: it was made by another account or an organization, or before this account's encryption key changed. Export it again as password protected"
    )]
    OtherKey,
    #[error(
        "The zip uses compression Vaultkeeper can't read; use the zip as Bitwarden or Vaultkeeper wrote it"
    )]
    ZipCompression,
    #[error("The zip can't be read: {0}")]
    ZipUnreadable(String),
    #[error(
        "Vaultkeeper does not know this CSV file's columns. Its first row must name them, with at least a password and a name, username or url"
    )]
    CsvColumns,
    /// The number of the row, counting the header.
    #[error("Row {0} of this CSV file has a quote that is never closed")]
    CsvQuote(usize),
    #[error(
        "Only KeePass 2 databases (.kdbx version 3 or 4) can be imported; save it in that format first"
    )]
    KeePassVersion,
    #[error("This KeePass database is damaged or uses a feature Vaultkeeper does not know")]
    KeePassUnreadable,
    #[error(
        "This KeePass database takes too long or too much memory to unlock. Lower its key derivation settings in KeePass and save it again"
    )]
    KeePassKdf,
}

/// Why a restore ended before the last item; running it again continues.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum RestoreStop {
    #[error("the vault was locked")]
    Locked,
    #[error("the server could not be reached")]
    Offline,
    #[error("the server ended the session")]
    SessionEnded,
    #[error("the server is refusing more requests for now")]
    RateLimited,
}

/// A login's name inside an error, for the user to find it. Vault content, so `Debug` (which goes
/// to the log) leaves it out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginName(pub String);

impl std::fmt::Debug for LoginName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoginName(..)")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum DeviceLoginProblem {
    #[error(
        "The server did not accept a login request from this device. It allows one only from a device that has logged in to this account before: log in with your master password once, and check the email address"
    )]
    UnknownDevice,
    #[error("The login request was denied or has expired. Start a new one")]
    Denied,
    #[error("The login request has expired. Start a new one")]
    Expired,
    #[error(
        "The request was approved by an app too old for this login. Approve it from an up-to-date Bitwarden app or web vault"
    )]
    OldApprover,
    #[error(
        "This device was logged in with another device, so your changes wait until the vault key is confirmed. Lock the vault and unlock it with your master password"
    )]
    Unconfirmed,
    #[error(
        "The vault key this device got at Log in with device is not the one your master password opens. The server may have answered the request itself, or the account's keys have changed since. Log out, then log in with your master password"
    )]
    KeyMismatch,
    #[error(
        "The approved key opens none of the items on the server, so the login was refused. Log in with your master password"
    )]
    WrongKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum EmergencyProblem {
    #[error("This account has no encryption key pair, so it cannot use emergency access")]
    NoPrivateKey,
    #[error(
        "The contact's key is not the one you compared. Nothing was sent; open the contact again"
    )]
    KeyChanged,
    #[error("Recovery has not been approved yet")]
    NotApproved,
    #[error("This contact may only view the vault, not take it over")]
    ViewOnly,
    #[error("This contact may only take over the account, not view the vault")]
    TakeoverOnly,
    #[error("The server did not send the vault key")]
    NoKeyFromServer,
    #[error("The server sent an unreadable public key")]
    UnreadablePublicKey,
    #[error("The server did not send the account's email")]
    NoEmailFromServer,
}
