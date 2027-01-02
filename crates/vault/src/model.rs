//! Decrypted view types shared with the UI.

use std::{collections::HashMap, ops::RangeInclusive, path::PathBuf, sync::Arc, time::SystemTime};

use serde::{Deserialize, Serialize};
use url::Url;
use zeroize::Zeroizing;

use crate::{DuoPrompt, TwoFactorProvider};
pub use crate::{
    emergency::{
        EmergencyAccessType, EmergencyGrant, EmergencyItem, EmergencyOverview, EmergencyReply,
        EmergencyRequest, EmergencyStatus, EmergencyVault,
    },
    record::{RecordData, RecordField, RecordKind, display_value as record_display_value},
    report::{PasswordReport, PasswordReportItem, ReportChecks},
    site_breaches::SiteBreachHit,
};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ItemId(pub Arc<str>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ItemKind {
    Login,
    SecureNote,
    Card,
    Identity,
    SshKey,
    Record(RecordKind),
    Unsupported(u8),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionState {
    LoggedOut,
    Locked { server: Url, email: String },
    Unlocked { server: Url, email: String },
}

/// A saved account. Only the active one can be unlocked; the others stay locked or logged out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountView {
    pub id: Arc<str>,
    pub server: Url,
    pub email: Arc<str>,
    pub active: bool,
    pub logged_in: bool,
    /// The active account has a PIN set; always `false` for the others.
    pub pin_unlock: bool,
    /// How the active account is encrypted, as verified on this device; `None` for the others.
    pub encryption: Option<AccountEncryption>,
}

/// How an account's keys and personal items are encrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountEncryption {
    /// The original scheme: an AES-CBC user key, items encrypted field by field.
    V1,
    /// The newer scheme: a COSE user key and signed account keys, at the security version the
    /// account's signed security state declares (`None` if none was verified yet).
    V2 { security_version: Option<u64> },
}

/// One list row. Contains no secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItemSummary {
    pub id: ItemId,
    pub kind: ItemKind,
    pub name: Arc<str>,
    /// Username, card brand + last 4, identity email, SSH key fingerprint, bank name, or the
    /// name on a license or passport.
    pub subtitle: Arc<str>,
    pub favorite: bool,
    pub folder_id: Option<Arc<str>>,
    pub organization_id: Option<Arc<str>>,
    pub primary_uri: Option<Arc<str>>,
    pub has_password: bool,
    pub has_totp: bool,
    /// Master password re-prompt requested for this item.
    pub reprompt: bool,
    pub deleted: bool,
    pub archived: bool,
    pub editable: bool,
    /// The member may see the password and hidden fields (an organization's "hide passwords"
    /// collections say otherwise); their values arrive blank when not.
    pub view_password: bool,
    /// The item has no item key of its own (a pre-item-key legacy cipher). Its field ciphertext
    /// is not bound to the item, so the sync server can relocate another item's ciphertext into
    /// it; silent fill paths and site-icon derivation must treat it with suspicion.
    pub keyless: bool,
}

/// What a batch write does to every selected item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchAction {
    /// Into the folder, or out of every folder with `None`.
    Move(Option<Arc<str>>),
    Trash,
    Restore,
    Archive,
    Unarchive,
    DeletePermanently,
}

impl BatchAction {
    /// Whether the action would change `item`: it is editable, in the right place for the action
    /// and not already where the action takes it. A batch passes over the others.
    #[must_use]
    pub fn applies_to(&self, item: &ItemSummary) -> bool {
        item.editable
            && !self.is_done(item)
            && match self {
                Self::Move(_) | Self::Trash | Self::Archive | Self::Unarchive => !item.deleted,
                Self::Restore | Self::DeletePermanently => item.deleted,
            }
    }

    /// Whether `item` already is where the action takes it. A permanently deleted item is gone,
    /// so nothing that still exists counts as deleted.
    #[must_use]
    pub fn is_done(&self, item: &ItemSummary) -> bool {
        match self {
            Self::Move(folder) => item.folder_id == *folder,
            Self::Trash => item.deleted,
            Self::Restore => !item.deleted,
            Self::Archive => item.archived,
            Self::Unarchive => !item.archived,
            Self::DeletePermanently => false,
        }
    }
}

/// Sidebar numbers: live items per dimension, items in the trash and Sends.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ItemCounts {
    pub all: usize,
    pub favorites: usize,
    pub kinds: HashMap<ItemKind, usize>,
    pub no_folder: usize,
    pub folders: HashMap<Arc<str>, usize>,
    pub organizations: HashMap<Arc<str>, usize>,
    pub archive: usize,
    pub trash: usize,
    pub sends: usize,
}

impl ItemCounts {
    /// Deleted items count toward `trash` only; non-deleted archived items count toward `archive`
    /// only, so neither counts toward live folders, types, or favorites.
    #[must_use]
    pub fn tally<'a>(items: impl IntoIterator<Item = &'a ItemSummary>, sends: usize) -> Self {
        let mut counts = Self {
            sends,
            ..Self::default()
        };
        for item in items {
            if item.deleted {
                counts.trash += 1;
            } else if item.archived {
                counts.archive += 1;
            } else {
                counts.add_live(item);
            }
        }
        counts
    }

    fn add_live(&mut self, item: &ItemSummary) {
        self.all += 1;
        self.favorites += usize::from(item.favorite);
        *self.kinds.entry(item.kind).or_default() += 1;
        match &item.folder_id {
            Some(folder) => *self.folders.entry(Arc::clone(folder)).or_default() += 1,
            None => self.no_folder += 1,
        }
        if let Some(organization) = &item.organization_id {
            *self
                .organizations
                .entry(Arc::clone(organization))
                .or_default() += 1;
        }
    }
}

/// What a one-click copy button (or a keyboard shortcut) asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CopyField {
    Username,
    Password,
    /// The current TOTP code, not the secret.
    Totp,
    Uri,
    Notes,
    CardNumber,
    CardCode,
    Email,
    Phone,
    SshPublicKey,
    SshPrivateKey,
    /// Index into the kind's [`RecordKind::fields`].
    Record(RecordKind, usize),
    /// Index into the item's custom fields.
    Custom(usize),
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub kind: Option<ItemKind>,
    /// `Some(None)` = items without a folder.
    pub folder: Option<Option<Arc<str>>>,
    /// `Some(None)` = personal vault only.
    pub organization: Option<Option<Arc<str>>>,
    /// Items assigned to this collection (an organization item can be in several).
    pub collection: Option<Arc<str>>,
    pub favorites_only: bool,
    pub archive: bool,
    pub trash: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderView {
    pub id: Arc<str>,
    pub name: Arc<str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrganizationView {
    pub id: Arc<str>,
    pub name: Arc<str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectionView {
    pub id: Arc<str>,
    pub organization_id: Arc<str>,
    pub name: Arc<str>,
    pub read_only: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub struct CustomField {
    pub name: String,
    pub value: Zeroizing<String>,
    pub hidden: bool,
    pub field_type: u8,
    pub source_index: Option<usize>,
    pub withheld: bool,
    /// What a linked field points at (upstream's `LinkedIdType`); `None` for the other types.
    pub linked_id: Option<u32>,
}

/// The passkey of a login being edited.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftPasskey {
    /// RFC 3339 time, as stored.
    pub created: Option<Arc<str>>,
    /// Saving the draft deletes the login's passkeys.
    pub remove: bool,
}

/// Reserved encrypted Bitwarden custom field used by the login editor and CLI access policy.
pub const CLI_ACCESS_FIELD: &str = "vaultkeeper.cli.allow_access";
/// The longest key or field ID a CLI command takes, in bytes.
pub const CLI_ARGUMENT_MAX: usize = 256;
/// Reserved boolean on SSH key items: the agent signs with the key without the approval prompt
/// (and without the biometric check the settings may ask for).
pub const SSH_SKIP_APPROVAL_FIELD: &str = "vaultkeeper.ssh.skip_approval";
/// Reserved boolean on SSH key items: [`SSH_SKIP_APPROVAL_FIELD`] covers forwarded agent requests too.
pub const SSH_SKIP_APPROVAL_FORWARDING_FIELD: &str = "vaultkeeper.ssh.skip_approval_forwarding";
/// Custom fields the app owns: never edited as custom fields, shown or shared.
pub const RESERVED_FIELDS: [&str; 3] = [
    CLI_ACCESS_FIELD,
    SSH_SKIP_APPROVAL_FIELD,
    SSH_SKIP_APPROVAL_FORWARDING_FIELD,
];
pub(crate) const BOOLEAN_FIELD: u8 = 2;
/// A custom field that points at one of the item's own fields through [`CustomField::linked_id`].
pub const LINKED_FIELD: u8 = 3;
/// Upstream's `LinkedIdType`, by the kind of item whose property it names.
pub const LOGIN_LINKED_IDS: RangeInclusive<u32> = 100..=101;
pub const CARD_LINKED_IDS: RangeInclusive<u32> = 300..=305;
pub const IDENTITY_LINKED_IDS: RangeInclusive<u32> = 400..=418;

#[derive(Serialize, Deserialize)]
pub struct CliLoginKey {
    pub key: Arc<str>,
    pub title: Arc<str>,
}

/// One field `vaultkeeper run` asks for: a key from `list` and a field ID from `get_fields`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct CliFieldRef {
    pub key: String,
    pub field: String,
}

/// The answer for one [`CliFieldRef`].
#[derive(Serialize, Deserialize)]
pub enum CliValue {
    Value(Zeroizing<String>),
    NotFound,
    NoSuchField,
    /// The field is private and the request did not allow private fields.
    Private,
}

#[derive(Serialize, Deserialize)]
pub struct CliLoginField {
    pub field: String,
    pub label: String,
    pub private: bool,
}

/// Fully decrypted item for the detail pane and the edit form. Drop it when the pane closes.
#[derive(Clone, PartialEq, Eq)]
pub struct ItemDraft {
    pub name: String,
    pub notes: Zeroizing<String>,
    pub folder_id: Option<Arc<str>>,
    pub organization_id: Option<Arc<str>>,
    pub collection_ids: Vec<Arc<str>>,
    pub favorite: bool,
    pub reprompt: bool,
    pub fields: Vec<CustomField>,
    pub data: ItemData,
    /// `revisionDate` of the stored item this draft was decrypted from; `None` for a new item.
    /// Saving an update whose revision is no longer the cached one is refused with
    /// [`crate::Error::Conflict`], so an edit never silently overwrites a change from elsewhere.
    pub revision_date: Option<Arc<str>>,
    /// `None` keeps whatever the stored item holds, so a draft built without reading it can never
    /// delete a passkey by leaving it out.
    pub passkey: Option<DraftPasskey>,
}

/// A login password that was replaced, newest first in [`crate::VaultService::password_history`].
#[derive(Clone, PartialEq, Eq)]
pub struct PasswordHistoryEntry {
    pub password: Zeroizing<String>,
    /// RFC 3339 time the password stopped being the current one.
    pub last_used: Arc<str>,
}

impl ItemDraft {
    #[must_use]
    pub fn allows_cli_access(&self) -> bool {
        matches!(self.data, ItemData::Login { .. })
            && self.organization_id.is_none()
            && self.marker_is_on(CLI_ACCESS_FIELD)
    }

    pub fn set_allow_cli_access(&mut self, allow: bool) {
        // Organization logins are never available to the CLI (see `allowed_key`), so the option
        // is offered and written only for personal logins.
        if matches!(self.data, ItemData::Login { .. }) && self.organization_id.is_none() {
            self.set_marker(CLI_ACCESS_FIELD, Some(allow));
        }
    }

    /// Whether `name` is a field the app owns on this kind of item.
    #[must_use]
    pub fn is_reserved_field(&self, name: &str) -> bool {
        match self.data {
            ItemData::Login { .. } => name == CLI_ACCESS_FIELD,
            ItemData::SshKey { .. } => {
                name == SSH_SKIP_APPROVAL_FIELD || name == SSH_SKIP_APPROVAL_FORWARDING_FIELD
            }
            _ => false,
        }
    }

    /// For the form and the detail pane: a personal SSH key without master password reprompt.
    /// The agent decides with `Vault::ssh_skips_approval`, which also refuses deleted, archived
    /// and hidden-password items.
    #[must_use]
    pub fn skips_ssh_approval(&self) -> bool {
        matches!(self.data, ItemData::SshKey { .. })
            && self.organization_id.is_none()
            && !self.reprompt
            && self.marker_is_on(SSH_SKIP_APPROVAL_FIELD)
    }

    #[must_use]
    pub fn skips_ssh_approval_when_forwarded(&self) -> bool {
        self.skips_ssh_approval() && self.marker_is_on(SSH_SKIP_APPROVAL_FORWARDING_FIELD)
    }

    /// Off removes the fields instead of storing "false", so other clients show no stray field.
    pub fn set_skip_ssh_approval(&mut self, skip: bool, forwarding: bool) {
        if !matches!(self.data, ItemData::SshKey { .. }) {
            return;
        }
        self.set_marker(SSH_SKIP_APPROVAL_FIELD, skip.then_some(true));
        self.set_marker(
            SSH_SKIP_APPROVAL_FORWARDING_FIELD,
            (skip && forwarding).then_some(true),
        );
    }

    /// Exactly one visible boolean field named `name`, set to "true".
    fn marker_is_on(&self, name: &str) -> bool {
        let mut fields = self.fields.iter().filter(|field| field.name == name);
        fields.next().is_some_and(|field| {
            field.field_type == BOOLEAN_FIELD && !field.hidden && field.value.as_str() == "true"
        }) && fields.next().is_none()
    }

    /// `None` removes the marker; a replaced one moves to the end but keeps its `source_index`.
    fn set_marker(&mut self, name: &str, value: Option<bool>) {
        let source_index = self
            .fields
            .iter()
            .find(|field| field.name == name && field.field_type == BOOLEAN_FIELD)
            .and_then(|field| field.source_index);
        self.fields.retain(|field| field.name != name);
        if let Some(value) = value {
            self.fields.push(CustomField {
                name: name.to_owned(),
                value: Zeroizing::new(value.to_string()),
                hidden: false,
                field_type: BOOLEAN_FIELD,
                source_index,
                withheld: false,
                linked_id: None,
            });
        }
    }
}

/// A login's web address and how it is compared with a page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ItemUri {
    pub uri: String,
    /// Bitwarden's `UriMatchType` number; `None` follows the user's default.
    pub match_rule: Option<u8>,
}

impl<T: Into<String>> From<T> for ItemUri {
    fn from(uri: T) -> Self {
        Self {
            uri: uri.into(),
            match_rule: None,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum ItemData {
    Login {
        username: String,
        password: Zeroizing<String>,
        totp: Zeroizing<String>,
        /// Index `i` is the stored item's URI `i`, so its extras stay with it. A cleared URI stays
        /// as a blank entry (dropped on save) instead of shifting the rest.
        uris: Vec<ItemUri>,
    },
    SecureNote,
    Card {
        cardholder_name: String,
        brand: String,
        number: Zeroizing<String>,
        exp_month: String,
        exp_year: String,
        code: Zeroizing<String>,
    },
    Identity(Box<IdentityData>),
    SshKey {
        private_key: Zeroizing<String>,
        public_key: String,
        fingerprint: String,
    },
    Record(RecordData),
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct IdentityData {
    pub title: String,
    pub first_name: String,
    pub middle_name: String,
    pub last_name: String,
    pub address1: String,
    pub address2: String,
    pub address3: String,
    pub city: String,
    pub state: String,
    pub postal_code: String,
    pub country: String,
    pub company: String,
    pub email: String,
    pub phone: String,
    pub ssn: Zeroizing<String>,
    pub username: String,
    pub passport_number: Zeroizing<String>,
    pub license_number: Zeroizing<String>,
}

pub struct LoginRequest {
    pub server: Url,
    pub email: String,
    pub password: Zeroizing<String>,
}

/// A new master password for the active account.
pub struct MasterPasswordChange {
    pub current: Zeroizing<String>,
    pub new: Zeroizing<String>,
    /// Replaces the hint the server holds; empty removes it.
    pub hint: String,
}

/// The server ends every session of the account with the change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordChanged {
    /// This device signed in again by itself.
    SignedIn,
    /// The server wants a second factor, or could not be asked: log in with the new password.
    LoginNeeded,
}

/// What a request for the master password hint led to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PasswordHint {
    /// Sent by email, if the account exists and has one; the server doesn't say.
    Emailed,
    /// The server sends no mail and answered with the hint itself.
    Shown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginStep {
    Done,
    /// `webauthn` is the security-key challenge as JSON text, see
    /// [`vk_api::LoginOutcome::TwoFactorRequired`]; it is single-use, so a failed attempt asks
    /// the server for a new one by logging in again without an answer. `duo` is the Duo prompt of
    /// each Duo provider offered; a new round brings new ones.
    TwoFactorRequired {
        providers: Vec<TwoFactorProvider>,
        webauthn: Option<String>,
        duo: Vec<DuoPrompt>,
    },
    NewDeviceOtpRequired,
    /// Login with device: no other device has approved the request yet; ask again shortly.
    DeviceApprovalPending,
}

/// Another device's login with device request waiting for this account's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRequestView {
    pub id: Arc<str>,
    /// As the server names it ("Android", "Chrome Extension", ...).
    pub device: String,
    pub ip_address: String,
    /// RFC 3339, as the server sent it.
    pub created: String,
    /// Five words to compare with the requesting device's screen.
    pub fingerprint: String,
}

/// Second login round: the code the user typed for one of the offered providers, or for
/// [`TwoFactorProvider::WebAuthn`] the security key's answer as JSON text.
pub struct TwoFactorAnswer {
    pub provider: TwoFactorProvider,
    pub code: String,
    pub remember: bool,
}

/// File attached to an item. The content is never held decrypted in memory as a whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentView {
    pub id: Arc<str>,
    pub file_name: Arc<str>,
    pub size_bytes: u64,
}

/// What the login screen shows after the server URL was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerProbe {
    /// The software `/api/config` names: "Vaultwarden", "Bitwarden"; `None` when it does not say.
    pub software: Option<String>,
    /// The version `/api/version` reports (Vaultwarden's own release, e.g. "1.37.5"); `None` when
    /// the server answers `/alive` but not that endpoint.
    pub version: Option<String>,
}

/// The first releases that take the V2 upgrade as this client sends it: Vaultwarden 1.38.0 added
/// `rotate-user-keys` and the upgrade token; the official server had the endpoint from 2026.3.2
/// but reads the key ids of the request only from 2026.8.1.
const V2_UPGRADE_SINCE: [(&str, [u32; 3]); 2] =
    [("Vaultwarden", [1, 38, 0]), ("Bitwarden", [2026, 8, 1])];

impl ServerProbe {
    /// Only a named server at a known release: an unknown software or version could refuse the
    /// upgrade half-way, so it is not offered.
    #[must_use]
    pub fn supports_v2_upgrade(&self) -> bool {
        let (Some(software), Some(version)) = (&self.software, &self.version) else {
            return false;
        };
        let Some(version) = release(version) else {
            return false;
        };
        V2_UPGRADE_SINCE
            .iter()
            .any(|(name, since)| name == software && version >= *since)
    }
}

/// `major.minor.patch` of plain numbers; a pre-release or build suffix is not a known release.
fn release(version: &str) -> Option<[u32; 3]> {
    let parts = version
        .split('.')
        .map(|part| {
            part.bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| part.parse().ok())
                .flatten()
        })
        .collect::<Option<Vec<u32>>>()?;
    parts.try_into().ok()
}

/// Key material handed to the SSH agent after unlock/sync.
pub struct SshKeyMaterial {
    pub cipher_id: ItemId,
    pub name: String,
    /// OpenSSH PEM.
    pub private_key: Zeroizing<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SendKind {
    Text,
    /// Made by another client; listed, linked and deleted here, but not created or edited.
    File,
    Unsupported(u8),
}

/// One Send in the list. Contains no secrets: the link and the text are fetched on demand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendSummary {
    pub id: Arc<str>,
    pub kind: SendKind,
    pub name: Arc<str>,
    /// A file Send's decrypted file name and the server's size label ("1.2 MB").
    pub file_name: Option<Arc<str>>,
    pub file_size: Option<Arc<str>>,
    pub has_password: bool,
    pub hidden: bool,
    pub disabled: bool,
    pub hide_email: bool,
    pub access_count: u32,
    pub max_access_count: Option<u32>,
    /// Unix seconds; the server deletes the Send then.
    pub deletion_date: i64,
    /// Unix seconds after which the link stops working while the Send still exists.
    pub expiration_date: Option<i64>,
}

impl SendSummary {
    /// Whether a recipient can still open the link at `now` (unix seconds), as the server decides
    /// it (`Send::is_accessible` plus the access limit).
    #[must_use]
    pub fn is_available(&self, now: i64) -> bool {
        !self.disabled
            && now < self.deletion_date
            && self.expiration_date.is_none_or(|expires| now < expires)
            && self
                .max_access_count
                .is_none_or(|max| self.access_count < max)
    }
}

/// A text Send for the edit form. `password` is a new password to set; `None` keeps the current
/// one, which can only be removed (`VaultService::remove_send_password`), never read back.
#[derive(Clone, PartialEq, Eq)]
pub struct SendDraft {
    pub name: String,
    pub text: Zeroizing<String>,
    pub hidden: bool,
    pub notes: Zeroizing<String>,
    pub deletion_date: i64,
    pub expiration_date: Option<i64>,
    pub max_access_count: Option<u32>,
    pub hide_email: bool,
    pub disabled: bool,
    pub password: Option<Zeroizing<String>>,
    /// The stored Send has a password (read-only; ignored on save).
    pub has_password: bool,
}

/// Shows no field: the draft holds the text, the notes and maybe a password.
impl std::fmt::Debug for SendDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SendDraft").finish_non_exhaustive()
    }
}

/// The scheduled backup of the active account, as its backup state file records it; readable while locked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupStatus {
    /// A backup password is stored; without one the schedule has nothing to encrypt with.
    pub password_set: bool,
    pub last_success: Option<SystemTime>,
    /// The last scheduled run that failed, until one succeeds.
    pub last_error: Option<BackupFailure>,
    /// Items, web addresses and attachments the last scheduled backup could not read or verify and
    /// left out.
    pub skipped: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupFailure {
    /// English; shown when `problem` is not known.
    pub message: String,
    pub problem: Option<crate::BackupProblem>,
    pub at: SystemTime,
}

pub enum BackupMode {
    /// With the stored backup password; keeps the newest `keep` scheduled backups in the folder
    /// and writes nothing when the vault has not changed since the last one.
    Scheduled { keep: u32 },
    /// "Export vault": checks the master password first, encrypts with `password`, never prunes.
    Export {
        master_password: Zeroizing<String>,
        password: Zeroizing<String>,
    },
}

pub struct BackupRequest {
    /// Must exist: a missing folder (an unplugged drive) is an error, never created.
    pub folder: PathBuf,
    pub mode: BackupMode,
}

pub struct RestoreRequest {
    /// A Bitwarden JSON export, a Vaultkeeper backup's JSON, Bitwarden's zip with attachments,
    /// another app's CSV export or a KeePass `.kdbx` database.
    pub file: PathBuf,
    /// The file's password. `None` (or empty) tries the stored backup password; a protected file
    /// it doesn't open is [`crate::Error::InvalidPassword`].
    pub password: Option<Zeroizing<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreOutcome {
    pub restored: usize,
    pub folders_created: usize,
    pub attachments: usize,
    /// Items of the file already in the vault (same id or same content); none were changed.
    pub already_present: usize,
    /// Items of the file that are in the trash; restoring them from the trash is up to the user.
    pub in_trash: usize,
    /// Items that could not be read or created, or have a type this client can't create.
    pub skipped_items: usize,
    /// Attachments that could not be matched to an item, read or uploaded.
    pub skipped_attachments: usize,
    /// A Vaultkeeper backup whose attachments zip was not next to it.
    pub attachments_missing: bool,
    /// Why the run ended early; running it again continues, as restored items are found.
    pub stopped: Option<crate::RestoreStop>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupOutcome {
    /// The password-protected JSON.
    pub file: PathBuf,
    /// The AES zip of the attachments, when there were any.
    pub attachments_file: Option<PathBuf>,
    pub items: usize,
    /// Items left out (undecryptable, or of a type this client does not know) or written without
    /// a web address that can't be verified.
    pub skipped_items: usize,
    pub attachments: usize,
    /// Attachments that could not be downloaded or decrypted.
    pub skipped_attachments: usize,
    /// Nothing changed since the last scheduled backup, so no new copy was written.
    pub unchanged: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn probe(software: Option<&str>, version: Option<&str>) -> ServerProbe {
        ServerProbe {
            software: software.map(str::to_owned),
            version: version.map(str::to_owned),
        }
    }

    #[test]
    fn the_v2_upgrade_is_offered_from_vaultwarden_1_38_and_bitwarden_2026_8_1() {
        let vw = |version| probe(Some("Vaultwarden"), Some(version)).supports_v2_upgrade();
        assert!(vw("1.38.0"));
        assert!(vw("1.38.2"));
        assert!(vw("2.0.0"));
        assert!(!vw("1.37.5"));
        let bw = |version| probe(Some("Bitwarden"), Some(version)).supports_v2_upgrade();
        assert!(bw("2026.8.1"));
        assert!(bw("2026.11.4"));
        assert!(!bw("2026.8.0"), "the endpoint, but no key ids yet");
        assert!(!bw("2026.3.2"));
    }

    #[test]
    fn an_unknown_server_or_release_is_not_offered_the_v2_upgrade() {
        assert!(
            !probe(None, Some("1.38.0")).supports_v2_upgrade(),
            "Vaultwarden before 1.28"
        );
        assert!(!probe(Some("Vaultwarden"), None).supports_v2_upgrade());
        assert!(!probe(None, None).supports_v2_upgrade());
        assert!(!probe(Some("Lockbox"), Some("9.9.9")).supports_v2_upgrade());
        for version in [
            "1.38",
            "1.38.0-beta",
            "1.38 beta",
            "1.38.0.1",
            "v1.38.0",
            "1.38.x",
        ] {
            assert!(
                !probe(Some("Vaultwarden"), Some(version)).supports_v2_upgrade(),
                "{version}"
            );
        }
    }

    fn ssh_draft() -> ItemDraft {
        ItemDraft {
            name: "key".to_owned(),
            notes: Zeroizing::new(String::new()),
            folder_id: None,
            organization_id: None,
            collection_ids: Vec::new(),
            favorite: false,
            reprompt: false,
            fields: Vec::new(),
            data: ItemData::SshKey {
                private_key: Zeroizing::new(String::new()),
                public_key: String::new(),
                fingerprint: String::new(),
            },
            revision_date: None,
            passkey: None,
        }
    }

    #[test]
    fn ssh_approval_markers_are_set_and_cleared_without_leftovers() {
        let mut draft = ssh_draft();
        draft.set_skip_ssh_approval(false, true);
        assert!(draft.fields.is_empty(), "off stores nothing");
        draft.set_skip_ssh_approval(true, false);
        assert!(draft.skips_ssh_approval());
        assert!(!draft.skips_ssh_approval_when_forwarded());
        draft.set_skip_ssh_approval(true, true);
        assert!(draft.skips_ssh_approval_when_forwarded());
        assert_eq!(draft.fields.len(), 2, "replaced, not duplicated");
        draft.set_skip_ssh_approval(false, true);
        assert!(
            draft.fields.is_empty(),
            "turning it off removes both fields"
        );
    }

    #[test]
    fn ssh_approval_counts_only_on_personal_unprotected_ssh_keys() {
        let mut draft = ssh_draft();
        draft.set_skip_ssh_approval(true, true);
        assert!(draft.is_reserved_field(SSH_SKIP_APPROVAL_FIELD));
        assert!(!draft.is_reserved_field(CLI_ACCESS_FIELD));
        let protected = ItemDraft {
            reprompt: true,
            ..draft.clone()
        };
        assert!(!protected.skips_ssh_approval());
        let shared = ItemDraft {
            organization_id: Some(Arc::from("org")),
            ..draft.clone()
        };
        assert!(!shared.skips_ssh_approval());

        let mut note = ItemDraft {
            data: ItemData::SecureNote,
            fields: Vec::new(),
            ..draft
        };
        note.set_skip_ssh_approval(true, true);
        assert!(note.fields.is_empty(), "only SSH keys take the marker");
    }

    fn item(
        kind: ItemKind,
        folder: Option<&str>,
        org: Option<&str>,
        favorite: bool,
        deleted: bool,
        archived: bool,
    ) -> ItemSummary {
        ItemSummary {
            id: ItemId(Arc::from("x")),
            kind,
            name: Arc::from("n"),
            subtitle: Arc::from(""),
            favorite,
            folder_id: folder.map(Arc::from),
            organization_id: org.map(Arc::from),
            primary_uri: None,
            has_password: false,
            has_totp: false,
            reprompt: false,
            deleted,
            archived,
            editable: true,
            view_password: true,
            keyless: false,
        }
    }

    #[test]
    fn tally_counts_every_dimension_of_live_items() {
        let items = [
            item(ItemKind::Login, Some("f1"), None, true, false, false),
            item(ItemKind::Login, None, Some("o1"), false, false, false),
            item(ItemKind::Card, Some("f1"), None, false, false, false),
            item(ItemKind::Card, Some("f2"), Some("o2"), true, true, false),
            item(ItemKind::Login, Some("f2"), Some("o2"), true, false, true),
        ];
        let counts = ItemCounts::tally(&items, 4);
        assert_eq!(counts.all, 3);
        assert_eq!(counts.favorites, 1);
        assert_eq!(counts.kinds.get(&ItemKind::Login), Some(&2));
        assert_eq!(counts.kinds.get(&ItemKind::Card), Some(&1));
        assert_eq!(counts.no_folder, 1);
        assert_eq!(counts.folders.get("f1"), Some(&2));
        assert_eq!(counts.folders.get("f2"), None);
        assert_eq!(counts.organizations.get("o1"), Some(&1));
        assert_eq!(counts.organizations.get("o2"), None);
        assert_eq!(counts.archive, 1);
        assert_eq!(counts.trash, 1);
        assert_eq!(counts.sends, 4);
    }
}
