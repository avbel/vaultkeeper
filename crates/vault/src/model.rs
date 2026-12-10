//! Decrypted view types shared with the UI.

use std::{collections::HashMap, path::PathBuf, sync::Arc, time::SystemTime};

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
}

/// Reserved encrypted Bitwarden custom field used by the login editor and CLI access policy.
pub const CLI_ACCESS_FIELD: &str = "vaultkeeper.cli.allow_access";
pub(crate) const BOOLEAN_FIELD: u8 = 2;

#[derive(Serialize, Deserialize)]
pub struct CliLoginKey {
    pub key: Arc<str>,
    pub title: Arc<str>,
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
        if !matches!(self.data, ItemData::Login { .. }) {
            return false;
        }
        let mut fields = self
            .fields
            .iter()
            .filter(|field| field.name == CLI_ACCESS_FIELD);
        fields.next().is_some_and(|field| {
            field.field_type == BOOLEAN_FIELD && !field.hidden && field.value.as_str() == "true"
        }) && fields.next().is_none()
    }

    pub fn set_allow_cli_access(&mut self, allow: bool) {
        if !matches!(self.data, ItemData::Login { .. }) {
            return;
        }
        let source_index = self
            .fields
            .iter()
            .find(|field| field.name == CLI_ACCESS_FIELD && field.field_type == BOOLEAN_FIELD)
            .and_then(|field| field.source_index);
        self.fields.retain(|field| field.name != CLI_ACCESS_FIELD);
        self.fields.push(CustomField {
            name: CLI_ACCESS_FIELD.to_owned(),
            value: Zeroizing::new(allow.to_string()),
            hidden: false,
            field_type: BOOLEAN_FIELD,
            source_index,
            withheld: false,
        });
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum ItemData {
    Login {
        username: String,
        password: Zeroizing<String>,
        totp: Zeroizing<String>,
        /// Index `i` is the stored item's URI `i`, so its match rule and extras stay with it. A
        /// cleared URI stays as a blank entry (dropped on save) instead of shifting the rest.
        uris: Vec<String>,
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
    /// The version `/api/version` reports (Vaultwarden's own release, e.g. "1.37.5"); `None` when
    /// the server answers `/alive` but not that endpoint.
    pub version: Option<String>,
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

#[cfg(test)]
mod tests {
    use super::*;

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

/// The scheduled backup of the active account, as `backup.json` records it; readable while locked.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupStatus {
    /// A backup password is stored; without one the schedule has nothing to encrypt with.
    pub password_set: bool,
    pub last_success: Option<SystemTime>,
    /// The last scheduled run that failed, until one succeeds.
    pub last_error: Option<BackupFailure>,
    /// Items and attachments the last scheduled backup could not read and left out.
    pub skipped: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupFailure {
    pub message: String,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupOutcome {
    /// The password-protected JSON.
    pub file: PathBuf,
    /// The AES zip of the attachments, when there were any.
    pub attachments_file: Option<PathBuf>,
    pub items: usize,
    /// Items left out: undecryptable, or of a type this client does not know.
    pub skipped_items: usize,
    pub attachments: usize,
    /// Attachments that could not be downloaded or decrypted.
    pub skipped_attachments: usize,
    /// Nothing changed since the last scheduled backup, so no new copy was written.
    pub unchanged: bool,
}
