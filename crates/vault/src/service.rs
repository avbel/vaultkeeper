use std::{future::Future, path::PathBuf, sync::Arc};

use tokio::sync::watch;
use zeroize::Zeroizing;

use crate::{
    Result, TotpCode,
    model::{
        AccountView, AttachmentView, AuthRequestView, BackupOutcome, BackupRequest, BackupStatus,
        BatchAction, CollectionView, CopyField, EmergencyReply, EmergencyRequest, Filter,
        FolderView, ItemCounts, ItemDraft, ItemId, ItemSummary, LoginRequest, LoginStep,
        MasterPasswordChange, OrganizationView, PasswordChanged, PasswordHint,
        PasswordHistoryEntry, PasswordReport, ReportChecks, RestoreOutcome, RestoreRequest,
        SendDraft, SendSummary, ServerProbe, SessionState, SshKeyMaterial, TwoFactorAnswer,
    },
};

/// The UI-facing vault API. Implemented by the real vault (step 7) and by the UI mock.
///
/// Cheap, synchronous calls (list, search, reveal) read in-memory state; anything that hits the
/// network or runs the KDF is async. Network calls return [`crate::Error::Locked`] when locked.
pub trait VaultService: Send + Sync + 'static {
    fn state(&self) -> SessionState;

    /// Bumped on every state or data change; the UI re-reads what it shows when it changes.
    fn changes(&self) -> watch::Receiver<u64>;

    /// First round: prelogin + password grant. Repeat with `two_factor` / `new_device_otp`
    /// when the previous call asked for them.
    fn login(
        &self,
        request: LoginRequest,
        two_factor: Option<TwoFactorAnswer>,
        new_device_otp: Option<String>,
    ) -> impl Future<Output = Result<LoginStep>> + Send;

    /// Sends the two-step email code of the login in progress, password or device.
    fn send_email_code(&self) -> impl Future<Output = Result<()>> + Send;

    /// Login with device: asks the account's other devices to approve this one and returns the
    /// fingerprint phrase to show. Replaces any login in progress.
    fn start_device_login(
        &self,
        server: url::Url,
        email: String,
    ) -> impl Future<Output = Result<String>> + Send;

    /// Polls the request started by [`VaultService::start_device_login`];
    /// [`LoginStep::DeviceApprovalPending`] until another device approves. Repeat with
    /// `two_factor` / `new_device_otp` when a round asked for them.
    fn device_login(
        &self,
        two_factor: Option<TwoFactorAnswer>,
        new_device_otp: Option<String>,
    ) -> impl Future<Output = Result<LoginStep>> + Send;

    /// Abandons the device login in progress.
    fn cancel_device_login(&self);

    /// Asks `server` for the master password hint of `email`. Works in any session state and
    /// changes nothing.
    fn request_password_hint(
        &self,
        server: url::Url,
        email: String,
    ) -> impl Future<Output = Result<PasswordHint>> + Send;

    /// Offline: derives the master key from the cached KDF settings.
    fn unlock_with_password(
        &self,
        password: Zeroizing<String>,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Unlocks the active account with its PIN. A wrong PIN is [`crate::Error::InvalidPin`];
    /// the last allowed one turns PIN unlock off ([`crate::Error::PinUnavailable`]).
    fn unlock_with_pin(&self, pin: Zeroizing<String>) -> impl Future<Output = Result<()>> + Send;

    /// Sets or replaces the active account's PIN. Fails when locked.
    fn set_pin(&self, pin: Zeroizing<String>) -> impl Future<Output = Result<()>> + Send;

    /// Turns PIN unlock off for the active account.
    fn remove_pin(&self) -> impl Future<Output = Result<()>> + Send;

    /// Touch ID path: the platform layer returns the user key it unwrapped.
    fn unlock_with_user_key(&self, user_key: Zeroizing<Vec<u8>>) -> Result<()>;

    /// For Touch ID enrolment. Fails when locked.
    fn user_key(&self) -> Result<Zeroizing<Vec<u8>>>;

    /// Upgrades the active, unlocked V1 account to V2 encryption with its master password, as
    /// official clients do. The session stays unlocked on the new key; PIN and biometric unlock
    /// keep working. Refused with [`crate::UpgradeBlocker`] for the accounts upstream skips.
    fn upgrade_encryption(
        &self,
        password: Zeroizing<String>,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Changes the master password of the active, unlocked account. A wrong current password is
    /// [`crate::Error::InvalidPassword`]. The account's other sessions end; this one goes on
    /// unless the result says otherwise, and PIN and biometric unlock keep working.
    fn change_master_password(
        &self,
        change: MasterPasswordChange,
    ) -> impl Future<Output = Result<PasswordChanged>> + Send;

    /// Re-prompt check for items with `reprompt`; does not change the session.
    fn verify_master_password(
        &self,
        password: Zeroizing<String>,
    ) -> impl Future<Output = Result<bool>> + Send;

    /// Zeroizes keys and decrypted views; the encrypted cache stays on disk.
    fn lock(&self);

    /// Logs out the active account (deletes its cache, tokens and Touch ID enrolment), then
    /// activates the most recently used remaining account, if any.
    fn logout(&self) -> impl Future<Output = Result<()>> + Send;

    fn accounts(&self) -> Vec<AccountView>;

    /// Locks the active account and makes `account_id` active (state becomes `Locked`).
    fn switch_account(&self, account_id: &str) -> Result<()>;

    /// Locks the active account and enters `LoggedOut` so the next `login` adds a new account.
    fn begin_add_account(&self);

    /// Runs on unlock, every 30 minutes, on demand and after every write. A network failure leaves
    /// the cached vault usable and flips [`VaultService::is_offline`]; the next success clears it.
    fn sync(&self) -> impl Future<Output = Result<()>> + Send;

    /// True while the server is unreachable; the UI shows an "offline mode" toast when it opens.
    /// Writes fail with [`crate::Error::Offline`] while offline.
    fn is_offline(&self) -> bool;

    /// When the last full sync of the active account finished, if one did since start.
    fn last_sync(&self) -> Option<std::time::SystemTime> {
        None
    }

    /// Login-screen check of a server URL: `GET /alive`, then `GET /api/version`. Works in any
    /// session state and changes nothing. An unreachable server is an offline error.
    fn probe_server(&self, server: &url::Url) -> impl Future<Output = Result<ServerProbe>> + Send;

    /// Most-recently-used first when `query` is empty; otherwise ranked by name/subtitle/URI match.
    fn search(&self, query: &str, filter: &Filter) -> Result<Arc<[ItemSummary]>>;

    fn folders(&self) -> Result<Vec<FolderView>>;
    /// Sidebar counts, so the UI need not fetch every item just to count them.
    fn counts(&self) -> Result<ItemCounts>;
    fn organizations(&self) -> Result<Vec<OrganizationView>>;
    fn collections(&self) -> Result<Vec<CollectionView>>;

    /// Decrypts one field on demand and records the item as recently used.
    fn reveal(&self, id: &ItemId, field: CopyField) -> Result<Zeroizing<String>>;

    /// Current code for the item's TOTP secret at `unix_time`.
    fn totp(&self, id: &ItemId, unix_time: u64) -> Result<TotpCode>;

    fn draft(&self, id: &ItemId) -> Result<ItemDraft>;

    /// The login's replaced passwords (at most five, newest first), decrypted on demand; empty
    /// for other kinds and for members who may not see passwords.
    fn password_history(&self, id: &ItemId) -> Result<Vec<PasswordHistoryEntry>>;

    /// Creates (id `None`) or updates an item; returns its id.
    fn save(
        &self,
        id: Option<ItemId>,
        draft: ItemDraft,
    ) -> impl Future<Output = Result<ItemId>> + Send;

    /// Creates a copy of `source` with the contents of `draft`, which was read from it and may have
    /// been edited since; returns the copy's id. Attachments and passkeys stay with the original,
    /// and a source whose password the member may not see is refused.
    fn save_clone(
        &self,
        source: &ItemId,
        draft: ItemDraft,
    ) -> impl Future<Output = Result<ItemId>> + Send;

    fn attachments(&self, id: &ItemId) -> Result<Vec<AttachmentView>>;

    /// Streams the download to a temp file while verifying the MAC, then decrypts to `dest`.
    fn download_attachment(
        &self,
        id: &ItemId,
        attachment_id: &str,
        dest: std::path::PathBuf,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Encrypts `source` with a fresh attachment key and uploads it (attachment v2 flow).
    fn upload_attachment(
        &self,
        id: &ItemId,
        source: std::path::PathBuf,
    ) -> impl Future<Output = Result<AttachmentView>> + Send;

    fn delete_attachment(
        &self,
        id: &ItemId,
        attachment_id: &str,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Puts the item in exactly `collection_ids` (at least one) of `organization_id`. A personal
    /// item moves into the organization for good; an organization item keeps the read-only
    /// collections it is in. Moving to another organization or back to the personal vault is
    /// refused, as the server offers no way to do it.
    fn assign_collections(
        &self,
        id: &ItemId,
        organization_id: &str,
        collection_ids: Vec<Arc<str>>,
    ) -> impl Future<Output = Result<()>> + Send;

    fn trash(&self, id: &ItemId) -> impl Future<Output = Result<()>> + Send;
    fn restore(&self, id: &ItemId) -> impl Future<Output = Result<()>> + Send;
    fn archive(&self, id: &ItemId) -> impl Future<Output = Result<()>> + Send;
    fn unarchive(&self, id: &ItemId) -> impl Future<Output = Result<()>> + Send;
    fn delete_permanently(&self, id: &ItemId) -> impl Future<Output = Result<()>> + Send;
    /// Deletes every trashed item the account may edit and returns how many went; read-only
    /// items stay in the trash.
    fn empty_trash(&self) -> impl Future<Output = Result<usize>> + Send;
    /// Applies `action` to every item among `ids` it changes (see [`BatchAction::applies_to`])
    /// and returns how many those were. On an error the server may have changed part of them;
    /// the vault syncs to show which.
    fn batch(
        &self,
        ids: &[ItemId],
        action: &BatchAction,
    ) -> impl Future<Output = Result<usize>> + Send;

    fn create_folder(&self, name: &str) -> impl Future<Output = Result<FolderView>> + Send;
    fn rename_folder(&self, id: &str, name: &str) -> impl Future<Output = Result<()>> + Send;
    fn delete_folder(&self, id: &str) -> impl Future<Output = Result<()>> + Send;

    /// The account's Sends, sorted by name.
    fn sends(&self) -> Result<Vec<SendSummary>>;

    /// Decrypts a Send's details, including the text for text Sends.
    fn send_draft(&self, id: &str) -> Result<SendDraft>;

    /// The share link. It carries the decryption key, so treat it like a secret.
    fn send_link(&self, id: &str) -> Result<Zeroizing<String>>;

    /// Creates (id `None`) or updates a text Send and returns its new list row.
    fn save_send(
        &self,
        id: Option<Arc<str>>,
        draft: SendDraft,
    ) -> impl Future<Output = Result<SendSummary>> + Send;

    /// Creates a File Send from the selected local file and the draft's sharing options.
    fn create_file_send(
        &self,
        draft: SendDraft,
        source: PathBuf,
    ) -> impl Future<Output = Result<SendSummary>> + Send;

    /// Deletes the Send on the server at once; its link stops working.
    fn delete_send(&self, id: &str) -> impl Future<Output = Result<()>> + Send;

    fn remove_send_password(&self, id: &str) -> impl Future<Output = Result<()>> + Send;

    /// Reused and weak passwords among the live logins, computed from the decrypted vault; with
    /// `checks.exposed` also how often each appears in known breaches (see
    /// [`PasswordReport::exposed_checked`]), and with `checks.site_breaches` which logins'
    /// sites were breached since the password was set (see
    /// [`PasswordReport::site_breaches_checked`]). The findings themselves are not kept, but
    /// breach counts stay in memory, by item id and revision, until the vault locks. A lock
    /// during the run is [`crate::Error::Locked`].
    fn password_report(
        &self,
        checks: ReportChecks,
    ) -> impl Future<Output = Result<PasswordReport>> + Send;

    /// Ends the network checks of a report in flight: its Pwned Passwords part comes back
    /// unchecked, and its breached-sites part uses whatever copy of the list it already had.
    fn cancel_password_report(&self) {}

    /// Other devices' login requests waiting for an answer; empty while locked.
    fn auth_requests(&self) -> Vec<AuthRequestView>;

    /// Approves (sends the user key, encrypted to the requester) or denies a login request.
    fn answer_auth_request(
        &self,
        id: &str,
        approve: bool,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Emergency access, both as the grantor (trusted contacts) and as the grantee. Each request
    /// is answered by the matching [`EmergencyReply`]; the server decides what is allowed.
    fn emergency(
        &self,
        request: EmergencyRequest,
    ) -> impl Future<Output = Result<EmergencyReply>> + Send;

    /// The active account's scheduled-backup state; works while locked.
    fn backup_status(&self) -> Result<BackupStatus>;

    /// Stores (`Some`) or removes (`None`) the active account's backup password, encrypted with
    /// the user key. A wrong `master_password` is [`crate::Error::InvalidPassword`].
    fn set_backup_password(
        &self,
        master_password: Zeroizing<String>,
        password: Option<Zeroizing<String>>,
    ) -> impl Future<Output = Result<()>> + Send;

    /// Writes a password-protected Bitwarden JSON export, plus an AES zip of the attachments, to
    /// `request.folder`. One run at a time; a lock during the run is [`crate::Error::Locked`].
    fn backup(&self, request: BackupRequest) -> impl Future<Output = Result<BackupOutcome>> + Send;

    /// Creates the items of a backup file that the vault doesn't hold yet, with their folders and
    /// attachments; nothing in the vault is changed. Shares [`Self::backup`]'s one-at-a-time
    /// lock. A password-protected file it can't open is [`crate::Error::InvalidPassword`].
    fn restore_backup(
        &self,
        request: RestoreRequest,
    ) -> impl Future<Output = Result<RestoreOutcome>> + Send;

    /// All non-deleted SSH key items, for the agent.
    fn ssh_keys(&self) -> Result<Vec<SshKeyMaterial>>;
}
