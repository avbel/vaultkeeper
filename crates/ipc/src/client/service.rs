use std::{path::PathBuf, sync::Arc, time::Duration};

use tokio::sync::watch;
use vk_vault::{
    Error, Result, TotpCode, VaultService,
    model::{
        AccountView, AttachmentView, AuthRequestView, BackupMode, BackupOutcome, BackupRequest,
        BackupStatus, BatchAction, CollectionView, CopyField, EmergencyReply, EmergencyRequest,
        Filter, FolderView, ItemCounts, ItemDraft, ItemId, ItemSummary, LoginRequest, LoginStep,
        MasterPasswordChange, OrganizationView, PasswordChanged, PasswordHint,
        PasswordHistoryEntry, PasswordReport, ReportChecks, RestoreOutcome, RestoreRequest,
        SendDraft, SendSummary, ServerProbe, SessionState, SshKeyMaterial, TwoFactorAnswer,
    },
};
use zeroize::Zeroizing;

use super::RemoteVault;
use crate::{
    ConvertError, IpcError,
    dto::{BackupModeDto, outcome_from_wire},
    protocol::{Call, Reply, TouchIdFailure},
    wire_path::{os_path, path_bytes},
};

fn unexpected() -> Error {
    IpcError::Protocol("the reply does not match the call").into()
}

/// What `RemoteVault` answers for the `VaultService` methods that would move key material over
/// the socket; the daemon does that work itself (see [`RemoteVault::unlock_with_touch_id`]).
fn stays_in_daemon() -> Error {
    IpcError::Protocol("key material stays in the daemon").into()
}

fn invalid(error: ConvertError) -> Error {
    IpcError::Convert(error).into()
}

fn unit(reply: &Reply) -> Result<()> {
    match reply {
        Reply::Unit => Ok(()),
        _ => Err(unexpected()),
    }
}

fn convert_all<D, T: From<D>>(items: Vec<D>) -> Vec<T> {
    items.into_iter().map(T::from).collect()
}

impl VaultService for RemoteVault {
    fn state(&self) -> SessionState {
        self.cache().state.clone()
    }

    fn changes(&self) -> watch::Receiver<u64> {
        self.changes.clone()
    }

    async fn login(
        &self,
        request: LoginRequest,
        two_factor: Option<TwoFactorAnswer>,
        new_device_otp: Option<String>,
    ) -> Result<LoginStep> {
        let call = Call::Login {
            request: request.into(),
            two_factor: two_factor.map(Into::into),
            new_device_otp,
        };
        match self.call(call).await? {
            Reply::LoginStep(step) => step.try_into().map_err(invalid),
            _ => Err(unexpected()),
        }
    }

    async fn send_email_code(&self) -> Result<()> {
        unit(&self.call(Call::SendEmailCode).await?)
    }

    async fn start_device_login(&self, server: url::Url, email: String) -> Result<String> {
        let call = Call::StartDeviceLogin {
            server: server.into(),
            email,
        };
        match self.call(call).await? {
            Reply::Text(fingerprint) => Ok(fingerprint),
            _ => Err(unexpected()),
        }
    }

    async fn device_login(
        &self,
        two_factor: Option<TwoFactorAnswer>,
        new_device_otp: Option<String>,
    ) -> Result<LoginStep> {
        let call = Call::DeviceLogin {
            two_factor: two_factor.map(Into::into),
            new_device_otp,
        };
        match self.call(call).await? {
            Reply::LoginStep(step) => step.try_into().map_err(invalid),
            _ => Err(unexpected()),
        }
    }

    fn cancel_device_login(&self) {
        if let Err(error) = self
            .call_blocking(Call::CancelDeviceLogin)
            .and_then(|reply| unit(&reply))
        {
            tracing::warn!(%error, "cancel_device_login over IPC failed");
        }
    }

    async fn unlock_with_password(&self, password: Zeroizing<String>) -> Result<()> {
        unit(&self.call(Call::UnlockWithPassword(password)).await?)
    }

    async fn unlock_with_pin(&self, pin: Zeroizing<String>) -> Result<()> {
        unit(&self.call(Call::UnlockWithPin(pin)).await?)
    }

    async fn set_pin(&self, pin: Zeroizing<String>) -> Result<()> {
        unit(&self.call(Call::SetPin(pin)).await?)
    }

    async fn remove_pin(&self) -> Result<()> {
        unit(&self.call(Call::RemovePin).await?)
    }

    fn unlock_with_user_key(&self, user_key: Zeroizing<Vec<u8>>) -> Result<()> {
        drop(user_key);
        Err(stays_in_daemon())
    }

    fn user_key(&self) -> Result<Zeroizing<Vec<u8>>> {
        Err(stays_in_daemon())
    }

    async fn verify_master_password(&self, password: Zeroizing<String>) -> Result<bool> {
        match self.call(Call::VerifyMasterPassword(password)).await? {
            Reply::Bool(valid) => Ok(valid),
            _ => Err(unexpected()),
        }
    }

    async fn upgrade_encryption(&self, password: Zeroizing<String>) -> Result<()> {
        match self.call(Call::UpgradeEncryption(password)).await? {
            Reply::Unit => Ok(()),
            _ => Err(unexpected()),
        }
    }

    async fn change_master_password(
        &self,
        change: MasterPasswordChange,
    ) -> Result<PasswordChanged> {
        let MasterPasswordChange { current, new, hint } = change;
        let call = Call::ChangeMasterPassword { current, new, hint };
        match self.call(call).await? {
            Reply::PasswordChanged { signed_in: true } => Ok(PasswordChanged::SignedIn),
            Reply::PasswordChanged { signed_in: false } => Ok(PasswordChanged::LoginNeeded),
            _ => Err(unexpected()),
        }
    }

    async fn request_password_hint(&self, server: url::Url, email: String) -> Result<PasswordHint> {
        let call = Call::RequestPasswordHint {
            server: server.into(),
            email,
        };
        match self.call(call).await? {
            Reply::PasswordHint(Some(hint)) => Ok(PasswordHint::Shown(hint)),
            Reply::PasswordHint(None) => Ok(PasswordHint::Emailed),
            _ => Err(unexpected()),
        }
    }

    /// Waits for the daemon so that `state()` reads `Locked` right after; a dead daemon is
    /// logged, as the trait gives no way to report it.
    fn lock(&self) {
        if let Err(error) = self
            .call_blocking(Call::Lock)
            .and_then(|reply| unit(&reply))
        {
            tracing::warn!(%error, "lock over IPC failed");
        }
    }

    async fn logout(&self) -> Result<()> {
        unit(&self.call(Call::Logout).await?)
    }

    fn accounts(&self) -> Vec<AccountView> {
        self.cache().accounts.clone()
    }

    fn switch_account(&self, account_id: &str) -> Result<()> {
        unit(&self.call_blocking(Call::SwitchAccount(account_id.to_owned()))?)
    }

    fn begin_add_account(&self) {
        if let Err(error) = self
            .call_blocking(Call::BeginAddAccount)
            .and_then(|reply| unit(&reply))
        {
            tracing::warn!(%error, "begin_add_account over IPC failed");
        }
    }

    async fn sync(&self) -> Result<()> {
        unit(&self.call(Call::Sync).await?)
    }

    fn is_offline(&self) -> bool {
        self.cache().is_offline
    }

    fn last_sync(&self) -> Option<std::time::SystemTime> {
        self.cache().last_sync
    }

    async fn probe_server(&self, server: &url::Url) -> Result<ServerProbe> {
        match self
            .call(Call::ProbeServer(server.as_str().to_owned()))
            .await?
        {
            Reply::ServerProbe { software, version } => Ok(ServerProbe { software, version }),
            _ => Err(unexpected()),
        }
    }

    fn search(&self, query: &str, filter: &Filter) -> Result<Arc<[ItemSummary]>> {
        let call = Call::Search {
            query: query.to_owned(),
            filter: filter.into(),
        };
        match self.call_blocking(call)? {
            Reply::Items(items) => Ok(items.into_iter().map(ItemSummary::from).collect()),
            _ => Err(unexpected()),
        }
    }

    fn folders(&self) -> Result<Vec<FolderView>> {
        self.cache().folders.clone().map_err(Into::into)
    }

    fn counts(&self) -> Result<ItemCounts> {
        self.cache().counts.clone().map_err(Into::into)
    }

    fn organizations(&self) -> Result<Vec<OrganizationView>> {
        self.cache().organizations.clone().map_err(Into::into)
    }

    fn collections(&self) -> Result<Vec<CollectionView>> {
        self.cache().collections.clone().map_err(Into::into)
    }

    fn reveal(&self, id: &ItemId, field: CopyField) -> Result<Zeroizing<String>> {
        let call = Call::Reveal {
            id: Arc::clone(&id.0),
            field: field.into(),
        };
        match self.call_blocking(call)? {
            Reply::Secret(secret) => Ok(secret),
            _ => Err(unexpected()),
        }
    }

    fn totp(&self, id: &ItemId, unix_time: u64) -> Result<TotpCode> {
        let call = Call::Totp {
            id: Arc::clone(&id.0),
            unix_time,
        };
        match self.call_blocking(call)? {
            Reply::Totp(code) => Ok(code.into()),
            _ => Err(unexpected()),
        }
    }

    fn draft(&self, id: &ItemId) -> Result<ItemDraft> {
        match self.call_blocking(Call::Draft(Arc::clone(&id.0)))? {
            Reply::Draft(draft) => Ok((*draft).into()),
            _ => Err(unexpected()),
        }
    }

    fn password_history(&self, id: &ItemId) -> Result<Vec<PasswordHistoryEntry>> {
        match self.call_blocking(Call::PasswordHistory(Arc::clone(&id.0)))? {
            Reply::PasswordHistory(entries) => Ok(entries.into_iter().map(Into::into).collect()),
            _ => Err(unexpected()),
        }
    }

    async fn save(&self, id: Option<ItemId>, draft: ItemDraft) -> Result<ItemId> {
        let call = Call::Save {
            id: id.map(|id| id.0),
            draft: Box::new(draft.into()),
        };
        match self.call(call).await? {
            Reply::ItemId(id) => Ok(ItemId(id)),
            _ => Err(unexpected()),
        }
    }

    async fn save_clone(&self, source: &ItemId, draft: ItemDraft) -> Result<ItemId> {
        let call = Call::SaveClone {
            source: Arc::clone(&source.0),
            draft: Box::new(draft.into()),
        };
        match self.call(call).await? {
            Reply::ItemId(id) => Ok(ItemId(id)),
            _ => Err(unexpected()),
        }
    }

    fn attachments(&self, id: &ItemId) -> Result<Vec<AttachmentView>> {
        match self.call_blocking(Call::Attachments(Arc::clone(&id.0)))? {
            Reply::Attachments(list) => Ok(convert_all(list)),
            _ => Err(unexpected()),
        }
    }

    async fn download_attachment(
        &self,
        id: &ItemId,
        attachment_id: &str,
        dest: PathBuf,
    ) -> Result<()> {
        let call = Call::DownloadAttachment {
            id: Arc::clone(&id.0),
            attachment_id: attachment_id.to_owned(),
            dest: path_bytes(&dest),
        };
        unit(&self.call(call).await?)
    }

    async fn upload_attachment(&self, id: &ItemId, source: PathBuf) -> Result<AttachmentView> {
        let call = Call::UploadAttachment {
            id: Arc::clone(&id.0),
            source: path_bytes(&source),
        };
        match self.call(call).await? {
            Reply::Attachment(attachment) => Ok(attachment.into()),
            _ => Err(unexpected()),
        }
    }

    async fn delete_attachment(&self, id: &ItemId, attachment_id: &str) -> Result<()> {
        let call = Call::DeleteAttachment {
            id: Arc::clone(&id.0),
            attachment_id: attachment_id.to_owned(),
        };
        unit(&self.call(call).await?)
    }

    async fn assign_collections(
        &self,
        id: &ItemId,
        organization_id: &str,
        collection_ids: Vec<Arc<str>>,
    ) -> Result<()> {
        let call = Call::AssignCollections {
            id: Arc::clone(&id.0),
            organization_id: organization_id.to_owned(),
            collection_ids,
        };
        unit(&self.call(call).await?)
    }

    async fn trash(&self, id: &ItemId) -> Result<()> {
        unit(&self.call(Call::Trash(Arc::clone(&id.0))).await?)
    }

    async fn restore(&self, id: &ItemId) -> Result<()> {
        unit(&self.call(Call::Restore(Arc::clone(&id.0))).await?)
    }

    async fn archive(&self, id: &ItemId) -> Result<()> {
        unit(&self.call(Call::Archive(Arc::clone(&id.0))).await?)
    }

    async fn unarchive(&self, id: &ItemId) -> Result<()> {
        unit(&self.call(Call::Unarchive(Arc::clone(&id.0))).await?)
    }

    async fn delete_permanently(&self, id: &ItemId) -> Result<()> {
        unit(
            &self
                .call(Call::DeletePermanently(Arc::clone(&id.0)))
                .await?,
        )
    }

    async fn empty_trash(&self) -> Result<usize> {
        match self.call(Call::EmptyTrash).await? {
            Reply::Count(deleted) => Ok(usize::try_from(deleted).unwrap_or(usize::MAX)),
            _ => Err(unexpected()),
        }
    }

    async fn batch(&self, ids: &[ItemId], action: &BatchAction) -> Result<usize> {
        let call = Call::Batch {
            ids: ids.iter().map(|id| Arc::clone(&id.0)).collect(),
            action: action.into(),
        };
        match self.call(call).await? {
            Reply::Count(changed) => Ok(usize::try_from(changed).unwrap_or(usize::MAX)),
            _ => Err(unexpected()),
        }
    }

    async fn create_folder(&self, name: &str) -> Result<FolderView> {
        match self.call(Call::CreateFolder(name.to_owned())).await? {
            Reply::Folder(folder) => Ok(folder.into()),
            _ => Err(unexpected()),
        }
    }

    async fn rename_folder(&self, id: &str, name: &str) -> Result<()> {
        let call = Call::RenameFolder {
            id: id.to_owned(),
            name: name.to_owned(),
        };
        unit(&self.call(call).await?)
    }

    async fn delete_folder(&self, id: &str) -> Result<()> {
        unit(&self.call(Call::DeleteFolder(id.to_owned())).await?)
    }

    fn sends(&self) -> Result<Vec<SendSummary>> {
        match self.call_blocking(Call::Sends)? {
            Reply::Sends(list) => Ok(convert_all(list)),
            _ => Err(unexpected()),
        }
    }

    fn send_draft(&self, id: &str) -> Result<SendDraft> {
        match self.call_blocking(Call::SendDraft(Arc::from(id)))? {
            Reply::SendDraft(draft) => Ok((*draft).into()),
            _ => Err(unexpected()),
        }
    }

    fn send_link(&self, id: &str) -> Result<Zeroizing<String>> {
        match self.call_blocking(Call::SendLink(Arc::from(id)))? {
            Reply::Secret(link) => Ok(link),
            _ => Err(unexpected()),
        }
    }

    async fn save_send(&self, id: Option<Arc<str>>, draft: SendDraft) -> Result<SendSummary> {
        let call = Call::SaveSend {
            id,
            draft: Box::new(draft.into()),
        };
        match self.call(call).await? {
            Reply::Send(send) => Ok(send.into()),
            _ => Err(unexpected()),
        }
    }

    async fn create_file_send(&self, draft: SendDraft, source: PathBuf) -> Result<SendSummary> {
        let call = Call::CreateFileSend {
            draft: Box::new(draft.into()),
            source: path_bytes(&source),
        };
        match self.call(call).await? {
            Reply::Send(send) => Ok(send.into()),
            _ => Err(unexpected()),
        }
    }

    async fn delete_send(&self, id: &str) -> Result<()> {
        unit(&self.call(Call::DeleteSend(Arc::from(id))).await?)
    }

    async fn remove_send_password(&self, id: &str) -> Result<()> {
        unit(&self.call(Call::RemoveSendPassword(Arc::from(id))).await?)
    }

    async fn password_report(&self, checks: ReportChecks) -> Result<PasswordReport> {
        match self
            .call(Call::PasswordReport {
                exposed: checks.exposed,
                site_breaches: checks.site_breaches,
            })
            .await?
        {
            Reply::PasswordReport(report) => Ok(report.into()),
            _ => Err(unexpected()),
        }
    }

    /// Answered at once, past any slow calls; a failure only lets the old lookups finish,
    /// whose result the UI no longer applies.
    fn cancel_password_report(&self) {
        if let Err(error) = self
            .call_blocking(Call::CancelPasswordReport)
            .and_then(|reply| unit(&reply))
        {
            tracing::warn!(%error, "cancelling the password report over IPC failed");
        }
    }

    /// Blocking, like the other list reads; an unreachable daemon lists nothing.
    fn auth_requests(&self) -> Vec<AuthRequestView> {
        match self.call_blocking(Call::AuthRequests) {
            Ok(Reply::AuthRequests(list)) => convert_all(list),
            Ok(_) => Vec::new(),
            Err(error) => {
                tracing::warn!(%error, "auth_requests over IPC failed");
                Vec::new()
            }
        }
    }

    async fn answer_auth_request(&self, id: &str, approve: bool) -> Result<()> {
        let call = Call::AnswerAuthRequest {
            id: Arc::from(id),
            approve,
        };
        unit(&self.call(call).await?)
    }

    async fn emergency(&self, request: EmergencyRequest) -> Result<EmergencyReply> {
        match self.call(Call::Emergency(request.into())).await? {
            Reply::Emergency(answer) => Ok(answer.into()),
            _ => Err(unexpected()),
        }
    }

    fn backup_status(&self) -> Result<BackupStatus> {
        match self.call_blocking(Call::BackupStatus)? {
            Reply::BackupStatus(status) => Ok(status.into()),
            _ => Err(unexpected()),
        }
    }

    async fn set_backup_password(
        &self,
        master_password: Zeroizing<String>,
        password: Option<Zeroizing<String>>,
    ) -> Result<()> {
        unit(
            &self
                .call(Call::SetBackupPassword {
                    master_password,
                    password,
                })
                .await?,
        )
    }

    async fn backup(&self, request: BackupRequest) -> Result<BackupOutcome> {
        let mode = match request.mode {
            BackupMode::Scheduled { keep } => BackupModeDto::Scheduled { keep },
            BackupMode::Export {
                master_password,
                password,
            } => BackupModeDto::Export {
                master_password,
                password,
            },
        };
        let call = Call::Backup {
            folder: path_bytes(&request.folder),
            mode,
        };
        match self.call(call).await? {
            Reply::Backup(outcome) => Ok(outcome_from_wire(outcome, os_path)),
            _ => Err(unexpected()),
        }
    }

    async fn restore_backup(&self, request: RestoreRequest) -> Result<RestoreOutcome> {
        let call = Call::RestoreBackup {
            file: path_bytes(&request.file),
            password: request.password,
        };
        match self.call(call).await? {
            Reply::RestoreBackup(outcome) => Ok(outcome.into()),
            _ => Err(unexpected()),
        }
    }

    fn ssh_keys(&self) -> Result<Vec<SshKeyMaterial>> {
        Err(stays_in_daemon())
    }
}

impl RemoteVault {
    /// Has the daemon wrap the active account's user key for Touch ID. Blocking; the outer error
    /// is a vault or transport failure (e.g. `Locked`), the inner one a Touch ID failure.
    /// `parent_window` is this process's window for the system prompt (Windows), if it has one.
    pub fn enroll_touch_id(
        &self,
        account_id: &str,
        parent_window: Option<u64>,
    ) -> Result<Result<(), TouchIdFailure>> {
        touch_id(&self.call_blocking(Call::EnrollTouchId {
            account_id: account_id.to_owned(),
            parent_window,
        })?)
    }

    /// The daemon shows the Touch ID prompt and unlocks `account_id`; blocks until the user
    /// answers, so call it off the UI thread.
    pub fn unlock_with_touch_id(
        &self,
        account_id: &str,
        parent_window: Option<u64>,
    ) -> Result<Result<(), TouchIdFailure>> {
        touch_id(&self.call_blocking(Call::UnlockWithTouchId {
            account_id: account_id.to_owned(),
            parent_window,
        })?)
    }
}

impl RemoteVault {
    /// The daemon copies `text` and clears it after `clear_after`, even if this process exits
    /// first. Blocking, but only for one round-trip. The inner error is the clipboard's.
    pub fn copy_to_clipboard(
        &self,
        text: &str,
        clear_after: Option<Duration>,
    ) -> Result<Result<(), vk_i18n::Message>> {
        match self.call_blocking(Call::CopyToClipboard {
            text: Zeroizing::new(text.to_owned()),
            clear_after_secs: clear_after.map(|after| after.as_secs()),
        })? {
            Reply::Copied(outcome) => Ok(outcome),
            _ => Err(unexpected()),
        }
    }

    pub fn clear_clipboard(&self) -> Result<()> {
        unit(&self.call_blocking(Call::ClearClipboard)?)
    }

    /// Passwords generated for web pages and not saved yet, newest first.
    pub async fn generated_passwords(&self) -> Result<Vec<crate::GeneratedDto>> {
        match self.call(Call::GeneratedPasswords).await? {
            Reply::Generated(list) => Ok(list),
            _ => Err(unexpected()),
        }
    }

    pub async fn reveal_generated(&self, id: u64) -> Result<Zeroizing<String>> {
        match self.call(Call::RevealGenerated(id)).await? {
            Reply::Secret(secret) => Ok(secret),
            _ => Err(unexpected()),
        }
    }

    /// Creates a login for the page the password was generated for; returns its item id.
    pub async fn save_generated(&self, id: u64) -> Result<Arc<str>> {
        match self.call(Call::SaveGenerated(id)).await? {
            Reply::ItemId(id) => Ok(id),
            _ => Err(unexpected()),
        }
    }

    pub async fn forget_generated(&self, id: u64) -> Result<()> {
        match self.call(Call::ForgetGenerated(id)).await? {
            Reply::Unit => Ok(()),
            _ => Err(unexpected()),
        }
    }

    /// The daemon's protection chains, probed again.
    pub async fn security_status(&self) -> Result<crate::SecurityReportDto> {
        match self.call(Call::SecurityStatus).await? {
            Reply::Security(report) => Ok(report),
            _ => Err(unexpected()),
        }
    }

    /// The daemon's cached or freshly fetched icon of `host`.
    pub async fn site_icon(&self, host: &str) -> Result<crate::SiteIcon> {
        match self.call(Call::SiteIcon(host.to_owned())).await? {
            Reply::SiteIcon(icon) => Ok(icon),
            _ => Err(unexpected()),
        }
    }
}

fn touch_id(reply: &Reply) -> Result<Result<(), TouchIdFailure>> {
    match reply {
        Reply::TouchId(outcome) => Ok(outcome.clone()),
        _ => Err(unexpected()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_unit_reply_answers_a_call_that_returns_nothing() {
        assert!(unit(&Reply::Unit).is_ok());
        assert!(unit(&Reply::Secret(Zeroizing::new("x".to_owned()))).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn a_path_crosses_the_wire_as_its_raw_bytes() {
        assert_eq!(
            path_bytes(std::path::Path::new("/tmp/r\u{e9}sum\u{e9}.pdf")),
            b"/tmp/r\xc3\xa9sum\xc3\xa9.pdf"
        );
    }
}
