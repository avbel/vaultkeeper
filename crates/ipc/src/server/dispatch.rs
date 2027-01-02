//! Runs one decoded [`Call`] against the real service.

use std::{sync::Arc, time::Duration};

use vk_vault::{
    VaultService,
    model::{
        BackupMode, BackupRequest, ItemId, LoginRequest, MasterPasswordChange, PasswordChanged,
        PasswordHint, ReportChecks, RestoreRequest, TwoFactorAnswer,
    },
};

use super::Backends;
use crate::{
    ClipboardHost, TouchIdBackend,
    dto::{BackupModeDto, WireError, outcome_to_wire},
    protocol::{Call, Reply, TouchIdFailure},
    wire_path::{os_path, path_bytes},
};

/// Sync service methods run inline when they only read in-memory views, and on the blocking
/// pool when they touch the disk, decrypt in bulk or wait on Touch ID (unlock, account switch),
/// so they cannot stall the daemon's async workers.
#[allow(clippy::too_many_lines, reason = "one flat arm per Call variant")]
pub(super) async fn dispatch<S: VaultService>(
    service: &Arc<S>,
    backends: Backends,
    call: Call,
) -> Result<Reply, WireError> {
    let Backends {
        touch_id,
        clipboard,
        site_icons,
        generated,
        security,
    } = backends;
    match call {
        Call::State => Ok(Reply::State(service.state().into())),
        Call::Changes => Ok(Reply::Revision(*service.changes().borrow())),
        call @ (Call::Login { .. }
        | Call::SendEmailCode
        | Call::StartDeviceLogin { .. }
        | Call::DeviceLogin { .. }
        | Call::CancelDeviceLogin
        | Call::UnlockWithPassword(_)
        | Call::UnlockWithPin(_)
        | Call::SetPin(_)
        | Call::RemovePin
        | Call::VerifyMasterPassword(_)
        | Call::UpgradeEncryption(_)
        | Call::ChangeMasterPassword { .. }
        | Call::RequestPasswordHint { .. }
        | Call::AuthRequests
        | Call::AnswerAuthRequest { .. }) => sign_in_call(service.as_ref(), call).await,
        call @ (Call::EnrollTouchId { .. } | Call::UnlockWithTouchId { .. }) => {
            touch_id_call(service, touch_id, call).await
        }
        Call::Lock => blocking(service, S::lock).await.map(|()| Reply::Unit),
        Call::Logout => unit(service.logout().await),
        Call::Accounts => Ok(Reply::Accounts(convert_all(service.accounts()))),
        Call::SwitchAccount(id) => {
            unit(blocking(service, move |service| service.switch_account(&id)).await?)
        }
        Call::BeginAddAccount => blocking(service, S::begin_add_account)
            .await
            .map(|()| Reply::Unit),
        Call::Sync => unit(service.sync().await),
        Call::IsOffline => Ok(Reply::Bool(service.is_offline())),
        Call::Search { query, filter } => reply(service.search(&query, &filter.into()), |items| {
            Reply::Items(items.iter().map(Into::into).collect())
        }),
        Call::Folders => reply(service.folders(), |list| Reply::Folders(convert_all(list))),
        Call::Organizations => reply(service.organizations(), |list| {
            Reply::Organizations(convert_all(list))
        }),
        Call::Collections => reply(service.collections(), |list| {
            Reply::Collections(convert_all(list))
        }),
        Call::Reveal { id, field } => reply(
            service.reveal(&ItemId(id), field.try_into()?),
            Reply::Secret,
        ),
        Call::Totp { id, unix_time } => reply(service.totp(&ItemId(id), unix_time), |code| {
            Reply::Totp(code.into())
        }),
        Call::Draft(id) => reply(service.draft(&ItemId(id)), |draft| {
            Reply::Draft(Box::new(draft.into()))
        }),
        Call::PasswordHistory(id) => reply(service.password_history(&ItemId(id)), |list| {
            Reply::PasswordHistory(convert_all(list))
        }),
        Call::Attachments(id) => reply(service.attachments(&ItemId(id)), |list| {
            Reply::Attachments(convert_all(list))
        }),
        call @ (Call::Save { .. }
        | Call::SaveClone { .. }
        | Call::DownloadAttachment { .. }
        | Call::UploadAttachment { .. }
        | Call::DeleteAttachment { .. }
        | Call::AssignCollections { .. }
        | Call::Trash(_)
        | Call::Restore(_)
        | Call::Archive(_)
        | Call::Unarchive(_)
        | Call::DeletePermanently(_)
        | Call::EmptyTrash
        | Call::Batch { .. }
        | Call::SaveSend { .. }
        | Call::CreateFileSend { .. }
        | Call::DeleteSend(_)
        | Call::RemoveSendPassword(_)) => write_call(service.as_ref(), call).await,
        call @ (Call::CreateFolder(_) | Call::RenameFolder { .. } | Call::DeleteFolder(_)) => {
            folder_call(service.as_ref(), call).await
        }
        Call::Sends => reply(service.sends(), |list| Reply::Sends(convert_all(list))),
        Call::SendDraft(id) => reply(service.send_draft(&id), |draft| {
            Reply::SendDraft(Box::new(draft.into()))
        }),
        Call::SendLink(id) => reply(service.send_link(&id), Reply::Secret),
        Call::ProbeServer(server) => probe(service.as_ref(), &server).await,
        call @ (Call::CopyToClipboard { .. } | Call::ClearClipboard) => {
            clipboard_call(clipboard, call).await
        }
        Call::SiteIcon(host) => Ok(site_icon(site_icons, host).await),
        Call::SecurityStatus => Ok(security_report(security).await),
        call @ (Call::PasswordReport { .. } | Call::CancelPasswordReport) => {
            report_call(service.as_ref(), call).await
        }
        Call::Emergency(request) => emergency_call(service.as_ref(), request).await,
        Call::BackupStatus => reply(blocking(service, S::backup_status).await?, |status| {
            Reply::BackupStatus(status.into())
        }),
        Call::SetBackupPassword {
            master_password,
            password,
        } => unit(service.set_backup_password(master_password, password).await),
        Call::Backup { folder, mode } => {
            let mode = match mode {
                BackupModeDto::Scheduled { keep } => BackupMode::Scheduled { keep },
                BackupModeDto::Export {
                    master_password,
                    password,
                } => BackupMode::Export {
                    master_password,
                    password,
                },
            };
            let request = BackupRequest {
                folder: os_path(folder),
                mode,
            };
            reply(service.backup(request).await, |outcome| {
                Reply::Backup(outcome_to_wire(&outcome, path_bytes))
            })
        }
        Call::RestoreBackup { file, password } => {
            let request = RestoreRequest {
                file: os_path(file),
                password,
            };
            reply(service.restore_backup(request).await, |outcome| {
                Reply::RestoreBackup(outcome.into())
            })
        }
        call @ (Call::GeneratedPasswords
        | Call::RevealGenerated(_)
        | Call::SaveGenerated(_)
        | Call::ForgetGenerated(_)) => generated_call(generated, call).await,
    }
}

async fn folder_call<S: VaultService>(service: &S, call: Call) -> Result<Reply, WireError> {
    match call {
        Call::CreateFolder(name) => reply(service.create_folder(&name).await, |folder| {
            Reply::Folder(folder.into())
        }),
        Call::RenameFolder { id, name } => unit(service.rename_folder(&id, &name).await),
        Call::DeleteFolder(id) => unit(service.delete_folder(&id).await),
        _ => Err(WireError::internal("not a folder call".to_owned())),
    }
}

/// Logging in and unlocking (master password, PIN, another device's approval), and the answers
/// to other devices' login requests.
async fn sign_in_call<S: VaultService>(service: &S, call: Call) -> Result<Reply, WireError> {
    match call {
        Call::Login {
            request,
            two_factor,
            new_device_otp,
        } => {
            let request = LoginRequest::try_from(request)?;
            let two_factor = two_factor.map(TwoFactorAnswer::try_from).transpose()?;
            let step = service.login(request, two_factor, new_device_otp).await;
            reply(step, |step| Reply::LoginStep(step.into()))
        }
        Call::SendEmailCode => unit(service.send_email_code().await),
        Call::UnlockWithPassword(password) => unit(service.unlock_with_password(password).await),
        Call::VerifyMasterPassword(password) => {
            reply(service.verify_master_password(password).await, Reply::Bool)
        }
        Call::UpgradeEncryption(password) => unit(service.upgrade_encryption(password).await),
        Call::ChangeMasterPassword { current, new, hint } => {
            let change = MasterPasswordChange { current, new, hint };
            reply(service.change_master_password(change).await, |changed| {
                Reply::PasswordChanged {
                    signed_in: changed == PasswordChanged::SignedIn,
                }
            })
        }
        Call::RequestPasswordHint { server, email } => {
            let server = url::Url::parse(&server).map_err(crate::ConvertError::Url)?;
            reply(service.request_password_hint(server, email).await, |hint| {
                Reply::PasswordHint(match hint {
                    PasswordHint::Emailed => None,
                    PasswordHint::Shown(hint) => Some(hint),
                })
            })
        }
        Call::StartDeviceLogin { server, email } => {
            let server = url::Url::parse(&server).map_err(crate::ConvertError::Url)?;
            reply(service.start_device_login(server, email).await, Reply::Text)
        }
        Call::DeviceLogin {
            two_factor,
            new_device_otp,
        } => {
            let two_factor = two_factor.map(TwoFactorAnswer::try_from).transpose()?;
            let step = service.device_login(two_factor, new_device_otp).await;
            reply(step, |step| Reply::LoginStep(step.into()))
        }
        Call::CancelDeviceLogin => {
            service.cancel_device_login();
            Ok(Reply::Unit)
        }
        Call::UnlockWithPin(pin) => unit(service.unlock_with_pin(pin).await),
        Call::SetPin(pin) => unit(service.set_pin(pin).await),
        Call::RemovePin => unit(service.remove_pin().await),
        Call::AuthRequests => Ok(Reply::AuthRequests(convert_all(service.auth_requests()))),
        Call::AnswerAuthRequest { id, approve } => {
            unit(service.answer_auth_request(&id, approve).await)
        }
        _ => Err(WireError::internal("not a sign-in call".to_owned())),
    }
}

async fn site_icon(site_icons: Option<Arc<dyn crate::SiteIconHost>>, host: String) -> Reply {
    Reply::SiteIcon(match site_icons {
        Some(site_icons) => site_icons.icon(host).await,
        None => crate::SiteIcon::Missing,
    })
}

async fn emergency_call<S: VaultService>(
    service: &S,
    request: crate::dto::EmergencyRequestDto,
) -> Result<Reply, WireError> {
    reply(service.emergency(request.into()).await, |answer| {
        Reply::Emergency(answer.into())
    })
}

async fn report_call<S: VaultService>(service: &S, call: Call) -> Result<Reply, WireError> {
    if let Call::PasswordReport {
        exposed,
        site_breaches,
    } = call
    {
        let checks = ReportChecks {
            exposed,
            site_breaches,
        };
        reply(service.password_report(checks).await, |report| {
            Reply::PasswordReport(report.into())
        })
    } else {
        service.cancel_password_report();
        Ok(Reply::Unit)
    }
}

async fn security_report(host: Option<Arc<dyn crate::SecurityHost>>) -> Reply {
    Reply::Security(match host {
        Some(host) => host.report().await,
        None => crate::SecurityReportDto::default(),
    })
}

async fn generated_call(
    host: Option<Arc<dyn crate::GeneratedHost>>,
    call: Call,
) -> Result<Reply, WireError> {
    let Some(host) = host else {
        return match call {
            Call::GeneratedPasswords => Ok(Reply::Generated(Vec::new())),
            _ => Err(WireError::NotFound),
        };
    };
    match call {
        Call::GeneratedPasswords => Ok(Reply::Generated(host.list())),
        Call::RevealGenerated(id) => host.reveal(id).map(Reply::Secret),
        Call::SaveGenerated(id) => host.save(id).await.map(Reply::ItemId),
        Call::ForgetGenerated(id) => {
            host.forget(id);
            Ok(Reply::Unit)
        }
        _ => Err(WireError::NotFound),
    }
}

/// Item and Send writes and file transfers, all of which wait on the server.
async fn write_call<S: VaultService>(service: &S, call: Call) -> Result<Reply, WireError> {
    match call {
        Call::Save { id, draft } => {
            reply(service.save(id.map(ItemId), (*draft).into()).await, |id| {
                Reply::ItemId(id.0)
            })
        }
        Call::SaveClone { source, draft } => {
            let saved = service.save_clone(&ItemId(source), (*draft).into()).await;
            reply(saved, |id| Reply::ItemId(id.0))
        }
        Call::DownloadAttachment {
            id,
            attachment_id,
            dest,
        } => unit(
            service
                .download_attachment(&ItemId(id), &attachment_id, os_path(dest))
                .await,
        ),
        Call::UploadAttachment { id, source } => reply(
            service
                .upload_attachment(&ItemId(id), os_path(source))
                .await,
            |attachment| Reply::Attachment(attachment.into()),
        ),
        Call::DeleteAttachment { id, attachment_id } => {
            unit(service.delete_attachment(&ItemId(id), &attachment_id).await)
        }
        Call::AssignCollections {
            id,
            organization_id,
            collection_ids,
        } => unit(
            service
                .assign_collections(&ItemId(id), &organization_id, collection_ids)
                .await,
        ),
        Call::Trash(id) => unit(service.trash(&ItemId(id)).await),
        Call::Restore(id) => unit(service.restore(&ItemId(id)).await),
        Call::Archive(id) => unit(service.archive(&ItemId(id)).await),
        Call::Unarchive(id) => unit(service.unarchive(&ItemId(id)).await),
        Call::DeletePermanently(id) => unit(service.delete_permanently(&ItemId(id)).await),
        Call::EmptyTrash => reply(service.empty_trash().await, |deleted| {
            Reply::Count(u64::try_from(deleted).unwrap_or(u64::MAX))
        }),
        Call::Batch { ids, action } => {
            let ids: Vec<ItemId> = ids.into_iter().map(ItemId).collect();
            reply(service.batch(&ids, &action.into()).await, |changed| {
                Reply::Count(u64::try_from(changed).unwrap_or(u64::MAX))
            })
        }
        Call::SaveSend { id, draft } => {
            reply(service.save_send(id, (*draft).into()).await, |send| {
                Reply::Send(send.into())
            })
        }
        Call::CreateFileSend { draft, source } => reply(
            service
                .create_file_send((*draft).into(), os_path(source))
                .await,
            |send| Reply::Send(send.into()),
        ),
        Call::DeleteSend(id) => unit(service.delete_send(&id).await),
        Call::RemoveSendPassword(id) => unit(service.remove_send_password(&id).await),
        _ => Err(WireError::internal("unexpected write call".to_owned())),
    }
}

async fn clipboard_call(
    clipboard: Option<Arc<dyn ClipboardHost>>,
    call: Call,
) -> Result<Reply, WireError> {
    with_clipboard(clipboard, move |clipboard| {
        if let Call::CopyToClipboard {
            text,
            clear_after_secs,
        } = call
        {
            return Reply::Copied(clipboard.copy(&text, clear_after_secs.map(Duration::from_secs)));
        }
        clipboard.clear_if_ours();
        Reply::Unit
    })
    .await
}

async fn touch_id_call<S: VaultService>(
    service: &Arc<S>,
    touch_id: Option<Arc<dyn TouchIdBackend>>,
    call: Call,
) -> Result<Reply, WireError> {
    with_touch_id(service, touch_id, move |service, backend| match call {
        Call::EnrollTouchId {
            account_id,
            parent_window,
        } => enroll_touch_id(service, backend, &account_id, parent_window),
        Call::UnlockWithTouchId {
            account_id,
            parent_window,
        } => unlock_with_touch_id(service, backend, &account_id, parent_window),
        _ => Err(WireError::internal("not a Touch ID call".to_owned())),
    })
    .await
}

/// Pasteboard access takes a lock and may block, so it runs on the blocking pool.
async fn with_clipboard<F>(
    clipboard: Option<Arc<dyn ClipboardHost>>,
    work: F,
) -> Result<Reply, WireError>
where
    F: FnOnce(&dyn ClipboardHost) -> Reply + Send + 'static,
{
    let Some(clipboard) = clipboard else {
        return Err(WireError::internal(
            "the daemon has no clipboard".to_owned(),
        ));
    };
    tokio::task::spawn_blocking(move || work(clipboard.as_ref()))
        .await
        .map_err(|error| WireError::internal(format!("daemon task failed: {error}")))
}

async fn with_touch_id<S, F>(
    service: &Arc<S>,
    backend: Option<Arc<dyn TouchIdBackend>>,
    work: F,
) -> Result<Reply, WireError>
where
    S: VaultService,
    F: FnOnce(&S, &dyn TouchIdBackend) -> Result<Reply, WireError> + Send + 'static,
{
    let Some(backend) = backend else {
        return Ok(Reply::TouchId(Err(TouchIdFailure::Unavailable)));
    };
    blocking(service, move |service| work(service, backend.as_ref())).await?
}

fn is_active<S: VaultService>(service: &S, account_id: &str) -> bool {
    service
        .accounts()
        .iter()
        .any(|account| account.active && account.id.as_ref() == account_id)
}

/// The key is read from the unlocked vault here, so a peer can never hand in a key of its own.
fn enroll_touch_id<S: VaultService>(
    service: &S,
    backend: &dyn TouchIdBackend,
    account_id: &str,
    parent_window: Option<u64>,
) -> Result<Reply, WireError> {
    if !is_active(service, account_id) {
        return Ok(Reply::TouchId(Err(TouchIdFailure::AccountChanged)));
    }
    let user_key = service
        .user_key()
        .map_err(|error| WireError::from(&error))?;
    Ok(Reply::TouchId(backend.enroll(
        account_id,
        &user_key,
        parent_window,
    )))
}

fn unlock_with_touch_id<S: VaultService>(
    service: &S,
    backend: &dyn TouchIdBackend,
    account_id: &str,
    parent_window: Option<u64>,
) -> Result<Reply, WireError> {
    if !is_active(service, account_id) {
        return Ok(Reply::TouchId(Err(TouchIdFailure::AccountChanged)));
    }
    let user_key = match backend.unlock(account_id, parent_window) {
        Ok(user_key) => user_key,
        Err(failure) => return Ok(Reply::TouchId(Err(failure))),
    };
    // The prompt may have been up for a while: an account switch meanwhile must not get this key.
    if !is_active(service, account_id) {
        return Ok(Reply::TouchId(Err(TouchIdFailure::AccountChanged)));
    }
    let enrolled_key = user_key.clone();
    match service.unlock_with_user_key(user_key) {
        Ok(()) => {
            reenroll_after_upgrade(service, backend, account_id, &enrolled_key, parent_window);
            Ok(Reply::TouchId(Ok(())))
        }
        Err(error) => {
            if matches!(
                error,
                vk_vault::Error::UnsupportedEncryption(
                    vk_vault::UnsupportedEncryption::KeysChanged
                )
            ) {
                // The sealed key is from before a key change elsewhere and can never unlock again.
                backend.unenroll(account_id);
            }
            Err(WireError::from(&error))
        }
    }
}

/// The sealed key was the V1 key this device upgraded the account from, and the vault went on
/// with the V2 key: the enrolment takes the V2 key. No prompt: this follows a biometric unlock, so
/// the device key exists (Windows Hello prompts only when it creates one). A failure only logs, as
/// the vault's upgrade token still opens the account with the old key.
fn reenroll_after_upgrade<S: VaultService>(
    service: &S,
    backend: &dyn TouchIdBackend,
    account_id: &str,
    enrolled_key: &[u8],
    parent_window: Option<u64>,
) {
    let Ok(current) = service.user_key() else {
        return;
    };
    if current.as_slice() == enrolled_key {
        return;
    }
    match backend.enroll(account_id, &current, parent_window) {
        Ok(()) => tracing::info!("biometric unlock now holds the upgraded user key"),
        Err(failure) => {
            tracing::warn!(
                ?failure,
                "biometric unlock could not take the upgraded user key"
            );
        }
    }
}

async fn probe<S: VaultService>(service: &S, server: &str) -> Result<Reply, WireError> {
    let server = url::Url::parse(server).map_err(crate::ConvertError::Url)?;
    reply(service.probe_server(&server).await, |probe| {
        Reply::ServerProbe {
            software: probe.software,
            version: probe.version,
        }
    })
}

fn reply<T>(
    result: vk_vault::Result<T>,
    wrap: impl FnOnce(T) -> Reply,
) -> Result<Reply, WireError> {
    result.map(wrap).map_err(|error| WireError::from(&error))
}

fn unit(result: vk_vault::Result<()>) -> Result<Reply, WireError> {
    reply(result, |()| Reply::Unit)
}

fn convert_all<T, D: From<T>>(items: Vec<T>) -> Vec<D> {
    items.into_iter().map(D::from).collect()
}

async fn blocking<S, T, F>(service: &Arc<S>, work: F) -> Result<T, WireError>
where
    S: VaultService,
    T: Send + 'static,
    F: FnOnce(&S) -> T + Send + 'static,
{
    let service = Arc::clone(service);
    tokio::task::spawn_blocking(move || work(&service))
        .await
        .map_err(|error| WireError::internal(format!("daemon task failed: {error}")))
}
