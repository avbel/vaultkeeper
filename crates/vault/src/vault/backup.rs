//! One backup run. The encrypted rows are snapshotted under the state lock; the attachments are
//! downloaded, MAC-verified in the account's temp directory and decrypted straight into the AES
//! zip, so no plaintext file ever lands in the (often cloud-synced) backup folder. The JSON is
//! sealed, read back and checked, and published after the zip: a JSON marks a complete set.

use std::{
    fs::{self, File},
    io::{BufReader, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

use chrono::{DateTime, Utc};
use vk_crypto::{SymmetricKey, enc_buffer};
use zeroize::Zeroizing;

use super::{Ctx, Inner};
use crate::{
    Error, Result,
    backup::{
        archive::{self, Archive},
        envelope,
        export::{self, ArchiveNote, Contents},
        files::{self, Kind},
        state::{BackupState, StoredFailure},
    },
    keys::{copy_key, decrypt_text, encrypt_text},
    model::{BackupMode, BackupOutcome, BackupRequest, BackupStatus},
    store::create_private_file,
    util::{TempFile, unix_now},
};

pub(super) const ALREADY_RUNNING: &str = "A backup or restore is already running";
const NO_PASSWORD: &str = "Set a backup password in Settings first";
const EMPTY_PASSWORD: &str = "The backup password can't be empty";
const UNREADABLE_PASSWORD: &str = "The stored backup password can't be read any more (the account key changed); set it again in Settings";

struct Plan {
    password: Zeroizing<String>,
    kind: Kind,
    keep: u32,
    /// The scheduled state before this run; `None` for an export.
    previous: Option<BackupState>,
}

struct Run {
    outcome: BackupOutcome,
    digest: String,
    items: usize,
    /// Items and attachments left out; with a lasting cause (an unreadable item or a file the
    /// server no longer has) every later run leaves them out too.
    skipped: usize,
}

/// The attachments zip, written but not yet published.
struct ArchivePart {
    part: TempFile,
    name: String,
    note: ArchiveNote,
}

struct Attachments {
    archive: Option<ArchivePart>,
    written: usize,
    skipped: usize,
}

impl Inner {
    pub(crate) fn backup_status(&self) -> Result<BackupStatus> {
        let id = {
            let state = self.read_state();
            Arc::clone(&state.active.as_ref().ok_or(Error::LoggedOut)?.id)
        };
        Ok(self.store.load_backup(&id)?.status())
    }

    /// Stores (or with `None` removes) the active account's backup password, after checking the
    /// master password.
    pub(crate) async fn set_backup_password(
        self: &Arc<Self>,
        master_password: Zeroizing<String>,
        password: Option<Zeroizing<String>>,
    ) -> Result<()> {
        if password
            .as_ref()
            .is_some_and(|password| password.is_empty())
        {
            return Err(Error::Backup(EMPTY_PASSWORD.to_owned()));
        }
        if !self.verify_master_password(master_password).await? {
            return Err(Error::InvalidPassword);
        }
        let ctx = self.unlocked_ctx()?;
        let encrypted = password
            .map(|password| encrypt_text(&password, &ctx.keys.user()))
            .transpose()?;
        // A restore holds the lock for as long as it runs.
        let Ok(_running) = self.backup_lock.try_lock() else {
            return Err(Error::Backup(ALREADY_RUNNING.to_owned()));
        };
        let mut state = self.store.load_backup(&ctx.account_id)?;
        state.password = encrypted;
        // The copies in the folder are under the old password: the next run, due at once, writes
        // one under the new password.
        state.last_digest = None;
        state.last_success = None;
        state.last_error = None;
        self.store.save_backup(&ctx.account_id, &state)?;
        self.bump();
        Ok(())
    }

    pub(crate) async fn backup(self: &Arc<Self>, request: BackupRequest) -> Result<BackupOutcome> {
        let Ok(_running) = self.backup_lock.try_lock() else {
            return Err(Error::Backup(ALREADY_RUNNING.to_owned()));
        };
        let ctx = self.unlocked_ctx()?;
        let scheduled = matches!(request.mode, BackupMode::Scheduled { .. });
        let result = self.run_backup(&ctx, request).await;
        if scheduled {
            self.record_scheduled(&ctx, &result);
        }
        result.map(|run| run.outcome)
    }

    fn record_scheduled(&self, ctx: &Ctx, result: &Result<Run>) {
        // A run cut short by a lock, sign-out or lost connection is retried, not a failure.
        if let Err(Error::Locked | Error::LoggedOut | Error::Offline) = result {
            return;
        }
        let recorded = self
            .store
            .load_backup(&ctx.account_id)
            .and_then(|mut state| {
                match result {
                    Ok(run) => {
                        state.last_success = Some(unix_now());
                        state.last_error = None;
                        state.last_digest = Some(run.digest.clone());
                        state.last_file = Some(run.outcome.file.clone());
                        state.last_skipped = run.skipped;
                        // An emptied vault keeps the old count, so the guard against pruning
                        // every real backup away holds on the next run too.
                        if run.items > 0 {
                            state.last_items = run.items;
                        }
                    }
                    Err(error) => {
                        state.last_error = Some(StoredFailure {
                            message: error.to_string(),
                            at: unix_now(),
                        });
                    }
                }
                self.store.save_backup(&ctx.account_id, &state)
            });
        if let Err(error) = recorded {
            tracing::warn!(%error, "could not record the backup result");
        }
        self.bump();
    }

    async fn run_backup(self: &Arc<Self>, ctx: &Ctx, request: BackupRequest) -> Result<Run> {
        let BackupRequest { folder, mode } = request;
        let Plan {
            password,
            kind,
            keep,
            previous,
        } = self.plan(ctx, mode).await?;
        if !fs::metadata(&folder).is_ok_and(|meta| meta.is_dir()) {
            return Err(Error::Backup(format!(
                "The backup folder {} is not available",
                folder.display()
            )));
        }
        let (contents, kdf, tag) = self.read_unlocked(|active, unlocked| {
            Ok((
                unlocked.data.backup_contents(),
                active.record.kdf.to_kdf()?,
                files::account_tag(&active.record.email, &active.record.server, &active.id),
            ))
        })?;
        if !self.is_current(ctx.epoch) {
            return Err(Error::Locked);
        }
        let digest = export::digest(&contents);
        if let Some(state) = previous
            .as_ref()
            .filter(|state| unchanged(state, &digest, &folder))
        {
            return Ok(Run {
                outcome: BackupOutcome {
                    file: state.last_file.clone().unwrap_or_default(),
                    attachments_file: None,
                    items: state.last_items,
                    skipped_items: 0,
                    attachments: 0,
                    skipped_attachments: 0,
                    unchanged: true,
                },
                digest,
                items: state.last_items,
                skipped: state.last_skipped,
            });
        }

        files::sweep_parts(&folder, SystemTime::now());
        let now = Utc::now();
        let names = files::set_names(kind, &tag, now);
        let attachments = self
            .write_attachments(ctx, &contents, &folder, &names.zip, now, kind)
            .await?;
        let (json_part, items, skipped_items) = self
            .write_json(
                ctx,
                contents,
                attachments.archive.as_ref(),
                &folder,
                kdf,
                password,
            )
            .await?;

        // Sealing runs the KDF twice; a lock meanwhile must not publish or record anything.
        if !self.is_current(ctx.epoch) {
            return Err(Error::Locked);
        }
        let file = folder.join(&names.json);
        let attachments_file = publish_set(&attachments, &json_part, &folder, &file)?;

        let skipped = skipped_items + attachments.skipped;
        let emptied = items == 0 && previous.as_ref().is_some_and(|state| state.last_items > 0);
        // A set that lost more than the one before it must not push out a set that still has it.
        let no_worse = previous
            .as_ref()
            .is_some_and(|state| skipped <= state.last_skipped);
        if kind == Kind::Scheduled && no_worse && !emptied {
            let keep = usize::try_from(keep).unwrap_or(usize::MAX);
            if let Err(error) = files::prune(&folder, &tag, keep) {
                tracing::warn!(%error, "could not remove old backups");
            }
        }
        Ok(Run {
            outcome: BackupOutcome {
                file,
                attachments_file,
                items,
                skipped_items,
                attachments: attachments.written,
                skipped_attachments: attachments.skipped,
                unchanged: false,
            },
            digest,
            items,
            skipped,
        })
    }

    /// The stored backup password, if one is set and still opens with the user key.
    pub(super) fn stored_backup_password(&self, ctx: &Ctx) -> Option<Zeroizing<String>> {
        let state = self.store.load_backup(&ctx.account_id).ok()?;
        self.open_backup_password(ctx, state.password.as_deref()?)
            .ok()
    }

    /// The backup password under the user key, or under the V1 key this device upgraded the
    /// account from, when a backup saved its state over the re-sealed one during the upgrade.
    fn open_backup_password(&self, ctx: &Ctx, sealed: &str) -> Result<Zeroizing<String>> {
        let user_key = ctx.keys.user();
        decrypt_text(Some(sealed), &user_key).or_else(|error| {
            let record = self
                .read_state()
                .active
                .as_ref()
                .map(|active| active.record.clone());
            record
                .and_then(|record| super::upgrade::retired_user_key(&record, &user_key))
                .map_or(Err(error), |retired| decrypt_text(Some(sealed), &retired))
        })
    }

    /// The password and the rules of this run: the stored password for a scheduled backup, the
    /// given one, after a master password check, for an export.
    async fn plan(self: &Arc<Self>, ctx: &Ctx, mode: BackupMode) -> Result<Plan> {
        match mode {
            BackupMode::Scheduled { keep } => {
                if self.is_offline() {
                    return Err(Error::Offline);
                }
                let state = self.store.load_backup(&ctx.account_id)?;
                let stored = state
                    .password
                    .as_deref()
                    .ok_or_else(|| Error::Backup(NO_PASSWORD.to_owned()))?;
                let password = self
                    .open_backup_password(ctx, stored)
                    .map_err(|_| Error::Backup(UNREADABLE_PASSWORD.to_owned()))?;
                Ok(Plan {
                    password,
                    kind: Kind::Scheduled,
                    keep,
                    previous: Some(state),
                })
            }
            BackupMode::Export {
                master_password,
                password,
            } => {
                if password.is_empty() {
                    return Err(Error::Backup(EMPTY_PASSWORD.to_owned()));
                }
                if !self.verify_master_password(master_password).await? {
                    return Err(Error::InvalidPassword);
                }
                Ok(Plan {
                    password,
                    kind: Kind::Export,
                    keep: 0,
                    previous: None,
                })
            }
        }
    }

    /// Seals the export into a part file in `folder` and checks that it opens again.
    async fn write_json(
        &self,
        ctx: &Ctx,
        contents: Contents,
        archive: Option<&ArchivePart>,
        folder: &Path,
        kdf: vk_crypto::Kdf,
        password: Zeroizing<String>,
    ) -> Result<(TempFile, usize, usize)> {
        let keys = Arc::clone(&ctx.keys);
        let note = archive.map(|archive| ArchiveNote {
            archive_name: archive.name.clone(),
            password: archive.note.password.clone(),
            created: archive.note.created,
        });
        let part = files::part_file(folder);
        let path = part.path().to_owned();
        let (items, skipped) = self
            .config
            .runtime
            .spawn_blocking(move || -> Result<(usize, usize)> {
                let export = export::build(&contents, &keys, note.as_ref())?;
                let sealed = envelope::seal(&export.json, &password, envelope::file_kdf(kdf))?;
                let mut file = create_private_file(&path)?;
                file.write_all(sealed.as_bytes())?;
                file.sync_all()?;
                drop(file);
                let written = fs::read_to_string(&path)?;
                let reopened = envelope::open(&written, &password)?;
                if *reopened != *export.json {
                    return Err(Error::Backup(
                        "The written backup did not read back the same".to_owned(),
                    ));
                }
                Ok((export.items, export.skipped))
            })
            .await
            .map_err(Error::task)??;
        Ok((part, items, skipped))
    }

    async fn write_attachments(
        self: &Arc<Self>,
        ctx: &Ctx,
        contents: &Contents,
        folder: &Path,
        name: &str,
        now: DateTime<Utc>,
        kind: Kind,
    ) -> Result<Attachments> {
        // A scheduled run that loses the server stops and is tried again; an export goes on
        // without the files it can't fetch and says how many.
        let stop_when_offline = kind == Kind::Scheduled;
        let wanted = attachment_list(contents, ctx);
        let mut result = Attachments {
            archive: None,
            written: 0,
            skipped: 0,
        };
        if wanted.is_empty() {
            return Ok(result);
        }
        let password = archive::random_password()?;
        let part = files::part_file(folder);
        let mut archive = Archive::create(part.path(), password.clone(), now)?;
        for wanted in wanted {
            if !self.is_current(ctx.epoch) {
                return Err(Error::Locked);
            }
            let Some(key) = wanted.key else {
                result.skipped += 1;
                continue;
            };
            if self.is_offline() {
                if stop_when_offline {
                    return Err(Error::Offline);
                }
                result.skipped += 1;
                continue;
            }
            let fetched = self
                .fetch_attachment(ctx, &wanted.item_id, &wanted.attachment_id, key)
                .await;
            let (temp, file_key) = match fetched {
                Ok(fetched) => fetched,
                Err(error @ (Error::Locked | Error::LoggedOut)) => return Err(error),
                Err(error) if stop_when_offline && error.is_offline() => {
                    return Err(Error::Offline);
                }
                Err(error) => {
                    tracing::warn!(%error, "an attachment could not be downloaded for the backup");
                    result.skipped += 1;
                    continue;
                }
            };
            let encrypted = temp.path().to_owned();
            let (returned, added) = self
                .config
                .runtime
                .spawn_blocking(move || {
                    let added =
                        archive.add(&wanted.item_id, &wanted.file_name, wanted.size, |out| {
                            decrypt_into(&file_key, &encrypted, out)
                        });
                    (archive, added)
                })
                .await
                .map_err(Error::task)?;
            archive = returned;
            drop(temp);
            match added {
                Ok(()) => result.written += 1,
                Err(error) => {
                    tracing::warn!(%error, "an attachment could not be decrypted for the backup");
                    result.skipped += 1;
                }
            }
        }
        if archive.is_empty() {
            return Ok(result);
        }
        self.config
            .runtime
            .spawn_blocking(move || archive.finish())
            .await
            .map_err(Error::task)??;
        result.archive = Some(ArchivePart {
            part,
            name: name.to_owned(),
            note: ArchiveNote {
                archive_name: name.to_owned(),
                password,
                created: now,
            },
        });
        Ok(result)
    }
}

/// Publishes the zip, then the JSON that marks the set complete. Without its JSON the zip's
/// password is lost, so a zip whose JSON could not be published is removed again.
fn publish_set(
    attachments: &Attachments,
    json_part: &TempFile,
    folder: &Path,
    file: &Path,
) -> Result<Option<PathBuf>> {
    let zip = match &attachments.archive {
        Some(archive) => {
            let dest = folder.join(&archive.name);
            files::publish(archive.part.path(), &dest)?;
            Some(dest)
        }
        None => None,
    };
    if let Err(error) = files::publish(json_part.path(), file) {
        if let Some(zip) = &zip
            && let Err(removal) = fs::remove_file(zip)
        {
            tracing::warn!(%removal, "could not remove a zip whose backup JSON failed");
        }
        return Err(error.into());
    }
    files::sync_dir(folder);
    Ok(zip)
}

/// The last scheduled copy holds exactly this data and is still in this folder.
fn unchanged(state: &BackupState, digest: &str, folder: &Path) -> bool {
    state.last_digest.as_deref() == Some(digest)
        && state
            .last_file
            .as_ref()
            .is_some_and(|file| file.parent() == Some(folder) && file.is_file())
}

struct Wanted {
    item_id: String,
    attachment_id: String,
    file_name: String,
    size: u64,
    /// `None` when the item's key can't be opened; its attachments are counted as skipped.
    key: Option<SymmetricKey>,
}

fn attachment_list(contents: &Contents, ctx: &Ctx) -> Vec<Wanted> {
    let mut wanted = Vec::new();
    for cipher in &contents.ciphers {
        let attachments = cipher.attachments.as_deref().unwrap_or_default();
        if attachments.is_empty() {
            continue;
        }
        let key = ctx
            .keys
            .cipher_key(cipher)
            .and_then(|key| copy_key(&key))
            .ok();
        for attachment in attachments {
            let file_name = key
                .as_ref()
                .and_then(|key| decrypt_text(attachment.file_name.as_deref(), key).ok())
                .map(|name| name.to_string())
                .filter(|name| !name.is_empty())
                .unwrap_or_else(|| attachment.id.clone());
            wanted.push(Wanted {
                item_id: cipher.id.clone(),
                attachment_id: attachment.id.clone(),
                file_name,
                size: attachment
                    .size
                    .as_deref()
                    .and_then(|size| size.trim().parse().ok())
                    .unwrap_or_default(),
                key: key.as_ref().and_then(|key| copy_key(key).ok()),
            });
        }
    }
    wanted
}

/// Checks the whole file's MAC before any plaintext reaches the zip.
fn decrypt_into(key: &SymmetricKey, encrypted: &PathBuf, out: &mut dyn Write) -> Result<()> {
    enc_buffer::verify_stream(key, BufReader::new(File::open(encrypted)?))?;
    enc_buffer::decrypt_stream(key, BufReader::new(File::open(encrypted)?), out)?;
    Ok(())
}
