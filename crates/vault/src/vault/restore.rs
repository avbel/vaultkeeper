//! Restoring a backup into the active account: the file's items that are not in the vault yet are
//! created one by one (`POST /ciphers`, which answers with the new id the attachments need), with
//! their folders and attachments. Nothing in the vault is changed or removed. The local copy is
//! updated in batches and saved once at the end, also when a lock or a lost connection stops the
//! run early; running it again continues, because restored items are then found in the vault.

use std::{collections::HashMap, sync::Arc, time::Duration};

use vk_api::models::{Attachment, Cipher};
use vk_crypto::{EncString, SymmetricKey};

use super::{Ctx, Inner, backup::ALREADY_RUNNING};
use crate::{
    Error, Result,
    backup::{
        export,
        restore::{
            document::{DocItem, Document},
            plan::{self, Existing, FolderPlan, FolderRef, Owners, Target},
            request,
            source::{self, AttachmentSource, Opened, Passwords},
        },
    },
    keys::{KeyRing, copy_key, decrypt_text, encrypt_text},
    model::{RestoreOutcome, RestoreRequest},
    util::TempFile,
};

/// The list and the search are rebuilt this often, not once per item.
const APPLY_BATCH: usize = 50;
const TOO_MANY_REQUESTS: u16 = 429;
const RATE_LIMIT_WAITS: [Duration; 3] = [
    Duration::from_secs(10),
    Duration::from_secs(30),
    Duration::from_secs(60),
];
const STOPPED_LOCKED: &str = "the vault was locked";
const STOPPED_OFFLINE: &str = "the server could not be reached";
const STOPPED_SESSION: &str = "the server ended the session";
const STOPPED_LIMITED: &str = "the server is refusing more requests for now";

/// What to do after a failed server call.
enum Failure {
    Stop(&'static str),
    Skip,
}

fn classify(error: &Error) -> Failure {
    match error {
        Error::Locked | Error::LoggedOut => Failure::Stop(STOPPED_LOCKED),
        Error::Api(vk_api::Error::Unauthorized) => Failure::Stop(STOPPED_SESSION),
        Error::Api(vk_api::Error::Server {
            status: TOO_MANY_REQUESTS,
            ..
        }) => Failure::Stop(STOPPED_LIMITED),
        error if error.is_offline() => Failure::Stop(STOPPED_OFFLINE),
        _ => Failure::Skip,
    }
}

/// The vault as the run found it.
struct Vault {
    existing: Vec<Existing>,
    ciphers: Vec<Cipher>,
    folders: Vec<(String, String)>,
}

/// One run's state: the file, the plan, and what has happened so far.
struct Run {
    ctx: Ctx,
    doc: Document,
    trusted: bool,
    attachments: Option<Arc<AttachmentSource>>,
    /// Zip entries (indexes into the source's entries) by item of the file.
    entries: HashMap<usize, Vec<usize>>,
    folders: HashMap<String, String>,
    /// Created items not yet in the local copy.
    pending: Vec<Cipher>,
    /// Attachments uploaded to items that were already there, by item id.
    additions: Vec<(String, Vec<Attachment>)>,
    outcome: RestoreOutcome,
}

impl Inner {
    /// The run belongs to the daemon, not to the call: a UI that goes away mid-restore must not
    /// cut an attachment upload in half.
    pub(crate) async fn restore_backup(
        self: &Arc<Self>,
        request: RestoreRequest,
    ) -> Result<RestoreOutcome> {
        let inner = Arc::clone(self);
        self.config
            .runtime
            .spawn(async move { inner.run_restore(request).await })
            .await
            .map_err(Error::task)?
    }

    async fn run_restore(self: &Arc<Self>, request: RestoreRequest) -> Result<RestoreOutcome> {
        let Ok(_running) = self.backup_lock.try_lock() else {
            return Err(Error::Backup(ALREADY_RUNNING.to_owned()));
        };
        let ctx = self.writable_ctx()?;
        let opened = self.open_backup(&ctx, request).await?;
        // The local copy may lack what an earlier, stopped run created on the server.
        self.sync_now(None).await?;
        let vault = self.read_vault(&ctx).await?;
        let targets = plan::match_existing(&opened.doc.items, &vault.existing);
        let mut run = Run::new(ctx, opened);
        let folder_plan = plan::plan_folders(
            &run.doc.folders,
            &run.used_folders(&targets),
            &vault.folders,
        );
        if let Err(reason) = self.create_folders(&mut run, folder_plan).await {
            run.outcome.stopped = Some(reason.to_owned());
        } else {
            self.restore_items(&mut run, targets, &vault).await;
        }
        self.apply_pending(&mut run);
        if let Err(error) = self.persist_vault(&run.ctx).await {
            tracing::warn!(%error, "could not save the vault after a restore");
        }
        // The caller sees the server's copy of what was restored, not the local mirror.
        if let Err(error) = self.sync_now(Some(run.ctx.epoch)).await {
            tracing::warn!(%error, "could not sync after a restore");
        }
        Ok(run.outcome)
    }

    async fn restore_items(self: &Arc<Self>, run: &mut Run, targets: Vec<Target>, vault: &Vault) {
        for (index, target) in targets.into_iter().enumerate() {
            if let Some(reason) = self.stop_reason(&run.ctx) {
                run.outcome.stopped = Some(reason.to_owned());
                return;
            }
            let step = match target {
                Target::Create => self.restore_item(run, index).await,
                Target::SameId(found) => {
                    run.count_present(&vault.existing[found], index);
                    Ok(())
                }
                Target::SameContent(found) => self.complete_item(run, index, vault, found).await,
            };
            if let Err(reason) = step {
                run.outcome.stopped = Some(reason.to_owned());
                return;
            }
            if run.pending.len() + run.additions.len() >= APPLY_BATCH {
                self.apply_pending(run);
            }
        }
    }

    async fn open_backup(&self, ctx: &Ctx, request: RestoreRequest) -> Result<Opened> {
        let stored = self.stored_backup_password(ctx);
        let keys = Arc::clone(&ctx.keys);
        let RestoreRequest { file, password } = request;
        self.config
            .runtime
            .spawn_blocking(move || {
                let passwords = Passwords {
                    given: password.as_deref().map(String::as_str),
                    stored: stored.as_deref().map(String::as_str),
                };
                source::open(&file, &passwords, &keys)
            })
            .await
            .map_err(Error::task)?
    }

    /// Decrypts every item in the vault, the trash included, to compare the file against.
    async fn read_vault(&self, ctx: &Ctx) -> Result<Vault> {
        let (ciphers, folders) = self.read_unlocked(|_, unlocked| {
            let folders = unlocked
                .data
                .folder_views()
                .into_iter()
                .map(|folder| (folder.id.to_string(), folder.name.to_string()))
                .collect::<Vec<_>>();
            Ok((unlocked.data.all_ciphers(), folders))
        })?;
        let keys = Arc::clone(&ctx.keys);
        let (existing, ciphers) = self
            .config
            .runtime
            .spawn_blocking(move || {
                let existing = ciphers
                    .iter()
                    .map(|(cipher, deleted)| existing_item(cipher, *deleted, &keys))
                    .collect();
                (
                    existing,
                    ciphers.into_iter().map(|(cipher, _)| cipher).collect(),
                )
            })
            .await
            .map_err(Error::task)?;
        Ok(Vault {
            existing,
            ciphers,
            folders,
        })
    }

    /// `Err` stops the run before any item; a folder the server refuses leaves its items unfiled.
    async fn create_folders(
        self: &Arc<Self>,
        run: &mut Run,
        plan: FolderPlan,
    ) -> std::result::Result<(), &'static str> {
        let mut created = Vec::with_capacity(plan.to_create.len());
        for name in &plan.to_create {
            match self.create_folder_for_restore(&run.ctx, name).await {
                Ok(id) => {
                    created.push(Some(id));
                    run.outcome.folders_created += 1;
                }
                Err(error) => {
                    if let Some(reason) = self.stop_for(&run.ctx, &error) {
                        return Err(reason);
                    }
                    tracing::warn!(%error, "a folder of the backup could not be created");
                    created.push(None);
                }
            }
        }
        for (file_folder, target) in plan.assign {
            let id = match target {
                FolderRef::Existing(id) => Some(id),
                FolderRef::New(index) => created[index].clone(),
            };
            if let Some(id) = id {
                run.folders.insert(file_folder, id);
            }
        }
        Ok(())
    }

    async fn create_folder_for_restore(self: &Arc<Self>, ctx: &Ctx, name: &str) -> Result<String> {
        let encrypted = encrypt_text(name, &ctx.keys.user())?;
        let encrypted = encrypted.as_str();
        let serial = self.sync_lock.lock().await;
        let folder = self
            .call(ctx, |client, token| async move {
                client.create_folder(&token, encrypted).await
            })
            .await?;
        let id = folder.id.clone();
        self.apply(ctx, |data, keys| data.upsert_folder(folder, keys));
        drop(serial);
        Ok(id)
    }

    /// Why a failed call ends the run: the session changed meanwhile, or the error says so.
    fn stop_for(&self, ctx: &Ctx, error: &Error) -> Option<&'static str> {
        self.stop_reason(ctx).or(match classify(error) {
            Failure::Stop(reason) => Some(reason),
            Failure::Skip => None,
        })
    }

    fn stop_reason(&self, ctx: &Ctx) -> Option<&'static str> {
        if !self.is_current(ctx.epoch) {
            Some(STOPPED_LOCKED)
        } else if self.is_offline() {
            Some(STOPPED_OFFLINE)
        } else {
            None
        }
    }

    /// Creates item `index` of the file with its attachments. `Err` stops the run.
    async fn restore_item(
        self: &Arc<Self>,
        run: &mut Run,
        index: usize,
    ) -> std::result::Result<(), &'static str> {
        let entries = run.entries.remove(&index).unwrap_or_default();
        let item = &run.doc.items[index];
        if item.deleted_date.is_some() || !plan::restorable(item.kind) {
            run.outcome.skipped_items += 1;
            run.outcome.skipped_attachments += entries.len();
            return Ok(());
        }
        let folder_id = item
            .folder_id
            .as_ref()
            .and_then(|id| run.folders.get(id))
            .cloned();
        let Ok(request) = request::cipher_request(item, folder_id, &run.ctx.keys, run.trusted)
        else {
            run.outcome.skipped_items += 1;
            run.outcome.skipped_attachments += entries.len();
            return Ok(());
        };
        let archived = item.archived_date.is_some();
        let mut cipher = match self.create_with_retry(&run.ctx, &request).await {
            Ok(cipher) => cipher,
            Err(error) => {
                if let Some(reason) = self.stop_for(&run.ctx, &error) {
                    return Err(reason);
                }
                tracing::warn!(%error, "an item of the backup could not be created");
                run.outcome.skipped_items += 1;
                run.outcome.skipped_attachments += entries.len();
                return Ok(());
            }
        };
        run.outcome.restored += 1;
        if archived {
            cipher = self.archive_restored(&run.ctx, cipher).await;
        }
        let uploaded = self.upload_entries(run, &cipher, &entries).await;
        cipher
            .attachments
            .get_or_insert_default()
            .extend(uploaded.attachments);
        run.pending.push(cipher);
        uploaded.stopped.map_or(Ok(()), Err)
    }

    /// An item of the file whose content is already in the vault, most likely restored by an
    /// earlier run: counted, and given the attachments of the file it lacks (a run that stopped
    /// during an upload left them out).
    async fn complete_item(
        self: &Arc<Self>,
        run: &mut Run,
        index: usize,
        vault: &Vault,
        found: usize,
    ) -> std::result::Result<(), &'static str> {
        let existing = &vault.existing[found];
        let entries = run.count_present(existing, index);
        if existing.in_trash {
            return Ok(());
        }
        let missing = run.missing_entries(existing, entries);
        if missing.is_empty() {
            return Ok(());
        }
        if !existing.editable {
            run.outcome.skipped_attachments += missing.len();
            return Ok(());
        }
        let cipher = &vault.ciphers[found];
        let uploaded = self.upload_entries(run, cipher, &missing).await;
        if !uploaded.attachments.is_empty() {
            run.additions
                .push((cipher.id.clone(), uploaded.attachments));
        }
        uploaded.stopped.map_or(Ok(()), Err)
    }

    async fn create_with_retry(
        self: &Arc<Self>,
        ctx: &Ctx,
        request: &vk_api::models::CipherRequest,
    ) -> Result<Cipher> {
        let mut waits = RATE_LIMIT_WAITS.iter();
        loop {
            let serial = self.sync_lock.lock().await;
            let created = self
                .call(ctx, |client, token| async move {
                    client.create_cipher(&token, request, &[]).await
                })
                .await;
            drop(serial);
            match (created, waits.next()) {
                (
                    Err(Error::Api(vk_api::Error::Server {
                        status: TOO_MANY_REQUESTS,
                        ..
                    })),
                    Some(wait),
                ) => tokio::time::sleep(*wait).await,
                (created, _) => return created,
            }
        }
    }

    /// The archive state isn't part of a create; an item the server won't archive stays live.
    async fn archive_restored(self: &Arc<Self>, ctx: &Ctx, cipher: Cipher) -> Cipher {
        let id = cipher.id.as_str();
        let serial = self.sync_lock.lock().await;
        let archived = self
            .call(ctx, |client, token| async move {
                client.archive_cipher(&token, id).await
            })
            .await;
        drop(serial);
        match archived {
            Ok(archived) => archived,
            Err(error) => {
                tracing::warn!(%error, "a restored item could not be archived");
                cipher
            }
        }
    }

    async fn upload_entries(
        self: &Arc<Self>,
        run: &mut Run,
        cipher: &Cipher,
        entries: &[usize],
    ) -> Uploaded {
        let mut uploaded = Uploaded {
            attachments: Vec::new(),
            stopped: None,
        };
        let Some(source) = run.attachments.clone() else {
            return uploaded;
        };
        let Ok(key) = run
            .ctx
            .keys
            .cipher_key(cipher)
            .and_then(|key| copy_key(&key))
        else {
            run.outcome.skipped_attachments += entries.len();
            return uploaded;
        };
        for (position, &entry) in entries.iter().enumerate() {
            if let Some(reason) = self.stop_reason(&run.ctx) {
                run.outcome.skipped_attachments += entries.len() - position;
                uploaded.stopped = Some(reason);
                return uploaded;
            }
            match self
                .upload_entry(&run.ctx, &cipher.id, &key, &source, entry)
                .await
            {
                Ok(attachment) => {
                    run.outcome.attachments += 1;
                    uploaded.attachments.push(attachment);
                }
                Err(error) => {
                    run.outcome.skipped_attachments += 1;
                    if let Some(reason) = self.stop_for(&run.ctx, &error) {
                        run.outcome.skipped_attachments += entries.len() - position - 1;
                        uploaded.stopped = Some(reason);
                        return uploaded;
                    }
                    tracing::warn!(%error, "an attachment of the backup could not be restored");
                }
            }
        }
        uploaded
    }

    async fn upload_entry(
        self: &Arc<Self>,
        ctx: &Ctx,
        item_id: &str,
        cipher_key: &SymmetricKey,
        source: &Arc<AttachmentSource>,
        entry: usize,
    ) -> Result<Attachment> {
        let file_name = source.entries[entry].file_name.clone();
        let file_key = SymmetricKey::generate();
        let enc_key = EncString::encrypt(&file_key.to_bytes(), cipher_key)?.to_string();
        let enc_name = encrypt_text(&file_name, cipher_key)?;
        let temp = TempFile::new_in(&self.store.temp_dir(&ctx.account_id)?);
        let encrypted = temp.path().to_owned();
        let source = Arc::clone(source);
        let size = self
            .config
            .runtime
            .spawn_blocking(move || {
                source::encrypt_entry(&source, &source.entries[entry], &file_key, &encrypted)
            })
            .await
            .map_err(Error::task)??;
        let attachment = self
            .send_attachment(ctx, item_id, enc_name, enc_key, temp.path(), size)
            .await?;
        drop(temp);
        Ok(attachment)
    }

    /// Adds the created items, and the attachments uploaded to existing ones onto their current
    /// entry (it may have changed since the run read the vault).
    fn apply_pending(&self, run: &mut Run) {
        if run.pending.is_empty() && run.additions.is_empty() {
            return;
        }
        let ciphers = std::mem::take(&mut run.pending);
        let additions = std::mem::take(&mut run.additions);
        self.apply(&run.ctx, |data, keys| {
            for cipher in ciphers {
                data.upsert_cipher(cipher, keys);
            }
            for (id, attachments) in additions {
                let Some(entry) = data.entry(&id) else {
                    continue;
                };
                let mut cipher = entry.server_cipher().clone();
                let list = cipher.attachments.get_or_insert_default();
                for attachment in attachments {
                    list.retain(|known| known.id != attachment.id);
                    list.push(attachment);
                }
                data.upsert_cipher(cipher, keys);
            }
        });
    }
}

struct Uploaded {
    attachments: Vec<Attachment>,
    stopped: Option<&'static str>,
}

impl Run {
    fn new(ctx: Ctx, opened: Opened) -> Self {
        let Opened {
            doc,
            trusted,
            attachments,
            attachments_missing,
            unreadable,
        } = opened;
        let mut outcome = RestoreOutcome {
            skipped_items: unreadable,
            attachments_missing,
            ..RestoreOutcome::default()
        };
        let mut entries: HashMap<usize, Vec<usize>> = HashMap::new();
        if let Some(source) = &attachments {
            let owners = Owners::new(&source.kind, &doc.items);
            for (position, entry) in source.entries.iter().enumerate() {
                match owners.owner(&entry.owner) {
                    Some(item) => entries.entry(item).or_default().push(position),
                    None => outcome.skipped_attachments += 1,
                }
            }
        }
        Self {
            ctx,
            doc,
            trusted,
            attachments: attachments.map(Arc::new),
            entries,
            folders: HashMap::new(),
            pending: Vec::new(),
            additions: Vec::new(),
            outcome,
        }
    }

    /// File folder ids of the items about to be created.
    fn used_folders(&self, targets: &[Target]) -> Vec<&str> {
        self.doc
            .items
            .iter()
            .zip(targets)
            .filter(|(item, target)| **target == Target::Create && creatable(item))
            .filter_map(|(item, _)| item.folder_id.as_deref())
            .collect()
    }

    /// Counts item `index` of the file as found in the vault; returns its zip entries.
    fn count_present(&mut self, existing: &Existing, index: usize) -> Vec<usize> {
        if existing.in_trash {
            self.outcome.in_trash += 1;
        } else {
            self.outcome.already_present += 1;
        }
        self.entries.remove(&index).unwrap_or_default()
    }

    /// The entries whose file the existing item doesn't have, compared as the zip spells names.
    fn missing_entries(&self, existing: &Existing, entries: Vec<usize>) -> Vec<usize> {
        let Some(source) = &self.attachments else {
            return Vec::new();
        };
        let present = Owners::new(&source.kind, &[]).spelled(&existing.attachment_names);
        entries
            .into_iter()
            .filter(|&entry| !present.contains(&source.entries[entry].file_name))
            .collect()
    }
}

fn creatable(item: &DocItem) -> bool {
    item.deleted_date.is_none() && plan::restorable(item.kind)
}

fn existing_item(cipher: &Cipher, in_trash: bool, keys: &KeyRing) -> Existing {
    let fingerprint = export::item(cipher, keys)
        .ok()
        .flatten()
        .and_then(|item| serde_json::to_value(&item).ok())
        .and_then(|value| serde_json::from_value::<DocItem>(value).ok())
        .map(|item| plan::fingerprint(&item));
    let key = keys.cipher_key(cipher).ok();
    let attachment_names = cipher
        .attachments
        .as_deref()
        .unwrap_or_default()
        .iter()
        .filter_map(|attachment| {
            let key = key.as_ref()?;
            decrypt_text(attachment.file_name.as_deref(), key).ok()
        })
        .map(|name| name.to_string())
        .collect();
    Existing {
        id: cipher.id.clone(),
        in_trash,
        editable: cipher.edit,
        fingerprint,
        attachment_names,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_lost_session_or_server_stops_the_run_and_a_refused_item_is_skipped() {
        let stops = [
            Error::Locked,
            Error::LoggedOut,
            Error::Offline,
            Error::Api(vk_api::Error::Unauthorized),
            Error::Api(vk_api::Error::Server {
                status: 429,
                message: String::new(),
            }),
        ];
        for error in stops {
            assert!(matches!(classify(&error), Failure::Stop(_)), "{error:?}");
        }
        let refused = Error::Api(vk_api::Error::Server {
            status: 400,
            message: "The field Notes exceeds the maximum encrypted value length".to_owned(),
        });
        assert!(matches!(classify(&refused), Failure::Skip));
    }
}
