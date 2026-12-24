//! On-disk cache: `accounts.json` (MRU order) and per account `accounts/<user_id>/account.json`
//! (server, email, KDF, protected keys, settings) plus `vault.json` (the sync response, still
//! encrypted). `backups/<user_id>.json` sits outside the account directory so that a log out keeps
//! it, and so does `upgrades/<user_id>.json`, the token of an unfinished V2 upgrade. Files are written atomically (temp file + rename) with mode 0600, directories 0700.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use url::Url;
use vk_api::{
    key_rotation::V2UpgradeToken,
    models::{AccountKeys, PreloginResponse, SyncResponse},
};
use vk_crypto::{Kdf, SymmetricKey};

use crate::{Error, Result, backup::state::BackupState};

const ACCOUNTS_FILE: &str = "accounts.json";
const ACCOUNTS_DIR: &str = "accounts";
const ACCOUNT_FILE: &str = "account.json";
const VAULT_FILE: &str = "vault.json";
const TEMP_DIR: &str = "tmp";
const BACKUPS_DIR: &str = "backups";
const UPGRADES_DIR: &str = "upgrades";
/// Where versions before `BACKUPS_DIR` kept the backup state, wiped with the account.
const LEGACY_BACKUP_FILE: &str = "backup.json";
/// `vault.json` layout version, stored as `cacheFormat`. 2: ciphers keep the properties the
/// models don't name (passkeys, future fields); a file without it predates that and lost them.
pub(crate) const CACHE_FORMAT: u32 = 2;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct AccountsIndex {
    /// Most recently used first; the first one is active after a restart.
    #[serde(default)]
    pub accounts: Vec<IndexEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct IndexEntry {
    pub id: String,
    pub server: Url,
    pub email: String,
}

impl AccountsIndex {
    pub(crate) fn touch(&mut self, entry: IndexEntry) {
        self.accounts.retain(|known| known.id != entry.id);
        self.accounts.insert(0, entry);
    }

    pub(crate) fn remove(&mut self, id: &str) {
        self.accounts.retain(|known| known.id != id);
    }

    pub(crate) fn find(&self, id: &str) -> Option<&IndexEntry> {
        self.accounts.iter().find(|known| known.id == id)
    }

    pub(crate) fn find_by_login(&self, server: &Url, email: &str) -> Option<&IndexEntry> {
        self.accounts.iter().find(|known| {
            same_server(&known.server, server) && known.email.eq_ignore_ascii_case(email.trim())
        })
    }
}

pub(crate) fn same_server(a: &Url, b: &Url) -> bool {
    a.origin() == b.origin() && a.path().trim_end_matches('/') == b.path().trim_end_matches('/')
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct AccountRecord {
    pub id: String,
    pub server: Url,
    pub email: String,
    pub kdf: KdfRecord,
    /// EncString: user key wrapped by the stretched master key.
    pub key: String,
    /// EncString: PKCS#8 RSA private key wrapped by the user key.
    #[serde(default)]
    pub private_key: Option<String>,
    /// Device-independent preferences owned by the app; opaque to the vault.
    #[serde(default)]
    pub settings: serde_json::Value,
    /// A PIN-wrapped user key is in the secret store; read without touching the store.
    #[serde(default)]
    pub pin_unlock: bool,
    /// The account's key pairs as the server last sent them, updated together with `key` and
    /// `private_key`; every unlock verifies them, offline too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_keys: Option<AccountKeys>,
    /// What this device has verified before; only logging out forgets it.
    #[serde(default)]
    pub verified: KnownState,
    /// Written before this device upgrades the account to V2 and kept after it: the V2 key under
    /// the V1 key, so a PIN or biometric unlock enrolled with the V1 key still opens the account,
    /// and the V1 key under the V2 key, for what was sealed under the V1 key before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_token: Option<V2UpgradeToken>,
    /// Unix time the session switched to the upgraded key; `None` while the upgrade is not
    /// settled. The token goes some time after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgraded_at: Option<u64>,
    /// [`key_commitment`] of the user key a device login got through the server, until the master
    /// password confirms it: nothing signs that key, so a server can answer with one of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unconfirmed_key: Option<String>,
}

/// Identifies a user key without revealing it: the key is random, so its hash can't be guessed.
pub(crate) fn key_commitment(user_key: &SymmetricKey) -> String {
    let mut hash = Sha256::new();
    hash.update(b"vaultkeeper.device-login-key.v1");
    hash.update(user_key.to_bytes().as_slice());
    STANDARD.encode(hash.finalize())
}

/// The newest account state verified on this device. Account state only moves forward, so an
/// older one (V1 after V2, a lower security version) is a downgrade by the server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KnownState {
    #[serde(default)]
    pub v2: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_version: Option<u64>,
}

impl From<KnownState> for crate::model::AccountEncryption {
    fn from(state: KnownState) -> Self {
        if state.v2 {
            Self::V2 {
                security_version: state.security_version,
            }
        } else {
            Self::V1
        }
    }
}

impl KnownState {
    /// This state raised by a newly verified one.
    #[must_use]
    pub(crate) fn merged(self, newer: Self) -> Self {
        Self {
            v2: self.v2 || newer.v2,
            security_version: self.security_version.max(newer.security_version),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct KdfRecord {
    pub kind: u8,
    pub iterations: u32,
    #[serde(default)]
    pub memory_mib: Option<u32>,
    #[serde(default)]
    pub parallelism: Option<u32>,
}

impl KdfRecord {
    pub(crate) fn from_prelogin(prelogin: &PreloginResponse) -> Self {
        Self {
            kind: prelogin.kdf,
            iterations: prelogin.kdf_iterations,
            memory_mib: prelogin.kdf_memory,
            parallelism: prelogin.kdf_parallelism,
        }
    }

    /// Weaker means cheaper for an attacker holding the server hash: fewer PBKDF2 iterations,
    /// fewer Argon2id passes or less memory, or Argon2id → PBKDF2. Parallelism only splits the
    /// same memory into lanes, so it is not compared.
    pub(crate) fn is_weaker_than(&self, cached: &Self) -> bool {
        const ARGON2ID: u8 = 1;
        match (cached.kind, self.kind) {
            (old, new) if old == new && new == ARGON2ID => {
                self.iterations < cached.iterations
                    || self.memory_mib.unwrap_or(0) < cached.memory_mib.unwrap_or(0)
            }
            (old, new) if old == new => self.iterations < cached.iterations,
            (ARGON2ID, _) => true,
            _ => false,
        }
    }

    pub(crate) fn to_kdf(self) -> Result<Kdf> {
        Ok(Kdf::from_wire(
            self.kind,
            self.iterations,
            self.memory_mib,
            self.parallelism,
        )?)
    }
}

pub(crate) struct CachedVault {
    pub sync: SyncResponse,
    /// Written in [`CACHE_FORMAT`], so its ciphers are whole and safe to base an update on.
    pub complete: bool,
}

pub(crate) struct Store {
    root: PathBuf,
    /// Serializes every write and the account removal, so a late cache write can't land in a
    /// directory that a log out is deleting.
    writes: Mutex<()>,
}

impl Store {
    pub(crate) fn open(root: PathBuf) -> io::Result<Self> {
        create_private_dir(&root)?;
        create_private_dir(&root.join(ACCOUNTS_DIR))?;
        create_private_dir(&root.join(BACKUPS_DIR))?;
        Ok(Self {
            root,
            writes: Mutex::new(()),
        })
    }

    pub(crate) fn lock_writes(&self) -> MutexGuard<'_, ()> {
        self.writes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The user id comes from the server, so it must be a UUID before it becomes a path segment.
    pub(crate) fn account_dir(&self, id: &str) -> Result<PathBuf> {
        uuid::Uuid::parse_str(id).map_err(|_| Error::protocol("account id is not a UUID"))?;
        Ok(self.root.join(ACCOUNTS_DIR).join(id))
    }

    pub(crate) fn load_index(&self) -> Result<AccountsIndex> {
        Ok(read_json(&self.root.join(ACCOUNTS_FILE))?.unwrap_or_default())
    }

    pub(crate) fn save_index(&self, index: &AccountsIndex) -> Result<()> {
        let bytes = serde_json::to_vec(index)?;
        let _writes = self.lock_writes();
        write_atomic(&self.root.join(ACCOUNTS_FILE), &bytes)?;
        Ok(())
    }

    pub(crate) fn load_account(&self, id: &str) -> Result<Option<AccountRecord>> {
        read_json(&self.account_dir(id)?.join(ACCOUNT_FILE))
    }

    /// Only a login creates the directory; later writes fail instead of recreating it.
    pub(crate) fn create_account(&self, record: &AccountRecord) -> Result<()> {
        let dir = self.account_dir(&record.id)?;
        let bytes = serde_json::to_vec(record)?;
        let _writes = self.lock_writes();
        create_private_dir(&dir)?;
        write_atomic(&dir.join(ACCOUNT_FILE), &bytes)?;
        Ok(())
    }

    pub(crate) fn save_account(&self, record: &AccountRecord) -> Result<()> {
        let dir = self.account_dir(&record.id)?;
        let bytes = serde_json::to_vec(record)?;
        let _writes = self.lock_writes();
        write_atomic(&dir.join(ACCOUNT_FILE), &bytes)?;
        Ok(())
    }

    pub(crate) fn load_vault(&self, id: &str) -> Result<Option<CachedVault>> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Format {
            #[serde(default)]
            cache_format: u32,
        }

        let bytes = match fs::read(self.account_dir(id)?.join(VAULT_FILE)) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let sync = serde_json::from_slice(&bytes)?;
        // A second pass that skips every value: cheaper than buffering the vault for a wrapper.
        let format: Format = serde_json::from_slice(&bytes)?;
        Ok(Some(CachedVault {
            sync,
            complete: format.cache_format >= CACHE_FORMAT,
        }))
    }

    /// Caller holds [`Store::lock_writes`] so the snapshot it serialized is the newest on disk.
    pub(crate) fn save_vault_locked(&self, id: &str, bytes: &[u8]) -> Result<()> {
        write_atomic(&self.account_dir(id)?.join(VAULT_FILE), bytes)?;
        Ok(())
    }

    /// Keeps the backup state: signing back into the account resumes the scheduled backups.
    pub(crate) fn remove_account(&self, id: &str) -> Result<()> {
        let dir = self.account_dir(id)?;
        let backup = self.backup_file(id)?;
        let _writes = self.lock_writes();
        let legacy = dir.join(LEGACY_BACKUP_FILE);
        if legacy.exists()
            && !backup.exists()
            && let Err(error) = fs::rename(&legacy, &backup)
        {
            tracing::warn!(%error, "cannot keep the backup state of the account being removed");
        }
        match fs::remove_dir_all(&dir) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }

    /// `backups/<id>.json`, else the legacy `accounts/<id>/backup.json`; a missing file reads as
    /// not set up.
    pub(crate) fn load_backup(&self, id: &str) -> Result<BackupState> {
        if let Some(state) = read_json(&self.backup_file(id)?)? {
            return Ok(state);
        }
        Ok(read_json(&self.account_dir(id)?.join(LEGACY_BACKUP_FILE))?.unwrap_or_default())
    }

    /// Only while the account is logged in: a run finishing after a log out records nothing.
    pub(crate) fn save_backup(&self, id: &str, state: &BackupState) -> Result<()> {
        let bytes = serde_json::to_vec(state)?;
        let dir = self.account_dir(id)?;
        let path = self.backup_file(id)?;
        let _writes = self.lock_writes();
        if !dir.is_dir() {
            return Err(Error::LoggedOut);
        }
        write_atomic(&path, &bytes)?;
        match fs::remove_file(dir.join(LEGACY_BACKUP_FILE)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }

    /// Keeps an unfinished upgrade's token (its new key under the user key) past a log out: the
    /// server may hold rows under that key, and only this copy opens them.
    pub(crate) fn keep_upgrade_token(&self, id: &str, token: &V2UpgradeToken) -> Result<()> {
        let path = self.upgrade_file(id)?;
        let bytes = serde_json::to_vec(token)?;
        let _writes = self.lock_writes();
        create_private_dir(&self.root.join(UPGRADES_DIR))?;
        write_atomic(&path, &bytes)?;
        Ok(())
    }

    pub(crate) fn kept_upgrade_token(&self, id: &str) -> Result<Option<V2UpgradeToken>> {
        read_json(&self.upgrade_file(id)?)
    }

    /// Once the account record holds the token again, or it opens nothing.
    pub(crate) fn forget_upgrade_token(&self, id: &str) -> Result<()> {
        let path = self.upgrade_file(id)?;
        let _writes = self.lock_writes();
        match fs::remove_file(&path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error.into()),
            _ => Ok(()),
        }
    }

    fn upgrade_file(&self, id: &str) -> Result<PathBuf> {
        self.account_dir(id)?;
        Ok(self.root.join(UPGRADES_DIR).join(format!("{id}.json")))
    }

    fn backup_file(&self, id: &str) -> Result<PathBuf> {
        self.account_dir(id)?;
        Ok(self.root.join(BACKUPS_DIR).join(format!("{id}.json")))
    }

    /// `accounts/<id>/tmp`, for attachment transfers; wiped with the account.
    /// Created under the write lock and without parents, so a transfer racing a log out cannot
    /// bring the removed account directory back.
    pub(crate) fn temp_dir(&self, id: &str) -> Result<PathBuf> {
        let temp = self.account_dir(id)?.join(TEMP_DIR);
        let _writes = self.lock_writes();
        match create_private_child_dir(&temp) {
            Ok(()) => Ok(temp),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err(Error::LoggedOut),
            Err(error) => Err(error.into()),
        }
    }
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(serde_json::from_slice(&bytes)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Writes next to the target and renames over it, so a crash leaves either the old or the new
/// file. The directory must already exist.
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::other("cache path has no parent directory"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::other("cache path has no file name"))?
        .to_string_lossy();
    let temp = dir.join(format!(".{name}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let result = write_new_private(&temp, bytes).and_then(|()| fs::rename(&temp, path));
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn write_new_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = private_options().open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

pub(crate) fn create_private_file(path: &Path) -> io::Result<File> {
    private_options().open(path)
}

#[cfg(unix)]
fn private_options() -> OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    options
}

#[cfg(not(unix))]
fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    options
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    // `create` leaves an existing directory's mode alone.
    let mode = fs::metadata(path)?.permissions().mode() & 0o777;
    if mode != 0o700 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

/// Like [`create_private_dir`] but fails with `NotFound` when the parent is gone.
fn create_private_child_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    let builder = {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder
    };
    #[cfg(not(unix))]
    let builder = fs::DirBuilder::new();
    match builder.create(path) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists && path.is_dir() => Ok(()),
        other => other,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn temp_root() -> PathBuf {
        std::env::temp_dir().join(format!("vk-vault-test-{}", uuid::Uuid::new_v4().simple()))
    }

    const ID: &str = "3bef05d6-9070-48b4-b320-a5d425eec9fd";

    fn record() -> AccountRecord {
        AccountRecord {
            id: ID.into(),
            server: Url::parse("https://vault.example.com").unwrap(),
            email: "a@example.com".into(),
            kdf: KdfRecord {
                kind: 0,
                iterations: 600_000,
                memory_mib: None,
                parallelism: None,
            },
            key: "2.a|b|c".into(),
            private_key: None,
            settings: serde_json::Value::Null,
            pin_unlock: false,
            account_keys: None,
            verified: KnownState::default(),
            upgrade_token: None,
            upgraded_at: None,
            unconfirmed_key: None,
        }
    }

    #[cfg(unix)]
    fn mode(path: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn account_round_trip_with_private_modes() {
        let root = temp_root();
        let store = Store::open(root.clone()).unwrap();
        store.create_account(&record()).unwrap();
        let loaded = store.load_account(ID).unwrap().unwrap();
        assert_eq!(loaded.email, "a@example.com");
        assert_eq!(loaded.kdf.iterations, 600_000);

        #[cfg(unix)]
        {
            assert_eq!(mode(&root), 0o700);
            assert_eq!(mode(&root.join("accounts").join(ID)), 0o700);
            assert_eq!(
                mode(&root.join("accounts").join(ID).join("account.json")),
                0o600
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    fn backup_with_password() -> BackupState {
        BackupState {
            password: Some("2.iv|data|mac".to_owned()),
            ..BackupState::default()
        }
    }

    #[test]
    fn signing_back_in_finds_the_backup_password_kept_at_log_out() {
        let root = temp_root();
        let store = Store::open(root.clone()).unwrap();
        store.create_account(&record()).unwrap();
        store.save_backup(ID, &backup_with_password()).unwrap();

        store.remove_account(ID).unwrap();
        assert!(!root.join("accounts").join(ID).exists());
        assert!(
            matches!(
                store.save_backup(ID, &BackupState::default()),
                Err(Error::LoggedOut)
            ),
            "a run finishing after the log out records nothing"
        );
        store.create_account(&record()).unwrap();

        let kept = store.load_backup(ID).unwrap();
        assert_eq!(kept.password.as_deref(), Some("2.iv|data|mac"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_backup_password_in_the_old_place_survives_the_log_out() {
        let root = temp_root();
        let store = Store::open(root.clone()).unwrap();
        store.create_account(&record()).unwrap();
        let legacy = root.join("accounts").join(ID).join("backup.json");
        fs::write(
            &legacy,
            serde_json::to_vec(&backup_with_password()).unwrap(),
        )
        .unwrap();
        assert_eq!(
            store.load_backup(ID).unwrap().password.as_deref(),
            Some("2.iv|data|mac")
        );

        store.remove_account(ID).unwrap();
        store.create_account(&record()).unwrap();

        let kept = store.load_backup(ID).unwrap();
        assert_eq!(kept.password.as_deref(), Some("2.iv|data|mac"));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn saving_the_backup_state_drops_the_old_copy() {
        let root = temp_root();
        let store = Store::open(root.clone()).unwrap();
        store.create_account(&record()).unwrap();
        let legacy = root.join("accounts").join(ID).join("backup.json");
        fs::write(
            &legacy,
            serde_json::to_vec(&backup_with_password()).unwrap(),
        )
        .unwrap();

        store.save_backup(ID, &BackupState::default()).unwrap();

        assert!(!legacy.exists());
        assert_eq!(store.load_backup(ID).unwrap().password, None);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn later_writes_never_recreate_a_removed_account() {
        let root = temp_root();
        let store = Store::open(root.clone()).unwrap();
        store.create_account(&record()).unwrap();
        store.remove_account(ID).unwrap();
        store.remove_account(ID).unwrap();

        assert!(store.save_account(&record()).is_err());
        assert!(store.save_vault_locked(ID, b"{}").is_err());
        assert!(matches!(store.temp_dir(ID), Err(Error::LoggedOut)));
        assert!(!root.join("accounts").join(ID).exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_transfer_racing_a_log_out_does_not_recreate_the_account() {
        let root = temp_root();
        let store = std::sync::Arc::new(Store::open(root.clone()).unwrap());
        store.create_account(&record()).unwrap();
        let writes = store.lock_writes();
        let transfer = {
            let store = std::sync::Arc::clone(&store);
            std::thread::spawn(move || store.temp_dir(ID).map(|_| ()))
        };
        // Log out's removal runs under the same lock; give the transfer time to reach its mkdir.
        std::thread::sleep(std::time::Duration::from_millis(100));
        fs::remove_dir_all(root.join("accounts").join(ID)).unwrap();
        drop(writes);

        assert!(matches!(transfer.join().unwrap(), Err(Error::LoggedOut)));
        assert!(!root.join("accounts").join(ID).exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn temp_dir_is_private_and_reusable() {
        let root = temp_root();
        let store = Store::open(root.clone()).unwrap();
        store.create_account(&record()).unwrap();
        let first = store.temp_dir(ID).unwrap();
        assert_eq!(store.temp_dir(ID).unwrap(), first);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&first).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn non_uuid_ids_are_rejected_before_touching_the_disk() {
        let store = Store::open(temp_root()).unwrap();
        for id in ["../../etc", "", "a/b", "3bef05d6"] {
            assert!(store.account_dir(id).is_err(), "{id}");
        }
        fs::remove_dir_all(&store.root).unwrap();
    }

    #[test]
    fn a_vault_cache_without_the_current_format_is_reported_incomplete() {
        let root = temp_root();
        let store = Store::open(root.clone()).unwrap();
        store.create_account(&record()).unwrap();
        assert!(store.load_vault(ID).unwrap().is_none());
        let profile = r#""profile": {"id": "u1", "email": "a@example.com", "key": null}"#;

        store
            .save_vault_locked(ID, format!("{{{profile}}}").as_bytes())
            .unwrap();
        let old = store.load_vault(ID).unwrap().unwrap();
        assert!(!old.complete);
        assert_eq!(old.sync.profile.id, "u1");

        store
            .save_vault_locked(ID, format!(r#"{{"cacheFormat": 2, {profile}}}"#).as_bytes())
            .unwrap();
        assert!(store.load_vault(ID).unwrap().unwrap().complete);

        store.save_vault_locked(ID, b"{not json").unwrap();
        assert!(matches!(store.load_vault(ID), Err(Error::Cache(_))));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_files_read_as_none_and_garbage_as_cache_errors() {
        let root = temp_root();
        let store = Store::open(root.clone()).unwrap();
        assert!(store.load_account(ID).unwrap().is_none());
        assert_eq!(store.load_index().unwrap(), AccountsIndex::default());

        fs::write(root.join("accounts.json"), b"{not json").unwrap();
        assert!(matches!(store.load_index(), Err(Error::Cache(_))));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn atomic_write_replaces_content_and_leaves_no_temp_files() {
        let root = temp_root();
        let store = Store::open(root.clone()).unwrap();
        let path = root.join("file.json");
        write_atomic(&path, b"one").unwrap();
        write_atomic(&path, b"two").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"two");
        let names: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(
            names
                .iter()
                .all(|name| !name.to_ascii_lowercase().ends_with(".tmp")),
            "{names:?}"
        );
        #[cfg(unix)]
        assert_eq!(mode(&path), 0o600);
        assert!(write_atomic(&root.join("missing").join("x.json"), b"x").is_err());
        drop(store);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn index_keeps_most_recent_first_and_matches_logins_loosely() {
        let entry = |id: &str, email: &str| IndexEntry {
            id: id.into(),
            server: Url::parse("https://vault.example.com/").unwrap(),
            email: email.into(),
        };
        let mut index = AccountsIndex::default();
        index.touch(entry("a", "a@example.com"));
        index.touch(entry("b", "b@example.com"));
        index.touch(entry("a", "a@example.com"));
        let ids: Vec<_> = index.accounts.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["a", "b"]);

        let server = Url::parse("https://vault.example.com").unwrap();
        assert_eq!(
            index
                .find_by_login(&server, " B@Example.com")
                .map(|e| e.id.as_str()),
            Some("b")
        );
        let other = Url::parse("https://other.example.com").unwrap();
        assert!(index.find_by_login(&other, "b@example.com").is_none());

        index.remove("a");
        assert!(index.find("a").is_none());
        assert!(index.find("b").is_some());
    }

    #[test]
    fn kdf_record_converts_from_prelogin_and_validates() {
        let prelogin = PreloginResponse {
            kdf: 1,
            kdf_iterations: 3,
            kdf_memory: Some(64),
            kdf_parallelism: Some(4),
        };
        let record = KdfRecord::from_prelogin(&prelogin);
        assert!(matches!(record.to_kdf().unwrap(), Kdf::Argon2id { .. }));
        let broken = KdfRecord { kind: 7, ..record };
        assert!(matches!(broken.to_kdf(), Err(Error::Crypto(_))));
    }

    #[test]
    fn weaker_kdfs_are_recognised() {
        let pbkdf2 = |iterations| KdfRecord {
            kind: 0,
            iterations,
            memory_mib: None,
            parallelism: None,
        };
        let argon2 = |iterations, memory| KdfRecord {
            kind: 1,
            iterations,
            memory_mib: Some(memory),
            parallelism: Some(4),
        };
        // Bitwarden defaults: PBKDF2 600 000 iterations; Argon2id 3 passes, 64 MiB, 4 lanes.
        assert!(pbkdf2(5_000).is_weaker_than(&pbkdf2(600_000)));
        assert!(!pbkdf2(600_000).is_weaker_than(&pbkdf2(600_000)));
        assert!(!pbkdf2(700_000).is_weaker_than(&pbkdf2(600_000)));
        assert!(argon2(2, 64).is_weaker_than(&argon2(3, 64)));
        assert!(argon2(3, 16).is_weaker_than(&argon2(3, 64)));
        assert!(!argon2(3, 64).is_weaker_than(&argon2(3, 64)));
        let fewer_lanes = KdfRecord {
            parallelism: Some(1),
            ..argon2(3, 64)
        };
        assert!(!fewer_lanes.is_weaker_than(&argon2(3, 64)));
        assert!(pbkdf2(2_000_000).is_weaker_than(&argon2(3, 64)));
        assert!(!argon2(2, 16).is_weaker_than(&pbkdf2(600_000)));
    }
}
