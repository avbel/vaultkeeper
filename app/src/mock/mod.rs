//! In-memory `VaultService` for `--mock` and the UI tests.
//!
//! Master password for every mock account: [`MOCK_MASTER_PASSWORD`]. Emails containing "2fa" ask
//! for a second factor ([`MOCK_2FA_CODE`]), emails containing "key" for a security key (the
//! [`MockSecurityKey`], or the code); emails containing "newdevice" ask for a device OTP
//! ([`MOCK_DEVICE_CODE`]). Server hosts containing "unreachable" fail like a dead network and
//! hosts containing "notbitwarden" answer like a non-Bitwarden server.

mod data;
mod emergency;
mod fake;
mod report;
mod security_key;
mod sends;
mod service;
mod state;

use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::sync::watch;
use url::Url;
use vk_vault::model::{BatchAction, ItemDraft, ItemId};

pub use fake::{MockGenerator, MockSshKeys, Prng};
pub use security_key::{MOCK_KEY_ID, MOCK_KEY_PIN, MockSecurityKey};

use data::AccountData;

pub const MOCK_MASTER_PASSWORD: &str = "mock";

/// The user key the mock vault accepts in `unlock_with_user_key` for `account_id`, so `--mock`
/// can pre-enrol Touch ID.
#[must_use]
pub fn mock_user_key(account_id: &str) -> zeroize::Zeroizing<Vec<u8>> {
    zeroize::Zeroizing::new(format!("mock-user-key:{account_id}").into_bytes())
}
pub const MOCK_2FA_CODE: &str = "123456";
/// A mock restore of a file whose name contains "protected" needs this password.
pub const MOCK_BACKUP_PASSWORD: &str = "backup";
/// The Duo prompt the mock offers to emails with "duo", and the `code|state` it accepts.
pub const MOCK_DUO_AUTH_URL: &str =
    "https://api-mock.duosecurity.com/oauth/v1/authorize?client_id=mock&request=mock";
pub const MOCK_DUO_ANSWER: &str = "mock-duo-code|mock-duo-state";
/// What the mock's server probe reports, like Vaultwarden's `/api/version`.
pub const MOCK_SERVER_VERSION: &str = "1.38.0";
pub const MOCK_DEVICE_CODE: &str = "654321";
/// The PIN the mock accepts once one is set; any PIN of 4 or more characters can be set.
pub const MOCK_PIN: &str = "2468";
/// The phrase "Log in with device" shows; the mock approves on the second poll. An email with
/// "unknown" is refused as a device the server does not know.
pub const MOCK_FINGERPRINT: &str = "turban-deftly-anime-chatroom-unselfish";

/// Calls with side effects, recorded so tests can assert what the UI asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MockCall {
    Save {
        id: Option<ItemId>,
        name: String,
    },
    SaveClone {
        source: ItemId,
        name: String,
    },
    AssignCollections {
        id: ItemId,
        organization_id: String,
        collection_ids: Vec<Arc<str>>,
    },
    Trash(ItemId),
    Restore(ItemId),
    Archive(ItemId),
    Unarchive(ItemId),
    DeletePermanently(ItemId),
    EmptyTrash,
    Batch {
        ids: Vec<ItemId>,
        action: BatchAction,
    },
    Download {
        item: ItemId,
        attachment: String,
        dest: PathBuf,
    },
    Upload {
        item: ItemId,
        source: PathBuf,
    },
    DeleteAttachment {
        item: ItemId,
        attachment: String,
    },
    CreateFolder(String),
    RenameFolder {
        id: String,
        name: String,
    },
    DeleteFolder(String),
    SaveSend {
        id: Option<Arc<str>>,
        name: String,
    },
    CreateFileSend {
        name: String,
        source: PathBuf,
    },
    DeleteSend(String),
    RemoveSendPassword(String),
    SwitchAccount(String),
    BeginAddAccount,
    AnswerAuthRequest {
        id: String,
        approve: bool,
    },
    /// `action` is the request's name and `target` its grant id (the email for an invite);
    /// the new password and invitation token are never recorded.
    Emergency {
        action: &'static str,
        target: Option<String>,
    },
    Logout,
    UpgradeEncryption,
    /// The passwords themselves are never recorded.
    ChangeMasterPassword {
        hint: String,
    },
    RequestPasswordHint {
        server: String,
        email: String,
    },
    Sync,
    PasswordReport {
        exposed: bool,
        site_breaches: bool,
    },
    Login {
        server: String,
        email: String,
    },
    /// The passwords themselves are never recorded.
    SetBackupPassword {
        set: bool,
    },
    Backup {
        folder: PathBuf,
        export: bool,
    },
    RestoreBackup {
        file: PathBuf,
    },
}

#[derive(Debug, Clone)]
pub struct MockConfig {
    /// Delay added to every async operation; zero in tests.
    pub latency: Duration,
    pub offline: bool,
    /// Start with the first account already unlocked.
    pub unlocked: bool,
}

impl Default for MockConfig {
    fn default() -> Self {
        Self {
            latency: Duration::from_millis(250),
            offline: false,
            unlocked: false,
        }
    }
}

struct Account {
    id: Arc<str>,
    server: Url,
    email: Arc<str>,
    logged_in: bool,
    last_used: u64,
    data: AccountData,
    /// The PIN set in Settings, and the wrong tries since the last right one.
    pin: Option<String>,
    pin_failures: u8,
    backup: vk_vault::model::BackupStatus,
    /// Upgraded to V2 encryption from Settings.
    upgraded: bool,
}

/// A "Log in with device" waiting for approval, and how often it was polled.
struct DeviceLogin {
    server: Url,
    email: String,
    polls: u8,
}

struct Inner {
    accounts: Vec<Account>,
    active: Option<usize>,
    unlocked: bool,
    /// `begin_add_account` was called: state is `LoggedOut` until the next login.
    adding: bool,
    clock: u64,
    next_id: u64,
    device_login: Option<DeviceLogin>,
    auth_requests: Vec<vk_vault::model::AuthRequestView>,
    emergency: emergency::MockEmergency,
}

pub struct MockVault {
    inner: Mutex<Inner>,
    offline: AtomicBool,
    /// The server refuses new folders, for tests of a failed create.
    refuse_folders: AtomicBool,
    /// The vault locks during the next password changes, which get no answer.
    lose_password_changes: AtomicBool,
    latency: Duration,
    changes: watch::Sender<u64>,
    calls: Mutex<Vec<MockCall>>,
    last_saved: Mutex<Option<ItemDraft>>,
    last_sync: Mutex<Option<std::time::SystemTime>>,
    searches: AtomicUsize,
    site_list: Mutex<MockSiteList>,
    /// Of every account; [`MOCK_MASTER_PASSWORD`] until it is changed.
    master_password: Mutex<String>,
}

/// What the mock's breached-sites list looks like to a report.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MockSiteList {
    #[default]
    Fresh,
    /// A refresh failed and the copy of that day was used.
    Stale(&'static str),
    /// No copy could be had.
    Missing,
}

fn account(id: &str, server: &str, email: &str, logged_in: bool, data: AccountData) -> Account {
    Account {
        id: Arc::from(id),
        server: Url::parse(server).unwrap_or_else(|_| unreachable_url()),
        email: Arc::from(email),
        logged_in,
        last_used: 0,
        data,
        pin: None,
        pin_failures: 0,
        upgraded: false,
        backup: vk_vault::model::BackupStatus::default(),
    }
}

fn unreachable_url() -> Url {
    Url::parse("https://invalid.example").expect("static URL parses")
}

impl MockVault {
    /// Three accounts: alice (≈400 items, active), bob (locked, small vault), carol (logged out).
    #[must_use]
    pub fn new(config: &MockConfig) -> Self {
        let accounts = vec![
            account(
                "acc-alice",
                "https://vault.example.com",
                "alice@example.com",
                true,
                data::alice(),
            ),
            account(
                "acc-bob",
                "https://vault.work.example.org",
                "bob@work.example.org",
                true,
                data::bob(),
            ),
            account(
                "acc-carol",
                "http://192.168.1.10:8000",
                "carol@home.example.net",
                false,
                AccountData::default(),
            ),
        ];
        Self {
            inner: Mutex::new(Inner {
                accounts,
                active: Some(0),
                unlocked: config.unlocked,
                adding: false,
                // Above the seeded MRU ranks in `data::seed_mru`.
                clock: 10_000,
                next_id: 0,
                device_login: None,
                auth_requests: Vec::new(),
                emergency: emergency::MockEmergency::default(),
            }),
            offline: AtomicBool::new(config.offline),
            refuse_folders: AtomicBool::new(false),
            lose_password_changes: AtomicBool::new(false),
            latency: config.latency,
            changes: watch::channel(0).0,
            calls: Mutex::new(Vec::new()),
            last_saved: Mutex::new(None),
            last_sync: Mutex::new(None),
            searches: AtomicUsize::new(0),
            site_list: Mutex::new(MockSiteList::default()),
            master_password: Mutex::new(MOCK_MASTER_PASSWORD.to_owned()),
        }
    }

    /// Another device asks to log in; listed while unlocked, like the real vault's.
    pub fn add_auth_request(&self, request: vk_vault::model::AuthRequestView) {
        self.guard().auth_requests.push(request);
        self.bump();
    }

    pub fn set_site_list(&self, list: MockSiteList) {
        *self
            .site_list
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = list;
    }

    fn site_list(&self) -> MockSiteList {
        *self
            .site_list
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set_offline(&self, offline: bool) {
        self.offline.store(offline, Ordering::SeqCst);
        self.bump();
    }

    pub fn lose_password_changes(&self) {
        self.lose_password_changes.store(true, Ordering::SeqCst);
    }

    pub fn refuse_folders(&self, refuse: bool) {
        self.refuse_folders.store(refuse, Ordering::SeqCst);
    }

    #[must_use]
    pub fn calls(&self) -> Vec<MockCall> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// How many `search` calls were made, to check what a refresh costs.
    #[must_use]
    pub fn searches(&self) -> usize {
        self.searches.load(Ordering::SeqCst)
    }

    /// The draft passed to the most recent `save`.
    #[must_use]
    pub fn last_saved(&self) -> Option<ItemDraft> {
        self.last_saved
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Another device renames `id`: its revision moves on and the change is announced like a
    /// websocket sync, so a draft read before is now stale.
    pub fn edit_elsewhere(&self, id: &ItemId, name: &str) -> vk_vault::Result<()> {
        {
            let mut inner = self.guard();
            let revision = format!("mock-rev-{}", inner.tick());
            let item = inner.item_mut(id)?;
            let draft = ItemDraft {
                name: name.to_owned(),
                revision_date: Some(Arc::from(revision)),
                ..item.draft.clone()
            };
            let (editable, deleted, last_used) =
                (item.summary.editable, item.summary.deleted, item.last_used);
            *item = data::MockItem::new(id, draft, editable, deleted);
            item.last_used = last_used;
        }
        self.bump();
        Ok(())
    }

    /// Every item name of the account with this email, for leak checks in tests.
    #[must_use]
    pub fn item_names(&self, email: &str) -> Vec<String> {
        self.guard()
            .accounts
            .iter()
            .filter(|account| account.email.as_ref() == email)
            .flat_map(|account| {
                account
                    .data
                    .items
                    .iter()
                    .map(|item| item.summary.name.to_string())
            })
            .collect()
    }

    fn guard(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn record(&self, call: MockCall) {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(call);
    }

    fn bump(&self) {
        self.changes.send_modify(|version| *version += 1);
    }

    async fn delay(&self) {
        if !self.latency.is_zero() {
            tokio::time::sleep(self.latency).await;
        }
    }
}
