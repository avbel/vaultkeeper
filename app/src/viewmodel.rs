//! Pure mappings from vault types to what the Slint views display.

use std::{borrow::Cow, time::SystemTime};

use chrono::{DateTime, Local, NaiveDateTime};
use slint::SharedString;
use url::Url;
use vk_vault::{
    Error,
    model::{AccountView, CopyField, ItemKind, ItemSummary, RecordKind, SessionState},
};

use crate::ui::{AccountRow, RowData};

/// Order of the "+ New" menu in `manager.slint`, which lists "Send" after them.
pub const NEW_KINDS: [ItemKind; 8] = [
    ItemKind::Login,
    ItemKind::SecureNote,
    ItemKind::Card,
    ItemKind::Identity,
    ItemKind::SshKey,
    ItemKind::Record(RecordKind::BankAccount),
    ItemKind::Record(RecordKind::DriversLicense),
    ItemKind::Record(RecordKind::Passport),
];

/// ⌘1…⌘5 per the keyboard spec: login, card, identity, note, SSH key.
pub const SHORTCUT_KINDS: [ItemKind; 5] = [
    ItemKind::Login,
    ItemKind::Card,
    ItemKind::Identity,
    ItemKind::SecureNote,
    ItemKind::SshKey,
];

#[must_use]
pub const fn kind_code(kind: ItemKind) -> i32 {
    match kind {
        ItemKind::Login => 0,
        ItemKind::SecureNote => 1,
        ItemKind::Card => 2,
        ItemKind::Identity => 3,
        ItemKind::SshKey => 4,
        ItemKind::Unsupported(_) => 5,
        ItemKind::Record(RecordKind::BankAccount) => 7,
        ItemKind::Record(RecordKind::DriversLicense) => 8,
        ItemKind::Record(RecordKind::Passport) => 9,
    }
}

#[must_use]
pub const fn kind_label(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Login => "Login",
        ItemKind::SecureNote => "Secure note",
        ItemKind::Card => "Card",
        ItemKind::Identity => "Identity",
        ItemKind::SshKey => "SSH key",
        ItemKind::Record(RecordKind::BankAccount) => "Bank account",
        ItemKind::Record(RecordKind::DriversLicense) => "Driver's license",
        ItemKind::Record(RecordKind::Passport) => "Passport",
        ItemKind::Unsupported(_) => "Unsupported item",
    }
}

/// Record fields take codes 20..80, a block of `RECORD_STRIDE` per kind; 11 is the Send link and
/// 99 a detail field's own value.
const RECORD_BASE: i32 = 20;
const RECORD_STRIDE: i32 = 20;
const CUSTOM_BASE: i32 = 100;

const fn record_slot(kind: RecordKind) -> i32 {
    match kind {
        RecordKind::BankAccount => 0,
        RecordKind::DriversLicense => 1,
        RecordKind::Passport => 2,
    }
}

fn record_code(kind: RecordKind, index: usize) -> i32 {
    match i32::try_from(index) {
        Ok(index) if index < RECORD_STRIDE => {
            RECORD_BASE + record_slot(kind) * RECORD_STRIDE + index
        }
        _ => -1,
    }
}

fn record_field(code: i32) -> Option<CopyField> {
    let offset = code.checked_sub(RECORD_BASE)?;
    let kind = *RecordKind::ALL.get(usize::try_from(offset / RECORD_STRIDE).ok()?)?;
    let index = usize::try_from(offset % RECORD_STRIDE).ok()?;
    (index < kind.fields().len()).then_some(CopyField::Record(kind, index))
}

#[must_use]
pub fn copy_code(field: CopyField) -> i32 {
    match field {
        CopyField::Username => 0,
        CopyField::Password => 1,
        CopyField::Totp => 2,
        CopyField::Uri => 3,
        CopyField::Notes => 4,
        CopyField::CardNumber => 5,
        CopyField::CardCode => 6,
        CopyField::Email => 7,
        CopyField::Phone => 8,
        CopyField::SshPublicKey => 9,
        CopyField::SshPrivateKey => 10,
        CopyField::Record(kind, index) => record_code(kind, index),
        CopyField::Custom(index) => {
            CUSTOM_BASE.saturating_add(i32::try_from(index).unwrap_or(i32::MAX - CUSTOM_BASE))
        }
    }
}

#[must_use]
pub fn copy_field(code: i32) -> Option<CopyField> {
    Some(match code {
        0 => CopyField::Username,
        1 => CopyField::Password,
        2 => CopyField::Totp,
        3 => CopyField::Uri,
        4 => CopyField::Notes,
        5 => CopyField::CardNumber,
        6 => CopyField::CardCode,
        7 => CopyField::Email,
        8 => CopyField::Phone,
        9 => CopyField::SshPublicKey,
        10 => CopyField::SshPrivateKey,
        code if (RECORD_BASE..CUSTOM_BASE).contains(&code) => record_field(code)?,
        code if code >= CUSTOM_BASE => CopyField::Custom(usize::try_from(code - CUSTOM_BASE).ok()?),
        _ => return None,
    })
}

#[must_use]
pub fn copy_label(field: CopyField) -> Cow<'static, str> {
    let label = match field {
        CopyField::Username => "username",
        CopyField::Password => "password",
        CopyField::Totp => "TOTP",
        CopyField::Uri => "URI",
        CopyField::Notes => "notes",
        CopyField::CardNumber => "card number",
        CopyField::CardCode => "security code",
        CopyField::Email => "email",
        CopyField::Phone => "phone",
        CopyField::SshPublicKey => "public key",
        CopyField::SshPrivateKey => "private key",
        CopyField::Custom(_) => "field",
        CopyField::Record(kind, index) => {
            return kind
                .fields()
                .get(index)
                .map_or(Cow::Borrowed("field"), |field| in_sentence(field.label));
        }
    };
    Cow::Borrowed(label)
}

/// "Account number" → "account number"; an acronym such as "IBAN" or "PIN" keeps its case.
fn in_sentence(label: &'static str) -> Cow<'static, str> {
    let first_word = label.split(' ').next().unwrap_or_default();
    if first_word.chars().all(|c| c.is_ascii_uppercase()) {
        return Cow::Borrowed(label);
    }
    let mut chars = label.chars();
    chars.next().map_or(Cow::Borrowed(label), |first| {
        Cow::Owned(first.to_lowercase().chain(chars).collect())
    })
}

/// A record row's two copy buttons, by the official field names.
fn record_buttons(kind: RecordKind) -> [Option<CopyField>; 2] {
    let keys = match kind {
        RecordKind::BankAccount => ["accountNumber", "routingNumber"],
        RecordKind::DriversLicense => ["licenseNumber", "expirationDate"],
        RecordKind::Passport => ["passportNumber", "expirationDate"],
    };
    keys.map(|key| {
        kind.index_of(key)
            .map(|index| CopyField::Record(kind, index))
    })
}

/// The two always-visible copy buttons of a list row.
#[must_use]
pub fn row_buttons(item: &ItemSummary) -> [Option<CopyField>; 2] {
    match item.kind {
        ItemKind::Login => [
            (!item.subtitle.is_empty()).then_some(CopyField::Username),
            item.has_password.then_some(CopyField::Password),
        ],
        ItemKind::Card => [Some(CopyField::CardNumber), Some(CopyField::CardCode)],
        ItemKind::Identity => [Some(CopyField::Email), Some(CopyField::Phone)],
        ItemKind::SshKey => [
            Some(CopyField::SshPublicKey),
            Some(CopyField::SshPrivateKey),
        ],
        ItemKind::SecureNote => [Some(CopyField::Notes), None],
        ItemKind::Record(kind) => record_buttons(kind),
        ItemKind::Unsupported(_) => [None, None],
    }
}

fn button(field: Option<CopyField>) -> (i32, SharedString) {
    field.map_or((-1, SharedString::new()), |field| {
        (
            copy_code(field),
            format!("Copy {}", copy_label(field)).into(),
        )
    })
}

#[must_use]
pub fn to_row(item: &ItemSummary, icon: Option<slint::Image>) -> RowData {
    let [first, second] = row_buttons(item);
    let (b1, b1_label) = button(first);
    let (b2, b2_label) = button(second);
    RowData {
        kind: kind_code(item.kind),
        name: item.name.as_ref().into(),
        subtitle: item.subtitle.as_ref().into(),
        favorite: item.favorite,
        reprompt: item.reprompt,
        b1,
        b2,
        b1_label,
        b2_label,
        has_totp: item.has_totp && item.kind == ItemKind::Login,
        auto_type: crate::autotype::can_auto_type(item),
        icon: icon.unwrap_or_default(),
        selectable: item.editable,
        ..RowData::default()
    }
}

/// `482913` → `482 913`, `12345678` → `1234 5678`; other lengths (Steam's 5 letters) unchanged.
#[must_use]
pub fn group_code(code: &str) -> String {
    let len = code.chars().count();
    if !(len == 6 || len == 8) || !code.is_ascii() {
        return code.to_owned();
    }
    let (left, right) = code.split_at(len / 2);
    format!("{left} {right}")
}

/// Decimal units, as Finder shows them.
#[must_use]
pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KB", "MB", "GB", "TB"];
    if bytes < 1000 {
        return format!("{bytes} B");
    }
    let mut value = bytes;
    let mut unit = 0;
    // Tenths of the unit, kept in integers to avoid float rounding surprises.
    let mut tenths = value / 100;
    while value >= 1_000_000 && unit < UNITS.len() - 1 {
        value /= 1000;
        unit += 1;
        tenths = value / 100;
    }
    format!("{}.{} {}", tenths / 10, tenths % 10, UNITS[unit])
}

#[must_use]
pub fn synced_text(seconds_ago: Option<u64>) -> String {
    match seconds_ago {
        None => "Not synced yet".to_owned(),
        Some(0..60) => "Synced just now".to_owned(),
        Some(seconds @ 60..3600) => format!("Synced {} min ago", seconds / 60),
        Some(seconds @ 3600..86_400) => format!("Synced {} h ago", seconds / 3600),
        Some(seconds) => format!("Synced {} d ago", seconds / 86_400),
    }
}

/// The tray menu's sync line. A clock time rather than "5 min ago": the menu is only rebuilt on
/// vault changes, so an age would go stale while it sits unchanged.
#[must_use]
pub fn tray_sync_label(
    last: Option<NaiveDateTime>,
    now: NaiveDateTime,
    failed: Option<&str>,
) -> String {
    if let Some(error) = failed {
        return format!("Sync failed: {error}");
    }
    match last {
        None => "Not synced yet".to_owned(),
        Some(last) => format!("Last synced {}", short_time(last, now)),
    }
}

/// A local time in few characters: `14:05` today, `3 Dec, 14:05` within a year, and with the
/// year when it is older.
#[must_use]
pub fn short_time(time: NaiveDateTime, now: NaiveDateTime) -> String {
    if time.date() == now.date() {
        time.format("%H:%M").to_string()
    } else if now.signed_duration_since(time).num_days() < 365 {
        time.format("%-d %b, %H:%M").to_string()
    } else {
        time.format("%-d %b %Y, %H:%M").to_string()
    }
}

#[must_use]
pub fn local_time(time: SystemTime) -> NaiveDateTime {
    DateTime::<Local>::from(time).naive_local()
}

#[must_use]
pub fn status_line(
    seconds_since_sync: Option<u64>,
    offline: bool,
    items: usize,
    ssh_keys: Option<usize>,
) -> String {
    let sync = if offline {
        "Offline — cached vault".to_owned()
    } else {
        synced_text(seconds_since_sync)
    };
    let items = if items == 1 {
        "1 item".to_owned()
    } else {
        format!("{items} items")
    };
    match ssh_keys {
        Some(1) => format!("{sync} · {items} · SSH agent: 1 key"),
        Some(keys) => format!("{sync} · {items} · SSH agent: {keys} keys"),
        None => format!("{sync} · {items} · SSH agent off"),
    }
}

#[must_use]
pub fn error_text(error: &Error) -> String {
    match error {
        Error::Locked => "The vault is locked".to_owned(),
        Error::LoggedOut => "Not logged in".to_owned(),
        Error::InvalidPassword => "Wrong master password".to_owned(),
        Error::NotFound => "Item not found".to_owned(),
        Error::NoSuchField => "Nothing to copy".to_owned(),
        Error::ReadOnly => "This item is read-only".to_owned(),
        Error::Api(api) => api_error_text(api),
        Error::Crypto(_) => "Decryption failed".to_owned(),
        Error::Gen(error) => error.to_string(),
        Error::Io(error) => format!("Storage error: {error}"),
        Error::Cache(_) => "The local cache is damaged; sync again".to_owned(),
        Error::Offline => vk_vault::OFFLINE_MESSAGE.to_owned(),
        Error::Conflict => vk_vault::CONFLICT_MESSAGE.to_owned(),
        Error::KdfDowngrade => vk_vault::KDF_DOWNGRADE_MESSAGE.to_owned(),
        Error::InvalidPin { .. }
        | Error::PinUnavailable
        | Error::DeviceLogin(_)
        | Error::Emergency(_)
        | Error::Backup(_) => error.to_string(),
        Error::Logout(errors) => match errors.0.as_slice() {
            [only] => format!("Logged out, but one step failed: {}", error_text(only)),
            steps => format!("Logged out, but {} steps failed", steps.len()),
        },
    }
}

/// Error text for opening a file the user chose. Under the Landlock sandbox the kernel refuses
/// files outside its folders with a bare EACCES, which says nothing about why.
#[must_use]
pub fn file_error_text(error: &Error) -> String {
    sandboxed_file_error_text(
        error,
        cfg!(target_os = "linux") && vk_platform::sandbox::requested(),
    )
}

fn sandboxed_file_error_text(error: &Error, sandboxed: bool) -> String {
    match error {
        Error::Io(io) if sandboxed && io.kind() == std::io::ErrorKind::PermissionDenied => {
            SANDBOX_FILE_REFUSED.to_owned()
        }
        _ => error_text(error),
    }
}

const SANDBOX_FILE_REFUSED: &str = "Vaultkeeper's sandbox (VAULTKEEPER_LANDLOCK) can't read files outside its own folders: move the file to ~/.cache or restart without the sandbox";

fn api_error_text(error: &vk_api::Error) -> String {
    if error.is_offline() && !matches!(error, vk_api::Error::Server { .. }) {
        return CANT_REACH.to_owned();
    }
    match error {
        vk_api::Error::Http(_) | vk_api::Error::Io(_) => CANT_REACH.to_owned(),
        vk_api::Error::UntrustedUrl(host) => format!("Blocked a request to untrusted host {host}"),
        vk_api::Error::Tls(detail) => tls_text(detail),
        vk_api::Error::Decode(_) => NOT_COMPATIBLE.to_owned(),
        vk_api::Error::Url(_) => "Not a valid server URL".to_owned(),
        vk_api::Error::InvalidServerUrl(reason) => format!("Server URL refused: {reason}"),
        vk_api::Error::Server { message, .. } => message.clone(),
        vk_api::Error::Unauthorized => "Session expired; log in again".to_owned(),
    }
}

fn tls_text(detail: &str) -> String {
    format!("Secure connection failed: {detail}")
}

pub const CANT_REACH: &str = "Can't reach server";
pub const NOT_COMPATIBLE: &str = "Not a Bitwarden-compatible server";

/// Where a login failure is shown: under the server field or as the form's general error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginError {
    Server(String),
    General(String),
}

#[must_use]
pub fn login_error(error: &Error) -> LoginError {
    if error.is_offline() {
        return LoginError::Server(CANT_REACH.to_owned());
    }
    match error {
        Error::Api(vk_api::Error::Http(_) | vk_api::Error::Io(_)) => {
            LoginError::Server(CANT_REACH.to_owned())
        }
        Error::Api(
            vk_api::Error::Decode(_)
            | vk_api::Error::Server {
                status: 404 | 405, ..
            },
        ) => LoginError::Server(NOT_COMPATIBLE.to_owned()),
        Error::Api(vk_api::Error::Url(_)) => LoginError::Server("Not a valid URL".to_owned()),
        Error::Api(vk_api::Error::Tls(detail)) => LoginError::Server(tls_text(detail)),
        Error::InvalidPassword => LoginError::General("Wrong email or master password".to_owned()),
        other => LoginError::General(error_text(other)),
    }
}

/// The login screen's line under the server URL, and whether it is good news.
#[must_use]
pub fn probe_text(result: &vk_vault::Result<vk_vault::model::ServerProbe>) -> (String, bool) {
    match result {
        Ok(probe) => match server_software(probe) {
            Some(software) => (format!("Reachable · {software}"), true),
            None => ("Reachable".to_owned(), true),
        },
        Err(error) => (probe_error(error), false),
    }
}

/// The Settings line naming the account's server software, or why it is unknown.
#[must_use]
pub fn server_software_text(result: &vk_vault::Result<vk_vault::model::ServerProbe>) -> String {
    match result {
        Ok(probe) => server_software(probe).unwrap_or_else(|| "Unknown".to_owned()),
        Err(error) => probe_error(error),
    }
}

/// "Vaultwarden 1.37.5". A server with `/api/version` but no `/api/config` is a Vaultwarden
/// older than 1.28, so the name is filled in for it.
fn server_software(probe: &vk_vault::model::ServerProbe) -> Option<String> {
    match (&probe.software, &probe.version) {
        (Some(software), Some(version)) => Some(format!("{software} {version}")),
        (Some(software), None) => Some(software.clone()),
        (None, Some(version)) => Some(format!("Vaultwarden {version}")),
        (None, None) => None,
    }
}

fn probe_error(error: &Error) -> String {
    match login_error(error) {
        LoginError::Server(text) | LoginError::General(text) => text,
    }
}

#[must_use]
pub fn host(url: &Url) -> String {
    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_owned(),
        (None, _) => url.as_str().to_owned(),
    }
}

#[must_use]
pub fn initial(email: &str) -> String {
    email
        .chars()
        .next()
        .map_or_else(|| "?".to_owned(), |first| first.to_uppercase().collect())
}

/// Stable avatar colour per email; mid-saturation hues that read on light and dark surfaces.
#[must_use]
pub fn avatar_color(email: &str) -> slint::Color {
    const PALETTE: [(u8, u8, u8); 6] = [
        (0x3B, 0x82, 0xF6),
        (0x8B, 0x5C, 0xF6),
        (0x14, 0xB8, 0xA6),
        (0xF5, 0x9E, 0x0B),
        (0x22, 0xC5, 0x5E),
        (0xEC, 0x48, 0x99),
    ];
    let hash = email
        .to_lowercase()
        .bytes()
        .fold(0x811c_9dc5_u32, |hash, byte| {
            (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
        });
    let (red, green, blue) = PALETTE[usize::try_from(hash).unwrap_or(0) % PALETTE.len()];
    slint::Color::from_rgb_u8(red, green, blue)
}

#[must_use]
pub fn account_badge(account: &AccountView, state: &SessionState) -> &'static str {
    if !account.logged_in {
        return "logged out";
    }
    if account.active && matches!(state, SessionState::Unlocked { .. }) {
        return "";
    }
    "locked"
}

#[must_use]
pub fn account_rows(accounts: &[AccountView], state: &SessionState) -> Vec<AccountRow> {
    accounts
        .iter()
        .map(|account| AccountRow {
            email: account.email.as_ref().into(),
            host: host(&account.server).into(),
            initial: initial(&account.email).into(),
            color: avatar_color(&account.email),
            active: account.active,
            badge: account_badge(account, state).into(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use vk_vault::model::ItemId;

    use super::*;

    fn at(text: &str) -> NaiveDateTime {
        NaiveDateTime::parse_from_str(text, "%Y-%m-%d %H:%M").expect("a test time")
    }

    #[test]
    fn short_time_adds_the_date_on_another_day_and_the_year_after_a_year() {
        let now = at("2026-12-16 18:30");
        assert_eq!(short_time(at("2026-12-16 09:05"), now), "09:05");
        assert_eq!(short_time(at("2026-12-03 14:05"), now), "3 Dec, 14:05");
        assert_eq!(short_time(at("2025-12-17 14:05"), now), "17 Dec, 14:05");
        assert_eq!(
            short_time(at("2025-12-16 14:05"), now),
            "16 Dec 2025, 14:05"
        );
        assert_eq!(
            short_time(at("2026-12-17 08:00"), now),
            "17 Dec, 08:00",
            "a clock set back"
        );
    }

    #[test]
    fn tray_sync_label_shows_the_clock_time_and_the_date_on_another_day() {
        let now = at("2026-11-09 18:30");
        assert_eq!(tray_sync_label(None, now, None), "Not synced yet");
        assert_eq!(
            tray_sync_label(Some(at("2026-11-09 09:05")), now, None),
            "Last synced 09:05"
        );
        assert_eq!(
            tray_sync_label(Some(at("2026-11-08 23:59")), now, None),
            "Last synced 8 Nov, 23:59"
        );
        assert_eq!(
            tray_sync_label(
                Some(at("2026-11-09 09:05")),
                now,
                Some("Server unreachable")
            ),
            "Sync failed: Server unreachable"
        );
    }

    fn item(kind: ItemKind, subtitle: &str, has_password: bool, has_totp: bool) -> ItemSummary {
        ItemSummary {
            id: ItemId(Arc::from("id")),
            kind,
            name: Arc::from("GitHub"),
            subtitle: Arc::from(subtitle),
            favorite: true,
            folder_id: None,
            organization_id: None,
            primary_uri: None,
            has_password,
            has_totp,
            reprompt: false,
            deleted: false,
            archived: false,
            editable: true,
            view_password: true,
        }
    }

    #[test]
    fn copy_codes_round_trip_and_match_the_slint_table() {
        let fields = [
            (CopyField::Username, 0),
            (CopyField::Password, 1),
            (CopyField::Totp, 2),
            (CopyField::Uri, 3),
            (CopyField::Notes, 4),
            (CopyField::CardNumber, 5),
            (CopyField::CardCode, 6),
            (CopyField::Email, 7),
            (CopyField::Phone, 8),
            (CopyField::SshPublicKey, 9),
            (CopyField::SshPrivateKey, 10),
            (CopyField::Record(RecordKind::BankAccount, 0), 20),
            (CopyField::Record(RecordKind::DriversLicense, 3), 43),
            (CopyField::Record(RecordKind::Passport, 12), 72),
            (CopyField::Custom(0), 100),
            (CopyField::Custom(3), 103),
        ];
        for (field, code) in fields {
            assert_eq!(copy_code(field), code, "{field:?}");
            assert_eq!(copy_field(code), Some(field), "{code}");
        }
        assert_eq!(copy_field(-1), None);
        assert_eq!(copy_field(11), None);
        assert_eq!(copy_field(99), None);
        assert_eq!(copy_field(30), None, "past the bank account's fields");
        assert_eq!(copy_field(80), None, "no fourth record kind");
    }

    #[test]
    fn record_copy_labels_read_as_a_sentence() {
        let bank = RecordKind::BankAccount;
        let label = |key| {
            copy_label(CopyField::Record(
                bank,
                bank.index_of(key).expect("a field"),
            ))
        };
        assert_eq!(label("accountNumber"), "account number");
        assert_eq!(label("iban"), "IBAN");
        assert_eq!(label("swiftCode"), "SWIFT code");
    }

    #[test]
    fn send_follows_the_item_kinds_in_the_new_menu() {
        assert_eq!(
            usize::try_from(crate::send_view::NEW_SEND_INDEX).ok(),
            Some(NEW_KINDS.len())
        );
    }

    #[test]
    fn row_buttons_per_kind_follow_the_spec() {
        let login = item(ItemKind::Login, "octocat", true, true);
        assert_eq!(
            row_buttons(&login),
            [Some(CopyField::Username), Some(CopyField::Password)]
        );
        let no_user = item(ItemKind::Login, "", true, false);
        assert_eq!(row_buttons(&no_user), [None, Some(CopyField::Password)]);
        let card = item(ItemKind::Card, "Visa ····4242", false, false);
        assert_eq!(
            row_buttons(&card),
            [Some(CopyField::CardNumber), Some(CopyField::CardCode)]
        );
        let identity = item(ItemKind::Identity, "a@b.c", false, false);
        assert_eq!(
            row_buttons(&identity),
            [Some(CopyField::Email), Some(CopyField::Phone)]
        );
        let ssh = item(ItemKind::SshKey, "SHA256:x", false, false);
        assert_eq!(
            row_buttons(&ssh),
            [
                Some(CopyField::SshPublicKey),
                Some(CopyField::SshPrivateKey)
            ]
        );
        let note = item(ItemKind::SecureNote, "", false, false);
        assert_eq!(row_buttons(&note), [Some(CopyField::Notes), None]);
        let bank = RecordKind::BankAccount;
        assert_eq!(
            row_buttons(&item(ItemKind::Record(bank), "First Bank", false, false)),
            [
                Some(CopyField::Record(bank, 3)),
                Some(CopyField::Record(bank, 4))
            ]
        );
        let license = RecordKind::DriversLicense;
        assert_eq!(
            row_buttons(&item(ItemKind::Record(license), "", false, false)),
            [
                Some(CopyField::Record(license, 3)),
                Some(CopyField::Record(license, 9))
            ]
        );
        let passport = RecordKind::Passport;
        assert_eq!(
            row_buttons(&item(ItemKind::Record(passport), "", false, false)),
            [
                Some(CopyField::Record(passport, 6)),
                Some(CopyField::Record(passport, 12))
            ]
        );
        let other = item(ItemKind::Unsupported(9), "", false, false);
        assert_eq!(row_buttons(&other), [None, None]);
    }

    #[test]
    fn to_row_maps_fields() {
        let login = item(ItemKind::Login, "octocat", true, true);
        let row = to_row(&login, None);
        assert_eq!(row.name, "GitHub");
        assert_eq!(row.subtitle, "octocat");
        assert_eq!((row.b1, row.b2), (0, 1));
        assert_eq!(row.b1_label, "Copy username");
        assert_eq!(row.b2_label, "Copy password");
        assert!(row.has_totp);
        let card = to_row(&item(ItemKind::Card, "Visa", false, true), None);
        assert!(!card.has_totp, "only logins offer a TOTP copy button");
        assert_eq!(card.kind, 2);
    }

    #[test]
    fn groups_totp_codes() {
        assert_eq!(group_code("482913"), "482 913");
        assert_eq!(group_code("12345678"), "1234 5678");
        assert_eq!(group_code("2BX7P"), "2BX7P");
        assert_eq!(group_code(""), "");
    }

    #[test]
    fn human_sizes_use_decimal_units() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(999), "999 B");
        assert_eq!(human_size(1000), "1.0 KB");
        assert_eq!(human_size(1234), "1.2 KB");
        assert_eq!(human_size(999_999), "999.9 KB");
        assert_eq!(human_size(2_500_000), "2.5 MB");
        assert_eq!(human_size(3_000_000_000), "3.0 GB");
        // 18,446,744,073,709,551,615 B = 18,446,744.07 TB.
        assert_eq!(human_size(u64::MAX), "18446744.0 TB");
    }

    #[test]
    fn sync_and_status_text() {
        assert_eq!(synced_text(None), "Not synced yet");
        assert_eq!(synced_text(Some(5)), "Synced just now");
        assert_eq!(synced_text(Some(120)), "Synced 2 min ago");
        assert_eq!(synced_text(Some(7200)), "Synced 2 h ago");
        assert_eq!(synced_text(Some(172_800)), "Synced 2 d ago");
        assert_eq!(
            status_line(Some(120), false, 412, Some(2)),
            "Synced 2 min ago · 412 items · SSH agent: 2 keys"
        );
        assert_eq!(
            status_line(None, true, 1, None),
            "Offline — cached vault · 1 item · SSH agent off"
        );
    }

    #[test]
    fn error_messages() {
        assert_eq!(error_text(&Error::InvalidPassword), "Wrong master password");
        assert_eq!(error_text(&Error::ReadOnly), "This item is read-only");
        let server = Error::Api(vk_api::Error::Server {
            status: 400,
            message: "Two-step token is invalid".to_owned(),
        });
        assert_eq!(error_text(&server), "Two-step token is invalid");
        let tls = Error::Api(vk_api::Error::Tls(
            "the server's certificate has expired".to_owned(),
        ));
        let expected = "Secure connection failed: the server's certificate has expired";
        assert_eq!(error_text(&tls), expected);
        assert_eq!(login_error(&tls), LoginError::Server(expected.into()));
        assert_eq!(
            login_error(&server),
            LoginError::General("Two-step token is invalid".into())
        );
        let not_found = Error::Api(vk_api::Error::Server {
            status: 404,
            message: "Not Found".to_owned(),
        });
        assert_eq!(
            login_error(&not_found),
            LoginError::Server(NOT_COMPATIBLE.into())
        );
        assert_eq!(
            login_error(&Error::InvalidPassword),
            LoginError::General("Wrong email or master password".into())
        );
        let gateway = Error::Api(vk_api::Error::Server {
            status: 503,
            message: "Service Unavailable".to_owned(),
        });
        assert_eq!(login_error(&gateway), LoginError::Server(CANT_REACH.into()));
        assert_eq!(error_text(&gateway), "Service Unavailable");
        assert_eq!(
            login_error(&Error::Offline),
            LoginError::Server(CANT_REACH.into())
        );
        assert_eq!(error_text(&Error::Offline), vk_vault::OFFLINE_MESSAGE);
    }

    #[test]
    fn probe_lines() {
        let found = Ok(vk_vault::model::ServerProbe {
            software: Some("Vaultwarden".to_owned()),
            version: Some("1.37.5".to_owned()),
        });
        assert_eq!(
            probe_text(&found),
            ("Reachable · Vaultwarden 1.37.5".to_owned(), true)
        );
        let bitwarden = Ok(vk_vault::model::ServerProbe {
            software: Some("Bitwarden".to_owned()),
            version: Some("2025.11.1".to_owned()),
        });
        assert_eq!(
            probe_text(&bitwarden),
            ("Reachable · Bitwarden 2025.11.1".to_owned(), true)
        );
        let old = Ok(vk_vault::model::ServerProbe {
            software: None,
            version: Some("1.25.0".to_owned()),
        });
        assert_eq!(
            probe_text(&old),
            ("Reachable · Vaultwarden 1.25.0".to_owned(), true)
        );
        let bare = Ok(vk_vault::model::ServerProbe {
            software: None,
            version: None,
        });
        assert_eq!(probe_text(&bare), ("Reachable".to_owned(), true));
        assert_eq!(server_software_text(&bitwarden), "Bitwarden 2025.11.1");
        assert_eq!(server_software_text(&bare), "Unknown");
        assert_eq!(server_software_text(&Err(Error::Offline)), CANT_REACH);
        assert_eq!(
            probe_text(&Err(Error::Offline)),
            (CANT_REACH.to_owned(), false)
        );
        let not_found = Err(Error::Api(vk_api::Error::Server {
            status: 404,
            message: "Not Found".to_owned(),
        }));
        assert_eq!(probe_text(&not_found), (NOT_COMPATIBLE.to_owned(), false));
    }

    #[test]
    fn a_refused_file_under_the_sandbox_names_the_sandbox() {
        let denied = || Error::Io(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(
            sandboxed_file_error_text(&denied(), true),
            SANDBOX_FILE_REFUSED
        );
        assert_eq!(
            sandboxed_file_error_text(&denied(), false),
            error_text(&denied())
        );
        let other = Error::Io(std::io::Error::from(std::io::ErrorKind::NotFound));
        assert_eq!(sandboxed_file_error_text(&other, true), error_text(&other));
    }

    #[test]
    fn log_out_failures_are_summarised() {
        let one = Error::Logout(vk_vault::LogoutErrors(vec![Error::Io(
            std::io::Error::other("keychain locked"),
        )]));
        assert_eq!(
            error_text(&one),
            "Logged out, but one step failed: Storage error: keychain locked"
        );
        let two = Error::Logout(vk_vault::LogoutErrors(vec![Error::NotFound, Error::Locked]));
        assert_eq!(error_text(&two), "Logged out, but 2 steps failed");
    }

    #[test]
    fn accounts_and_hosts() {
        let url = Url::parse("https://vault.example.com:8443/").expect("url");
        assert_eq!(host(&url), "vault.example.com:8443");
        assert_eq!(initial("alice@example.com"), "A");
        assert_eq!(initial(""), "?");
        let account = |active, logged_in| AccountView {
            id: Arc::from("a"),
            server: Url::parse("https://vault.example.com").expect("url"),
            email: Arc::from("alice@example.com"),
            active,
            logged_in,
            pin_unlock: false,
        };
        let unlocked = SessionState::Unlocked {
            server: Url::parse("https://vault.example.com").expect("url"),
            email: "alice@example.com".into(),
        };
        assert_eq!(account_badge(&account(true, true), &unlocked), "");
        assert_eq!(account_badge(&account(false, true), &unlocked), "locked");
        assert_eq!(
            account_badge(&account(false, false), &unlocked),
            "logged out"
        );
        assert_eq!(
            account_badge(&account(true, true), &SessionState::LoggedOut),
            "locked"
        );
        let rows = account_rows(&[account(true, true)], &unlocked);
        assert_eq!(rows[0].email, "alice@example.com");
        assert_eq!(rows[0].host, "vault.example.com");
        assert_eq!(rows[0].initial, "A");
        assert_eq!(
            rows[0].color,
            avatar_color("ALICE@example.com"),
            "case-insensitive"
        );
        assert!(rows[0].active);
    }
}
