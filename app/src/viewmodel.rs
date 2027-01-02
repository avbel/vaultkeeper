//! Pure mappings from vault types to what the Slint views display.

use std::{borrow::Cow, time::SystemTime};

use chrono::{DateTime, Local, NaiveDateTime};
use slint::SharedString;
use url::Url;
use vk_i18n::Message;
use vk_vault::{
    BackupProblem, DeviceLoginProblem, EmergencyProblem, Error, RestoreStop, UnsupportedEncryption,
    UpgradeBlocker,
    model::{
        AccountEncryption, AccountView, CopyField, ItemKind, ItemSummary, RecordKind, SessionState,
    },
};

use crate::{
    dates,
    ui::{AccountRow, RowData},
};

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
pub fn kind_label(kind: ItemKind) -> String {
    vk_i18n::t(match kind {
        ItemKind::Login => "kind-login",
        ItemKind::SecureNote => "kind-note",
        ItemKind::Card => "kind-card",
        ItemKind::Identity => "kind-identity",
        ItemKind::SshKey => "kind-ssh-key",
        ItemKind::Record(RecordKind::BankAccount) => "kind-bank-account",
        ItemKind::Record(RecordKind::DriversLicense) => "kind-drivers-license",
        ItemKind::Record(RecordKind::Passport) => "kind-passport",
        ItemKind::Unsupported(_) => "kind-unsupported",
    })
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
pub fn record_field_label(field: &vk_vault::model::RecordField) -> String {
    let key = match field.key {
        "bankName" => "record-field-bank-name",
        "nameOnAccount" => "record-field-name-on-account",
        "accountType" => "record-field-account-type",
        "accountNumber" => "record-field-account-number",
        "routingNumber" => "record-field-routing-number",
        "branchNumber" => "record-field-branch-number",
        "pin" => "record-field-pin",
        "swiftCode" => "record-field-swift-code",
        "iban" => "record-field-iban",
        "bankContactPhone" => "record-field-bank-contact-phone",
        "firstName" => "field-first-name",
        "middleName" => "field-middle-name",
        "lastName" => "field-last-name",
        "licenseNumber" => "field-license-number",
        "dateOfBirth" => "record-field-date-of-birth",
        "issuingCountry" => "record-field-issuing-country",
        "issuingState" => "record-field-issuing-state",
        "issuingAuthority" => "record-field-issuing-authority",
        "issueDate" => "record-field-issue-date",
        "expirationDate" => "record-field-expiration-date",
        "licenseClass" => "record-field-license-class",
        "givenName" => "record-field-given-name",
        "surname" => "record-field-surname",
        "sex" => "record-field-sex",
        "birthPlace" => "record-field-birth-place",
        "nationality" => "record-field-nationality",
        "passportNumber" => "field-passport-number",
        "passportType" => "record-field-passport-type",
        "nationalIdentificationNumber" => "record-field-national-id",
        _ => return field.label.to_owned(),
    };
    vk_i18n::t(key)
}

/// Localized display value for record fields whose stored value is an enum ID (bank `accountType`).
#[must_use]
pub fn record_display_value<'a>(
    field: &vk_vault::model::RecordField,
    value: &'a str,
) -> Cow<'a, str> {
    if field.key != "accountType" {
        return Cow::Borrowed(value);
    }
    let key = match value {
        "checking" => "record-account-type-checking",
        "savings" => "record-account-type-savings",
        "certificateOfDeposit" => "record-account-type-cd",
        "lineOfCredit" => "record-account-type-loc",
        "investmentBrokerage" => "record-account-type-investment",
        "moneyMarket" => "record-account-type-money-market",
        "other" => "record-account-type-other",
        _ => return Cow::Borrowed(value),
    };
    Cow::Owned(vk_i18n::t(key))
}

#[must_use]
pub fn copy_label(field: CopyField) -> Message {
    let key = match field {
        CopyField::Username => "copy-label-username",
        CopyField::Password => "copy-label-password",
        CopyField::Totp => "copy-label-totp",
        CopyField::Uri => "copy-label-uri",
        CopyField::Notes => "copy-label-notes",
        CopyField::CardNumber => "copy-label-card-number",
        CopyField::CardCode => "copy-label-security-code",
        CopyField::Email => "copy-label-email",
        CopyField::Phone => "copy-label-phone",
        CopyField::SshPublicKey => "copy-label-public-key",
        CopyField::SshPrivateKey => "copy-label-private-key",
        CopyField::Custom(_) => "copy-label-field",
        CopyField::Record(kind, index) => {
            return kind
                .fields()
                .get(index)
                .map_or_else(|| vk_i18n::msg("copy-label-field"), record_copy_label);
        }
    };
    vk_i18n::msg(key)
}

/// A record field's name inside "… copied". Its own strings: how a word changes inside a sentence
/// differs per language.
fn record_copy_label(field: &vk_vault::model::RecordField) -> Message {
    vk_i18n::msg(match field.key {
        "bankName" => "copy-label-record-bank-name",
        "nameOnAccount" => "copy-label-record-name-on-account",
        "accountType" => "copy-label-record-account-type",
        "accountNumber" => "copy-label-record-account-number",
        "routingNumber" => "copy-label-record-routing-number",
        "branchNumber" => "copy-label-record-branch-number",
        "pin" => "copy-label-record-pin",
        "swiftCode" => "copy-label-record-swift-code",
        "iban" => "copy-label-record-iban",
        "bankContactPhone" => "copy-label-record-bank-contact-phone",
        "firstName" => "copy-label-record-first-name",
        "middleName" => "copy-label-record-middle-name",
        "lastName" => "copy-label-record-last-name",
        "licenseNumber" => "copy-label-record-license-number",
        "dateOfBirth" => "copy-label-record-date-of-birth",
        "issuingCountry" => "copy-label-record-issuing-country",
        "issuingState" => "copy-label-record-issuing-state",
        "issuingAuthority" => "copy-label-record-issuing-authority",
        "issueDate" => "copy-label-record-issue-date",
        "expirationDate" => "copy-label-record-expiration-date",
        "licenseClass" => "copy-label-record-license-class",
        "givenName" => "copy-label-record-given-name",
        "surname" => "copy-label-record-surname",
        "sex" => "copy-label-record-sex",
        "birthPlace" => "copy-label-record-birth-place",
        "nationality" => "copy-label-record-nationality",
        "passportNumber" => "copy-label-record-passport-number",
        "passportType" => "copy-label-record-passport-type",
        "nationalIdentificationNumber" => "copy-label-record-national-id",
        _ => return field.label.into(),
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
        let label = copy_label(field);
        (
            copy_code(field),
            vk_i18n::msg("copy-button-label")
                .with("label", label)
                .to_string()
                .into(),
        )
    })
}

/// The list name of an item; the vault's placeholder for an item it can't read because a newer
/// Bitwarden version sealed it is shown in the UI's language.
#[must_use]
pub fn item_name(item: &ItemSummary) -> String {
    if !item.editable && *item.name == *vk_vault::NEWER_FORMAT_NAME {
        vk_i18n::t("item-newer-format")
    } else {
        item.name.to_string()
    }
}

#[must_use]
pub fn to_row(item: &ItemSummary, icon: Option<slint::Image>) -> RowData {
    let [first, second] = row_buttons(item);
    let (b1, b1_label) = button(first);
    let (b2, b2_label) = button(second);
    RowData {
        kind: kind_code(item.kind),
        name: item_name(item).as_str().into(),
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
        None => vk_i18n::t("sync-not-yet"),
        Some(0..60) => vk_i18n::t("sync-just-now"),
        Some(seconds @ 60..3600) => vk_i18n::tn(
            "sync-minutes-ago",
            "minutes",
            i64::try_from(seconds / 60).unwrap_or(i64::MAX),
        ),
        Some(seconds @ 3600..86_400) => vk_i18n::tn(
            "sync-hours-ago",
            "hours",
            i64::try_from(seconds / 3600).unwrap_or(i64::MAX),
        ),
        Some(seconds) => vk_i18n::tn(
            "sync-days-ago",
            "days",
            i64::try_from(seconds / 86_400).unwrap_or(i64::MAX),
        ),
    }
}

/// The tray's "Sync now" item, with the last sync in it. A clock time rather than "5 min ago":
/// the menu is only rebuilt on vault changes, so an age would go stale while it sits unchanged.
#[must_use]
pub fn tray_sync_title(
    last: Option<NaiveDateTime>,
    now: NaiveDateTime,
    failed: Option<&Message>,
) -> String {
    if let Some(error) = failed {
        return vk_i18n::msg("tray-sync-now-failed")
            .with("error", error.clone())
            .to_string();
    }
    match last {
        None => vk_i18n::t("tray-sync-now"),
        Some(last) => vk_i18n::t1("tray-sync-now-last", "time", short_time(last, now)),
    }
}

/// A local time in few characters: `14:05` today, `3 Dec, 14:05` within a year, and with the
/// year when it is older.
#[must_use]
pub fn short_time(time: NaiveDateTime, now: NaiveDateTime) -> String {
    if time.date() == now.date() {
        dates::clock(time)
    } else if now.signed_duration_since(time).num_days() < 365 {
        dates::day_month_time(time)
    } else {
        dates::full(time)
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
        vk_i18n::t("status-offline-cached")
    } else {
        synced_text(seconds_since_sync)
    };
    let items = vk_i18n::tn(
        "list-bar-item-count",
        "count",
        i64::try_from(items).unwrap_or(i64::MAX),
    );
    let ssh = match ssh_keys {
        Some(keys) => vk_i18n::tn(
            "status-ssh-keys",
            "count",
            i64::try_from(keys).unwrap_or(i64::MAX),
        ),
        None => vk_i18n::t("status-ssh-off"),
    };
    vk_i18n::t3(
        "status-line",
        "sync",
        sync.as_str(),
        "items",
        items.as_str(),
        "ssh",
        ssh.as_str(),
    )
}

/// A browser's name for the screen; `unverified` is the message for the one without a brand.
#[must_use]
pub fn browser_name(name: &str, unverified: &'static str) -> String {
    if name == vk_ipc::browser::protocol::UNVERIFIED_BROWSER {
        vk_i18n::t(unverified)
    } else {
        name.to_owned()
    }
}

#[must_use]
pub fn error_text(error: &Error) -> Message {
    match error {
        Error::Locked => vk_i18n::msg("error-locked"),
        Error::LoggedOut => vk_i18n::msg("error-logged-out"),
        Error::InvalidPassword => vk_i18n::msg("error-invalid-password"),
        Error::NotFound => vk_i18n::msg("error-not-found"),
        Error::NoSuchField => vk_i18n::msg("error-no-such-field"),
        Error::ReadOnly => vk_i18n::msg("error-read-only"),
        Error::Api(api) => api_error_text(api),
        Error::Crypto(_) => vk_i18n::msg("error-decryption-failed"),
        Error::Gen(error) => gen_error_text(error),
        Error::Io(error) => vk_i18n::msg("error-storage").with(
            "error",
            crate::os::reasons::reason_message(&error.to_string()),
        ),
        Error::Cache(_) => vk_i18n::msg("error-cache-damaged"),
        Error::Offline => vk_i18n::msg("error-offline"),
        Error::Conflict => vk_i18n::msg("error-conflict"),
        Error::KdfDowngrade => vk_i18n::msg("error-kdf-downgrade"),
        Error::PasswordChangeUnconfirmed => vk_i18n::msg("error-password-change-unconfirmed"),
        Error::OtherServer(server) => {
            vk_i18n::msg("error-other-server").with("server", server.as_str())
        }
        Error::UnverifiedAddress(login) => {
            vk_i18n::msg("error-unverified-address").with("login", login.0.as_str())
        }
        Error::PinUnavailable => vk_i18n::msg("error-pin-unavailable"),
        Error::UnsupportedEncryption(reason) => unsupported_encryption_text(*reason),
        Error::InvalidPin { attempts_left } => {
            vk_i18n::msg("error-invalid-pin").with("left", i64::from(*attempts_left))
        }
        Error::DeviceLogin(problem) => device_login_problem_text(*problem),
        Error::Emergency(problem) => emergency_problem_text(*problem),
        Error::Backup(problem) => backup_problem_text(problem),
        Error::Logout(errors) => match errors.0.as_slice() {
            [only] => vk_i18n::msg("error-logout-single").with("error", error_text(only)),
            steps => vk_i18n::msg("error-logout-multiple")
                .with("count", i64::try_from(steps.len()).unwrap_or(i64::MAX)),
        },
    }
}

/// Why the generator or a TOTP key was refused. The reason crosses the IPC as text, so an unknown
/// one from another version shows as it came.
#[must_use]
pub fn gen_error_text(error: &vk_gen::Error) -> Message {
    let (vk_gen::Error::InvalidTotp(reason) | vk_gen::Error::InvalidOptions(reason)) = error;
    vk_i18n::msg(match *reason {
        "password length must be 5..=128" => "error-gen-length",
        "minimum counts must be 0..=9" => "error-gen-minimums",
        "at least one character set must be enabled" => "error-gen-no-set",
        "required characters exceed the password length" => "error-gen-too-short",
        "passphrase must have 3..=20 words" => "error-gen-words",
        "only otpauth://totp URIs are supported" => "error-gen-totp-uri",
        "missing secret parameter" => "error-gen-totp-no-secret",
        "unsupported algorithm" => "error-gen-totp-algorithm",
        "digits must be 1..=10" => "error-gen-totp-digits",
        "period must be a positive number of seconds" => "error-gen-totp-period",
        "empty secret" => "error-gen-totp-empty",
        "secret is not valid base32" => "error-gen-totp-base32",
        _ => return error.to_string().into(),
    })
}

#[must_use]
pub fn backup_problem_text(problem: &BackupProblem) -> Message {
    match problem {
        BackupProblem::AlreadyRunning => vk_i18n::msg("error-backup-already-running"),
        BackupProblem::NoPassword => vk_i18n::msg("error-backup-no-password"),
        BackupProblem::EmptyPassword => vk_i18n::msg("error-backup-empty-password"),
        BackupProblem::UnreadablePassword => vk_i18n::msg("error-backup-unreadable-password"),
        BackupProblem::FolderUnavailable(detail) => {
            vk_i18n::msg("error-backup-folder-unavailable").with("detail", detail.as_str())
        }
        BackupProblem::ReadBackDiffers => vk_i18n::msg("error-backup-read-back-differs"),
        BackupProblem::NotPasswordProtected => vk_i18n::msg("error-backup-not-password-protected"),
        BackupProblem::NotAFile => vk_i18n::msg("error-backup-not-afile"),
        BackupProblem::NotAnExport => vk_i18n::msg("error-backup-not-an-export"),
        BackupProblem::TooLarge => vk_i18n::msg("error-backup-too-large"),
        BackupProblem::OwnZip => vk_i18n::msg("error-backup-own-zip"),
        BackupProblem::UnreadableFile => vk_i18n::msg("error-backup-unreadable-file"),
        BackupProblem::OtherKey => vk_i18n::msg("error-backup-other-key"),
        BackupProblem::ZipCompression => vk_i18n::msg("error-backup-zip-compression"),
        BackupProblem::ZipUnreadable(detail) => {
            vk_i18n::msg("error-backup-zip-unreadable").with("detail", detail.as_str())
        }
        BackupProblem::CsvColumns => vk_i18n::msg("error-backup-csv-columns"),
        BackupProblem::CsvQuote(row) => vk_i18n::msg("error-backup-csv-quote")
            .with("row", i64::try_from(*row).unwrap_or(i64::MAX)),
        BackupProblem::KeePassVersion => vk_i18n::msg("error-backup-keepass-version"),
        BackupProblem::KeePassUnreadable => vk_i18n::msg("error-backup-keepass-unreadable"),
        BackupProblem::KeePassKdf => vk_i18n::msg("error-backup-keepass-kdf"),
    }
}

#[must_use]
pub fn restore_stop_text(problem: RestoreStop) -> Message {
    match problem {
        RestoreStop::Locked => vk_i18n::msg("error-restore-stop-locked"),
        RestoreStop::Offline => vk_i18n::msg("error-restore-stop-offline"),
        RestoreStop::SessionEnded => vk_i18n::msg("error-restore-stop-session-ended"),
        RestoreStop::RateLimited => vk_i18n::msg("error-restore-stop-rate-limited"),
    }
}

fn device_login_problem_text(problem: DeviceLoginProblem) -> Message {
    match problem {
        DeviceLoginProblem::UnknownDevice => vk_i18n::msg("error-device-login-unknown-device"),
        DeviceLoginProblem::Denied => vk_i18n::msg("error-device-login-denied"),
        DeviceLoginProblem::Expired => vk_i18n::msg("error-device-login-expired"),
        DeviceLoginProblem::OldApprover => vk_i18n::msg("error-device-login-old-approver"),
        DeviceLoginProblem::Unconfirmed => vk_i18n::msg("error-device-login-unconfirmed"),
        DeviceLoginProblem::KeyMismatch => vk_i18n::msg("error-device-login-key-mismatch"),
        DeviceLoginProblem::WrongKey => vk_i18n::msg("error-device-login-wrong-key"),
    }
}

fn emergency_problem_text(problem: EmergencyProblem) -> Message {
    match problem {
        EmergencyProblem::NoPrivateKey => vk_i18n::msg("error-emergency-no-private-key"),
        EmergencyProblem::KeyChanged => vk_i18n::msg("error-emergency-key-changed"),
        EmergencyProblem::NotApproved => vk_i18n::msg("error-emergency-not-approved"),
        EmergencyProblem::ViewOnly => vk_i18n::msg("error-emergency-view-only"),
        EmergencyProblem::TakeoverOnly => vk_i18n::msg("error-emergency-takeover-only"),
        EmergencyProblem::NoKeyFromServer => vk_i18n::msg("error-emergency-no-key-from-server"),
        EmergencyProblem::UnreadablePublicKey => {
            vk_i18n::msg("error-emergency-unreadable-public-key")
        }
        EmergencyProblem::NoEmailFromServer => vk_i18n::msg("error-emergency-no-email-from-server"),
    }
}

/// Error text for opening a file the user chose. Under the Landlock sandbox the kernel refuses
/// files outside its folders with a bare EACCES, which says nothing about why.
#[must_use]
pub fn file_error_text(error: &Error) -> Message {
    sandboxed_file_error_text(
        error,
        cfg!(target_os = "linux") && vk_platform::sandbox::requested(),
    )
}

fn sandboxed_file_error_text(error: &Error, sandboxed: bool) -> Message {
    match error {
        Error::Io(io) if sandboxed && io.kind() == std::io::ErrorKind::PermissionDenied => {
            vk_i18n::msg("error-sandbox-file-refused")
        }
        _ => error_text(error),
    }
}

fn unsupported_encryption_text(reason: UnsupportedEncryption) -> Message {
    match reason {
        UnsupportedEncryption::ClientOutdated => vk_i18n::msg("error-account-v2-unsupported"),
        UnsupportedEncryption::KeyAlgorithm(alg) => {
            vk_i18n::msg("error-key-algorithm-unsupported").with("alg", alg)
        }
        UnsupportedEncryption::KeysTampered => vk_i18n::msg("error-account-keys-tampered"),
        UnsupportedEncryption::KeysChanged => vk_i18n::msg("error-account-keys-changed"),
        UnsupportedEncryption::ItemDateInvalid => vk_i18n::msg("error-item-date-invalid"),
        UnsupportedEncryption::SecurityVersionNewer(version) => {
            vk_i18n::msg("error-security-version-newer")
                .with("version", i64::try_from(version).unwrap_or(i64::MAX))
        }
        UnsupportedEncryption::ItemNewerFormat => vk_i18n::msg("error-item-newer-format"),
        UnsupportedEncryption::EmergencyTakeoverV2 => vk_i18n::msg("error-emergency-takeover-v2"),
        UnsupportedEncryption::UpgradeBlocked(blocker) => {
            vk_i18n::msg("error-upgrade-blocked").with("reason", upgrade_blocker_text(blocker))
        }
        UnsupportedEncryption::UpgradeUnfinished => vk_i18n::msg("error-upgrade-unfinished"),
        UnsupportedEncryption::UpgradeSyncing => vk_i18n::msg("error-upgrade-syncing"),
    }
}

pub(crate) fn upgrade_blocker_text(blocker: UpgradeBlocker) -> Message {
    vk_i18n::msg(match blocker {
        UpgradeBlocker::OldAttachments => "upgrade-blocked-old-attachments",
        UpgradeBlocker::PrivateKeyUnreadable => "upgrade-blocked-private-key",
        UpgradeBlocker::ItemsUnreadable => "upgrade-blocked-items-unreadable",
        UpgradeBlocker::NoMasterPassword => "upgrade-blocked-no-master-password",
        UpgradeBlocker::AccountRecovery => "upgrade-blocked-account-recovery",
        UpgradeBlocker::EmergencyAccess => "upgrade-blocked-emergency-access",
        UpgradeBlocker::ItemNotConvertible => "upgrade-blocked-item-not-convertible",
    })
}

fn api_error_text(error: &vk_api::Error) -> Message {
    if error.is_offline() && !matches!(error, vk_api::Error::Server { .. }) {
        return vk_i18n::msg("error-cant-reach-server");
    }
    match error {
        vk_api::Error::Http(_) | vk_api::Error::Io(_) => vk_i18n::msg("error-cant-reach-server"),
        vk_api::Error::UntrustedUrl(host) => {
            vk_i18n::msg("error-untrusted-host").with("host", host.as_str())
        }
        vk_api::Error::Tls(detail) => tls_text(detail),
        vk_api::Error::Decode(_) => vk_i18n::msg("error-not-compatible-server"),
        vk_api::Error::Url(_) => vk_i18n::msg("error-invalid-server-url"),
        vk_api::Error::InvalidServerUrl(reason) => {
            vk_i18n::msg("error-server-url-refused").with("reason", *reason)
        }
        vk_api::Error::Server { message, .. } => message.as_str().into(),
        vk_api::Error::ClientOutdated { .. } => vk_i18n::msg("error-account-v2-unsupported"),
        vk_api::Error::Unauthorized => vk_i18n::msg("error-session-expired"),
    }
}

fn tls_text(detail: &str) -> Message {
    vk_i18n::msg("error-tls-failed").with("detail", detail)
}

pub const CANT_REACH: &str = "Can't reach server";
pub const NOT_COMPATIBLE: &str = "Not a Bitwarden-compatible server";

/// Where a login failure is shown: under the server field or as the form's general error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginError {
    Server(Message),
    General(Message),
}

#[must_use]
pub fn login_error(error: &Error) -> LoginError {
    if error.is_offline() {
        return LoginError::Server(vk_i18n::msg("error-cant-reach-server"));
    }
    match error {
        Error::Api(vk_api::Error::Http(_) | vk_api::Error::Io(_)) => {
            LoginError::Server(vk_i18n::msg("error-cant-reach-server"))
        }
        Error::Api(
            vk_api::Error::Decode(_)
            | vk_api::Error::Server {
                status: 404 | 405, ..
            },
        ) => LoginError::Server(vk_i18n::msg("error-not-compatible-server")),
        Error::Api(vk_api::Error::Url(_)) => {
            LoginError::Server(vk_i18n::msg("error-not-valid-url"))
        }
        Error::Api(vk_api::Error::Tls(detail)) => LoginError::Server(tls_text(detail)),
        Error::InvalidPassword => LoginError::General(vk_i18n::msg("error-wrong-credentials")),
        other => LoginError::General(error_text(other)),
    }
}

/// The login screen's line under the server URL, and whether it is good news.
#[must_use]
pub fn probe_text(result: &vk_vault::Result<vk_vault::model::ServerProbe>) -> (Message, bool) {
    match result {
        Ok(probe) => match server_software(probe) {
            Some(software) => (
                vk_i18n::msg("probe-reachable-software").with("software", software),
                true,
            ),
            None => (vk_i18n::msg("probe-reachable"), true),
        },
        Err(error) => (probe_error(error), false),
    }
}

/// The Settings line naming the account's server software, or why it is unknown.
#[must_use]
pub fn server_software_text(result: &vk_vault::Result<vk_vault::model::ServerProbe>) -> Message {
    match result {
        Ok(probe) => server_software(probe)
            .map_or_else(|| vk_i18n::msg("server-software-unknown"), Message::from),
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

fn probe_error(error: &Error) -> Message {
    match login_error(error) {
        LoginError::Server(text) | LoginError::General(text) => text,
    }
}

/// The Settings line naming how the active account is encrypted; empty when unknown.
#[must_use]
pub fn account_encryption_text(encryption: Option<AccountEncryption>) -> String {
    match encryption {
        None => String::new(),
        Some(AccountEncryption::V1) => vk_i18n::t("account-encryption-v1"),
        Some(AccountEncryption::V2 {
            security_version: None,
        }) => vk_i18n::t("account-encryption-v2"),
        Some(AccountEncryption::V2 {
            security_version: Some(version),
        }) => vk_i18n::t1(
            "account-encryption-v2-security",
            "version",
            i64::try_from(version).unwrap_or(i64::MAX),
        ),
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
pub fn account_badge(account: &AccountView, state: &SessionState) -> String {
    if !account.logged_in {
        return vk_i18n::t("account-badge-logged-out");
    }
    if account.active && matches!(state, SessionState::Unlocked { .. }) {
        return String::new();
    }
    vk_i18n::t("account-badge-locked")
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
    fn tray_sync_title_shows_the_clock_time_and_the_date_on_another_day() {
        let now = at("2026-11-09 18:30");
        assert_eq!(tray_sync_title(None, now, None), "Sync now");
        assert_eq!(
            tray_sync_title(Some(at("2026-11-09 09:05")), now, None),
            "Sync now (last synced 09:05)"
        );
        assert_eq!(
            tray_sync_title(Some(at("2026-11-08 23:59")), now, None),
            "Sync now (last synced 8 Nov, 23:59)"
        );
        assert_eq!(
            tray_sync_title(
                Some(at("2026-11-09 09:05")),
                now,
                Some(&"Server unreachable".into())
            ),
            "Sync now (failed: Server unreachable)"
        );
    }

    fn item(kind: ItemKind, subtitle: &str, has_password: bool, has_totp: bool) -> ItemSummary {
        ItemSummary {
            keyless: false,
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
    fn a_failed_token_store_explains_itself_in_the_chosen_language() {
        let refused = vk_vault::SecretStoreError::other("keychain error: locked");
        let text = error_text(&Error::Io(std::io::Error::other(refused)));
        assert_eq!(
            text.english(),
            "Storage error: secret store: keychain error: locked"
        );
        let inner = vk_i18n::msg("why-keychain").with("a", Message::from("locked"));
        let store = vk_i18n::msg("why-secret-store").with("a", inner);
        assert_eq!(text, vk_i18n::msg("error-storage").with("error", store));
    }

    /// The reasons are matched by their English text; both sides must keep the same words.
    #[test]
    fn every_generator_and_totp_error_has_a_translation() {
        use vk_gen::generator::{
            PassphraseOptions, PasswordOptions, generate_passphrase, generate_password,
        };
        use vk_gen::totp::Totp;
        let options = PasswordOptions::default;
        let mut errors: Vec<vk_gen::Error> = [
            PasswordOptions {
                length: 1,
                ..options()
            },
            PasswordOptions {
                min_numbers: 10,
                ..options()
            },
            PasswordOptions {
                uppercase: false,
                lowercase: false,
                numbers: false,
                special: false,
                ..options()
            },
            PasswordOptions {
                length: 5,
                numbers: true,
                special: true,
                min_numbers: 9,
                min_special: 9,
                ..options()
            },
        ]
        .iter()
        .map(|options| generate_password(options).expect_err("refused"))
        .collect();
        errors.push(
            generate_passphrase(&PassphraseOptions {
                words: 1,
                ..PassphraseOptions::default()
            })
            .expect_err("refused"),
        );
        errors.extend(
            [
                "otpauth://hotp/a?secret=JBSWY3DP",
                "otpauth://totp/a",
                "otpauth://totp/a?secret=JBSWY3DP&algorithm=MD5",
                "otpauth://totp/a?secret=JBSWY3DP&digits=11",
                "otpauth://totp/a?secret=JBSWY3DP&period=0",
                "",
                "1!",
            ]
            .map(|input| Totp::parse(input).expect_err("refused")),
        );
        let translated: std::collections::HashSet<Message> = errors
            .iter()
            .map(gen_error_text)
            .filter(|message| matches!(message, Message::Key { .. }))
            .collect();
        assert_eq!(translated.len(), errors.len(), "{errors:?}");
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
        assert_eq!(label("accountNumber").to_string(), "account number");
        assert_eq!(label("iban").to_string(), "IBAN");
        assert_eq!(label("swiftCode").to_string(), "SWIFT code");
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

    fn rendered((text, ok): (Message, bool)) -> (String, bool) {
        (text.to_string(), ok)
    }

    #[test]
    fn error_messages() {
        assert_eq!(
            error_text(&Error::InvalidPassword).to_string(),
            "Wrong master password"
        );
        assert_eq!(
            error_text(&Error::ReadOnly).to_string(),
            "This item is read-only"
        );
        let server = Error::Api(vk_api::Error::Server {
            status: 400,
            message: "Two-step token is invalid".to_owned(),
        });
        assert_eq!(error_text(&server).to_string(), "Two-step token is invalid");
        let tls = Error::Api(vk_api::Error::Tls(
            "the server's certificate has expired".to_owned(),
        ));
        let expected = "Secure connection failed: the server's certificate has expired";
        assert_eq!(error_text(&tls).to_string(), expected);
        assert!(
            matches!(login_error(&tls), LoginError::Server(text) if text.to_string() == expected)
        );
        assert!(
            matches!(login_error(&server), LoginError::General(text) if text.to_string() == "Two-step token is invalid")
        );
        let not_found = Error::Api(vk_api::Error::Server {
            status: 404,
            message: "Not Found".to_owned(),
        });
        assert!(
            matches!(login_error(&not_found), LoginError::Server(text) if text.to_string() == NOT_COMPATIBLE)
        );
        assert!(
            matches!(login_error(&Error::InvalidPassword), LoginError::General(text) if text.to_string() == "Wrong email or master password")
        );
        let gateway = Error::Api(vk_api::Error::Server {
            status: 503,
            message: "Service Unavailable".to_owned(),
        });
        assert!(
            matches!(login_error(&gateway), LoginError::Server(text) if text.to_string() == CANT_REACH)
        );
        assert_eq!(error_text(&gateway).to_string(), "Service Unavailable");
        assert!(
            matches!(login_error(&Error::Offline), LoginError::Server(text) if text.to_string() == CANT_REACH)
        );
        assert_eq!(
            error_text(&Error::Offline).to_string(),
            vk_vault::OFFLINE_MESSAGE
        );
    }

    #[test]
    fn probe_lines() {
        let found = Ok(vk_vault::model::ServerProbe {
            software: Some("Vaultwarden".to_owned()),
            version: Some("1.37.5".to_owned()),
        });
        assert_eq!(
            rendered(probe_text(&found)),
            ("Reachable · Vaultwarden 1.37.5".to_owned(), true)
        );
        let bitwarden = Ok(vk_vault::model::ServerProbe {
            software: Some("Bitwarden".to_owned()),
            version: Some("2025.11.1".to_owned()),
        });
        assert_eq!(
            rendered(probe_text(&bitwarden)),
            ("Reachable · Bitwarden 2025.11.1".to_owned(), true)
        );
        let old = Ok(vk_vault::model::ServerProbe {
            software: None,
            version: Some("1.25.0".to_owned()),
        });
        assert_eq!(
            rendered(probe_text(&old)),
            ("Reachable · Vaultwarden 1.25.0".to_owned(), true)
        );
        let bare = Ok(vk_vault::model::ServerProbe {
            software: None,
            version: None,
        });
        assert_eq!(rendered(probe_text(&bare)), ("Reachable".to_owned(), true));
        assert_eq!(
            server_software_text(&bitwarden).to_string(),
            "Bitwarden 2025.11.1"
        );
        assert_eq!(server_software_text(&bare).to_string(), "Unknown");
        assert_eq!(account_encryption_text(None), "");
        assert_eq!(account_encryption_text(Some(AccountEncryption::V1)), "V1");
        assert_eq!(
            account_encryption_text(Some(AccountEncryption::V2 {
                security_version: Some(2)
            })),
            "V2 (security version 2)"
        );
        assert_eq!(
            account_encryption_text(Some(AccountEncryption::V2 {
                security_version: None
            })),
            "V2"
        );
        assert_eq!(
            server_software_text(&Err(Error::Offline)).to_string(),
            CANT_REACH
        );
        assert_eq!(
            rendered(probe_text(&Err(Error::Offline))),
            (CANT_REACH.to_owned(), false)
        );
        let not_found = Err(Error::Api(vk_api::Error::Server {
            status: 404,
            message: "Not Found".to_owned(),
        }));
        assert_eq!(
            rendered(probe_text(&not_found)),
            (NOT_COMPATIBLE.to_owned(), false)
        );
    }

    #[test]
    fn a_refused_file_under_the_sandbox_names_the_sandbox() {
        let denied = || Error::Io(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
        assert_eq!(
            sandboxed_file_error_text(&denied(), true).to_string(),
            "Vaultkeeper's sandbox (VAULTKEEPER_LANDLOCK) can't read files outside its own folders: move the file to ~/.cache or restart without the sandbox"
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
            error_text(&one).to_string(),
            "Logged out, but one step failed: Storage error: keychain locked"
        );
        let two = Error::Logout(vk_vault::LogoutErrors(vec![Error::NotFound, Error::Locked]));
        assert_eq!(
            error_text(&two).to_string(),
            "Logged out, but 2 steps failed"
        );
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
            encryption: None,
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
