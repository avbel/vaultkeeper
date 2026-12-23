//! The wording of every Linux row: title, what it protects against, how it is used here and the
//! technical name. Strings follow docs/USAGE.md "System protection".

use vk_ipc::ChainDto;
use vk_platform::creds::{Backend, FAILING_WHY_PREFIX, UNREACHABLE_BY_HAND_WHY, UNREACHABLE_WHY};

use super::{Group, Level, landlock_abi_label};
use crate::os::{
    reasons::reason_message,
    self_protection::{NO_LANDLOCK, NOT_REQUESTED},
};

pub struct RowText {
    pub group: Group,
    pub title: String,
    pub protects: String,
    pub detail: String,
    pub technical: String,
}

/// Chain ids in the order a group lists them.
const ORDER: [&str; 14] = [
    "key-memory",
    "memory-read",
    "secret-files",
    "bpf",
    "sandbox",
    "kernel",
    "runtime-dir",
    "wayland",
    "clipboard",
    "lock-sleep",
    "tray",
    "portal",
    "notifications",
    "hotkey",
];

pub fn position(id: &str) -> usize {
    ORDER
        .iter()
        .position(|known| *known == id)
        .unwrap_or(ORDER.len())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SandboxKind {
    Full,
    Partial,
    NotRequested,
    NoLandlock,
    Failed,
}

pub fn sandbox_kind(chain: &ChainDto) -> SandboxKind {
    if chain.active_id.as_deref() == Some("landlock") {
        return if chain.note.is_some() {
            SandboxKind::Partial
        } else {
            SandboxKind::Full
        };
    }
    match skip_why(chain, "landlock") {
        Some(NOT_REQUESTED) => SandboxKind::NotRequested,
        Some(NO_LANDLOCK) => SandboxKind::NoLandlock,
        _ => SandboxKind::Failed,
    }
}

fn skip_why<'a>(chain: &'a ChainDto, link: &str) -> Option<&'a str> {
    chain
        .skipped
        .iter()
        .find(|skipped| skipped.link == link)
        .map(|skipped| skipped.why.as_str())
}

/// The probe's own reason: the first skipped link's, else the note.
pub fn why(chain: &ChainDto) -> String {
    chain
        .skipped
        .first()
        .map(|skipped| skipped.why.clone())
        .or_else(|| chain.note.clone())
        .unwrap_or_default()
}

fn with_why(sentence: &str, why: &str) -> String {
    if why.is_empty() {
        sentence.to_owned()
    } else {
        format!("{sentence} {}", reason_message(why))
    }
}

/// A sentence that ends the reason with a full stop, for "Not in effect: {why}.".
fn stopped(sentence: &str, why: &str) -> String {
    format!("{sentence} {}.", reason_message(why.trim_end_matches('.')))
}

fn row(group: Group, title: &str, protects: &str, detail: String, technical: &str) -> RowText {
    RowText {
        group,
        title: title.to_owned(),
        protects: protects.to_owned(),
        detail,
        technical: technical.to_owned(),
    }
}

pub fn text(chain: &ChainDto, level: Level) -> RowText {
    let id = chain.active_id.as_deref().unwrap_or("");
    let why = why(chain);
    match chain.id.as_str() {
        "key-memory" => key_memory(id, level, &why),
        "memory-read" => memory_read(level, &why),
        "secret-files" => secret_files(chain, &why),
        "sandbox" => sandbox(chain, &why),
        "bpf" => bpf(level, &why),
        "kernel" => kernel(id, level, &why),
        "runtime-dir" => runtime_dir(level, &why),
        "wayland" => wayland(level, &why),
        "clipboard" => clipboard(id, level, &why),
        "lock-sleep" => lock_sleep(id, level),
        "tray" => tray(level),
        "portal" => portal(level),
        "notifications" => notifications(level),
        "hotkey" => hotkey(id),
        _ => unknown(chain, level),
    }
}

fn key_memory(id: &str, level: Level, why: &str) -> RowText {
    let (detail, technical) = match (level, id) {
        (Level::Missing | Level::Off, _) => {
            (with_why(&vk_i18n::t("prot-key-memory-none"), why), "")
        }
        (_, "memfd-secret") => (vk_i18n::t("prot-key-memory-memfd"), "memfd_secret"),
        (_, "keyctl") => (vk_i18n::t("prot-key-memory-keyctl"), "keyctl"),
        _ => (vk_i18n::t("prot-key-memory-mlock"), "mlock"),
    };
    row(
        Group::Memory,
        &vk_i18n::t("prot-key-memory-title"),
        &vk_i18n::t("prot-key-memory-protects"),
        detail,
        technical,
    )
}

fn memory_read(level: Level, why: &str) -> RowText {
    let (detail, technical) = if level == Level::Active {
        (
            vk_i18n::t("prot-memory-read-active"),
            "non-dumpable, no tracer",
        )
    } else {
        (
            stopped(&vk_i18n::t("prot-not-in-effect"), why),
            "non-dumpable, no tracer",
        )
    };
    row(
        Group::Memory,
        &vk_i18n::t("prot-memory-read-title"),
        &vk_i18n::t("prot-memory-read-protects"),
        detail,
        technical,
    )
}

/// Reasons of the BPF probe (vk_linux::bpf_probe) the wording and the action tell apart.
pub const BPF_NOT_ENROLLED_WHY: &str = "this build is not enrolled";
pub const BPF_NOT_INSTALLED_WHY: &str = "the vaultkeeper-bpf helper is not installed";
pub const BPF_NO_LSM_WHY: &str = "the kernel's LSM list lacks bpf";
pub const BPF_NOT_REGISTERED_WHY: &str = "this user's folders are not protected yet";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BpfKind {
    Active,
    NotInstalled,
    NotEnrolled,
    NotRegistered,
    NoLsm,
    Other,
}

pub fn bpf_kind(level: Level, why: &str) -> BpfKind {
    if level == Level::Active {
        BpfKind::Active
    } else if why.starts_with(BPF_NOT_ENROLLED_WHY) {
        BpfKind::NotEnrolled
    } else if why.starts_with(BPF_NOT_INSTALLED_WHY) {
        BpfKind::NotInstalled
    } else if why.starts_with(BPF_NOT_REGISTERED_WHY) {
        BpfKind::NotRegistered
    } else if why.starts_with(BPF_NO_LSM_WHY) {
        BpfKind::NoLsm
    } else {
        BpfKind::Other
    }
}

fn bpf(level: Level, why: &str) -> RowText {
    let detail = match bpf_kind(level, why) {
        BpfKind::Active => vk_i18n::t("prot-bpf-active"),
        BpfKind::NotInstalled => vk_i18n::t("prot-bpf-not-installed"),
        BpfKind::NotEnrolled => vk_i18n::t("prot-bpf-not-enrolled"),
        BpfKind::NotRegistered => vk_i18n::t("prot-bpf-not-registered"),
        BpfKind::NoLsm => stopped(&vk_i18n::t("prot-not-available"), why),
        BpfKind::Other => stopped(&vk_i18n::t("prot-not-in-effect"), why),
    };
    row(
        Group::Isolation,
        &vk_i18n::t("prot-bpf-title"),
        &vk_i18n::t("prot-bpf-protects"),
        detail,
        "BPF LSM + fs-verity",
    )
}

/// The `systemd-creds` mechanism text the chain reports, if the stacking link applied.
pub fn creds_mechanism(chain: &ChainDto) -> Option<&str> {
    chain
        .stacked
        .iter()
        .map(String::as_str)
        .find(|text| text.starts_with("systemd-creds"))
}

fn secret_files(chain: &ChainDto, why: &str) -> RowText {
    let creds = creds_mechanism(chain);
    let technical = creds.map_or_else(
        || "AES-256-GCM".to_owned(),
        |mechanism| format!("AES-256-GCM + {mechanism}"),
    );
    let detail = match creds {
        Some(mechanism)
            if mechanism == Backend::TpmAndHost.mechanism()
                || mechanism == Backend::Tpm.mechanism() =>
        {
            vk_i18n::t("prot-secret-files-tpm")
        }
        Some(mechanism) if mechanism == Backend::Host.mechanism() => {
            vk_i18n::t("prot-secret-files-host")
        }
        Some(_) => with_why(&vk_i18n::t("prot-secret-files-unknown"), why),
        None if creds_why(chain) == UNREACHABLE_WHY => vk_i18n::t("prot-secret-files-unreachable"),
        None if creds_why(chain) == UNREACHABLE_BY_HAND_WHY => {
            vk_i18n::t("prot-secret-files-unreachable-manual")
        }
        None if creds_why(chain).starts_with(FAILING_WHY_PREFIX) => {
            with_why(&vk_i18n::t("prot-secret-files-failing"), &creds_why(chain))
        }
        None => with_why(&vk_i18n::t("prot-secret-files-no-creds"), &creds_why(chain)),
    };
    RowText {
        technical,
        ..row(
            Group::StoredSecrets,
            &vk_i18n::t("prot-secret-files-title"),
            &vk_i18n::t("prot-secret-files-protects"),
            detail,
            "",
        )
    }
}

pub fn creds_why(chain: &ChainDto) -> String {
    skip_why(chain, super::CREDS_LINK)
        .unwrap_or_default()
        .to_owned()
}

fn sandbox(chain: &ChainDto, why: &str) -> RowText {
    let (detail, technical) = match sandbox_kind(chain) {
        SandboxKind::Full => (vk_i18n::t("prot-sandbox-full"), "Landlock".to_owned()),
        SandboxKind::Partial => {
            let abi = landlock_abi_label(chain);
            (
                vk_i18n::t1("prot-sandbox-partial", "abi", abi.as_str()),
                format!("Landlock (ABI {abi})"),
            )
        }
        SandboxKind::NotRequested => (
            vk_i18n::t("prot-sandbox-not-requested"),
            "Landlock, not requested".to_owned(),
        ),
        SandboxKind::NoLandlock => (
            vk_i18n::t("prot-sandbox-no-landlock"),
            "Landlock unavailable".to_owned(),
        ),
        SandboxKind::Failed => (
            stopped(&vk_i18n::t("prot-sandbox-failed-prefix"), why),
            "Landlock".to_owned(),
        ),
    };
    RowText {
        technical,
        ..row(
            Group::Isolation,
            &vk_i18n::t("prot-sandbox-title"),
            &vk_i18n::t("prot-sandbox-protects"),
            detail,
            "",
        )
    }
}

fn kernel(id: &str, level: Level, why: &str) -> RowText {
    let (detail, technical) = match (level, id) {
        (Level::Missing | Level::Off, _) => (with_why(&vk_i18n::t("prot-kernel-none"), why), ""),
        (_, "peer-pidfd") => (vk_i18n::t("prot-kernel-peer-pidfd"), "SO_PEERPIDFD"),
        _ => (vk_i18n::t("prot-kernel-pidfd-get-info"), "PIDFD_GET_INFO"),
    };
    row(
        Group::Isolation,
        &vk_i18n::t("prot-kernel-title"),
        &vk_i18n::t("prot-kernel-protects"),
        detail,
        technical,
    )
}

fn runtime_dir(level: Level, why: &str) -> RowText {
    let (detail, technical) = if level == Level::Active {
        (vk_i18n::t("prot-runtime-dir-active"), "XDG_RUNTIME_DIR")
    } else {
        (with_why(&vk_i18n::t("prot-runtime-dir-off"), why), "")
    };
    row(
        Group::Isolation,
        &vk_i18n::t("prot-runtime-dir-title"),
        &vk_i18n::t("prot-runtime-dir-protects"),
        detail,
        technical,
    )
}

fn wayland(level: Level, why: &str) -> RowText {
    let (detail, technical) = if level == Level::Active {
        (vk_i18n::t("prot-wayland-active"), "Wayland")
    } else {
        (with_why(&vk_i18n::t("prot-wayland-off"), why), "")
    };
    row(
        Group::Isolation,
        &vk_i18n::t("prot-wayland-title"),
        &vk_i18n::t("prot-wayland-protects"),
        detail,
        technical,
    )
}

fn clipboard(id: &str, level: Level, why: &str) -> RowText {
    let (detail, technical) = match (level, id) {
        (Level::Off | Level::Missing, _) => (with_why(&vk_i18n::t("prot-clipboard-off"), why), ""),
        (_, "ext-data-control") => (
            vk_i18n::t("prot-clipboard-secret"),
            "Wayland data-control, secret hint",
        ),
        (_, "portal-clipboard") => (
            vk_i18n::t("prot-clipboard-portal"),
            "RemoteDesktop + Clipboard portal",
        ),
        _ => (vk_i18n::t("prot-clipboard-plain"), "plain clipboard"),
    };
    row(
        Group::Isolation,
        &vk_i18n::t("prot-clipboard-title"),
        &vk_i18n::t("prot-clipboard-protects"),
        detail,
        technical,
    )
}

fn lock_sleep(id: &str, level: Level) -> RowText {
    let (detail, technical) = match (level, id) {
        (Level::Off | Level::Missing, _) => (vk_i18n::t("prot-lock-sleep-off"), ""),
        (_, "screensaver") => (
            vk_i18n::t("prot-lock-sleep-screensaver"),
            "ScreenSaver service",
        ),
        _ => (vk_i18n::t("prot-lock-sleep-logind"), "systemd-logind"),
    };
    row(
        Group::Session,
        &vk_i18n::t("prot-lock-sleep-title"),
        &vk_i18n::t("prot-lock-sleep-protects"),
        detail,
        technical,
    )
}

fn tray(level: Level) -> RowText {
    let (detail, technical) = if level == Level::Active {
        ("prot-tray-active", "StatusNotifierItem")
    } else {
        ("prot-tray-off", "")
    };
    row(
        Group::Desktop,
        &vk_i18n::t("prot-tray-title"),
        &vk_i18n::t("prot-tray-protects"),
        vk_i18n::t(detail),
        technical,
    )
}

fn portal(level: Level) -> RowText {
    let (detail, technical) = if level == Level::Active {
        ("prot-portal-active", "xdg-desktop-portal")
    } else {
        ("prot-portal-off", "")
    };
    row(
        Group::Desktop,
        &vk_i18n::t("prot-portal-title"),
        &vk_i18n::t("prot-portal-protects"),
        vk_i18n::t(detail),
        technical,
    )
}

fn notifications(level: Level) -> RowText {
    let (detail, technical) = if level == Level::Active {
        ("prot-notifications-active", "Notification daemon")
    } else {
        ("prot-notifications-off", "")
    };
    row(
        Group::Desktop,
        &vk_i18n::t("prot-notifications-title"),
        &vk_i18n::t("prot-notifications-protects"),
        vk_i18n::t(detail),
        technical,
    )
}

fn hotkey(id: &str) -> RowText {
    let (detail, technical) = if id == "compositor-binding" {
        ("prot-hotkey-compositor", "compositor binding")
    } else {
        ("prot-hotkey-portal", "GlobalShortcuts portal")
    };
    row(
        Group::Desktop,
        &vk_i18n::t("prot-hotkey-title"),
        &vk_i18n::t("prot-hotkey-protects"),
        vk_i18n::t(detail),
        technical,
    )
}

fn unknown(chain: &ChainDto, level: Level) -> RowText {
    let detail = match (&chain.note, level) {
        (Some(note), _) => note.clone(),
        (None, Level::Active) => vk_i18n::t("prot-unknown-active"),
        (None, _) => why(chain),
    };
    RowText {
        group: Group::Isolation,
        title: chain.name.clone(),
        protects: String::new(),
        detail,
        technical: chain
            .active
            .iter()
            .chain(&chain.stacked)
            .cloned()
            .collect::<Vec<_>>()
            .join(" + "),
    }
}
