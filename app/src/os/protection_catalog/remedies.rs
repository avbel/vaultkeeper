//! The "How to turn it on" disclosure of a row: numbered steps, extra notes and the one string
//! the Copy button puts on the clipboard. An Active row has none, and a row without wording here
//! shows nothing rather than a generic hint.

use vk_ipc::ChainDto;

use super::{
    Level,
    rows::{BpfKind, SandboxKind, bpf_kind, creds_mechanism, creds_why, sandbox_kind, why},
};
use crate::os::{
    reasons::{fix_lines, reason_message},
    security_gate::Distro,
    tray_way::{session_desktop, tray_way},
};
use vk_platform::creds::{Backend, UNREACHABLE_BY_HAND_WHY, UNREACHABLE_WHY};

#[derive(Debug, Default)]
pub struct Remedy {
    pub title: String,
    pub steps: Vec<String>,
    pub notes: Vec<String>,
    pub copy: String,
}

impl Remedy {
    fn steps(title: &str, steps: &[&str], copy: &str) -> Self {
        Self {
            title: title.to_owned(),
            steps: steps.iter().map(|step| (*step).to_owned()).collect(),
            notes: Vec::new(),
            copy: copy.to_owned(),
        }
    }

    fn notes(title: &str, notes: &[&str]) -> Self {
        Self {
            title: title.to_owned(),
            steps: Vec::new(),
            notes: notes.iter().map(|note| (*note).to_owned()).collect(),
            copy: String::new(),
        }
    }

    fn with_notes(mut self, notes: &[&str]) -> Self {
        self.notes
            .extend(notes.iter().map(|note| (*note).to_owned()));
        self
    }
}

fn bpf(chain: &ChainDto, level: Level) -> Remedy {
    let fix = chain.fix.clone().unwrap_or_default();
    match bpf_kind(level, &why(chain)) {
        BpfKind::Active => Remedy::default(),
        BpfKind::NotEnrolled => Remedy::steps(
            &vk_i18n::t("remedy-title-enable"),
            &[
                &vk_i18n::t("remedy-bpf-enroll-1"),
                &vk_i18n::t("remedy-bpf-enroll-2"),
            ],
            &fix,
        ),
        BpfKind::NotInstalled => Remedy::steps(
            &vk_i18n::t("remedy-title-enable"),
            &[
                &vk_i18n::t("remedy-bpf-install-1"),
                &vk_i18n::t("remedy-bpf-install-2"),
            ],
            &fix,
        )
        .with_notes(&[&vk_i18n::t("remedy-bpf-install-note")]),
        BpfKind::NotRegistered => Remedy::notes(
            &vk_i18n::t("remedy-title-enable"),
            &[&vk_i18n::t("remedy-bpf-not-registered")],
        ),
        BpfKind::NoLsm => Remedy {
            title: vk_i18n::t("remedy-title-enable"),
            notes: fix_lines(&fix).map(|line| line.to_string()).collect(),
            ..Remedy::default()
        },
        BpfKind::Other => Remedy {
            title: vk_i18n::t("remedy-title-fix"),
            steps: vec![
                vk_i18n::t1("remedy-run-in-terminal", "command", fix.as_str()),
                vk_i18n::t("remedy-restart"),
            ],
            notes: Vec::new(),
            copy: fix,
        },
    }
}

/// The command step 1 of the sandbox remedy copies.
pub const SANDBOX_COMMAND: &str = "mkdir -p ~/.config/environment.d && echo VAULTKEEPER_LANDLOCK=1 > ~/.config/environment.d/vaultkeeper.conf";

pub fn remedy(chain: &ChainDto, level: Level, distro: Distro) -> Remedy {
    if level == Level::Active {
        return Remedy::default();
    }
    let active = chain.active_id.as_deref().unwrap_or("");
    match chain.id.as_str() {
        "sandbox" => sandbox(chain),
        "bpf" => bpf(chain, level),
        "secret-files" => secret_files(chain),
        "key-memory" => key_memory(chain, distro),
        "kernel" => kernel(distro),
        "memory-read" => Remedy::notes(
            &vk_i18n::t("remedy-title-fix"),
            &[&vk_i18n::t("remedy-memory-read")],
        ),
        "wayland" => Remedy {
            title: vk_i18n::t("remedy-title-fix"),
            notes: chain
                .fix
                .as_deref()
                .map(|fix| format!("{}.", capitalised(&reason_message(fix).to_string())))
                .into_iter()
                .collect(),
            ..Remedy::default()
        },
        "runtime-dir" => Remedy::notes(
            &vk_i18n::t("remedy-title-fix"),
            &[&vk_i18n::t("remedy-runtime-dir")],
        ),
        "lock-sleep" if active == "screensaver" => Remedy::notes(
            &vk_i18n::t("remedy-title-nothing"),
            &[&vk_i18n::t("remedy-lock-sleep-screensaver")],
        ),
        "lock-sleep" => Remedy::steps(
            &vk_i18n::t("remedy-title-fix"),
            &[
                &vk_i18n::t("remedy-lock-sleep-1"),
                &vk_i18n::t("remedy-lock-sleep-2"),
            ],
            "loginctl lock-session",
        ),
        "clipboard" => Remedy::notes(
            &vk_i18n::t("remedy-title-fix"),
            &[&vk_i18n::t("remedy-clipboard")],
        ),
        "portal" => Remedy::steps(
            &vk_i18n::t("remedy-title-fix"),
            &[
                &vk_i18n::t("remedy-portal-1"),
                &vk_i18n::t("remedy-portal-2"),
            ],
            "",
        ),
        "tray" => Remedy::notes(&vk_i18n::t("remedy-title-tray"), &[&tray_sentence(distro)]),
        "notifications" => Remedy::notes(
            &vk_i18n::t("remedy-title-fix"),
            &[&vk_i18n::t(if distro == Distro::Omarchy {
                "remedy-notifications-omarchy"
            } else {
                "remedy-notifications-other"
            })],
        ),
        _ => Remedy::default(),
    }
}

fn capitalised(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

fn tray_sentence(distro: Distro) -> String {
    let way = tray_way(distro, &session_desktop());
    format!("{}.", capitalised(&way))
}

fn sandbox(chain: &ChainDto) -> Remedy {
    match sandbox_kind(chain) {
        SandboxKind::Full => Remedy::default(),
        SandboxKind::NotRequested => Remedy::steps(
            &vk_i18n::t("remedy-title-sandbox"),
            &[
                &vk_i18n::t("remedy-sandbox-1"),
                &vk_i18n::t("remedy-sandbox-2"),
                &vk_i18n::t("remedy-sandbox-3"),
            ],
            SANDBOX_COMMAND,
        )
        .with_notes(&[
            &vk_i18n::t("remedy-sandbox-note-1"),
            &vk_i18n::t("remedy-sandbox-note-2"),
            &vk_i18n::t("remedy-sandbox-note-3"),
        ]),
        SandboxKind::Partial => Remedy::notes(
            &vk_i18n::t("remedy-title-kernel"),
            &[&vk_i18n::t("remedy-sandbox-partial")],
        ),
        SandboxKind::NoLandlock => Remedy::steps(
            &vk_i18n::t("remedy-title-fix"),
            &[
                &vk_i18n::t("remedy-sandbox-no-landlock-1"),
                &vk_i18n::t("remedy-sandbox-no-landlock-2"),
                &vk_i18n::t("remedy-sandbox-no-landlock-3"),
            ],
            "cat /sys/kernel/security/lsm",
        ),
        SandboxKind::Failed => {
            let reason = why(chain);
            let note = if reason.is_empty() {
                vk_i18n::t("remedy-sandbox-failed")
            } else {
                vk_i18n::msg("remedy-sandbox-failed-why")
                    .with("why", crate::os::reasons::reason_message(&reason))
                    .to_string()
            };
            Remedy {
                title: vk_i18n::t("remedy-title-fix"),
                steps: Vec::new(),
                notes: vec![note],
                copy: String::new(),
            }
        }
    }
}

fn secret_files(chain: &ChainDto) -> Remedy {
    let why = creds_why(chain);
    if why == UNREACHABLE_WHY {
        return Remedy::notes(
            &vk_i18n::t("remedy-title-fix"),
            &[&vk_i18n::t("remedy-creds-unreachable")],
        );
    }
    if why == UNREACHABLE_BY_HAND_WHY {
        return Remedy::notes(
            &vk_i18n::t("remedy-title-fix"),
            &[&vk_i18n::t("remedy-creds-unreachable-manual")],
        );
    }
    if creds_mechanism(chain) != Some(Backend::Host.mechanism()) {
        return Remedy::default();
    }
    Remedy::steps(
        &vk_i18n::t("remedy-title-tpm"),
        &[
            &vk_i18n::t("remedy-tpm-1"),
            &vk_i18n::t("remedy-tpm-2"),
            &vk_i18n::t("remedy-tpm-3"),
        ],
        "systemd-creds has-tpm2",
    )
    .with_notes(&[&vk_i18n::t("remedy-tpm-note")])
}

fn key_memory(chain: &ChainDto, distro: Distro) -> Remedy {
    if !matches!(chain.active_id.as_deref(), Some("keyctl" | "mlock")) {
        return Remedy::default();
    }
    let text = vk_i18n::t(if distro == Distro::Omarchy {
        "remedy-key-memory-omarchy"
    } else {
        "remedy-key-memory"
    });
    Remedy::notes(&vk_i18n::t("remedy-title-fix"), &[&text])
}

fn kernel(distro: Distro) -> Remedy {
    match distro {
        Distro::Omarchy => Remedy::steps(
            &vk_i18n::t("remedy-title-kernel"),
            &[&vk_i18n::t("remedy-kernel-omarchy")],
            "sudo omarchy kernel set linux-omarchy",
        ),
        Distro::Ubuntu | Distro::Fedora => Remedy::notes(
            &vk_i18n::t("remedy-title-kernel"),
            &[&vk_i18n::t("remedy-kernel-distro")],
        ),
        Distro::OtherArch | Distro::Other => Remedy::notes(
            &vk_i18n::t("remedy-title-kernel"),
            &[&vk_i18n::t("remedy-kernel-other")],
        ),
    }
}
