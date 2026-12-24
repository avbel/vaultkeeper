//! The reasons and fixes that probes and the platform crates give as English text. They cross the
//! IPC and go to the logs that way; the screen shows [`reason_message`].

use vk_i18n::Message;

/// The texts with a translation; `*` stands for a value. The first match counts, so the broad ones
/// come last. Any other text (an operating system error) shows as it came.
const REASONS: &[(&str, &str)] = &[
    ("secret store: *", "why-secret-store"),
    ("keychain error: *", "why-keychain"),
    ("cannot start systemd-creds: *", "why-creds-not-started"),
    ("systemd-creds io error: *", "why-creds-io"),
    (
        "data exceeds the * byte limit for systemd-creds",
        "why-creds-too-large",
    ),
    (
        "the token is wrapped by systemd-creds, which is not available",
        "why-creds-token-wrapped",
    ),
    ("no key is loaded for this account", "why-secret-no-key"),
    (
        "the stored secret cannot be decrypted; log in again",
        "why-secret-undecryptable",
    ),
    (
        "the OS random number generator failed: *",
        "why-random-failed",
    ),
    (
        "systemd-creds stopped working since Vaultkeeper started: *",
        "prot-why-creds-stopped",
    ),
    (
        "systemd-creds is not installed",
        "prot-why-creds-not-installed",
    ),
    (
        "systemd-creds --version failed: *",
        "prot-why-creds-version-failed",
    ),
    (
        "systemd * is too old for systemd-creds --user (needs *)",
        "prot-why-creds-too-old",
    ),
    ("systemd-creds cannot encrypt: *", "prot-why-creds-encrypt"),
    ("systemd-creds cannot decrypt: *", "prot-why-creds-decrypt"),
    (
        "systemd-creds round trip returned different data",
        "prot-why-creds-round-trip",
    ),
    (
        "systemd-creds used the null key, which protects nothing",
        "prot-why-creds-null-key",
    ),
    (
        "systemd-creds did not finish in time",
        "prot-why-creds-timeout",
    ),
    (
        "systemd-creds failed (terminated by a signal)",
        "prot-why-creds-signal",
    ),
    (
        "systemd-creds failed (exit status *)",
        "prot-why-creds-exit-status",
    ),
    ("the kernel's LSM list lacks bpf (*)", "prot-why-bpf-no-lsm"),
    (
        "the vaultkeeper-bpf service is stopped",
        "prot-why-bpf-stopped",
    ),
    (
        "the installed helper speaks ABI *, this build *; run its update",
        "prot-why-bpf-abi",
    ),
    ("the self-test failed: *", "prot-why-bpf-self-test"),
    (
        "not self-tested since Vaultkeeper started; restart it",
        "prot-why-bpf-not-tested",
    ),
    ("unreadable status file: *", "prot-why-bpf-status-file"),
    ("cannot measure this build: *", "prot-why-bpf-measure"),
    (
        "cat did not finish within a second",
        "prot-why-bpf-cat-timeout",
    ),
    ("the process is dumpable", "prot-why-dumpable"),
    ("process * is tracing Vaultkeeper", "prot-why-traced"),
    (
        "the home directory or the path of the vaultkeeper binary is unknown",
        "prot-why-unknown-paths",
    ),
    ("not applied at startup", "prot-why-not-applied"),
    ("failed to apply: *", "prot-why-apply-failed"),
    (
        "the app did not provide the portal clipboard",
        "prot-why-no-portal-clipboard",
    ),
    ("XDG_RUNTIME_DIR is not set", "prot-why-no-runtime-dir"),
    ("WAYLAND_DISPLAY is not set", "prot-why-no-wayland-display"),
    ("cannot connect to *: *", "prot-why-cannot-connect"),
    ("* is owned by uid *, not by this user", "why-folder-owner"),
    ("* is owned by uid *, not *", "prot-why-wrong-owner"),
    ("* has mode *, not 700", "prot-why-wrong-mode"),
    ("* is not on tmpfs", "prot-why-not-tmpfs"),
    ("* is not a directory", "prot-why-not-directory"),
    ("cat failed otherwise: *", "why-bpf-cat-failed"),
    ("cannot write *: *", "why-cannot-write"),
    ("cannot run /bin/cat: *", "why-bpf-cat-not-run"),
    (
        "process * is tracing Vaultkeeper and could read its memory; close that program or debugger and start Vaultkeeper again",
        "why-traced-at-start",
    ),
    (
        "Vaultkeeper could not confirm that other programs cannot read its memory: *",
        "why-memory-unconfirmed",
    ),
    (
        "boot linux-omarchy, linux or linux-lts (6.13 or newer): sudo omarchy kernel set linux-omarchy",
        "fix-kernel-omarchy",
    ),
    (
        "boot the distribution's stock kernel (6.13 or newer)",
        "fix-kernel-stock",
    ),
    ("boot a kernel 6.13 or newer", "fix-kernel"),
    (
        "log in through a session manager (logind) or export XDG_RUNTIME_DIR=/run/user/$(id -u)",
        "fix-runtime-dir",
    ),
    (
        "log in to the \"Ubuntu\" (Wayland) session",
        "fix-wayland-ubuntu",
    ),
    (
        "start Hyprland through UWSM (the Omarchy default)",
        "fix-wayland-omarchy",
    ),
    (
        "log in to a Wayland session; X11 is not supported",
        "fix-wayland",
    ),
    (
        "The kernel's LSM list (*) lacks bpf. Add it with a Limine drop-in, then reboot:",
        "fix-bpf-omarchy",
    ),
    (
        "The kernel's LSM list (*) lacks bpf. Add lsm=* to GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub, then:",
        "fix-bpf-ubuntu",
    ),
    (
        "The kernel's LSM list (*) lacks bpf. Add it, then reboot:",
        "fix-bpf-fedora",
    ),
    (
        "The kernel's LSM list (*) lacks bpf. Add bpf to the lsm= list on your boot loader's kernel command line (keep the entries already there: lsm=*,bpf), reboot, and run this install again.",
        "fix-bpf-other",
    ),
    ("Then run this install again.", "fix-bpf-install-again"),
    (
        "Reboot and run this install again.",
        "fix-bpf-reboot-install-again",
    ),
    (
        "the clipboard portal worker stopped",
        "why-clipboard-portal-stopped",
    ),
    (
        "the clipboard portal did not answer",
        "why-clipboard-portal-silent",
    ),
    (
        "the clipboard owner did not answer",
        "why-clipboard-owner-silent",
    ),
    (
        "the clipboard portal permission was refused recently",
        "why-clipboard-refused-recently",
    ),
    (
        "the clipboard permission dialog was dismissed",
        "why-clipboard-dialog-dismissed",
    ),
    ("no RemoteDesktop portal: *", "why-clipboard-no-portal"),
    (
        "RemoteDesktop portal version * has no clipboard support",
        "why-clipboard-portal-old",
    ),
    (
        "the permission was not granted: *",
        "why-clipboard-not-granted",
    ),
    (
        "the session was started without clipboard access",
        "why-clipboard-no-access",
    ),
    ("executable path is not UTF-8: *", "why-path-not-text"),
    (
        "neither XDG_CONFIG_HOME nor HOME is set",
        "why-no-config-home",
    ),
    ("cannot locate the running executable", "why-no-executable"),
    (
        "the BPF protection is not installed; install it with: sudo \"$(command -v vaultkeeper)\" security install",
        "why-enroll-not-installed",
    ),
    ("the binary's path is not text", "why-enroll-path"),
    ("no answer to the enrolment request", "why-enroll-silent"),
    ("not authorized for *", "why-enroll-not-authorized"),
    ("* is a reparse point", "why-folder-reparse-point"),
    (
        "* is owned by *, not the user or Administrators",
        "why-folder-owner-windows",
    ),
    ("* grants access to *", "why-folder-foreign-access"),
    ("* is a symbolic link", "why-folder-symlink"),
    ("cannot check *: *", "why-folder-unchecked"),
    ("* did not answer in time", "why-no-answer-in-time"),
    ("* failed: *", "why-failed"),
];

/// The values `*` stands for, or `None` when `text` does not follow `template`.
fn values<'a>(template: &str, text: &'a str) -> Option<Vec<&'a str>> {
    let mut parts = template.split('*');
    let mut rest = text.strip_prefix(parts.next()?)?;
    let mut parts = parts.peekable();
    let mut found = Vec::new();
    while let Some(part) = parts.next() {
        let end = if parts.peek().is_none() {
            rest.strip_suffix(part)?.len()
        } else {
            rest.find(part)?
        };
        found.push(&rest[..end]);
        rest = &rest[end + part.len()..];
    }
    rest.is_empty().then_some(found)
}

/// A probe's reason as a message; one inside another ("the self-test failed: …") as well.
#[must_use]
pub fn reason_message(why: &str) -> Message {
    for (template, key) in REASONS.iter().copied() {
        if let Some(found) = values(template, why) {
            return ["a", "b", "c"]
                .into_iter()
                .zip(found)
                .fold(vk_i18n::msg(key), |message, (name, value)| {
                    message.with(name, reason_message(value))
                });
        }
    }
    why.into()
}

/// A fix of several lines, each as a message; a line with a command has none and shows as it came.
pub fn fix_lines(fix: &str) -> impl Iterator<Item = Message> {
    fix.lines().map(reason_message)
}

/// A platform error without the English prefix its `Display` adds.
#[must_use]
pub fn platform_message(error: &vk_platform::Error) -> Message {
    use vk_platform::Error;
    match error {
        Error::Clipboard(why) | Error::Autostart(why) | Error::Keychain(why) => reason_message(why),
        other => other.to_string().into(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    /// Templates whose text is put together from parts, with the part to look for.
    const COMPOSED: &[(&str, &str)] = &[
        (
            "systemd-creds stopped working since Vaultkeeper started: *",
            "systemd-creds stopped working since Vaultkeeper started:",
        ),
        (
            "systemd-creds failed (terminated by a signal)",
            "terminated by a signal",
        ),
        ("systemd-creds failed (exit status *)", "exit status *"),
        ("failed to apply: *", "failed to apply: "),
    ];

    fn read_sources(dir: &Path, out: &mut String) {
        for entry in std::fs::read_dir(dir).expect("source folder").flatten() {
            let path = entry.path();
            if path.is_dir() {
                read_sources(&path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs")
                && !path.ends_with("os/reasons.rs")
                && !path.ends_with("tests.rs")
            {
                out.push_str(&std::fs::read_to_string(&path).expect("source file"));
            }
        }
    }

    /// Joins continued lines, unescapes quotes, quotes every line of a text with several and turns
    /// every `{value}` into `*`.
    fn as_templates(source: &str) -> String {
        let mut joined = String::with_capacity(source.len());
        for (index, part) in source.replace("\r\n", "\n").split("\\\n").enumerate() {
            joined.push_str(if index == 0 { part } else { part.trim_start() });
        }
        let mut out = String::with_capacity(joined.len());
        let joined = joined.replace("\\\"", "\"").replace("\\n", "\"\n\"");
        for line in joined.lines() {
            let mut rest = line;
            while let Some(open) = rest.find('{') {
                let inside = &rest[open + 1..];
                let Some(close) = inside
                    .find(['{', '}'])
                    .filter(|at| inside[*at..].starts_with('}'))
                else {
                    out.push_str(&rest[..=open]);
                    rest = inside;
                    continue;
                };
                out.push_str(&rest[..open]);
                out.push('*');
                rest = &inside[close + 1..];
            }
            out.push_str(rest);
            out.push('\n');
        }
        out
    }

    /// Both sides must keep the same words: a reworded reason would fall back to English.
    #[test]
    fn every_reason_is_still_written_that_way_where_it_is_produced() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut sources = String::new();
        for dir in [
            "crates/linux/src",
            "crates/platform/src",
            "crates/vault/src",
            "crates/bpf-helper/src",
            "app/src/os/autotype",
            "app/src/os/linux",
            "app/src/daemon",
        ] {
            read_sources(&root.join(dir), &mut sources);
        }
        for file in ["security_gate.rs", "self_protection.rs"] {
            let path = root.join("app/src/os").join(file);
            sources.push_str(&std::fs::read_to_string(path).expect("source file"));
        }
        let sources = as_templates(&sources);
        let missing: Vec<&str> = REASONS
            .iter()
            .map(|(template, _)| {
                COMPOSED
                    .iter()
                    .find(|(composed, _)| composed == template)
                    .map_or(*template, |(_, part)| *part)
            })
            .filter(|text| !sources.contains(&format!("\"{text}\"")))
            .collect();
        assert_eq!(missing, Vec::<&str>::new());
    }

    #[test]
    fn a_translated_reason_keeps_its_english_text() {
        for (template, key) in REASONS {
            let mut text = (*template).to_owned();
            for value in ["7", "/run/user/1000", "x"] {
                text = text.replacen('*', value, 1);
            }
            let message = reason_message(&text);
            assert!(
                matches!(&message, Message::Key { key: found, .. } if found == key),
                "{text}: {message:?}"
            );
            assert_eq!(message.english(), text);
        }
        assert_eq!(
            reason_message("Permission denied (os error 13)"),
            Message::from("Permission denied (os error 13)")
        );
    }
}
