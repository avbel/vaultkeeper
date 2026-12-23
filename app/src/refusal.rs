//! A refused start, shown to someone who did not start Vaultkeeper from a terminal (linux-plan.md
//! 1c): the daemon writes the refusal to `last-refusal.txt`, posts a desktop notification and
//! starts `vaultkeeper --ui --refusal <file>`, a window that talks to no daemon and holds no
//! secrets. Without a display (the Wayland refusal) only the file and the notification remain.

use std::{
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
};

use anyhow::Context as _;
use slint::ComponentHandle as _;
use vk_i18n::Message;

use crate::os::{
    layout::SETTINGS_FILE, reasons::reason_message, security_gate::SKIP_FLAG,
    settings_file::SettingsFile,
};

const RECORD: &str = "last-refusal.txt";
/// The copy of the chosen language. In the log folder: the daemon and its UI may write there under
/// Landlock too, and the BPF protection leaves it open.
const LANGUAGE: &str = "language";
/// The record is ours, but the window still reads no more than a report can need.
const MAX_REPORT: u64 = 64 * 1024;
const MAX_LANGUAGE: u64 = 64;

/// Why a start is refused, line by line. `Display` is English, for the terminal and the logs.
#[derive(Debug)]
pub struct Refusal(Vec<Message>);

impl Refusal {
    #[must_use]
    pub const fn new(lines: Vec<Message>) -> Self {
        Self(lines)
    }

    /// The text in the current language.
    #[must_use]
    pub fn on_screen(&self) -> String {
        let lines: Vec<String> = self.0.iter().map(ToString::to_string).collect();
        lines.join("\n") + "\n"
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0
            .iter()
            .try_for_each(|line| writeln!(f, "{}", line.english()))
    }
}

impl std::error::Error for Refusal {}

/// What to show for an error that stopped the start.
#[must_use]
pub fn on_screen(error: &anyhow::Error) -> String {
    error.downcast_ref::<Refusal>().map_or_else(
        || reason_message(&error.to_string()).to_string(),
        Refusal::on_screen,
    )
}

/// `$XDG_STATE_HOME/vaultkeeper/last-refusal.txt` on Linux; next to the data elsewhere, where no
/// start is refused today.
#[must_use]
pub fn record_path(data_dir: &Path) -> PathBuf {
    #[cfg(target_os = "linux")]
    if let Some(state) = vk_platform::desktop_file::state_home() {
        return state.join("vaultkeeper").join(RECORD);
    }
    data_dir.join(RECORD)
}

/// The chosen language. When the BPF protection keeps this build out of the data folder, the copy
/// made by [`remember_language`] answers, so the refusal still speaks the user's language.
#[must_use]
pub fn saved_language(data_dir: &Path) -> Option<String> {
    language_from(&data_dir.join(SETTINGS_FILE), language_copy().as_deref())
}

/// Only Linux can lose access to the data folder.
fn language_copy() -> Option<PathBuf> {
    crate::os::log_file::log_dir()
        .filter(|_| cfg!(target_os = "linux"))
        .map(|dir| dir.join(LANGUAGE))
}

fn language_from(settings: &Path, copy: Option<&Path>) -> Option<String> {
    SettingsFile::read_language(settings).unwrap_or_else(|_| {
        let mut code = String::new();
        std::fs::File::open(copy?)
            .and_then(|file| file.take(MAX_LANGUAGE).read_to_string(&mut code))
            .ok()?;
        Some(code)
    })
}

/// Copies the chosen language out of the data folder.
pub fn remember_language(data_dir: &Path) {
    let Some(copy) = language_copy() else {
        return;
    };
    if let Err(error) = copy_language(&data_dir.join(SETTINGS_FILE), &copy) {
        tracing::warn!(%error, path = %copy.display(), "cannot copy the chosen language");
    }
}

fn copy_language(settings: &Path, copy: &Path) -> std::io::Result<()> {
    let Some(language) = SettingsFile::read_language(settings)? else {
        return match std::fs::remove_file(copy) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        };
    };
    if std::fs::read(copy).is_ok_and(|saved| saved == language.as_bytes()) {
        return Ok(());
    }
    if let Some(dir) = copy.parent() {
        std::fs::create_dir_all(dir)?;
    }
    crate::os::fs::write_private(copy, language.as_bytes())
}

/// Daemon side: records `text` and tells the user however this session allows.
pub fn present(data_dir: &Path, text: &str) {
    let path = record_path(data_dir);
    if let Err(error) = write_record(&path, text) {
        tracing::error!(%error, path = %path.display(), "cannot record the refusal");
        return;
    }
    tracing::info!(path = %path.display(), "refusal recorded");
    notify(text);
    let exe = match std::env::current_exe() {
        Ok(exe) => exe,
        Err(error) => {
            tracing::error!(%error, "cannot locate the binary for the refusal window");
            return;
        }
    };
    if let Err(error) = std::process::Command::new(exe)
        .args(["--ui", "--refusal"])
        .arg(&path)
        .stdin(std::process::Stdio::null())
        .spawn()
    {
        tracing::error!(%error, "cannot open the refusal window");
    }
}

fn write_record(path: &Path, text: &str) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(text.as_bytes())
}

/// The refused items of a refusal text: the lines between the heading and the ways out.
#[must_use]
pub fn refused_items(text: &str) -> String {
    text.lines()
        .skip_while(|line| !line.is_empty())
        .skip(1)
        .take_while(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Straight to `org.freedesktop.Notifications`, then `notify-send` if that call fails; a session
/// with neither still has the window and the file.
pub(crate) fn notify(text: &str) {
    let summary = vk_i18n::t("refusal-summary");
    let body = refused_items(text);
    #[cfg(target_os = "linux")]
    match dbus_notify(&summary, &body) {
        Ok(()) => return,
        Err(error) => tracing::debug!(%error, "no D-Bus notification, trying notify-send"),
    }
    notify_send(&summary, &body);
}

/// Runs on its own thread because `zbus::block_on` must not start inside another runtime, and
/// the wait is bounded so a stalled bus cannot hold the refusal path.
#[cfg(target_os = "linux")]
fn dbus_notify(summary: &str, body: &str) -> Result<(), String> {
    let summary = summary.to_owned();
    let body = body.to_owned();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("refusal-notify".to_owned())
        .spawn(move || {
            let _ =
                tx.send(zbus::block_on(post(&summary, &body)).map_err(|error| error.to_string()));
        })
        .map_err(|error| error.to_string())?;
    rx.recv_timeout(NOTIFY_TIMEOUT * 2)
        .map_err(|_| "the notification call timed out".to_owned())?
}

#[cfg(target_os = "linux")]
const NOTIFY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

#[cfg(target_os = "linux")]
async fn post(summary: &str, body: &str) -> zbus::Result<()> {
    use std::collections::HashMap;
    use zbus::Variant;

    const CRITICAL: u8 = 2;
    let connection = zbus::connection::Builder::session()
        .method_timeout(NOTIFY_TIMEOUT)
        .build()
        .await?;
    let hints = HashMap::from([
        ("urgency", Variant::U8(CRITICAL)),
        (
            "desktop-entry",
            Variant::from(vk_platform::desktop_file::APP_ID),
        ),
    ]);
    connection
        .call_method(
            Some("org.freedesktop.Notifications"),
            "/org/freedesktop/Notifications",
            Some("org.freedesktop.Notifications"),
            "Notify",
            &(
                "Vaultkeeper",
                0_u32,
                vk_platform::desktop_file::APP_ID,
                summary,
                body,
                Vec::<&str>::new(),
                hints,
                0_i32,
            ),
        )
        .await?;
    Ok(())
}

fn notify_send(summary: &str, body: &str) {
    let posted = std::process::Command::new("notify-send")
        .args(["--app-name=Vaultkeeper", "--urgency=critical"])
        .arg(format!("--icon={}", vk_platform::desktop_file::APP_ID))
        .arg(format!(
            "--hint=string:desktop-entry:{}",
            vk_platform::desktop_file::APP_ID
        ))
        .arg(summary)
        .arg(body)
        .stdin(std::process::Stdio::null())
        .status();
    match posted {
        Ok(status) if status.success() => {}
        Ok(status) => tracing::warn!(%status, "notify-send failed"),
        Err(error) => tracing::debug!(%error, "no notify-send in this session"),
    }
}

/// `--ui --refusal <file>`: the window with "Quit" and "Start anyway (not recommended)".
pub fn run(path: &Path) -> anyhow::Result<()> {
    let mut report = String::new();
    std::fs::File::open(path)
        .with_context(|| format!("open {}", path.display()))?
        .take(MAX_REPORT)
        .read_to_string(&mut report)
        .with_context(|| format!("read {}", path.display()))?;
    crate::run::select_backend(crate::run::Backend::Standalone)?;
    let window = crate::ui::RefusalWindow::new().context("create the refusal window")?;
    crate::i18n::bind(&window.global::<crate::ui::I18n>());
    // The heading repeats the window title.
    let body = report
        .split_once("\n\n")
        .map_or(report.as_str(), |(_, rest)| rest);
    window.set_report(body.into());
    #[cfg(target_os = "linux")]
    {
        let scheme = crate::os::linux::color_scheme::read_once();
        window
            .global::<crate::ui::Theme>()
            .set_portal_scheme(scheme.slint_code());
    }
    window.on_quit(quit);
    window.on_start_anyway(|| {
        start_anyway();
        quit();
    });
    window.run().context("show the refusal window")
}

fn quit() {
    if let Err(error) = slint::quit_event_loop() {
        tracing::error!(%error, "cannot close the refusal window");
    }
}

/// Starts the daemon once with the flag; the flag is never written to autostart.
fn start_anyway() {
    let started = std::env::current_exe().and_then(|exe| {
        std::process::Command::new(exe)
            .args(["tray", SKIP_FLAG])
            .stdin(std::process::Stdio::null())
            .spawn()
    });
    if let Err(error) = started {
        tracing::error!(%error, "cannot start Vaultkeeper despite the refusal");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_notification_lists_only_the_refused_items() {
        let text = "Vaultkeeper will not start: a required protection is missing.\n\n\
                    Kernel: SO_PEERPIDFD missing — boot a kernel 6.13 or newer\n\
                    Wayland session: no WAYLAND_DISPLAY — log in to a Wayland session\n\n\
                    Start anyway once with `vaultkeeper --skip-security-issues`.\n";
        assert_eq!(
            refused_items(text),
            "Kernel: SO_PEERPIDFD missing — boot a kernel 6.13 or newer\n\
             Wayland session: no WAYLAND_DISPLAY — log in to a Wayland session"
        );
    }

    #[test]
    fn the_language_survives_a_closed_data_folder() {
        let dir = tempfile::tempdir().expect("tempdir");
        let settings = dir.path().join("settings.json");
        let copy = dir.path().join("state/vaultkeeper").join(LANGUAGE);
        std::fs::write(&settings, r#"{"language":"uk"}"#).expect("write");
        copy_language(&settings, &copy).expect("copy");
        // A folder in its place cannot be read as a file, like one behind the protection.
        let closed = dir.path();
        assert_eq!(language_from(closed, Some(&copy)).as_deref(), Some("uk"));

        std::fs::write(&settings, r#"{"language":"en"}"#).expect("write");
        assert_eq!(
            language_from(&settings, Some(&copy)).as_deref(),
            Some("en"),
            "readable settings win over an old copy"
        );
        assert_eq!(
            language_from(&settings, None).as_deref(),
            Some("en"),
            "a system without a copy"
        );

        std::fs::write(&settings, "{}").expect("write");
        copy_language(&settings, &copy).expect("back to the system language");
        copy_language(&settings, &copy).expect("nothing left to remove");
        assert_eq!(language_from(closed, Some(&copy)), None);
    }

    #[test]
    fn the_record_is_private_and_replaced_on_each_refusal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("state/vaultkeeper").join(RECORD);
        write_record(&path, "first").expect("write");
        write_record(&path, "second").expect("rewrite");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "second");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
