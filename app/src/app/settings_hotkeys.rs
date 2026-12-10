//! Settings → Shortcuts: one recorder per global shortcut. Every path (a recorded key, an
//! accessibility set-value, Delete) ends in `accept_hotkey`, which validates, saves and re-shows
//! every value.

use slint::{
    ComponentHandle,
    winit_030::{
        EventResult, WinitWindowAccessor,
        winit::{
            event::{ElementState, WindowEvent},
            keyboard::{ModifiersState, PhysicalKey},
        },
    },
};
use slint::{ModelRc, VecModel};
use vk_ipc::{HotkeyMode, HotkeySlot, PerSlot};
use vk_platform::desktop_file::APP_ID;
use vk_vault::VaultService;

use super::{App, handler};
use crate::{
    hooks::{HookError, HookResult},
    hotkey_recorder::{
        ALTGR_WARNING, Mods, UNAVAILABLE_NOTICE, accelerator, is_modifier_text, key_from_text,
        physical_accelerator,
    },
    settings::{DEFAULT_HOTKEY, Settings, ctrl_alt_only, hotkey_display, hotkey_symbols},
    shortcut_syntax::{Compositor, compositor_lines, global_lines},
    ui::{HotkeyView, SettingsWindow},
};

/// The slot whose recorder waits for a key (`recording-slot` is its index plus one).
fn recording_slot(window: &SettingsWindow) -> Option<HotkeySlot> {
    let index = usize::try_from(window.get_recording_slot()).ok()?;
    HotkeySlot::ALL.get(index.checked_sub(1)?).copied()
}

/// The window's slot index; out-of-range values come from no recorder and are ignored.
fn slot_at(index: i32) -> Option<HotkeySlot> {
    HotkeySlot::ALL.get(usize::try_from(index).ok()?).copied()
}

const fn slot_label(slot: HotkeySlot) -> &'static str {
    match slot {
        HotkeySlot::QuickPanel => "Quick Panel",
        HotkeySlot::Generator => "Generator",
        HotkeySlot::NewSend => "New Send",
    }
}

/// Shortcuts the OS refused to register, as the daemon reported.
pub(super) type Issues = PerSlot<bool>;

/// Who owns the shortcuts and what the desktop calls each, as the daemon reported (Linux only;
/// elsewhere the recorders are the whole story).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Bindings {
    pub mode: HotkeyMode,
    pub triggers: PerSlot<String>,
}

/// What Settings adds to the recorders when the desktop owns the shortcuts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct SystemView {
    /// Per slot; empty leaves the recorder's own note.
    notes: PerSlot<String>,
    /// The desktop has a shortcut dialog the "Change in system settings…" button opens.
    configurable: bool,
    lines_hint: String,
    lines: String,
}

fn system_view(bindings: &Bindings, settings: &Settings, compositor: Compositor) -> SystemView {
    // Only a shortcut that has an accelerator is bound, so only it gets a note.
    let notes_for = |note: &dyn Fn(HotkeySlot) -> String| {
        PerSlot::from_fn(|slot| {
            if slot == HotkeySlot::QuickPanel || !settings.hotkey_for(slot).trim().is_empty() {
                note(slot)
            } else {
                String::new()
            }
        })
    };
    match bindings.mode {
        HotkeyMode::Recorder => SystemView::default(),
        HotkeyMode::Portal => with_global_binds(
            SystemView {
                notes: notes_for(&|slot| assigned_note(&bindings.triggers[slot])),
                configurable: true,
                ..SystemView::default()
            },
            compositor,
            settings,
            bindings,
        ),
        HotkeyMode::PortalPending => SystemView {
            notes: notes_for(&|_| PENDING_NOTE.to_owned()),
            configurable: true,
            ..SystemView::default()
        },
        HotkeyMode::Manual => {
            let lines = compositor_lines(compositor, &launcher(), &settings.hotkeys());
            SystemView {
                lines_hint: manual_hint(compositor, lines.is_some()).to_owned(),
                lines: lines.unwrap_or_default(),
                ..SystemView::default()
            }
        }
    }
}

/// Hyprland's portal backend has no shortcut dialog, so the portal shortcut stays unassigned
/// until the user adds a `global` bind to the compositor config; show that exact line instead of
/// the useless "Change in system settings" button.
fn with_global_binds(
    view: SystemView,
    compositor: Compositor,
    settings: &Settings,
    bindings: &Bindings,
) -> SystemView {
    let mut accelerators = settings.hotkeys();
    if accelerators[HotkeySlot::QuickPanel].trim().is_empty() {
        accelerators[HotkeySlot::QuickPanel] = DEFAULT_HOTKEY;
    }
    let Some(lines) = global_lines(compositor, APP_ID, &accelerators) else {
        return view;
    };
    let notes = PerSlot::from_fn(|slot| {
        let note = &view.notes[slot];
        if !note.is_empty() && bindings.triggers[slot].is_empty() {
            "Not bound yet. Add the line below to your Hyprland config.".to_owned()
        } else {
            note.clone()
        }
    });
    SystemView {
        notes,
        configurable: false,
        lines_hint: global_hint(compositor).to_owned(),
        lines,
    }
}

const fn global_hint(compositor: Compositor) -> &'static str {
    match compositor {
        Compositor::Omarchy => {
            "Add to ~/.config/hypr/bindings.lua, then run hyprctl reload (Hyprland has no shortcut dialog for apps):"
        }
        _ => {
            "Add to your Hyprland config, then run hyprctl reload (Hyprland has no shortcut dialog for apps):"
        }
    }
}

const PENDING_NOTE: &str = "Waiting for you to confirm the shortcut in your desktop's dialog (it may be behind other windows).";

/// GNOME describes a trigger as "Press <Shift><Control>space"; show it like the recorders do.
fn friendly_trigger(description: &str) -> String {
    let rest = description
        .strip_prefix("Press ")
        .unwrap_or(description)
        .trim();
    if !rest.starts_with('<') {
        return rest.to_owned();
    }
    let mut parts = Vec::new();
    let mut remaining = rest;
    while let Some(after) = remaining.strip_prefix('<') {
        let Some((modifier, tail)) = after.split_once('>') else {
            return rest.to_owned();
        };
        parts.push(match modifier {
            "Control" => "Ctrl".to_owned(),
            other => other.to_owned(),
        });
        remaining = tail;
    }
    let mut key = remaining.chars();
    let Some(first) = key.next() else {
        return rest.to_owned();
    };
    parts.push(first.to_uppercase().chain(key).collect());
    parts.join("+")
}

fn assigned_note(trigger: &str) -> String {
    if trigger.is_empty() {
        "Not assigned by your desktop yet. Use \"Change in system settings…\".".to_owned()
    } else {
        format!("Your desktop uses: {}", friendly_trigger(trigger))
    }
}

const fn manual_hint(compositor: Compositor, has_lines: bool) -> &'static str {
    match (compositor, has_lines) {
        (Compositor::Sway, true) => {
            "This desktop cannot register global shortcuts for apps. Add to your Sway config:"
        }
        (Compositor::Hyprland, true) => {
            "This desktop cannot register global shortcuts for apps. Add to your Hyprland config:"
        }
        (Compositor::Omarchy, true) => {
            "This desktop cannot register global shortcuts for apps. Add to ~/.config/hypr/bindings.lua:"
        }
        _ => {
            "This desktop cannot register global shortcuts for apps. Bind `vaultkeeper --search` (and `vaultkeeper --generator` or `vaultkeeper --new-send`) to keys in your desktop's keyboard settings."
        }
    }
}

/// What a compositor binding runs: `vaultkeeper` when the shell finds it on `PATH`, else the
/// running binary's own path, which the compositor can always start.
#[cfg(all(target_os = "linux", not(test)))]
fn launcher() -> String {
    resolve_launcher(
        std::env::var_os("PATH").as_deref(),
        std::env::current_exe().ok().as_deref(),
    )
}

#[cfg(any(not(target_os = "linux"), test))]
fn launcher() -> String {
    "vaultkeeper".to_owned()
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn resolve_launcher(path: Option<&std::ffi::OsStr>, exe: Option<&std::path::Path>) -> String {
    const NAME: &str = "vaultkeeper";
    let on_path = path.is_some_and(|path| {
        std::env::split_paths(path).any(|dir| {
            let candidate = dir.join(NAME);
            candidate.is_file() && is_executable(&candidate)
        })
    });
    match exe {
        Some(exe) if !on_path => exe.display().to_string(),
        _ => NAME.to_owned(),
    }
}

#[cfg(any(target_os = "linux", all(test, unix)))]
fn is_executable(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    path.metadata()
        .is_ok_and(|meta| meta.permissions().mode() & 0o111 != 0)
}

#[cfg(target_os = "linux")]
fn current_compositor() -> Compositor {
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    let omarchy = vk_linux::distro::detect() == vk_linux::distro::Distro::Omarchy;
    let lua = omarchy
        && std::env::var_os("HOME").is_some_and(|home| {
            std::path::Path::new(&home)
                .join(".config/hypr/bindings.lua")
                .is_file()
        });
    Compositor::detect(&desktop, lua)
}

#[cfg(not(target_os = "linux"))]
const fn current_compositor() -> Compositor {
    Compositor::Other
}

/// The binding lines the Copy button puts on the clipboard.
pub(super) fn manual_lines(bindings: &Bindings, settings: &Settings) -> String {
    system_view(bindings, settings, current_compositor()).lines
}

/// What to show under a shortcut: the refusal wins over the AltGr hint, which macOS never needs.
pub(super) fn hotkey_note(accelerator: &str, refused: bool) -> (&'static str, bool) {
    if refused {
        (UNAVAILABLE_NOTICE, true)
    } else if cfg!(not(target_os = "macos")) && ctrl_alt_only(accelerator) {
        (ALTGR_WARNING, false)
    } else {
        ("", false)
    }
}

pub(super) fn show_hotkeys(
    window: &SettingsWindow,
    settings: &Settings,
    issues: Issues,
    bindings: &Bindings,
) {
    let system = system_view(bindings, settings, current_compositor());
    let views: Vec<HotkeyView> = HotkeySlot::ALL
        .into_iter()
        .map(|slot| {
            let accelerator = settings.hotkey_for(slot);
            let (note, refused) = hotkey_note(accelerator, issues[slot]);
            let system_note = &system.notes[slot];
            HotkeyView {
                accelerator: accelerator.into(),
                shown: hotkey_display(accelerator).into(),
                note: if system_note.is_empty() {
                    note
                } else {
                    system_note.as_str()
                }
                .into(),
                note_is_error: refused,
            }
        })
        .collect();
    window.set_hotkeys(ModelRc::new(VecModel::from(views)));
    window.set_shortcuts_configurable(system.configurable);
    window.set_shortcut_lines_hint(system.lines_hint.into());
    window.set_shortcut_lines(system.lines.into());
}

/// Slint reports ⌘ as `control` and ⌃ as `meta` on macOS; elsewhere `control` is Ctrl and
/// `meta` is the Win or Super key.
#[allow(
    clippy::fn_params_excessive_bools,
    reason = "mirrors the Slint callback"
)]
fn slint_mods(control: bool, meta: bool, alt: bool, shift: bool) -> Mods {
    let (cmd, ctrl) = if cfg!(not(target_os = "macos")) {
        (meta, control)
    } else {
        (control, meta)
    };
    Mods {
        cmd,
        ctrl,
        alt,
        shift,
    }
}

impl<S: VaultService> App<S> {
    pub(super) fn bind_hotkeys(&self, window: &SettingsWindow) {
        window.on_hotkey_accepted(handler!(self, |app, index, accelerator| {
            if let Some(slot) = slot_at(index) {
                app.accept_hotkey(slot, &accelerator);
            }
        }));
        window.on_hotkey_pressed(handler!(
            self,
            false,
            |app, index, text, control, meta, alt, shift| {
                slot_at(index).is_some_and(|slot| {
                    app.record_text(slot, &text, slint_mods(control, meta, alt, shift))
                })
            }
        ));
        window.on_configure_shortcuts(handler!(self, |app| {
            app.hooks.hotkey.configure_system();
        }));
        window.on_copy_shortcut_lines(handler!(self, false, |app| {
            let lines = zeroize::Zeroizing::new(manual_lines(
                &app.hotkey_bindings.borrow(),
                &app.settings.borrow(),
            ));
            app.copy_text("shortcut lines", &lines)
        }));
        window.on_recording_changed(handler!(self, |app, recording| {
            app.hooks.hotkey.pause(recording);
        }));
        self.filter_recorder_keys(window);
    }

    pub(super) fn hotkey_issues_changed(&self, refused: Issues) {
        self.hotkey_issues.set(refused);
        let window = self
            .settings_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong);
        if let Some(window) = window {
            show_hotkeys(
                &window,
                &self.settings.borrow(),
                self.hotkey_issues.get(),
                &self.hotkey_bindings.borrow(),
            );
        }
    }

    pub(super) fn hotkey_bindings_changed(&self, bindings: Bindings) {
        self.hotkey_bindings.replace(bindings);
        let window = self
            .settings_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong);
        if let Some(window) = window {
            show_hotkeys(
                &window,
                &self.settings.borrow(),
                self.hotkey_issues.get(),
                &self.hotkey_bindings.borrow(),
            );
        }
    }

    /// A window closed mid-recording may never report the stop.
    pub(super) fn end_recording(&self, window: &SettingsWindow) {
        if window.get_recording_slot() != 0 {
            window.invoke_stop_recording();
            self.hooks.hotkey.pause(false);
        }
    }

    /// Records by physical key before Slint sees the press: Slint's key text is what the layout
    /// typed (⌥G gives "©", ⌥E is a dead key Slint drops, a Cyrillic layout gives "п"), while
    /// the daemon registers the physical key. Presses this cannot record (Esc, Delete, a key
    /// without a modifier the recorder accepts) go on to the recorder's own handling. A no-op off the winit backend.
    fn filter_recorder_keys(&self, window: &SettingsWindow) {
        let app = std::rc::Weak::clone(&self.me);
        let weak = window.as_weak();
        let mut held = ModifiersState::empty();
        window
            .window()
            .on_winit_window_event(move |_, event| match event {
                WindowEvent::ModifiersChanged(modifiers) => {
                    held = modifiers.state();
                    EventResult::Propagate
                }
                WindowEvent::KeyboardInput {
                    event,
                    is_synthetic: false,
                    ..
                } if event.state == ElementState::Pressed => {
                    match (app.upgrade(), weak.upgrade()) {
                        (Some(app), Some(window)) => {
                            app.record_physical(&window, event.physical_key, held)
                        }
                        _ => EventResult::Propagate,
                    }
                }
                _ => EventResult::Propagate,
            });
    }

    fn record_physical(
        &self,
        window: &SettingsWindow,
        key: PhysicalKey,
        held: ModifiersState,
    ) -> EventResult {
        let Some(slot) = recording_slot(window) else {
            return EventResult::Propagate;
        };
        let PhysicalKey::Code(code) = key else {
            return EventResult::Propagate;
        };
        let Ok(text) = physical_accelerator(code, held) else {
            return EventResult::Propagate;
        };
        if self.accept_hotkey(slot, &text) {
            window.invoke_stop_recording();
        }
        EventResult::PreventDefault
    }

    fn record_text(&self, slot: HotkeySlot, text: &str, mods: Mods) -> bool {
        if is_modifier_text(text) {
            return false;
        }
        match accelerator(mods, key_from_text(text)) {
            Ok(text) => self.accept_hotkey(slot, &text),
            Err(reject) => {
                self.report(Err(HookError::Failed(reject.to_string())));
                false
            }
        }
    }

    /// `true` when saved. Either way both recorders show the saved values again, so a refused
    /// shortcut does not stay on screen.
    fn accept_hotkey(&self, slot: HotkeySlot, accelerator: &str) -> bool {
        let accelerator = accelerator.trim();
        let saved = match self.check_hotkey(slot, accelerator) {
            Ok(()) => {
                let mut issues = self.hotkey_issues.get();
                issues[slot] = false;
                self.hotkey_issues.set(issues);
                self.update_settings(|settings| {
                    accelerator.clone_into(settings.hotkey_for_mut(slot));
                });
                true
            }
            Err(error) => {
                self.report(Err(error));
                false
            }
        };
        let window = self
            .settings_window
            .borrow()
            .as_ref()
            .map(ComponentHandle::clone_strong);
        if let Some(window) = window {
            show_hotkeys(
                &window,
                &self.settings.borrow(),
                self.hotkey_issues.get(),
                &self.hotkey_bindings.borrow(),
            );
        }
        saved
    }

    fn check_hotkey(&self, slot: HotkeySlot, accelerator: &str) -> HookResult<()> {
        if accelerator.is_empty() {
            return if slot == HotkeySlot::QuickPanel {
                Err(HookError::Failed(
                    "The Quick Panel needs a hotkey".to_owned(),
                ))
            } else {
                Ok(())
            };
        }
        let taken = {
            let settings = self.settings.borrow();
            HotkeySlot::ALL
                .into_iter()
                .filter(|other| *other != slot)
                .find(|other| same_shortcut(accelerator, settings.hotkey_for(*other)))
                .map(|other| format!("Already the {} hotkey", slot_label(other)))
        };
        if let Some(message) = taken {
            return Err(HookError::Failed(message));
        }
        // Checked before saving: the daemon registers whatever the file says.
        self.hooks.hotkey.register(accelerator)
    }
}

/// The same keys however they are spelled ("cmd+alt+g" and "Alt+Cmd+G"); empty matches nothing.
fn same_shortcut(a: &str, b: &str) -> bool {
    !a.is_empty() && hotkey_symbols(a).to_lowercase() == hotkey_symbols(b).to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_shortcut_shows_the_platform_notice_as_an_error() {
        let (text, is_error) = hotkey_note("Ctrl+Shift+Space", true);
        assert_eq!(text, UNAVAILABLE_NOTICE);
        assert!(is_error);
        assert_eq!(hotkey_note("Ctrl+Shift+Space", false), ("", false));
    }

    #[test]
    fn the_altgr_hint_is_a_non_error_note_off_macos() {
        let expected = if cfg!(not(target_os = "macos")) {
            (ALTGR_WARNING, false)
        } else {
            ("", false)
        };
        assert_eq!(hotkey_note("Ctrl+Alt+G", false), expected);
    }

    fn bindings(mode: HotkeyMode, quick_panel: &str) -> Bindings {
        Bindings {
            mode,
            triggers: PerSlot([quick_panel.to_owned(), String::new(), String::new()]),
        }
    }

    #[test]
    fn the_recorders_stand_alone_where_the_daemon_registers_the_shortcuts() {
        let view = system_view(&Bindings::default(), &Settings::default(), Compositor::Sway);
        assert_eq!(view, SystemView::default());
    }

    #[test]
    fn a_portal_shows_the_desktops_trigger_and_offers_its_dialog() {
        let settings = Settings {
            generator_hotkey: String::new(),
            ..Settings::default()
        };
        let view = system_view(
            &bindings(HotkeyMode::Portal, "Ctrl+Shift+Space"),
            &settings,
            Compositor::Other,
        );
        assert_eq!(
            view.notes[HotkeySlot::QuickPanel],
            "Your desktop uses: Ctrl+Shift+Space"
        );
        assert_eq!(
            view.notes[HotkeySlot::Generator],
            "",
            "no Generator shortcut, nothing to say"
        );
        assert!(view.configurable);
        let unassigned = system_view(
            &bindings(HotkeyMode::Portal, ""),
            &settings,
            Compositor::Other,
        );
        assert!(unassigned.notes[HotkeySlot::QuickPanel].starts_with("Not assigned"));
    }

    #[test]
    fn gnome_trigger_text_reads_like_the_recorder() {
        assert_eq!(
            friendly_trigger("Press <Shift><Control>space"),
            "Shift+Ctrl+Space"
        );
        assert_eq!(
            friendly_trigger("Press Ctrl+Shift+Space"),
            "Ctrl+Shift+Space"
        );
        assert_eq!(friendly_trigger("<Super"), "<Super");
    }

    #[test]
    fn an_unanswered_portal_dialog_reads_as_pending_and_still_offers_the_dialog() {
        let settings = Settings {
            generator_hotkey: String::new(),
            ..Settings::default()
        };
        let view = system_view(
            &bindings(HotkeyMode::PortalPending, ""),
            &settings,
            Compositor::Other,
        );
        assert!(view.notes[HotkeySlot::QuickPanel].starts_with("Waiting for you"));
        assert_eq!(view.notes[HotkeySlot::Generator], "");
        assert!(view.configurable);
    }

    #[test]
    fn without_a_portal_the_compositor_lines_follow_the_saved_shortcuts() {
        let settings = Settings {
            hotkey: "Ctrl+Shift+Space".to_owned(),
            generator_hotkey: String::new(),
            ..Settings::default()
        };
        let view = system_view(
            &bindings(HotkeyMode::Manual, ""),
            &settings,
            Compositor::Omarchy,
        );
        assert_eq!(
            view.lines,
            "o.bind(\"CTRL + SHIFT + SPACE\", \"Vaultkeeper\", \"vaultkeeper --search\")"
        );
        assert!(view.lines_hint.contains("bindings.lua"));
        assert!(!view.configurable);
        let other = system_view(
            &bindings(HotkeyMode::Manual, ""),
            &settings,
            Compositor::Other,
        );
        assert_eq!(other.lines, "");
        assert!(other.lines_hint.contains("vaultkeeper --search"));
    }

    #[cfg(unix)]
    #[test]
    fn the_launcher_is_the_bare_name_on_path_and_the_absolute_binary_otherwise() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("dir");
        let exe = std::path::Path::new("/home/me/target/debug/vaultkeeper");
        let path = std::env::join_paths([dir.path()]).expect("path");
        assert_eq!(
            resolve_launcher(Some(&path), Some(exe)),
            "/home/me/target/debug/vaultkeeper"
        );
        let installed = dir.path().join("vaultkeeper");
        std::fs::write(&installed, "").expect("file");
        std::fs::set_permissions(&installed, std::fs::Permissions::from_mode(0o755))
            .expect("chmod");
        assert_eq!(resolve_launcher(Some(&path), Some(exe)), "vaultkeeper");
        assert_eq!(resolve_launcher(None, None), "vaultkeeper");
    }

    #[test]
    fn sway_without_a_portal_shows_the_bindsym_line() {
        let view = system_view(
            &bindings(HotkeyMode::Manual, ""),
            &Settings {
                hotkey: "Ctrl+Shift+Space".to_owned(),
                generator_hotkey: String::new(),
                ..Settings::default()
            },
            Compositor::Sway,
        );
        assert_eq!(
            view.lines,
            "bindsym Ctrl+Shift+space exec vaultkeeper --search"
        );
        assert!(view.lines_hint.contains("Sway config"));
    }

    #[test]
    fn hyprland_shows_the_global_bind_instead_of_the_system_dialog() {
        let settings = Settings {
            hotkey: "Ctrl+Shift+Space".to_owned(),
            ..Settings::default()
        };
        let view = system_view(
            &bindings(HotkeyMode::Portal, ""),
            &settings,
            Compositor::Omarchy,
        );
        assert_eq!(
            view.lines,
            "o.bind(\"CTRL + SHIFT + SPACE\", \"Vaultkeeper\", \
             hl.dsp.global(\"io.github.avbel.Vaultkeeper:quick-panel\"))"
        );
        assert!(!view.configurable);
        assert!(view.lines_hint.contains("bindings.lua"));
        assert!(view.notes[HotkeySlot::QuickPanel].starts_with("Not bound yet"));
        let classic = system_view(
            &bindings(HotkeyMode::Portal, ""),
            &Settings {
                hotkey: "Ctrl+Alt+K".to_owned(),
                ..Settings::default()
            },
            Compositor::Hyprland,
        );
        assert_eq!(
            classic.lines,
            "bind = CTRL ALT, K, global, io.github.avbel.Vaultkeeper:quick-panel"
        );
    }

    #[test]
    fn an_empty_quick_panel_shortcut_falls_back_to_the_default_in_the_bind() {
        let settings = Settings {
            hotkey: String::new(),
            ..Settings::default()
        };
        let view = system_view(
            &bindings(HotkeyMode::Portal, ""),
            &settings,
            Compositor::Hyprland,
        );
        let expected = global_lines(
            Compositor::Hyprland,
            APP_ID,
            &PerSlot([DEFAULT_HOTKEY, "", ""]),
        )
        .expect("default has a line");
        assert_eq!(view.lines, expected);
    }

    #[test]
    fn other_portal_desktops_keep_the_system_dialog() {
        let view = system_view(
            &bindings(HotkeyMode::Portal, ""),
            &Settings::default(),
            Compositor::Other,
        );
        assert!(view.configurable);
        assert_eq!(view.lines, "");
    }

    #[test]
    fn shortcuts_match_whatever_the_spelling() {
        assert!(same_shortcut("cmd+alt+g", "Alt+Cmd+G"));
        assert!(same_shortcut("Shift+Cmd+Space", "Cmd+Shift+Space"));
        assert!(!same_shortcut("Cmd+Alt+G", "Cmd+G"));
        assert!(!same_shortcut("", ""), "no hotkey is never a duplicate");
    }
}
