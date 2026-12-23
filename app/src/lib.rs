//! vaultkeeper desktop app: a Slint UI shell over `vk_vault::VaultService`.
//!
//! One binary, two processes: [`daemon`] (`tray`/`daemon`) owns the vault, SSH agent, tray
//! and hotkey; [`ui_process`] (`--ui`) shows the windows over IPC and exits when idle. `--mock`
//! runs the UI alone on [`mock::MockVault`] with the logging stubs in [`hooks`].

pub mod app;
pub mod assign;
pub mod autotype;
pub mod backup;
pub mod browser_host;
pub mod browser_status;
pub mod cli;
pub mod cli_access;
pub mod cli_exit;
pub mod cli_generate;
pub mod cli_run;
pub mod daemon;
pub mod dates;
pub mod detail;
pub mod edit_form;
pub mod emergency_view;
pub mod exec;
pub mod hooks;
pub mod hotkey_recorder;
pub mod i18n;
pub mod keymap;
pub mod last_login;
pub mod mock;
pub mod os;
pub mod refusal;
pub mod reports;
pub mod rows;
pub mod run;
pub mod send_view;
pub mod server_url;
pub mod settings;
pub mod share;
pub mod shortcut_syntax;
pub mod sidebar;
pub mod site_icon;
pub mod system_scheme;
pub mod ui_process;
pub mod viewmodel;

pub mod ui {
    #![allow(clippy::all, clippy::pedantic, clippy::unwrap_used)]
    slint::include_modules!();
}

pub use app::{App, SshApprovalRequest, UiCommand};
pub use run::{UiOptions, run_ui};
