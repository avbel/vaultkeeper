use std::{io::Write, process::ExitCode, sync::Arc, time::Duration};

use anyhow::Context;
use tokio::sync::{mpsc, oneshot};
use vaultkeeper::os::log_file::{BoundedLog, LOG_CAP, log_dir};
use vaultkeeper::os::security_gate;
use vaultkeeper::{
    SshApprovalRequest, UiCommand,
    cli::{self, Mode},
    hooks::Hooks,
    mock::{MOCK_MASTER_PASSWORD, MockConfig, MockVault},
    run::{Backend, UiOptions, run_ui, select_backend},
};

/// Errors print as the default `main` prints them; the CLI's failures carry their own status.
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            if vaultkeeper::cli_exit::has_message(&error) {
                let _ = writeln!(std::io::stderr(), "Error: {error:?}");
            }
            ExitCode::from(vaultkeeper::cli_exit::code_of(&error))
        }
    }
}

fn run() -> anyhow::Result<()> {
    let (mut raw_args, skip) = take_skip_flag(std::env::args().skip(1).collect());
    security_gate::set_skip(skip);
    // Before the usual hardening: the command `run` starts would inherit most of it.
    if raw_args.first().map(String::as_str) == Some("run") {
        vk_platform::hardening::harden_process(vk_platform::hardening::Role::Runner);
        vaultkeeper::os::console::attach_console_for_command();
        refuse_cli_if_unsafe()?;
        return vaultkeeper::cli_run::run(&raw_args[1..]);
    }
    let role = if raw_args.iter().any(|arg| arg == "--ui") {
        vk_platform::hardening::Role::Ui
    } else {
        vk_platform::hardening::Role::Daemon
    };
    let is_ui = role == vk_platform::hardening::Role::Ui;
    if is_ui {
        vaultkeeper::os::early_log::start(&raw_args);
    }
    vk_platform::hardening::harden_process(role);
    if is_ui {
        vaultkeeper::os::early_log::note("process hardened");
    }
    if vaultkeeper::cli_access::is_plain_send(&raw_args) {
        raw_args = vec!["--new-send".to_owned()];
    }
    if let Some(ran) = terminal_command(&raw_args) {
        return ran;
    }
    if let Some(caller) = cli::browser_host_caller(&raw_args) {
        init_logging(Some("browser-host"));
        return vaultkeeper::browser_host::run(caller);
    }
    let args = cli::parse(raw_args.iter().cloned()).inspect_err(|_| {
        vaultkeeper::os::console::attach_parent_console();
    })?;
    if args.wants_console() {
        vaultkeeper::os::console::attach_parent_console();
    }
    if args.help {
        writeln!(std::io::stdout(), "{}", cli::USAGE)?;
        return Ok(());
    }
    if args.version {
        writeln!(
            std::io::stdout(),
            "vaultkeeper {}",
            env!("CARGO_PKG_VERSION")
        )?;
        let kind = vk_platform::install_kind::detect();
        if kind.manager().is_some() {
            writeln!(std::io::stdout(), "install: {}", kind.label())?;
        }
        return Ok(());
    }
    if args.quit {
        return quit_daemon();
    }
    // Not earlier: what the commands above print stays English.
    vk_i18n::init();
    if is_ui {
        vaultkeeper::os::early_log::note("arguments parsed");
    }
    let mode = args.mode();
    #[cfg(target_os = "macos")]
    if matches!(mode, Mode::Daemon(_)) {
        vk_platform::hardening::drop_inherited_sockets();
    }
    #[cfg(windows)]
    if matches!(mode, Mode::Daemon(_)) {
        match vaultkeeper::os::detached::relaunch_if_attached(&raw_args, args.detached) {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            // Staying attached still works; the daemon just dies with its terminal.
            Err(error) => {
                #[allow(clippy::print_stderr)]
                {
                    eprintln!("vaultkeeper: cannot detach from the console: {error}");
                }
            }
        }
    }
    init_logging(match mode {
        Mode::Daemon(_) => Some("daemon"),
        Mode::Ui { .. } | Mode::Refusal(_) => Some("ui"),
        Mode::Mock => None,
    });
    if !matches!(mode, Mode::Mock) {
        use_saved_language();
    }
    match mode {
        Mode::Mock => run_mock(args),
        Mode::Refusal(report) => vaultkeeper::refusal::run(&report),
        Mode::Ui { first_unlock, pipe } => {
            vaultkeeper::os::early_log::note("logging initialised");
            let ran = vaultkeeper::ui_process::run(first_unlock, args.no_activate, pipe);
            if let Err(error) = &ran {
                vaultkeeper::os::early_log::note(&format!("the UI process failed: {error:#}"));
            }
            ran
        }
        Mode::Daemon(launch) => vaultkeeper::daemon::run(launch, args.wait_for),
    }
}

/// A refused start tells its reasons before anything else reads the settings.
fn use_saved_language() {
    if let Ok(data_dir) = vaultkeeper::os::layout::data_dir() {
        let language = vaultkeeper::refusal::saved_language(&data_dir);
        vk_i18n::set_language(language.as_deref());
    }
}

/// The commands that answer in the terminal and exit; `None` for the app's own launches.
fn terminal_command(raw_args: &[String]) -> Option<anyhow::Result<()>> {
    let (command, rest) = raw_args.split_first()?;
    let run = match command.as_str() {
        "list" | "get_fields" | "get" | "send" | "status" | "lock" | "sync" => {
            vaultkeeper::os::console::attach_parent_console();
            refuse_cli_if_unsafe().and_then(|()| vaultkeeper::cli_access::run(raw_args))
        }
        "generate" => {
            vaultkeeper::os::console::attach_parent_console();
            vaultkeeper::cli_generate::run(rest)
        }
        "security" => {
            vaultkeeper::os::console::attach_parent_console();
            security_command(rest)
        }
        _ => return None,
    };
    Some(run)
}

/// Taken out before any parser sees it, so it works with every role and subcommand; never from
/// after `--`, where `run` keeps the command's own arguments.
fn take_skip_flag(mut args: Vec<String>) -> (Vec<String>, bool) {
    let options_end = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(args.len());
    let command_args = args.split_off(options_end);
    let skip = args.iter().any(|arg| arg == security_gate::SKIP_FLAG);
    args.retain(|arg| arg != security_gate::SKIP_FLAG);
    args.extend(command_args);
    (args, skip)
}

/// The CLI checks only what it needs (kernel, runtime dir) and exits with `EX_CONFIG` on refusal.
fn refuse_cli_if_unsafe() -> anyhow::Result<()> {
    let data_dir = vaultkeeper::os::layout::data_dir()?;
    #[cfg(target_os = "linux")]
    if let Err(refusal) = vaultkeeper::os::linux::bpf::ensure_access(&data_dir, false) {
        #[allow(clippy::print_stderr)]
        {
            eprint!("{refusal}");
        }
        std::process::exit(security_gate::REFUSED_EXIT);
    }
    if let Err(refusal) = security_gate::enforce(security_gate::Role::Cli, &data_dir) {
        #[allow(clippy::print_stderr)]
        {
            eprint!("{refusal}");
        }
        std::process::exit(security_gate::REFUSED_EXIT);
    }
    Ok(())
}

/// The finished wording on Linux; elsewhere no chain exists, so the table stays as it was.
#[cfg(target_os = "linux")]
fn status_text(report: &vk_platform::security::Report) -> String {
    let dto = vaultkeeper::daemon::security::to_dto(report);
    let rows = vaultkeeper::os::protection_catalog::describe_all(
        &dto.chains,
        security_gate::detect_distro(),
    );
    vaultkeeper::os::protection_catalog::status_text(&rows)
}

#[cfg(not(target_os = "linux"))]
fn status_text(report: &vk_platform::security::Report) -> String {
    report.table()
}

/// `vaultkeeper security status [--technical] | requirements | accept | install | enroll | verify
/// | uninstall`; the last four drive the BPF helper (Linux).
fn security_command(args: &[String]) -> anyhow::Result<()> {
    let probes = !matches!(
        args.first().map(String::as_str),
        Some("install" | "enroll" | "verify" | "uninstall")
    );
    let report = if probes {
        security_gate::report(security_gate::Role::Daemon)
    } else {
        vk_platform::security::Report::default()
    };
    match args {
        [command] if command == "status" => {
            write!(std::io::stdout(), "{}", status_text(&report))?;
        }
        [command, flag] if command == "status" && flag == "--technical" => {
            write!(std::io::stdout(), "{}", report.table())?;
        }
        [command] if command == "requirements" => {
            write!(
                std::io::stdout(),
                "{}",
                vaultkeeper::os::security_requirements::table()
            )?;
        }
        [command] if command == "accept" => {
            let data_dir = vaultkeeper::os::layout::data_dir()?;
            let path = data_dir.join(vaultkeeper::os::layout::SETTINGS_FILE);
            let accepted = security_gate::accept(&report);
            let message = if accepted.issues.is_empty() {
                "Nothing to accept: no security issue refuses this start.".to_owned()
            } else {
                format!("Accepted: {}", accepted.issues.join(", "))
            };
            let settings = vaultkeeper::settings::Settings {
                security_accepted: Some(accepted),
                ..vaultkeeper::os::settings_file::SettingsFile::read(&path)
            };
            vaultkeeper::os::settings_file::SettingsFile::write(&path, &settings)?;
            writeln!(std::io::stdout(), "{message}")?;
        }
        #[cfg(target_os = "linux")]
        [command] if ["install", "verify", "uninstall"].contains(&command.as_str()) => {
            write!(
                std::io::stdout(),
                "{}",
                vaultkeeper::os::linux::bpf::forward(command)?
            )?;
        }
        #[cfg(target_os = "linux")]
        [command] if command == "enroll" => {
            let exe = vaultkeeper::os::linux::bpf::own_binary()?;
            let digest = zbus::block_on(vaultkeeper::os::linux::bpf::enroll(exe.clone()))?;
            writeln!(std::io::stdout(), "Enrolled {} ({digest}).", exe.display())?;
        }
        _ => anyhow::bail!(
            "Usage: vaultkeeper security status [--technical] | requirements | accept | install | enroll | verify | uninstall"
        ),
    }
    Ok(())
}

/// stderr, plus the bounded log file for the daemon and the UI process (stderr goes nowhere when
/// launchd starts them).
fn init_logging(file_name: Option<&str>) {
    use tracing_subscriber::{EnvFilter, Layer as _, layer::SubscriberExt as _};

    let filter = || EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let file = file_name.and_then(|name| {
        let dir = log_dir()?;
        match BoundedLog::open(&dir, name, LOG_CAP) {
            Ok(log) => Some(log),
            Err(error) => {
                // No subscriber yet, and this is the only way left to say it.
                #[allow(clippy::print_stderr)]
                {
                    eprintln!("vaultkeeper: no log file in {}: {error}", dir.display());
                }
                None
            }
        }
    });
    let file_layer = file.map(|log| {
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(log))
            .with_filter(filter())
    });
    let subscriber = tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_filter(filter()),
        )
        .with(file_layer);
    if tracing::subscriber::set_global_default(subscriber).is_err() {
        tracing::warn!("a logger was already installed");
    }
    // Release builds abort on panic; this puts the reason into the log file before they do.
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        tracing::error!(%info, thread = thread.name().unwrap_or("<unnamed>"), "panic");
        default_hook(info);
    }));
}

/// How long `--quit` waits for the daemon to exit: the installer and updater replace files next.
const QUIT_TIMEOUT: Duration = Duration::from_secs(10);

/// `--quit`: ask the running daemon to quit and wait until it has. Nothing running is success; a
/// command that was not delivered, or a daemon that outlives the timeout, is an error.
fn quit_daemon() -> anyhow::Result<()> {
    vk_platform::single_instance::quit_running(QUIT_TIMEOUT).context("stop the running Vaultkeeper")
}

/// `--mock`: the UI alone, in one process with its own tray, on the built-in mock vault.
fn run_mock(args: cli::Args) -> anyhow::Result<()> {
    // Two workers: vault work is short and I/O bound; more threads only cost memory.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("vaultkeeper-rt")
        .enable_all()
        .build()
        .context("start the async runtime")?;
    let config = MockConfig {
        offline: args.offline,
        unlocked: args.unlocked,
        ..MockConfig::default()
    };
    tracing::info!(password = MOCK_MASTER_PASSWORD, "mock vault");
    let vault = Arc::new(MockVault::new(&config));
    // The mock pretends Touch ID is enrolled for its logged-in accounts.
    let hooks = Hooks::mock(&vault, &["acc-alice", "acc-bob"]);
    let mut settings = hooks.settings.load();
    if let Some(theme) = args.theme {
        settings.theme = theme;
    }
    if let Some((width, height)) = args.size {
        settings.manager_geometry = Some(vaultkeeper::settings::WindowGeometry {
            x: 120,
            y: 120,
            width,
            height,
            sidebar_collapsed: false,
        });
    }
    hooks
        .settings
        .save(&settings)
        .context("apply command-line settings")?;
    let initial = match (args.select, args.search, args.generator) {
        (Some(query), _, _) => Some(UiCommand::ShowItem { query }),
        (None, false, false) if args.new_send => Some(UiCommand::ShowNewSend(None)),
        // Read before the event loop starts; launching brings this process to the front.
        (None, true, _) => Some(UiCommand::ShowQuickPanel {
            target: hooks.autotype.frontmost(),
        }),
        (None, false, true) => Some(UiCommand::ShowGenerator),
        (None, false, false) => None,
    };
    let (commands, receiver) = mpsc::unbounded_channel();
    if args.demo_ssh {
        send_demo_ssh_request(commands.clone(), runtime.handle());
    }
    for (enabled, prompt) in [
        (
            args.demo_browser_fill,
            vk_ipc::BrowserPrompt::Fill {
                browser: "Firefox".into(),
                host: "github.com".into(),
                insecure: false,
                matches: vec![],
                touch_id: false,
                return_to: None,
            },
        ),
        (
            args.demo_browser_pair,
            vk_ipc::BrowserPrompt::Pair {
                browser: "Firefox".into(),
                fingerprint: "A1B2-C3D4-E5F6-0718".into(),
            },
        ),
        (
            args.demo_browser_save,
            vk_ipc::BrowserPrompt::Save {
                browser: "Firefox".into(),
                host: "github.com".into(),
                username: "octocat".into(),
                update_of: None,
                choices: vec![],
                return_to: None,
                generated: false,
                allow_new: false,
            },
        ),
    ] {
        if enabled {
            send_demo_browser_prompt(commands.clone(), runtime.handle(), prompt);
        }
    }
    select_backend(Backend::Standalone)?;
    run_ui(
        vault,
        hooks,
        runtime.handle().clone(),
        Some(receiver),
        UiOptions {
            host_tray: true,
            tray_only: args.tray || initial.is_some(),
            initial,
            ui_process: false,
            first_unlock: true,
        },
        |_| tracing::info!("last window closed; the mock keeps running in the tray"),
    )?;
    drop(commands);
    runtime.shutdown_timeout(Duration::from_secs(1));
    Ok(())
}

fn send_demo_browser_prompt(
    commands: mpsc::UnboundedSender<UiCommand>,
    runtime: &tokio::runtime::Handle,
    prompt: vk_ipc::BrowserPrompt,
) {
    runtime.spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let (reply, answer) = oneshot::channel();
        if commands
            .send(UiCommand::ShowBrowserPrompt(
                vaultkeeper::app::BrowserPromptRequest { prompt, reply },
            ))
            .is_ok()
        {
            let result = answer.await;
            tracing::info!(?result, "demo browser prompt answered");
        }
    });
}

/// Simulates the daemon forwarding an SSH sign request a few seconds after start.
fn send_demo_ssh_request(
    commands: mpsc::UnboundedSender<UiCommand>,
    runtime: &tokio::runtime::Handle,
) {
    runtime.spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let (reply, answer) = oneshot::channel();
        let request = SshApprovalRequest {
            process: "git".into(),
            pid: Some(48_213),
            key_name: "github-signing".into(),
            fingerprint: "SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8".to_owned(),
            cipher_id: "demo-ssh-key".to_owned(),
            reprompt: false,
            purpose: Some("git commit signing".into()),
            return_to: None,
            reply,
        };
        if commands.send(UiCommand::ShowSshApproval(request)).is_err() {
            return;
        }
        let decision = answer.await.unwrap_or(vk_ipc::SshDecision::DENY);
        tracing::info!(?decision, "demo SSH request answered");
    });
}
