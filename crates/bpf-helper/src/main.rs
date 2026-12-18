//! `vaultkeeper-bpf`: see `--help` and linux-ideas.md §12.5.
#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a command-line tool run by an administrator: its output is the interface"
)]

#[cfg(target_os = "linux")]
fn main() {
    use vaultkeeper_bpf::{
        cli::{self, Command},
        service, system,
    };

    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match cli::parse(&args) {
        Ok(command) => command,
        Err(why) => {
            eprintln!("vaultkeeper-bpf: {why}\n\n{}", cli::USAGE);
            std::process::exit(system::exit::USAGE);
        }
    };
    let result = match command {
        Command::Install { app, unsigned } => system::install(app.as_deref(), unsigned),
        Command::Update => system::update(),
        Command::Enroll { path, unsigned } => system::enroll(&path, unsigned, None).map(|entry| {
            println!(
                "Enrolled {} ({}).",
                path.display(),
                entry.version.map_or_else(
                    || "unsigned developer build".to_owned(),
                    |version| format!("Vaultkeeper {version}")
                )
            );
        }),
        Command::Verify => system::verify(),
        Command::Uninstall => system::uninstall(),
        Command::Load => system::load(),
        Command::Unload => system::unload(),
        Command::Status => system::status(),
        Command::Serve => service::serve(),
        Command::Version => {
            println!("vaultkeeper-bpf {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Command::Help => {
            print!("{}", cli::USAGE);
            Ok(())
        }
    };
    if let Err(failure) = result {
        eprintln!("vaultkeeper-bpf: {}", failure.message);
        std::process::exit(failure.code);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("vaultkeeper-bpf runs on Linux only");
    std::process::exit(1);
}
