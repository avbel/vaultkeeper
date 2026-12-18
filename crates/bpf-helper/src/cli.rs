//! `vaultkeeper-bpf` arguments (linux-ideas.md §12.5).

use std::path::PathBuf;

pub const USAGE: &str = "\
Usage: vaultkeeper-bpf <command>

  install [--unsigned] [<vaultkeeper binary>]
                  Install the helper and its service, then enrol the Vaultkeeper binary
                  (default: bin/vaultkeeper next to this helper's install).
  update          Re-install the helper and reload the programs (after an upgrade).
  enroll [--unsigned] <path>
                  Enrol a Vaultkeeper build: check its signed fs-verity digest, turn verity
                  on, and let it open its protected files.
  verify          Print what is loaded, enrolled and protected.
  uninstall       Stop the protection and remove everything install wrote.
  load | unload   Attach or detach the programs (the system service runs these).
  status          Print the status file the app reads.
  serve           Run the D-Bus service (started by the system bus on demand).

--unsigned enrols a build that ships no release signature (a developer build). Anyone who
can run that build gets its access, so only use it on a machine you develop on.
Run every command as root, except status.
";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Install {
        app: Option<PathBuf>,
        unsigned: bool,
    },
    Update,
    Enroll {
        path: PathBuf,
        unsigned: bool,
    },
    Verify,
    Uninstall,
    Load,
    Unload,
    Status,
    Serve,
    Version,
    Help,
}

/// `args` without the program name.
pub fn parse(args: &[String]) -> Result<Command, String> {
    let Some((first, rest)) = args.split_first() else {
        return Err("a command is required".to_owned());
    };
    let unsigned = rest.iter().any(|arg| arg == "--unsigned");
    let mut paths = rest.iter().filter(|arg| *arg != "--unsigned");
    if let Some(flag) = rest
        .iter()
        .find(|arg| arg.starts_with('-') && *arg != "--unsigned")
    {
        return Err(format!("unknown option {flag}"));
    }
    let no_args = |command: Command| {
        if rest.is_empty() {
            Ok(command)
        } else {
            Err(format!("{first} takes no arguments"))
        }
    };
    let command = match first.as_str() {
        "install" => {
            let app = paths.next().map(PathBuf::from);
            Command::Install { app, unsigned }
        }
        "enroll" => {
            let path = paths
                .next()
                .map(PathBuf::from)
                .ok_or("enroll needs the path of a vaultkeeper binary")?;
            Command::Enroll { path, unsigned }
        }
        "update" => return no_args(Command::Update),
        "verify" => return no_args(Command::Verify),
        "uninstall" => return no_args(Command::Uninstall),
        "load" => return no_args(Command::Load),
        "unload" => return no_args(Command::Unload),
        "status" => return no_args(Command::Status),
        "serve" => return no_args(Command::Serve),
        "--version" | "version" => return no_args(Command::Version),
        "--help" | "-h" | "help" => return no_args(Command::Help),
        other => return Err(format!("unknown command {other}")),
    };
    if paths.next().is_some() {
        return Err(format!("{first} takes one path"));
    }
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn parses_every_command() {
        assert_eq!(
            parse(&args("install")),
            Ok(Command::Install {
                app: None,
                unsigned: false
            })
        );
        assert_eq!(
            parse(&args("install --unsigned /opt/bin/vaultkeeper")),
            Ok(Command::Install {
                app: Some("/opt/bin/vaultkeeper".into()),
                unsigned: true
            })
        );
        assert_eq!(
            parse(&args("enroll /a/vaultkeeper")),
            Ok(Command::Enroll {
                path: "/a/vaultkeeper".into(),
                unsigned: false
            })
        );
        for (line, command) in [
            ("update", Command::Update),
            ("verify", Command::Verify),
            ("uninstall", Command::Uninstall),
            ("load", Command::Load),
            ("unload", Command::Unload),
            ("status", Command::Status),
            ("serve", Command::Serve),
            ("--version", Command::Version),
            ("--help", Command::Help),
        ] {
            assert_eq!(parse(&args(line)), Ok(command), "{line}");
        }
    }

    #[test]
    fn rejects_missing_extra_and_unknown_arguments() {
        assert!(parse(&[]).is_err());
        assert!(parse(&args("enroll")).is_err());
        assert!(parse(&args("enroll a b")).is_err());
        assert!(parse(&args("load now")).is_err());
        assert!(parse(&args("install --force")).is_err());
        assert!(parse(&args("frobnicate")).is_err());
    }
}
