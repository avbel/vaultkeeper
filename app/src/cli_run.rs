//! `vaultkeeper run`: starts a command whose environment names vault fields as
//! `vk://<key>/<field>`, with each reference replaced by the field's value. The values are read
//! through the CLI endpoint and exist only in that command's environment.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Write as _},
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{Context, anyhow, bail};
use vk_ipc::{
    cli_access::{MAX_VALUES, Request, Response},
    transport::Endpoint,
};
use vk_vault::model::{CliFieldRef, CliValue};
use zeroize::Zeroizing;

use crate::{
    cli::USAGE,
    cli_access::{ask, valid_argument},
    cli_exit::{self, failure},
    os::layout::{cli_endpoint, data_dir},
};

const SCHEME: &str = "vk://";
const UNEXPECTED: &str = "Vaultkeeper gave an unexpected answer. Retry.";

#[derive(Debug, Default, PartialEq, Eq)]
struct RunArgs {
    env_files: Vec<PathBuf>,
    allow_private: bool,
    command: Vec<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum Value {
    Plain,
    Reference(CliFieldRef),
    /// Starts with `vk://` but names no key and field; never passed on as it is.
    Malformed,
}

/// The command's variables by [`env_key`], each with its name as written and its value.
type Environment = BTreeMap<String, (String, String)>;

/// `args` are the words after `run`. On Unix the command replaces this process, so a return
/// means it could not start or a reference could not be resolved.
///
/// # Errors
/// When the arguments, an env file or a reference is invalid, a value cannot be read, or the
/// command cannot start. The command is never started then.
pub fn run(args: &[String]) -> anyhow::Result<()> {
    let Some(args) = parse_args(args)? else {
        writeln!(io::stdout(), "{USAGE}")?;
        return Ok(());
    };
    let file_vars = read_env_files(&args.env_files)?;
    let inherited = std::env::vars_os()
        .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)));
    let environment = merge(inherited, &file_vars);
    let (program, arguments) = args
        .command
        .split_first()
        .context("Name the command to run after --.")?;
    let program_path = command_path(program, &environment);
    let endpoint = cli_endpoint(&data_dir()?);
    let resolved = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(resolve(
            endpoint,
            environment.into_values(),
            args.allow_private,
        ))?;
    let mut command = Command::new(program_path);
    command.args(arguments).envs(file_vars);
    for (name, value) in &resolved {
        command.env(name, value.as_str());
    }
    drop(resolved);
    launch(command, program)
}

/// `None` asks for the usage text.
fn parse_args(args: &[String]) -> anyhow::Result<Option<RunArgs>> {
    let mut parsed = RunArgs::default();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        if let Some(path) = arg.strip_prefix("--env-file=") {
            parsed.env_files.push(env_file_argument(Some(path))?);
            continue;
        }
        match arg.as_str() {
            "--" => {
                parsed.command = args.cloned().collect();
                if parsed.command.is_empty() {
                    return Err(usage(
                        "Name the command to run after --. See vaultkeeper --help.",
                    ));
                }
                return Ok(Some(parsed));
            }
            "-h" | "--help" => return Ok(None),
            "--allow-private" => parsed.allow_private = true,
            "--env-file" => {
                let path = env_file_argument(args.next().map(String::as_str))?;
                parsed.env_files.push(path);
            }
            other => {
                return Err(usage(format!(
                    "Unknown run option {other}. Put -- before the command: vaultkeeper run [options] -- <command>."
                )));
            }
        }
    }
    Err(usage(
        "Put -- before the command: vaultkeeper run [options] -- <command>.",
    ))
}

fn usage(message: impl Into<String>) -> anyhow::Error {
    failure(cli_exit::USAGE, message)
}

fn env_file_argument(path: Option<&str>) -> anyhow::Result<PathBuf> {
    match path {
        Some(path) if !path.is_empty() && path != "--" => Ok(path.into()),
        _ => Err(usage("--env-file needs a file. See vaultkeeper --help.")),
    }
}

/// Every assignment in the files, in order; later ones win when [`merge`]d.
fn read_env_files(paths: &[PathBuf]) -> anyhow::Result<Vec<(String, String)>> {
    let mut vars = Vec::new();
    for path in paths {
        let entries = dotenvy::from_path_iter(path).map_err(|error| env_file_error(path, error))?;
        for entry in entries {
            vars.push(entry.map_err(|error| env_file_error(path, error))?);
        }
    }
    Ok(vars)
}

/// dotenvy's parse error quotes the line, which after an open quote runs to the end of the file:
/// it would print every value after it, secrets included.
fn env_file_error(path: &Path, error: dotenvy::Error) -> anyhow::Error {
    match error {
        dotenvy::Error::LineParse(..) => anyhow!(
            "cannot parse the env file {}: check its quotes and $ signs (its text is not shown)",
            path.display()
        ),
        other => anyhow::Error::new(other)
            .context(format!("cannot read the env file {}", path.display())),
    }
}

/// The files' assignments override the inherited ones, later files earlier ones. Windows compares
/// names without case, so `Db_Pass` there is the same variable as `DB_PASS`.
fn merge(
    inherited: impl IntoIterator<Item = (String, String)>,
    files: &[(String, String)],
) -> Environment {
    inherited
        .into_iter()
        .chain(files.iter().cloned())
        .map(|(name, value)| (env_key(&name), (name, value)))
        .collect()
}

fn env_key(name: &str) -> String {
    if cfg!(windows) {
        name.to_uppercase()
    } else {
        name.to_owned()
    }
}

/// Only a whole value is a reference: `vk://<key>/<field>`, with the key from `vaultkeeper list`
/// and a field ID from `get_fields`.
fn parse_value(value: &str) -> Value {
    let Some(rest) = value.strip_prefix(SCHEME) else {
        return Value::Plain;
    };
    match rest.split_once('/') {
        Some((key, field))
            if valid_argument(key) && valid_argument(field) && !field.contains('/') =>
        {
            Value::Reference(CliFieldRef {
                key: key.to_owned(),
                field: field.to_owned(),
            })
        }
        _ => Value::Malformed,
    }
}

/// The variables in `vars` that hold a reference, each with the value it names, read in one
/// request. Nothing is returned unless every reference resolves.
///
/// # Errors
/// On the first reference that is malformed or cannot be read; the message names the variable and
/// never shows a value.
pub async fn resolve(
    endpoint: Endpoint,
    vars: impl IntoIterator<Item = (String, String)>,
    allow_private: bool,
) -> anyhow::Result<Vec<(String, Zeroizing<String>)>> {
    let wanted = references(vars)?;
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let fields: Vec<CliFieldRef> = wanted
        .iter()
        .map(|(_, reference)| reference.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if fields.len() > MAX_VALUES {
        return Err(usage(format!(
            "The environment names {} different fields; vaultkeeper run reads at most {MAX_VALUES}.",
            fields.len()
        )));
    }
    let request = Request::GetValues {
        fields: fields.clone(),
        allow_private,
    };
    let Response::Values(answers) = ask(endpoint, &request).await? else {
        bail!(UNEXPECTED);
    };
    if answers.len() != fields.len() {
        bail!(UNEXPECTED);
    }
    let values: BTreeMap<CliFieldRef, CliValue> = fields.into_iter().zip(answers).collect();
    wanted
        .into_iter()
        .map(|(name, reference)| {
            let value = answer_value(&values[&reference]).with_context(|| {
                format!(
                    "{name} ({SCHEME}{}/{}) was not resolved",
                    reference.key, reference.field
                )
            })?;
            Ok((name, value))
        })
        .collect()
}

fn references(
    vars: impl IntoIterator<Item = (String, String)>,
) -> anyhow::Result<Vec<(String, CliFieldRef)>> {
    let mut wanted = Vec::new();
    for (name, value) in vars {
        match parse_value(&value) {
            Value::Plain => {}
            Value::Malformed => {
                return Err(usage(format!(
                    "{name} holds an invalid reference. Use vk://<key>/<field> with a key from vaultkeeper list and a field from vaultkeeper get_fields <key>."
                )));
            }
            Value::Reference(reference) => wanted.push((name, reference)),
        }
    }
    Ok(wanted)
}

fn answer_value(answer: &CliValue) -> anyhow::Result<Zeroizing<String>> {
    match answer {
        CliValue::Value(value) => Ok(Zeroizing::new(value.to_string())),
        CliValue::NotFound => Err(failure(
            cli_exit::NOT_FOUND,
            "This login is unavailable to the CLI. Run vaultkeeper list.",
        )),
        CliValue::NoSuchField => Err(failure(
            cli_exit::NO_SUCH_FIELD,
            "This field is missing or empty, or its label is not unique. Run vaultkeeper get_fields <key>.",
        )),
        CliValue::Private => Err(failure(
            cli_exit::PRIVATE_FIELD,
            "This field is private. Add --allow-private to vaultkeeper run to pass it to the command.",
        )),
    }
}

#[cfg(not(windows))]
fn command_path(program: &str, _environment: &Environment) -> PathBuf {
    PathBuf::from(program)
}

/// `Command` searches PATH for `<name>.exe` only, so `npm`, `pnpm` and other `.cmd` shims would
/// not start. A bare name is looked up as cmd.exe does, in the command's own PATH and PATHEXT.
#[cfg(windows)]
fn command_path(program: &str, environment: &Environment) -> PathBuf {
    let path = environment
        .get("PATH")
        .map(|(_, path)| std::ffi::OsString::from(path))
        .or_else(|| std::env::var_os("PATH"))
        .unwrap_or_default();
    let pathext = environment
        .get("PATHEXT")
        .map_or(".COM;.EXE;.BAT;.CMD", |(_, pathext)| pathext.as_str());
    find_on_path(program, &path, pathext).unwrap_or_else(|| PathBuf::from(program))
}

/// Only extensions `CreateProcess` can start; `.js` or `.vbs` would need their file association.
#[cfg(any(windows, test))]
const LAUNCHABLE: [&str; 4] = [".COM", ".EXE", ".BAT", ".CMD"];

/// Relative PATH entries are skipped: they would resolve against the working directory, which
/// Rust's own lookup never searches.
#[cfg(any(windows, test))]
fn find_on_path(program: &str, path: &std::ffi::OsStr, pathext: &str) -> Option<PathBuf> {
    let bare = Path::new(program);
    if bare.components().count() != 1 || bare.extension().is_some() {
        return None;
    }
    let extensions: Vec<&str> = pathext
        .split(';')
        .filter(|extension| {
            LAUNCHABLE
                .iter()
                .any(|launchable| launchable.eq_ignore_ascii_case(extension))
        })
        .collect();
    std::env::split_paths(path)
        .filter(|dir| dir.is_absolute())
        .flat_map(|dir| {
            extensions
                .iter()
                .map(move |extension| dir.join(format!("{program}{extension}")))
        })
        .find(|candidate| candidate.is_file())
}

/// The command takes over this process, so signals, the terminal and the exit status are its own,
/// and no copy of the values stays behind in a waiting parent.
#[cfg(unix)]
fn launch(mut command: Command, program: &str) -> anyhow::Result<()> {
    use std::os::unix::process::CommandExt as _;

    vk_platform::hardening::release_for_command();
    let error = command.exec();
    Err(error).with_context(|| format!("cannot start {program}"))
}

/// Windows has no exec: wait for the command and exit with its status. Ctrl+C reaches the command
/// through the shared console; this process outlives it so the shell gets the command's status.
#[cfg(windows)]
fn launch(mut command: Command, program: &str) -> anyhow::Result<()> {
    use windows_sys::{Win32::System::Console::SetConsoleCtrlHandler, core::BOOL};

    /// A handler, not `SetConsoleCtrlHandler(None, TRUE)`: that flag would be inherited and leave
    /// the command deaf to Ctrl+C.
    unsafe extern "system" fn outlive_the_command(_event: u32) -> BOOL {
        1
    }

    vk_platform::hardening::release_for_command();
    // SAFETY: registers a handler that stays valid for the life of the process.
    unsafe { SetConsoleCtrlHandler(Some(outlive_the_command), 1) };
    let mut child = command
        .spawn()
        .with_context(|| format!("cannot start {program}"))?;
    // It holds copies of the values for as long as the command runs otherwise.
    drop(command);
    let status = child
        .wait()
        .with_context(|| format!("wait for {program}"))?;
    std::process::exit(status.code().unwrap_or(1));
}

#[cfg(test)]
mod tests;
