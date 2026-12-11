//! Read opted-in logins and create Sends through the running desktop app without starting a GUI.

use std::io::{self, IsTerminal as _, Write};
use std::mem;

use anyhow::{Context, bail};
use serde::Serialize;
use vk_ipc::{
    IpcError,
    cli_access::{self, MAX_SEND_TEXT, NewSend, Request, Response},
    transport::Endpoint,
};
use zeroize::Zeroizing;

use crate::{
    cli::USAGE,
    os::layout::{cli_endpoint, data_dir},
    send_view,
};

const OUTDATED_NOTICE: &str = "Vaultkeeper was updated - restart it to use the new version (tray menu or `vaultkeeper --quit` then start)";
const UNAVAILABLE_NOTICE: &str = "Vaultkeeper CLI access is unavailable. Check that the app is running and CLI access is enabled.";

pub fn run(args: &[String]) -> anyhow::Result<()> {
    let request = match args {
        [command] if command == "list" => Request::ListKeys,
        [_, flag] if matches!(flag.as_str(), "--help" | "-h") => {
            writeln!(io::stdout(), "{USAGE}")?;
            return Ok(());
        }
        [command, key] if command == "get_fields" && valid_argument(key) => {
            Request::GetFields { key: key.clone() }
        }
        [command, key, field, flags @ ..]
            if command == "get"
                && valid_argument(key)
                && valid_argument(field)
                && (flags.is_empty() || flags == ["--allow-private"]) =>
        {
            Request::GetValue {
                key: key.clone(),
                field: field.clone(),
                allow_private: !flags.is_empty(),
            }
        }
        [command, options @ ..] if command == "send" => send_request(options)?,
        _ => bail!("Invalid CLI arguments. See vaultkeeper --help."),
    };
    let endpoint = cli_endpoint(&data_dir()?);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    match runtime.block_on(ask(endpoint, &request))? {
        Response::SendLinkUnavailable(reason) => bail!(
            "The Send was created, but its link is not available ({reason}). Copy it from the Send list in the app."
        ),
        Response::SendOpened => Ok(()),
        Response::SendLink(link) => {
            let output = Zeroizing::new(format!("{}\n", link.as_str()));
            write_output(output.as_bytes())
        }
        Response::SendsDisabled => bail!(
            "Creating Sends from the CLI is off. Turn on \"Let the CLI create Sends\" in Settings, then retry."
        ),
        Response::Offline => {
            bail!("Vaultkeeper can't reach the server, so it can't create a Send now.")
        }
        Response::SendFailed(reason) => bail!("The Send was not created: {reason}"),
        Response::Keys(keys) => write_json(&keys),
        Response::Fields(fields) => write_json(&fields),
        Response::Value(value) => write_output(value.as_bytes()),
        Response::NotFound => {
            bail!("This login is unavailable to the CLI. Run vaultkeeper list.")
        }
        Response::NoSuchField => {
            bail!("This field is missing or empty. Run vaultkeeper get_fields <key>.")
        }
        Response::PrivateField => {
            bail!(
                "This field is private. Add --allow-private only when piping its value directly to the intended command in your shell script."
            )
        }
        Response::Values(_)
        | Response::Locked
        | Response::LoggedOut
        | Response::Unavailable
        | Response::TimedOut => bail!(UNAVAILABLE_NOTICE),
    }
}

/// Sends `request` to the running app. Answers about the app itself (outdated, locked, logged out,
/// late, unreachable) become errors worded the same for every command; the rest are the caller's.
///
/// # Errors
/// When the app cannot answer the request now.
pub async fn ask(endpoint: Endpoint, request: &Request) -> anyhow::Result<Response> {
    let sending = matches!(request, Request::Send { .. });
    match cli_access::call(endpoint, request).await {
        Err(IpcError::DaemonOutdated) => bail!(OUTDATED_NOTICE),
        Err(IpcError::Timeout(_)) | Ok(Response::TimedOut) if sending => bail!(
            "Vaultkeeper did not answer in time. The Send may still be created; check the Send list in the app before trying again."
        ),
        Ok(Response::TimedOut) => bail!("Vaultkeeper did not answer in time. Retry."),
        Ok(Response::Locked) => bail!("Vaultkeeper is locked. Unlock it in the app, then retry."),
        Ok(Response::LoggedOut) => bail!("Log in to Vaultkeeper and unlock the vault, then retry."),
        Ok(Response::Unavailable) | Err(_) => bail!(UNAVAILABLE_NOTICE),
        Ok(response) => Ok(response),
    }
}

/// `vaultkeeper send` with nothing to fill in opens the empty form as the New Send hotkey does,
/// which needs neither CLI access nor a running app.
#[must_use]
pub fn is_plain_send(args: &[String]) -> bool {
    args == ["send"] && !stdin_has_text()
}

/// Text comes only through `|` or `<` (a pipe or a file). A terminal, `/dev/null`, or the
/// socket a launcher, `ssh` or an agent harness leaves open gives none, so the command never
/// waits for an end of input that does not come.
fn stdin_has_text() -> bool {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::{fd::AsFd as _, unix::fs::FileTypeExt as _};
        stdin
            .as_fd()
            .try_clone_to_owned()
            .map(std::fs::File::from)
            .and_then(|stdin| stdin.metadata())
            .is_ok_and(|meta| meta.file_type().is_fifo() || meta.is_file())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle as _;

        use windows_sys::Win32::Storage::FileSystem::{
            FILE_TYPE_DISK, FILE_TYPE_PIPE, GetFileType,
        };

        let handle = stdin.as_raw_handle();
        if handle.is_null() {
            return false;
        }
        // SAFETY: GetFileType only queries the handle, which stays open for the process; an
        // invalid one yields FILE_TYPE_UNKNOWN.
        let kind = unsafe { GetFileType(handle) };
        matches!(kind, FILE_TYPE_DISK | FILE_TYPE_PIPE)
    }
}

/// The longest and shortest life a Send can be given; the form's presets span the same range.
const MIN_TTL: i64 = 3600;
const MAX_TTL: i64 = 30 * 86_400;
const DEFAULT_TTL: i64 = 7 * 86_400;

fn send_request(options: &[String]) -> anyhow::Result<Request> {
    let mut send = NewSend {
        lifetime: DEFAULT_TTL,
        ..NewSend::default()
    };
    let mut immediately = false;
    let mut options = options.iter();
    while let Some(option) = options.next() {
        let mut value = || {
            options
                .next()
                .with_context(|| format!("{option} needs a value. See vaultkeeper --help."))
        };
        match option.as_str() {
            "--title" => value()?.clone_into(&mut send.name),
            "--note" => send.notes = Zeroizing::new(value()?.clone()),
            "--reveal-password" => send.password = Zeroizing::new(value()?.clone()),
            "--ttl" => send.lifetime = parse_ttl(value()?)?,
            "--max-views" => {
                let max_views = value()?;
                send_view::parse_max_views(max_views).map_err(anyhow::Error::msg)?;
                max_views.clone_into(&mut send.max_views);
            }
            "--require-reveal" => send.hidden = true,
            "--hide-email" => send.hide_email = true,
            "--send-immediately" => immediately = true,
            other => bail!("Unknown send option {other}. See vaultkeeper --help."),
        }
    }
    if stdin_has_text() {
        send.text = read_text(io::stdin().lock())?;
    }
    if immediately && send.text.is_empty() {
        bail!("Pipe the text to share into vaultkeeper send --send-immediately.");
    }
    if send.name.trim().is_empty() {
        send.name = format!(
            "Send {}",
            send_view::local_date(chrono::Utc::now().timestamp())
        );
    }
    Ok(Request::Send { send, immediately })
}

/// The piped text, without the one line break `echo` and most editors end it with. Read into
/// one buffer allocated up front, so no copy of the text is left behind by growing it.
fn read_text(mut input: impl io::Read) -> anyhow::Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new(vec![0_u8; MAX_SEND_TEXT + 1]);
    let mut filled = 0;
    while filled < bytes.len() {
        match input.read(&mut bytes[filled..]) {
            Ok(0) => break,
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error).context("read the Send's text from stdin"),
        }
    }
    if filled > MAX_SEND_TEXT {
        bail!(
            "The Send's text is longer than {} KiB.",
            MAX_SEND_TEXT / 1024
        );
    }
    bytes.truncate(filled);
    let mut text = match String::from_utf8(mem::take(&mut *bytes)) {
        Ok(text) => Zeroizing::new(text),
        Err(error) => {
            drop(Zeroizing::new(error.into_bytes()));
            bail!("The Send's text must be UTF-8.");
        }
    };
    for ending in ["\r\n", "\n"] {
        if text.ends_with(ending) {
            let kept = text.len() - ending.len();
            text.truncate(kept);
            break;
        }
    }
    Ok(text)
}

/// "90m", "12h", "7d": how long until the server deletes the Send, in seconds.
fn parse_ttl(text: &str) -> anyhow::Result<i64> {
    let invalid = || anyhow::anyhow!("--ttl needs a time from 1h to 30d, such as 90m, 12h or 7d.");
    let split = text.len().checked_sub(1).ok_or_else(invalid)?;
    let (count, unit) = text.split_at_checked(split).ok_or_else(invalid)?;
    let unit_seconds = match unit {
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(invalid()),
    };
    let seconds = count
        .parse::<i64>()
        .ok()
        .and_then(|count| count.checked_mul(unit_seconds))
        .filter(|seconds| (MIN_TTL..=MAX_TTL).contains(seconds))
        .ok_or_else(invalid)?;
    Ok(seconds)
}

pub(crate) fn valid_argument(arg: &str) -> bool {
    !arg.is_empty() && !arg.starts_with('-') && arg.len() <= 256
}

fn write_json(value: &impl Serialize) -> anyhow::Result<()> {
    let mut output = Zeroizing::new(Vec::new());
    serde_json::to_writer(&mut *output, value).context("encode Vaultkeeper CLI output")?;
    output.push(b'\n');
    write_output(&output)
}

fn write_output(output: &[u8]) -> anyhow::Result<()> {
    let mut stdout = io::stdout().lock();
    stdout.write_all(output)?;
    stdout.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(options: &[&str]) -> anyhow::Result<Request> {
        send_request(
            &options
                .iter()
                .map(|option| (*option).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn ttl_takes_minutes_hours_or_days_within_the_form_s_range() {
        assert_eq!(parse_ttl("90m").expect("minutes"), 90 * 60);
        assert_eq!(parse_ttl("1h").expect("hours"), 3600);
        assert_eq!(parse_ttl("30d").expect("days"), 30 * 86_400);
        for bad in [
            "",
            "d",
            "59m",
            "31d",
            "7",
            "7w",
            "-1d",
            "1.5h",
            "99999999999999999d",
        ] {
            assert!(parse_ttl(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn options_fill_the_send() {
        let Request::Send { send, immediately } = request(&[
            "--title",
            "Wi-Fi",
            "--note",
            "for Sam",
            "--require-reveal",
            "--ttl",
            "2d",
            "--reveal-password",
            "pw",
            "--max-views",
            "3",
            "--hide-email",
        ])
        .expect("request") else {
            panic!("expected a Send");
        };
        assert!(!immediately);
        assert_eq!(send.name, "Wi-Fi");
        assert_eq!(send.notes.as_str(), "for Sam");
        assert!(send.hidden && send.hide_email);
        assert_eq!(send.lifetime, 2 * 86_400);
        assert_eq!(send.password.as_str(), "pw");
        assert_eq!(send.max_views, "3");
    }

    #[test]
    fn bad_options_are_refused_before_reaching_the_app() {
        for bad in [
            &["--title"][..],
            &["--max-views", "0"],
            &["--ttl", "45d"],
            &["--text", "secret"],
        ] {
            assert!(request(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn piped_text_loses_only_its_final_line_break() {
        let read = |text: &str| read_text(text.as_bytes()).expect("read").to_string();
        assert_eq!(read("secret\n"), "secret");
        assert_eq!(read("secret\r\n"), "secret");
        assert_eq!(read("two\nlines\n\n"), "two\nlines\n");
        assert_eq!(read("as is"), "as is");
    }

    #[test]
    fn piped_text_is_capped_and_must_be_utf8() {
        let longest = "x".repeat(MAX_SEND_TEXT);
        assert_eq!(
            read_text(longest.as_bytes()).expect("fits").len(),
            MAX_SEND_TEXT
        );
        let longer = format!("{longest}x");
        let error = read_text(longer.as_bytes())
            .expect_err("too long")
            .to_string();
        assert!(error.contains("32 KiB"), "{error}");
        assert!(read_text(&[0xff_u8, 0xfe][..]).is_err());
    }

    #[test]
    fn the_outdated_notice_names_the_way_out_in_ascii() {
        assert!(OUTDATED_NOTICE.is_ascii());
        assert!(OUTDATED_NOTICE.contains("vaultkeeper --quit"));
        assert!(OUTDATED_NOTICE.starts_with("Vaultkeeper was updated"));
    }
}
