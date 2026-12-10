//! Read opted-in logins and create Sends through the running desktop app without starting a GUI.

use std::io::{self, IsTerminal as _, Write};

use anyhow::{Context, bail};
use serde::Serialize;
use vk_ipc::{
    IpcError,
    cli_access::{self, NewSend, Request, Response},
};
use zeroize::Zeroizing;

use crate::{
    cli::USAGE,
    os::layout::{cli_endpoint, data_dir},
    send_view,
};

const OUTDATED_NOTICE: &str = "Vaultkeeper was updated - restart it to use the new version (tray menu or `vaultkeeper --quit` then start)";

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
    let sending = matches!(request, Request::Send { .. });
    let socket = cli_endpoint(&data_dir()?);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    match runtime.block_on(cli_access::call(socket, &request)) {
        Err(IpcError::DaemonOutdated) => bail!(OUTDATED_NOTICE),
        Err(IpcError::Timeout(_)) if sending => bail!(
            "Vaultkeeper did not answer in time. The Send may still have been created; check the Send list in the app."
        ),
        Ok(Response::SendOpened) => Ok(()),
        Ok(Response::SendLink(link)) => {
            let output = Zeroizing::new(format!("{}\n", link.as_str()));
            write_output(output.as_bytes())
        }
        Ok(Response::SendsDisabled) => bail!(
            "Creating Sends from the CLI is off. Turn on \"Let the CLI create Sends\" in Settings, then retry."
        ),
        Ok(Response::Offline) => {
            bail!("Vaultkeeper can't reach the server, so it can't create a Send now.")
        }
        Ok(Response::SendFailed(reason)) => bail!("The Send was not created: {reason}"),
        Ok(Response::Keys(keys)) => write_json(&keys),
        Ok(Response::Fields(fields)) => write_json(&fields),
        Ok(Response::Value(value)) => write_output(value.as_bytes()),
        Ok(Response::Locked) => bail!("Vaultkeeper is locked. Unlock it in the app, then retry."),
        Ok(Response::LoggedOut) => bail!("Log in to Vaultkeeper and unlock the vault, then retry."),
        Ok(Response::NotFound) => {
            bail!("This login is unavailable to the CLI. Run vaultkeeper list.")
        }
        Ok(Response::NoSuchField) => {
            bail!("This field is missing or empty. Run vaultkeeper get_fields <key>.")
        }
        Ok(Response::PrivateField) => {
            bail!(
                "This field is private. Add --allow-private only when piping its value directly to the intended command in your shell script."
            )
        }
        Ok(Response::Unavailable) | Err(_) => {
            bail!(
                "Vaultkeeper CLI access is unavailable. Check that the app is running and CLI access is enabled."
            )
        }
    }
}

/// `vaultkeeper send` with nothing to fill in: the app opens the empty form the way
/// `--new-send` does, which needs neither CLI access nor a running app.
#[must_use]
pub fn is_plain_send(args: &[String]) -> bool {
    args == ["send"] && io::stdin().is_terminal()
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
    if !io::stdin().is_terminal() {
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

/// The piped text, without the one line break `echo` and most editors end it with.
fn read_text(mut input: impl io::Read) -> anyhow::Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    input
        .read_to_string(&mut text)
        .context("read the Send's text from stdin")?;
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

fn valid_argument(arg: &str) -> bool {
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
    fn the_outdated_notice_names_the_way_out_in_ascii() {
        assert!(OUTDATED_NOTICE.is_ascii());
        assert!(OUTDATED_NOTICE.contains("vaultkeeper --quit"));
        assert!(OUTDATED_NOTICE.starts_with("Vaultkeeper was updated"));
    }
}
