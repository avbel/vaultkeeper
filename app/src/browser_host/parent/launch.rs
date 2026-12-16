//! How the verified browser was started. A switch that loads an unpacked extension or opens the
//! browser to remote control lets whoever launched it run their own code as our extension (the
//! extension id comes from the public key in its manifest, so a copy has the same id) inside a
//! process whose signature checks out. Such a launch is treated as unverified (BROWSERS.md D12).
//! Pure over the parsed arguments so it is tested on every target; each OS module reads them.

use vk_ipc::browser::protocol::KnownBrowser;

/// Switch names, lowercase, without their prefix. Chromium: `--load-extension`,
/// `--disable-extensions-except`, the remote debugging switches and automation; Firefox:
/// Marionette, the remote protocol and the devtools server, which can install a temporary add-on.
/// Non-branded Chromium builds honour `--load-extension` (checked with Chrome for Testing).
const RISKY: [&str; 9] = [
    "load-extension",
    "disable-extensions-except",
    "remote-debugging-port",
    "remote-debugging-pipe",
    "enable-unsafe-extension-debugging",
    "enable-automation",
    "headless",
    "marionette",
    "start-debugger-server",
];

/// The first risky switch in `args` (`args[0]` is the program). Matching is looser than the
/// browsers' own parsers, never stricter: both prefixes `--` and `-` (and `/` on Windows),
/// any case, with or without `=value`, and switches after a `--` still count.
#[must_use]
pub fn risky_switch(args: &[String], windows: bool) -> Option<&'static str> {
    args.iter().skip(1).find_map(|arg| {
        let rest = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .or_else(|| if windows { arg.strip_prefix('/') } else { None })?;
        let name = rest.split('=').next()?.to_ascii_lowercase();
        RISKY.iter().copied().find(|risky| *risky == name)
    })
}

/// `browser` if its launch is safe. A command line that could not be read keeps the browser,
/// so a failing system call cannot lock everyone out; the failure is logged.
#[cfg_attr(
    target_os = "linux",
    allow(dead_code, reason = "Linux reads the arguments with the record")
)]
pub fn vet(
    browser: KnownBrowser,
    args: std::io::Result<Vec<String>>,
    windows: bool,
) -> Option<KnownBrowser> {
    match args {
        Ok(args) => vet_args(browser, &args, windows),
        Err(error) => {
            tracing::warn!(%error, "cannot read how the browser was started");
            Some(browser)
        }
    }
}

#[must_use]
pub fn vet_args(browser: KnownBrowser, args: &[String], windows: bool) -> Option<KnownBrowser> {
    match risky_switch(args, windows) {
        Some(switch) => {
            tracing::warn!(
                switch,
                browser = browser.display_name(),
                "the browser was started with a switch that lets other code act as the extension; treating it as unverified"
            );
            None
        }
        None => Some(browser),
    }
}

/// `/proc/<pid>/cmdline`: the arguments, each followed by a NUL.
#[cfg_attr(not(target_os = "linux"), allow(dead_code, reason = "Linux only"))]
#[must_use]
pub fn split_nul(bytes: &[u8]) -> Vec<String> {
    bytes
        .strip_suffix(&[0])
        .unwrap_or(bytes)
        .split(|&byte| byte == 0)
        .map(|arg| String::from_utf8_lossy(arg).into_owned())
        .collect()
}

/// macOS `KERN_PROCARGS2`: `argc` as a native-endian `i32`, the executable path, NUL
/// padding, then `argc` NUL-terminated arguments (environment strings follow).
#[cfg_attr(not(target_os = "macos"), allow(dead_code, reason = "macOS only"))]
#[must_use]
pub fn parse_procargs2(buffer: &[u8]) -> Option<Vec<String>> {
    let count = usize::try_from(i32::from_ne_bytes(buffer.get(..4)?.try_into().ok()?)).ok()?;
    let rest = &buffer[4..];
    let path_end = rest.iter().position(|&byte| byte == 0)?;
    let rest = &rest[path_end..];
    let Some(first) = rest.iter().position(|&byte| byte != 0) else {
        return (count == 0).then(Vec::new);
    };
    let mut args = Vec::with_capacity(count.min(1024));
    let mut remaining = &rest[first..];
    while args.len() < count {
        // Every argument ends in a NUL; text after the last one is not an argument.
        let end = remaining.iter().position(|&byte| byte == 0)?;
        args.push(String::from_utf8_lossy(&remaining[..end]).into_owned());
        remaining = &remaining[end + 1..];
    }
    Some(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|arg| (*arg).to_owned()).collect()
    }

    #[test]
    fn an_ordinary_launch_is_kept() {
        for launch in [
            &["/opt/google/chrome/chrome"][..],
            &[
                "chrome",
                "--profile-directory=Default",
                "https://example.com/-headless",
            ],
            &[
                "chrome",
                "--user-data-dir=/home/me/work",
                "--enable-features=X",
            ],
            &["firefox", "-new-window", "https://example.com"],
            &["chrome", "--no-load-extension-thing", "load-extension"],
        ] {
            assert_eq!(risky_switch(&args(launch), false), None, "{launch:?}");
            assert_eq!(
                vet_args(KnownBrowser::Chrome, &args(launch), false),
                Some(KnownBrowser::Chrome)
            );
        }
    }

    #[test]
    fn every_way_of_writing_a_risky_switch_is_caught() {
        for (launch, switch) in [
            (&["chrome", "--load-extension=/tmp/x"][..], "load-extension"),
            (&["chrome", "-load-extension=/tmp/x"], "load-extension"),
            (&["chrome", "--LOAD-EXTENSION=/tmp/x"], "load-extension"),
            (
                &["chrome", "--disable-extensions-except=/x"],
                "disable-extensions-except",
            ),
            (
                &["chrome", "--remote-debugging-port=9222"],
                "remote-debugging-port",
            ),
            (
                &["chrome", "--remote-debugging-pipe"],
                "remote-debugging-pipe",
            ),
            (&["chrome", "--headless=new"], "headless"),
            (
                &["chrome", "--", "--enable-automation"],
                "enable-automation",
            ),
            (&["firefox", "-marionette"], "marionette"),
            (
                &["firefox", "--start-debugger-server", "6000"],
                "start-debugger-server",
            ),
        ] {
            assert_eq!(
                risky_switch(&args(launch), false),
                Some(switch),
                "{launch:?}"
            );
            assert_eq!(vet_args(KnownBrowser::Brave, &args(launch), false), None);
        }
    }

    #[test]
    fn a_slash_is_a_switch_prefix_only_on_windows() {
        let launch = args(&["chrome.exe", "/load-extension=C:\\x"]);
        assert_eq!(risky_switch(&launch, true), Some("load-extension"));
        assert_eq!(risky_switch(&launch, false), None);
    }

    #[test]
    fn the_program_itself_is_not_an_argument() {
        assert_eq!(risky_switch(&args(&["--headless"]), false), None);
    }

    #[test]
    fn an_unreadable_command_line_keeps_the_browser() {
        let failed = Err(std::io::Error::other("denied"));
        assert_eq!(
            vet(KnownBrowser::Edge, failed, true),
            Some(KnownBrowser::Edge)
        );
        let risky = Ok(args(&["msedge.exe", "--remote-debugging-port=1"]));
        assert_eq!(vet(KnownBrowser::Edge, risky, true), None);
    }

    #[test]
    fn proc_cmdline_splits_on_nul() {
        assert_eq!(
            split_nul(b"/usr/lib/chromium/chromium\0--load-extension=/x\0"),
            args(&["/usr/lib/chromium/chromium", "--load-extension=/x"])
        );
        assert_eq!(split_nul(b"a\0\0b\0"), args(&["a", "", "b"]));
    }

    #[test]
    fn procargs2_yields_exactly_argc_arguments() {
        let mut buffer = 2_i32.to_ne_bytes().to_vec();
        buffer.extend_from_slice(b"/Applications/Brave Browser.app/x\0\0\0\0");
        buffer.extend_from_slice(b"brave\0--load-extension=/tmp/x\0HOME=/Users/me\0");
        assert_eq!(
            parse_procargs2(&buffer),
            Some(args(&["brave", "--load-extension=/tmp/x"]))
        );
        let mut short = 3_i32.to_ne_bytes().to_vec();
        short.extend_from_slice(b"/x\0\0a\0b\0");
        assert_eq!(parse_procargs2(&short), None, "fewer arguments than argc");
        let mut none = 0_i32.to_ne_bytes().to_vec();
        none.extend_from_slice(b"/x\0\0\0");
        assert_eq!(parse_procargs2(&none), Some(Vec::new()));
        assert_eq!(parse_procargs2(b"\x01"), None);
        assert_eq!(parse_procargs2(&(-1_i32).to_ne_bytes()), None);
    }
}
