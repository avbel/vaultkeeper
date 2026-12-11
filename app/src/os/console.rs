//! Windows: gives the CLI a terminal to print to. The manifest's detached console policy starts
//! the process with no console at all, so a command run from a shell would print into nothing
//! unless it joins the shell's console itself (docs/solutions/windows-support.md §7.11).

/// Joins the parent's console and points any std output handle that is missing at it. Handles the
/// shell redirected (`| cmd`, `> file`) are valid already and stay untouched.
#[cfg(windows)]
pub fn attach_parent_console() {
    use windows_sys::Win32::System::Console::{
        ATTACH_PARENT_PROCESS, AttachConsole, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE,
    };

    let missing: Vec<_> = [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE]
        .into_iter()
        .filter(|&which| !is_usable(which))
        .collect();
    if missing.is_empty() {
        return;
    }
    // SAFETY: takes a process id constant and has no pointer arguments; failure (no parent
    // console, for example when started from Explorer) just leaves the process without output.
    if unsafe { AttachConsole(ATTACH_PARENT_PROCESS) } == 0 {
        return;
    }
    for which in missing {
        reopen(which);
    }
}

/// For `vaultkeeper run`: joins the parent's console even when every output is redirected, since
/// the command it starts inherits it. Without one, a console program gets a window of its own,
/// never sees the terminal's Ctrl+C, and has no input when stdin is missing.
#[cfg(windows)]
pub fn attach_console_for_command() {
    use windows_sys::Win32::System::Console::{
        ATTACH_PARENT_PROCESS, AttachConsole, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    };

    // SAFETY: takes a process id constant and has no pointer arguments; failure (no parent
    // console, or one already attached) leaves the process as it was.
    if unsafe { AttachConsole(ATTACH_PARENT_PROCESS) } == 0 {
        return;
    }
    for which in [STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        if !is_usable(which) {
            reopen(which);
        }
    }
    if !is_usable(STD_INPUT_HANDLE) {
        reopen_input();
    }
}

#[cfg(windows)]
fn is_usable(which: u32) -> bool {
    use windows_sys::Win32::{Foundation::INVALID_HANDLE_VALUE, System::Console::GetStdHandle};

    // SAFETY: reads one of the process's own standard handles.
    let handle = unsafe { GetStdHandle(which) };
    !handle.is_null() && handle != INVALID_HANDLE_VALUE
}

#[cfg(windows)]
fn reopen(which: u32) {
    use std::{fs::OpenOptions, os::windows::io::IntoRawHandle as _};

    use windows_sys::Win32::System::Console::SetStdHandle;

    let Ok(console) = OpenOptions::new().read(true).write(true).open("CONOUT$") else {
        return;
    };
    // Rust's stdout and stderr look the handle up on every write; the process keeps this one open
    // for as long as it runs.
    let raw = console.into_raw_handle();
    // SAFETY: `raw` is a console handle this process owns and never closes.
    unsafe { SetStdHandle(which, raw.cast()) };
}

#[cfg(windows)]
fn reopen_input() {
    use std::{fs::OpenOptions, os::windows::io::IntoRawHandle as _};

    use windows_sys::Win32::System::Console::{STD_INPUT_HANDLE, SetStdHandle};

    let Ok(console) = OpenOptions::new().read(true).write(true).open("CONIN$") else {
        return;
    };
    let raw = console.into_raw_handle();
    // SAFETY: `raw` is a console handle this process owns and never closes.
    unsafe { SetStdHandle(STD_INPUT_HANDLE, raw.cast()) };
}

#[cfg(not(windows))]
pub const fn attach_parent_console() {}

#[cfg(not(windows))]
pub const fn attach_console_for_command() {}
