//! A trail the UI process leaves before (and beside) its real log. `ui.log` only exists once
//! `init_logging` got through hardening, argument parsing and the log directory, so a UI that dies
//! or hangs before that point would leave nothing. This writes plain lines with no checks of its
//! own, to `ui-early.log` in the log directory, or in the temp directory when that cannot be opened.

use std::{
    fs::{self, File, OpenOptions},
    io::Write as _,
    path::{Path, PathBuf},
};

use super::log_file::log_dir;

const FILE_NAME: &str = "ui-early.log";
/// Past this the file starts over; every start adds a handful of lines.
const MAX_BYTES: u64 = 64 * 1024;

/// Appends one timestamped line. Never fails: it runs where nothing else can report a problem.
pub fn note(message: &str) {
    let line = format!(
        "{} pid={} {message}\n",
        chrono::Local::now().format("%H:%M:%S%.3f"),
        std::process::id()
    );
    for path in candidates() {
        if fs::symlink_metadata(&path).is_ok_and(|meta| meta.len() > MAX_BYTES) {
            let _ = fs::remove_file(&path);
        }
        if let Some(mut file) = open(&path)
            && file.write_all(line.as_bytes()).is_ok()
        {
            return;
        }
    }
}

#[cfg(not(unix))]
fn open(path: &Path) -> Option<File> {
    OpenOptions::new().create(true).append(true).open(path).ok()
}

/// The fallback can land in the shared `/tmp` on Unix, where another user could have planted a
/// symlink, FIFO or file of their own under the name: none is followed, waited on or written to.
#[cfg(unix)]
fn open(path: &Path) -> Option<File> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    // SAFETY: geteuid has no preconditions.
    let euid = unsafe { libc::geteuid() };
    (meta.is_file() && meta.uid() == euid).then_some(file)
}

/// Records the start of a process that is about to harden itself, and routes its panics here too.
pub fn start(args: &[String]) {
    note(&format!(
        "start exe={:?} args={args:?}",
        std::env::current_exe().ok()
    ));
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        note(&format!(
            "panic thread={:?} {info}\n{}",
            thread.name(),
            std::backtrace::Backtrace::force_capture()
        ));
        previous(info);
    }));
}

fn candidates() -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(3);
    if let Some(dir) = log_dir().filter(|dir| dir.is_dir()) {
        paths.push(dir.join(FILE_NAME));
    }
    #[cfg(target_os = "linux")]
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from)
        && runtime.is_absolute()
    {
        paths.push(runtime.join(format!("vaultkeeper-{FILE_NAME}")));
    }
    paths.push(std::env::temp_dir().join(format!("vaultkeeper-{FILE_NAME}")));
    paths
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        ffi::CString,
        os::unix::{
            ffi::OsStrExt as _,
            fs::{PermissionsExt as _, symlink},
        },
    };

    use super::*;

    #[test]
    fn a_new_file_is_private_to_the_user() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("early.log");
        assert!(open(&path).is_some());
        let mode = fs::metadata(&path).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn a_planted_symlink_is_not_followed() {
        let dir = tempfile::tempdir().expect("dir");
        let target = dir.path().join("target");
        fs::write(&target, b"").expect("target");
        let path = dir.path().join("early.log");
        symlink(&target, &path).expect("symlink");
        assert!(open(&path).is_none());
        assert_eq!(fs::read(&target).expect("read"), b"");
    }

    #[test]
    fn a_planted_fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("early.log");
        let c_path = CString::new(path.as_os_str().as_bytes()).expect("c path");
        // SAFETY: `c_path` is a valid NUL-terminated path for the duration of the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        assert!(open(&path).is_none());
    }
}
