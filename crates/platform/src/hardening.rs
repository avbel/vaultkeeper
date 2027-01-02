//! Startup hardening: no core dumps and no debugger attach on macOS, and the process DACL,
//! loader search path and mitigation policies on Windows (docs/solutions/windows-support.md §5.1),
//! and umask, MDWE and non-dumpable processes on Linux (linux-plan.md 1d).

/// Which Vaultkeeper process is hardening. Windows applies a slightly different policy set to the
/// daemon and the UI; macOS treats them alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Daemon,
    Ui,
    /// `vaultkeeper run`, which ends by starting the user's command. It gets only what that command
    /// does not inherit, plus a soft core limit that [`release_for_command`] lifts again: the hard
    /// limit, umask and the Windows error mode would carry over. MDWE (cleared by exec with
    /// `PR_MDWE_NO_INHERIT`) and macOS `PT_DENY_ATTACH` are left out as well.
    Runner,
}

/// Points standard input, output and error at /dev/null where they are sockets. Whoever started
/// the daemon may hold the other end, and the peer checks of both sides rely on what a process
/// does with its sockets. Only for the background app: a command's output may well be a socket.
/// Only on macOS: elsewhere peer credentials do not change, and systemd's journal is a socket.
#[cfg(target_os = "macos")]
pub fn drop_inherited_sockets() {
    for descriptor in 0..=2 {
        if is_socket(descriptor)
            && let Err(error) = point_at_null(descriptor)
        {
            tracing::warn!(%error, descriptor, "cannot drop an inherited socket");
        }
    }
}

#[cfg(target_os = "macos")]
fn is_socket(descriptor: std::os::fd::RawFd) -> bool {
    let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: fstat only writes to `stat`, which is large enough; a closed descriptor is an error.
    if unsafe { libc::fstat(descriptor, stat.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: fstat succeeded, so it filled `stat`.
    let mode = unsafe { stat.assume_init() }.st_mode;
    mode & libc::S_IFMT == libc::S_IFSOCK
}

#[cfg(target_os = "macos")]
fn point_at_null(descriptor: std::os::fd::RawFd) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let null = std::fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/null")?;
    // SAFETY: both descriptors are open; dup2 replaces `descriptor` in one step.
    if unsafe { libc::dup2(null.as_raw_fd(), descriptor) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Call once, first thing in `main`. Failures are logged, not fatal: the app still works,
/// just with a weaker posture.
pub fn harden_process(role: Role) {
    #[cfg(windows)]
    windows::harden(role);

    #[cfg(unix)]
    {
        if role == Role::Runner {
            core_limit::lower_soft();
            return;
        }
        disable_core_dumps();
        #[cfg(target_os = "linux")]
        linux::harden();
        // Debug builds stay attachable so debuggers and profilers keep working.
        #[cfg(all(target_os = "macos", not(debug_assertions)))]
        deny_debugger_attach();
    }
}

/// Undoes the `Role::Runner` hardening right before the command it starts takes over the process.
pub fn release_for_command() {
    #[cfg(unix)]
    core_limit::restore_soft();
}

/// Why a process refuses to go on after hardening.
#[derive(Debug, thiserror::Error)]
pub enum HardeningError {
    /// A debugger or another program attached while the process was still dumpable.
    #[error(
        "process {tracer} is tracing Vaultkeeper and could read its memory; close that program \
         or debugger and start Vaultkeeper again"
    )]
    Traced { tracer: u32 },
    /// The protection could not be confirmed, so the process cannot know it is not readable.
    #[error("Vaultkeeper could not confirm that other programs cannot read its memory: {0}")]
    Unverified(String),
}

/// Linux: makes the process non-dumpable once the daemon has verified it, which needed its
/// `/proc/<pid>/exe` (linux-plan.md 1d, 2c). The daemon calls it at start. Elsewhere a no-op.
///
/// # Errors
/// On Linux, when dumpable does not read back 0, when the thread statuses cannot be read, or when
/// any thread is traced: a tracer that attached during the dumpable window stays attached after
/// dumpable is cleared. Debug builds let a tracer through with `VK_ALLOW_TRACER=1`, so developers
/// can run gdb; release builds never do.
pub fn harden_after_handshake() -> Result<(), HardeningError> {
    #[cfg(target_os = "linux")]
    {
        vk_linux::probes::drop_dumpable();
        match vk_linux::probes::dumpable() {
            Ok(false) => {}
            Ok(true) => {
                return Err(HardeningError::Unverified(
                    "the process is still dumpable".to_owned(),
                ));
            }
            Err(error) => return Err(HardeningError::Unverified(error)),
        }
        check_no_tracer()?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn check_no_tracer() -> Result<(), HardeningError> {
    match vk_linux::probes::tracer_pid() {
        Ok(0) => Ok(()),
        Ok(tracer) if tracer_allowed() => {
            tracing::warn!(tracer, "a tracer is attached; allowed by VK_ALLOW_TRACER=1");
            Ok(())
        }
        Ok(tracer) => Err(HardeningError::Traced { tracer }),
        Err(error) => Err(HardeningError::Unverified(error)),
    }
}

#[cfg(target_os = "linux")]
fn tracer_allowed() -> bool {
    cfg!(debug_assertions) && std::env::var_os("VK_ALLOW_TRACER").is_some_and(|value| value == "1")
}

/// Whether `harden_process` replaced this process's DACL. The Windows stand-in for the macOS
/// hardened runtime: other same-user processes can no longer open it to write memory or start
/// threads. The process that created it keeps its handle, so this is weaker than CS_RUNTIME.
#[cfg(windows)]
#[must_use]
pub fn process_dacl_applied() -> bool {
    windows::DACL_APPLIED.load(std::sync::atomic::Ordering::Relaxed)
}

#[cfg(unix)]
fn disable_core_dumps() {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid, initialised rlimit that outlives the call.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const limit) } != 0 {
        tracing::warn!(error = %std::io::Error::last_os_error(), "could not disable core dumps");
    }
}

#[cfg(unix)]
mod core_limit {
    use std::sync::Mutex;

    static SAVED_SOFT: Mutex<Option<libc::rlim_t>> = Mutex::new(None);

    pub(super) fn lower_soft() {
        let Some(mut limit) = read() else {
            return;
        };
        let previous = limit.rlim_cur;
        limit.rlim_cur = 0;
        if write(&limit) {
            *SAVED_SOFT
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(previous);
        }
    }

    pub(super) fn restore_soft() {
        let saved = SAVED_SOFT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let (Some(previous), Some(mut limit)) = (saved, read()) {
            limit.rlim_cur = previous;
            write(&limit);
        }
    }

    fn read() -> Option<libc::rlimit> {
        let mut limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `limit` is a valid out pointer for the duration of the call.
        if unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut limit) } == 0 {
            Some(limit)
        } else {
            tracing::warn!(error = %std::io::Error::last_os_error(), "could not read the core limit");
            None
        }
    }

    fn write(limit: &libc::rlimit) -> bool {
        // SAFETY: `limit` is a valid, initialised rlimit that outlives the call.
        let written = unsafe { libc::setrlimit(libc::RLIMIT_CORE, limit) } == 0;
        if !written {
            tracing::warn!(error = %std::io::Error::last_os_error(), "could not set the core limit");
        }
        written
    }
}

#[cfg(all(target_os = "macos", not(debug_assertions)))]
fn deny_debugger_attach() {
    // SAFETY: PT_DENY_ATTACH ignores pid, addr and data; a null addr is what Apple documents.
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } != 0 {
        tracing::warn!(error = %std::io::Error::last_os_error(), "could not deny debugger attach");
    }
}

#[cfg(windows)]
mod windows;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub use linux::is_hardened;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn core_dumps_are_disabled_soft_and_hard() {
        harden_process(Role::Daemon);
        let mut limit = libc::rlimit {
            rlim_cur: 1,
            rlim_max: 1,
        };
        // SAFETY: `limit` is a valid out pointer for the duration of the call.
        let status = unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut limit) };
        assert_eq!(status, 0);
        assert_eq!((limit.rlim_cur, limit.rlim_max), (0, 0));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_untraced_process_passes_the_tracer_check() {
        if vk_linux::probes::tracer_pid() != Ok(0) {
            // Run under a debugger or strace: the refusal is the expected outcome there.
            return;
        }
        assert!(harden_after_handshake().is_ok());
        assert_eq!(vk_linux::probes::dumpable(), Ok(false));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn every_thread_is_read_and_an_untraced_worker_passes() {
        if vk_linux::probes::tracer_pid() != Ok(0) {
            return;
        }
        let (started, ready) = std::sync::mpsc::channel();
        let (finish, done) = std::sync::mpsc::channel::<()>();
        let worker = std::thread::spawn(move || {
            let _ = started.send(());
            let _ = done.recv();
        });
        ready.recv().expect("worker started");
        let threads = std::fs::read_dir("/proc/self/task")
            .expect("task dir")
            .count();
        assert!(threads >= 2, "the worker shows up in /proc/self/task");
        assert_eq!(vk_linux::probes::tracer_pid(), Ok(0));
        assert!(harden_after_handshake().is_ok());
        drop(finish);
        worker.join().expect("worker");
    }

    /// Runs in a child process: the hard limit, once lowered, cannot be raised again, and other
    /// tests in this binary lower it.
    #[cfg(unix)]
    #[test]
    fn the_runner_lowers_only_the_soft_core_limit_and_restores_it() {
        if std::env::var_os("VK_RUNNER_HARDENING_CHILD").is_none() {
            let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args([
                    "--exact",
                    "hardening::tests::the_runner_lowers_only_the_soft_core_limit_and_restores_it",
                    "--nocapture",
                ])
                .env("VK_RUNNER_HARDENING_CHILD", "1")
                .status()
                .expect("child test");
            assert!(status.success());
            return;
        }
        let read = || {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            // SAFETY: `limit` is a valid out pointer for the duration of the call.
            assert_eq!(
                unsafe { libc::getrlimit(libc::RLIMIT_CORE, &raw mut limit) },
                0
            );
            (limit.rlim_cur, limit.rlim_max)
        };
        // SAFETY: umask is read by setting it and restoring the old value.
        let umask = || unsafe {
            let old = libc::umask(0o022);
            libc::umask(old);
            old
        };
        let (_, hard) = read();
        let wanted_soft = hard.min(4096);
        let raise = libc::rlimit {
            rlim_cur: wanted_soft,
            rlim_max: hard,
        };
        // SAFETY: `raise` is a valid rlimit within the current hard limit.
        assert_eq!(
            unsafe { libc::setrlimit(libc::RLIMIT_CORE, &raw const raise) },
            0
        );
        // SAFETY: umask only replaces the process file mode mask.
        unsafe { libc::umask(0o022) };

        harden_process(Role::Runner);
        assert_eq!(read(), (0, hard), "soft limit only");
        assert_eq!(umask(), 0o022, "the command keeps the caller's umask");
        release_for_command();
        assert_eq!(read(), (wanted_soft, hard));
    }

    #[test]
    fn hardening_twice_is_harmless() {
        harden_process(Role::Daemon);
        harden_process(Role::Ui);
    }
}

#[cfg(all(test, target_os = "macos"))]
mod inherited_sockets {
    use std::os::{
        fd::{AsRawFd, IntoRawFd},
        unix::net::UnixStream,
    };

    use super::*;

    #[test]
    fn a_socket_is_replaced_and_its_other_end_sees_it_close() {
        use std::io::Read;
        let (ours, mut theirs) = UnixStream::pair().expect("pair");
        let descriptor = ours.into_raw_fd();
        assert!(is_socket(descriptor));
        point_at_null(descriptor).expect("replace");
        assert!(!is_socket(descriptor));
        assert_eq!(theirs.read(&mut [0; 1]).expect("end of stream"), 0);

        let file = tempfile::tempfile().expect("file");
        assert!(!is_socket(file.as_raw_fd()));
    }
}
