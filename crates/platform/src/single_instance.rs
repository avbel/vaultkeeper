//! Ensures one running instance; a second launch asks the first one to show its window.
//!
//! An exclusive `flock` on `instance.lock` (Unix) or a SID-scoped named mutex (Windows) decides who
//! is first. The kernel drops it when a process dies, so a crash never blocks the next launch; the
//! winner then serves one command per later launch. Unix uses a socket in the socket dir; Windows a
//! machine-wide pipe named with the user's SID.

use std::path::Path;

use crate::Result;

/// Held for the process lifetime. Dropping it stops the listener and releases the lock.
#[must_use = "dropping the guard lets another instance start"]
pub struct InstanceGuard {
    #[cfg(unix)]
    _guard: unix::Guard,
    #[cfg(windows)]
    _guard: windows::Guard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    ShowManager,
    ShowQuickPanel,
    ShowGenerator,
    ShowNewSend,
    /// Stop the running daemon; used by the installer, uninstaller and updater.
    Quit,
}

impl Command {
    const fn code(self) -> u8 {
        match self {
            Self::ShowManager => 1,
            Self::ShowQuickPanel => 2,
            Self::Quit => 3,
            Self::ShowGenerator => 4,
            Self::ShowNewSend => 5,
        }
    }

    const fn from_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::ShowManager),
            2 => Some(Self::ShowQuickPanel),
            3 => Some(Self::Quit),
            4 => Some(Self::ShowGenerator),
            5 => Some(Self::ShowNewSend),
            _ => None,
        }
    }
}

/// First byte of every command message, so stray connections are told apart from commands.
const MESSAGE_TAG: u8 = 0xB1;

/// Longest activation token a message carries; compositors issue tokens well under this.
const MAX_TOKEN_LEN: usize = 256;

/// Whether `token` is shaped like an `xdg-activation` token: short, printable ASCII. It comes from
/// an environment variable or a local socket, so nothing else may reach the compositor or a log.
#[must_use]
pub fn is_valid_activation_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_LEN
        && token.bytes().all(|byte| byte.is_ascii_graphic())
}

/// The machine-wide single-instance pipe, SID-scoped so two users keep separate daemons.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows single instance uses it")
)]
fn instance_pipe_name(sid: &str) -> String {
    format!(r"\\.\pipe\vaultkeeper.{sid}.instance")
}

/// The named mutex that decides which launch is first. `global` names the `Global\` namespace,
/// shared across the user's console and RDP sessions; a normal process may lack the privilege it
/// needs, so the Windows code falls back to the per-session `Local\`.
#[cfg_attr(
    not(windows),
    allow(dead_code, reason = "only the Windows single instance uses it")
)]
fn mutex_name(sid: &str, global: bool) -> String {
    let scope = if global { "Global" } else { "Local" };
    format!("{scope}\\Vaultkeeper-{sid}")
}

/// Waits until process `pid` has exited, at most `timeout`; returns whether it did. An updated
/// app started by the old one waits here, so it does not find the old one still holding the lock.
#[cfg(unix)]
#[must_use]
pub fn wait_for_exit(pid: i32, timeout: std::time::Duration) -> bool {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        // SAFETY: signal 0 only checks that the process exists; no signal is sent.
        let alive = unsafe { libc::kill(pid, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
        if !alive {
            return true;
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// [`wait_for_exit`] on Windows: `OpenProcess(SYNCHRONIZE)` + `WaitForSingleObject`.
#[cfg(windows)]
#[must_use]
pub fn wait_for_exit(pid: i32, timeout: std::time::Duration) -> bool {
    windows::wait_for_exit(pid, timeout)
}

/// `--quit`: asks the running instance to quit and waits up to `timeout` for it to release the
/// instance lock. Succeeds when nothing is running; fails when the command was not delivered or
/// the instance outlived the timeout.
pub fn quit_running(timeout: std::time::Duration) -> Result<()> {
    #[cfg(unix)]
    {
        unix::quit_running(
            &crate::paths::socket_dir(&crate::paths::data_dir()?),
            timeout,
        )
    }
    #[cfg(windows)]
    {
        windows::quit_running(timeout)
    }
}

/// Whether an instance of this user appears to run: on Unix one serves commands from the socket
/// dir ([`running_in`]); on Windows its mutex exists. For messages only, never for a decision that
/// guards a secret.
#[must_use]
pub fn running() -> bool {
    #[cfg(unix)]
    {
        crate::paths::data_dir()
            .is_ok_and(|data_dir| unix::running(&crate::paths::socket_dir(&data_dir)))
    }
    #[cfg(windows)]
    {
        windows::running()
    }
}

/// Returns the guard if we are the first instance; otherwise forwards `command` to the
/// running instance and returns [`crate::Error::AlreadyRunning`]. `on_command` runs on a
/// background thread for commands from later launches, with the `XDG_ACTIVATION_TOKEN` the later
/// launch handed over in `activation_token` (Linux: a compositor `exec` binding gives the process
/// it starts an `XDG_ACTIVATION_TOKEN`).
pub fn acquire(
    command: Command,
    activation_token: Option<&str>,
    on_command: impl Fn(Command, Option<String>) + Send + 'static,
) -> Result<InstanceGuard> {
    let dir = crate::paths::socket_dir(&crate::paths::data_dir()?);
    crate::fs::ensure_private_dir(&dir)?;
    acquire_in(&dir, command, activation_token, on_command)
}

/// [`acquire`] with the lock and socket in `dir` instead of the data dir. `dir` must exist and
/// should be private to the user; the socket path must stay under the 104-byte `sun_path` limit.
/// Windows ignores `dir`: the mutex and pipe names are SID-scoped and machine-wide.
pub fn acquire_in(
    dir: &Path,
    command: Command,
    activation_token: Option<&str>,
    on_command: impl Fn(Command, Option<String>) + Send + 'static,
) -> Result<InstanceGuard> {
    #[cfg(unix)]
    {
        Ok(InstanceGuard {
            _guard: unix::acquire(dir, command, activation_token, on_command)?,
        })
    }
    #[cfg(windows)]
    {
        Ok(InstanceGuard {
            _guard: windows::acquire(dir, command, activation_token, on_command)?,
        })
    }
}

/// Whether an instance serves commands from `dir` (see [`acquire_in`]). It connects to the
/// socket and closes without a message, which the listener ignores. The lock is not tried:
/// holding it even for a moment could turn away an instance starting at that moment. An instance
/// that holds the lock but has not bound its socket yet reads as not running.
#[cfg(unix)]
#[must_use]
pub fn running_in(dir: &Path) -> bool {
    unix::running(dir)
}

#[cfg(unix)]
mod unix {
    use std::{
        fs::{File, OpenOptions, TryLockError},
        io::{self, PipeReader, PipeWriter, Read, Write},
        os::fd::{AsFd, AsRawFd},
        os::unix::fs::OpenOptionsExt,
        path::Path,
        thread::JoinHandle,
        time::{Duration, Instant},
    };

    use interprocess::local_socket::{
        GenericFilePath, Listener, ListenerNonblockingMode, ListenerOptions, Stream, ToFsName,
        prelude::*,
    };

    use super::{Command, MAX_TOKEN_LEN, MESSAGE_TAG, is_valid_activation_token};
    use crate::{Error, Result};

    const LOCK_FILE: &str = "instance.lock";
    const SOCKET_FILE: &str = "instance.sock";
    const READ_TIMEOUT: Duration = Duration::from_secs(1);
    /// The first instance may hold the lock but not have bound the socket yet.
    const CONNECT_ATTEMPTS: u32 = 20;
    const CONNECT_RETRY_DELAY: Duration = Duration::from_millis(50);
    const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(100);
    const QUIT_POLL: Duration = Duration::from_millis(50);

    pub(super) struct Guard {
        wake: Option<PipeWriter>,
        listener: Option<JoinHandle<()>>,
        lock: File,
    }

    pub(super) fn acquire(
        dir: &Path,
        command: Command,
        token: Option<&str>,
        on_command: impl Fn(Command, Option<String>) + Send + 'static,
    ) -> Result<Guard> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(dir.join(LOCK_FILE))?;
        let socket = dir.join(SOCKET_FILE);
        match lock.try_lock() {
            Ok(()) => listen(lock, &socket, on_command),
            Err(TryLockError::WouldBlock) => {
                let _ = forward(&socket, command, token);
                Err(Error::AlreadyRunning)
            }
            Err(TryLockError::Error(err)) => Err(err.into()),
        }
    }

    pub(super) fn running(dir: &Path) -> bool {
        std::os::unix::net::UnixStream::connect(dir.join(SOCKET_FILE)).is_ok()
    }

    pub(super) fn quit_running(dir: &Path, timeout: Duration) -> Result<()> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .mode(0o600)
            .open(dir.join(LOCK_FILE))?;
        let deadline = Instant::now() + timeout;
        let mut sent = false;
        loop {
            match lock.try_lock() {
                Ok(()) => return Ok(()),
                Err(TryLockError::Error(err)) => return Err(err.into()),
                Err(TryLockError::WouldBlock) => {}
            }
            if !sent {
                forward(&dir.join(SOCKET_FILE), Command::Quit, None)?;
                sent = true;
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "Vaultkeeper accepted the quit request but is still running",
                )
                .into());
            }
            std::thread::sleep(QUIT_POLL);
        }
    }

    fn listen(
        lock: File,
        socket: &Path,
        on_command: impl Fn(Command, Option<String>) + Send + 'static,
    ) -> Result<Guard> {
        // Holding the lock proves any existing socket file is stale.
        match std::fs::remove_file(socket) {
            Err(err) if err.kind() != io::ErrorKind::NotFound => return Err(err.into()),
            _ => {}
        }
        let listener = ListenerOptions::new()
            .name(socket.to_fs_name::<GenericFilePath>()?)
            .create_sync()?;
        listener.set_nonblocking(ListenerNonblockingMode::Accept)?;
        let (wake_rx, wake_tx) = std::io::pipe()?;
        let thread = std::thread::Builder::new()
            .name("vk-single-instance".into())
            .spawn(move || serve(&listener, &wake_rx, &on_command))?;
        Ok(Guard {
            wake: Some(wake_tx),
            listener: Some(thread),
            lock,
        })
    }

    fn listener_fd(listener: &Listener) -> i32 {
        let Listener::UdSocket(socket) = listener;
        socket.as_fd().as_raw_fd()
    }

    /// Waits on the listener and on `wake`, whose write end closes when the guard drops. A wake
    /// through the socket itself could fail to connect (seen on macOS under load) and leave the
    /// thread blocked in `accept`; a pipe cannot.
    fn serve(
        listener: &Listener,
        wake: &PipeReader,
        on_command: &impl Fn(Command, Option<String>),
    ) {
        let mut fds = [
            libc::pollfd {
                fd: listener_fd(listener),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake.as_fd().as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        loop {
            // SAFETY: `fds` is a valid array of two initialized `pollfd`s for the whole call.
            let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
            if ready < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                tracing::error!(error = %err, "single-instance poll failed, listener stops");
                return;
            }
            if fds[1].revents != 0 {
                return;
            }
            if fds[0].revents == 0 {
                continue;
            }
            match listener.accept() {
                Ok(stream) => match read_command(stream) {
                    Ok(Some((command, token))) => on_command(command, token),
                    Ok(None) => tracing::debug!("ignored unknown single-instance message"),
                    Err(err) => tracing::debug!(error = %err, "bad single-instance message"),
                },
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(err) => {
                    tracing::warn!(error = %err, "single-instance accept failed");
                    std::thread::sleep(ACCEPT_ERROR_BACKOFF);
                }
            }
        }
    }

    fn read_command(mut stream: Stream) -> io::Result<Option<(Command, Option<String>)>> {
        // macOS rejects the timeout with EINVAL once the peer has closed, which a sender does
        // right after writing; its bytes are still buffered. Without a timeout a blocking read
        // could wait on a silent peer forever and hang the guard's drop, so the stream stays
        // nonblocking then (BSD-derived kernels hand an accepted socket the listener's
        // O_NONBLOCK, Linux does not) and a read that would block ends the message.
        let nonblocking = match stream.set_recv_timeout(Some(READ_TIMEOUT)) {
            Ok(()) => false,
            Err(err) => {
                tracing::trace!(error = %err, "could not set single-instance read timeout");
                true
            }
        };
        stream.set_nonblocking(nonblocking)?;
        let mut message = [0_u8; 2];
        stream.read_exact(&mut message)?;
        let [MESSAGE_TAG, code] = message else {
            return Ok(None);
        };
        let Some(command) = Command::from_code(code) else {
            return Ok(None);
        };
        let mut token = Vec::new();
        let limit = u64::try_from(MAX_TOKEN_LEN + 1).unwrap_or(u64::MAX);
        if let Err(err) = (&mut stream).take(limit).read_to_end(&mut token) {
            tracing::debug!(error = %err, "single-instance activation token not read");
            token.clear();
        }
        let token = String::from_utf8(token)
            .ok()
            .filter(|token| is_valid_activation_token(token));
        Ok(Some((command, token)))
    }

    fn send(socket: &Path, code: u8, token: Option<&str>) -> io::Result<()> {
        let mut stream = Stream::connect(socket.to_fs_name::<GenericFilePath>()?)?;
        let mut message = vec![MESSAGE_TAG, code];
        message.extend_from_slice(token.unwrap_or_default().as_bytes());
        stream.write_all(&message)?;
        stream.flush()
    }

    pub(super) fn forward(socket: &Path, command: Command, token: Option<&str>) -> io::Result<()> {
        let mut last_error = None;
        for _ in 0..CONNECT_ATTEMPTS {
            match send(socket, command.code(), token) {
                Ok(()) => return Ok(()),
                Err(err) => last_error = Some(err),
            }
            std::thread::sleep(CONNECT_RETRY_DELAY);
        }
        let err = last_error.unwrap_or_else(|| io::Error::other("no attempt was made"));
        tracing::warn!(error = %err, "running instance did not accept the command");
        Err(err)
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            // Closing the write end wakes the listener thread. A concurrent fork can briefly
            // inherit it (std::io::pipe is pipe() + fcntl(CLOEXEC) on macOS), so the hang-up
            // arrives at the latest when that child execs.
            drop(self.wake.take());
            if let Some(thread) = self.listener.take()
                && thread.join().is_err()
            {
                tracing::error!("single-instance listener panicked");
            }
            // The listener, and with it the socket file, is gone once the thread is joined. flock
            // belongs to the open file description, which a child forked by a concurrent spawn
            // still shares until its exec, so closing our fd alone may not release the lock.
            if let Err(err) = self.lock.unlock() {
                tracing::warn!(error = %err, "could not release the single-instance lock");
            }
        }
    }
}

#[cfg(windows)]
mod windows;

#[cfg(all(test, unix))]
mod tests {
    use std::{sync::mpsc, time::Duration};

    use super::*;
    use crate::Error;

    const DELIVERY_TIMEOUT: Duration = Duration::from_secs(5);

    type Recorded = (Command, Option<String>);

    fn recorder() -> (
        mpsc::Receiver<Recorded>,
        impl Fn(Command, Option<String>) + Send + 'static,
    ) {
        let (tx, rx) = mpsc::channel();
        (rx, move |command, token| {
            tx.send((command, token)).expect("receiver alive");
        })
    }

    #[test]
    fn command_codes_round_trip() {
        for command in [
            Command::ShowManager,
            Command::ShowQuickPanel,
            Command::Quit,
            Command::ShowGenerator,
            Command::ShowNewSend,
        ] {
            assert_eq!(Command::from_code(command.code()), Some(command));
        }
        assert_eq!(Command::from_code(0), None);
        assert_eq!(Command::from_code(6), None);
    }

    #[test]
    fn second_launch_forwards_its_command_and_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (rx, on_command) = recorder();
        let guard = acquire_in(dir.path(), Command::ShowManager, None, on_command).expect("first");

        let second = acquire_in(dir.path(), Command::ShowQuickPanel, None, |_, _| {});
        assert!(matches!(second, Err(Error::AlreadyRunning)));
        assert_eq!(
            rx.recv_timeout(DELIVERY_TIMEOUT),
            Ok((Command::ShowQuickPanel, None))
        );

        let third = acquire_in(dir.path(), Command::ShowManager, None, |_, _| {});
        assert!(matches!(third, Err(Error::AlreadyRunning)));
        assert_eq!(
            rx.recv_timeout(DELIVERY_TIMEOUT),
            Ok((Command::ShowManager, None))
        );
        drop(guard);
    }

    #[test]
    fn releasing_the_guard_lets_the_next_launch_become_first() {
        let dir = tempfile::tempdir().expect("tempdir");
        let first = acquire_in(dir.path(), Command::ShowManager, None, |_, _| {}).expect("first");
        drop(first);
        assert!(
            !dir.path().join("instance.sock").exists(),
            "socket removed on drop"
        );

        let (rx, on_command) = recorder();
        let _next = acquire_in(dir.path(), Command::ShowManager, None, on_command).expect("next");
        let refused = acquire_in(dir.path(), Command::ShowQuickPanel, None, |_, _| {});
        assert!(matches!(refused, Err(Error::AlreadyRunning)));
        assert_eq!(
            rx.recv_timeout(DELIVERY_TIMEOUT),
            Ok((Command::ShowQuickPanel, None))
        );
    }

    #[test]
    fn stale_socket_from_a_crashed_instance_is_replaced() {
        let dir = tempfile::tempdir().expect("tempdir");
        let socket = dir.path().join("instance.sock");
        drop(std::os::unix::net::UnixListener::bind(&socket).expect("stale listener"));
        assert!(
            socket.exists(),
            "std leaves the socket file behind, like a crash"
        );

        let (rx, on_command) = recorder();
        let _guard = acquire_in(dir.path(), Command::ShowManager, None, on_command).expect("first");
        let refused = acquire_in(dir.path(), Command::ShowQuickPanel, None, |_, _| {});
        assert!(matches!(refused, Err(Error::AlreadyRunning)));
        assert_eq!(
            rx.recv_timeout(DELIVERY_TIMEOUT),
            Ok((Command::ShowQuickPanel, None))
        );
    }

    #[test]
    fn running_reports_a_serving_instance_without_disturbing_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        assert!(!running_in(dir.path()));
        let socket = dir.path().join("instance.sock");
        drop(std::os::unix::net::UnixListener::bind(&socket).expect("stale listener"));
        assert!(
            !running_in(dir.path()),
            "a socket left by a crash is not an instance"
        );

        let (rx, on_command) = recorder();
        let guard = acquire_in(dir.path(), Command::ShowManager, None, on_command).expect("first");
        assert!(running_in(dir.path()));
        let refused = acquire_in(dir.path(), Command::ShowQuickPanel, None, |_, _| {});
        assert!(matches!(refused, Err(Error::AlreadyRunning)));
        assert_eq!(
            rx.recv_timeout(DELIVERY_TIMEOUT),
            Ok((Command::ShowQuickPanel, None))
        );
        assert!(rx.try_recv().is_err(), "the probe is not a command");
        drop(guard);
        assert!(!running_in(dir.path()));
    }

    #[test]
    fn garbage_connections_are_ignored() {
        use std::io::Write;

        let dir = tempfile::tempdir().expect("tempdir");
        let (rx, on_command) = recorder();
        let _guard = acquire_in(dir.path(), Command::ShowManager, None, on_command).expect("first");
        let socket = dir.path().join("instance.sock");
        let mut stray = std::os::unix::net::UnixStream::connect(&socket).expect("connect");
        stray.write_all(b"GET / HTTP/1.1\r\n").expect("write");
        drop(stray);
        drop(std::os::unix::net::UnixStream::connect(&socket).expect("empty connection"));

        let refused = acquire_in(dir.path(), Command::ShowQuickPanel, None, |_, _| {});
        assert!(matches!(refused, Err(Error::AlreadyRunning)));
        assert_eq!(
            rx.recv_timeout(DELIVERY_TIMEOUT),
            Ok((Command::ShowQuickPanel, None))
        );
        assert!(rx.try_recv().is_err(), "only the real command is delivered");
    }

    #[test]
    fn a_forwarded_activation_token_reaches_the_first_instance() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (rx, on_command) = recorder();
        let _guard = acquire_in(dir.path(), Command::ShowManager, None, on_command).expect("first");
        let socket = dir.path().join("instance.sock");

        unix::forward(&socket, Command::ShowQuickPanel, Some("tok-123_ABC")).expect("forward");
        assert_eq!(
            rx.recv_timeout(DELIVERY_TIMEOUT),
            Ok((Command::ShowQuickPanel, Some("tok-123_ABC".to_owned())))
        );
    }

    #[test]
    fn a_malformed_activation_token_is_dropped_but_the_command_is_kept() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (rx, on_command) = recorder();
        let _guard = acquire_in(dir.path(), Command::ShowManager, None, on_command).expect("first");
        let socket = dir.path().join("instance.sock");

        for token in ["has space", "tab\there", &"x".repeat(MAX_TOKEN_LEN + 1)] {
            unix::forward(&socket, Command::ShowGenerator, Some(token)).expect("forward");
            assert_eq!(
                rx.recv_timeout(DELIVERY_TIMEOUT),
                Ok((Command::ShowGenerator, None)),
                "{token:?}"
            );
        }
    }

    #[test]
    fn activation_tokens_must_be_short_printable_ascii() {
        assert!(is_valid_activation_token("a1b2-C3_d4"));
        assert!(!is_valid_activation_token(""));
        assert!(!is_valid_activation_token("two words"));
        assert!(!is_valid_activation_token("caf\u{e9}"));
        assert!(is_valid_activation_token(&"x".repeat(MAX_TOKEN_LEN)));
        assert!(!is_valid_activation_token(&"x".repeat(MAX_TOKEN_LEN + 1)));
    }

    #[test]
    fn quit_running_succeeds_when_nothing_runs() {
        let dir = tempfile::tempdir().expect("tempdir");
        unix::quit_running(dir.path(), Duration::from_secs(1)).expect("nothing to stop");
    }

    #[test]
    fn quit_running_delivers_quit_and_waits_for_the_lock() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (rx, on_command) = recorder();
        let guard = acquire_in(dir.path(), Command::ShowManager, None, on_command).expect("first");
        let releaser = std::thread::spawn(move || {
            assert_eq!(rx.recv_timeout(DELIVERY_TIMEOUT), Ok((Command::Quit, None)));
            drop(guard);
        });
        unix::quit_running(dir.path(), DELIVERY_TIMEOUT).expect("quit and exit");
        releaser.join().expect("releaser");
    }

    #[test]
    fn quit_running_times_out_when_the_instance_stays() {
        let dir = tempfile::tempdir().expect("tempdir");
        let _guard = acquire_in(dir.path(), Command::ShowManager, None, |_, _| {}).expect("first");
        let error = unix::quit_running(dir.path(), Duration::from_millis(300)).expect_err("stays");
        assert!(matches!(error, Error::Io(err) if err.kind() == std::io::ErrorKind::TimedOut));
    }

    #[test]
    fn missing_dir_is_an_io_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("missing");
        let result = acquire_in(&missing, Command::ShowManager, None, |_, _| {});
        assert!(
            matches!(result, Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound)
        );
    }
}

#[cfg(test)]
mod portable_tests {
    use super::{instance_pipe_name, mutex_name};

    #[test]
    fn the_instance_pipe_is_sid_scoped() {
        assert_eq!(
            instance_pipe_name("S-1-5-21-1-2-3-1001"),
            r"\\.\pipe\vaultkeeper.S-1-5-21-1-2-3-1001.instance"
        );
        assert_ne!(
            instance_pipe_name("S-1-5-18"),
            instance_pipe_name("S-1-5-19")
        );
    }

    #[test]
    fn the_mutex_name_picks_its_namespace() {
        assert_eq!(mutex_name("S-1-5-18", true), r"Global\Vaultkeeper-S-1-5-18");
        assert_eq!(mutex_name("S-1-5-18", false), r"Local\Vaultkeeper-S-1-5-18");
    }
}
