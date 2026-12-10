//! Process file descriptors (Linux): taken with `SO_PEERPIDFD` at connect time or opened by pid,
//! they keep naming the same process even if its pid is reused.

use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use tokio::net::UnixStream;

pub(crate) fn of_peer(stream: &UnixStream) -> io::Result<OwnedFd> {
    // Overwritten by the kernel on success; the error path returns before it is read.
    let mut fd: libc::c_int = 0;
    let mut len = libc::socklen_t::try_from(size_of::<libc::c_int>())
        .map_err(|_| io::Error::other("c_int size does not fit socklen_t"))?;
    // SAFETY: the socket fd is borrowed from `stream` for the call; `fd` and `len` are live,
    // writable locals of the sizes passed.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            vk_linux::consts::SO_PEERPIDFD,
            (&raw mut fd).cast(),
            &raw mut len,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the kernel returned a new pidfd that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// A pidfd polls readable once its process has exited; a poll error counts as exited too, so
/// the check fails closed.
/// Pins `pid` now; a check with [`exited`] afterwards shows whether what was read since still
/// belongs to it.
pub fn open(pid: i32) -> io::Result<OwnedFd> {
    // SAFETY: pidfd_open takes a pid and flags and has no memory preconditions.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
    if fd == -1 {
        return Err(io::Error::last_os_error());
    }
    let fd = libc::c_int::try_from(fd).map_err(io::Error::other)?;
    // SAFETY: the kernel returned a new pidfd that nothing else owns.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[must_use]
pub fn exited(pidfd: &OwnedFd) -> bool {
    let mut poll = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one live pollfd, zero timeout.
    let ready = unsafe { libc::poll(&raw mut poll, 1, 0) };
    ready != 0
}

#[allow(clippy::field_reassign_with_default)]
pub(crate) fn cgroup_id(pidfd: &OwnedFd) -> io::Result<u64> {
    // Assigned rather than set in the literal: a zero mask makes the kernel report every field
    // including the cgroup, so dropping the request is not observable.
    let mut info = vk_linux::consts::PidfdInfo::default();
    info.mask = vk_linux::consts::PIDFD_INFO_CGROUPID;
    // SAFETY: `info` is a writable `pidfd_info` of the size encoded in the request.
    let status = unsafe {
        libc::ioctl(
            pidfd.as_raw_fd(),
            vk_linux::consts::PIDFD_GET_INFO as libc::Ioctl,
            &raw mut info,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    reported_cgroup(&info)
}

fn reported_cgroup(info: &vk_linux::consts::PidfdInfo) -> io::Result<u64> {
    if info.mask & vk_linux::consts::PIDFD_INFO_CGROUPID == 0 {
        return Err(io::Error::other("the kernel did not report the cgroup"));
    }
    Ok(info.cgroupid)
}

#[cfg(test)]
mod tests {
    use std::process::Command;

    use vk_linux::consts::{PIDFD_INFO_CGROUPID, PIDFD_INFO_CREDS, PIDFD_INFO_PID, PidfdInfo};

    use super::*;

    fn own_pid() -> i32 {
        i32::try_from(std::process::id()).expect("pid fits")
    }

    #[test]
    fn a_running_process_has_not_exited() {
        let pidfd = open(own_pid()).expect("pidfd of ourselves");
        assert!(!exited(&pidfd));
    }

    #[test]
    fn a_reaped_child_has_exited() {
        let mut child = Command::new("true").spawn().expect("spawn true");
        let pidfd = open(i32::try_from(child.id()).expect("pid fits")).expect("pidfd of the child");
        child.wait().expect("child exits");
        assert!(exited(&pidfd));
    }

    #[test]
    fn a_pid_that_is_not_running_cannot_be_pinned() {
        // Above the kernel's pid_max ceiling (2^22), so it can never name a process.
        let error = open(i32::MAX).expect_err("no such process");
        assert_eq!(error.raw_os_error(), Some(libc::ESRCH));
    }

    #[test]
    fn the_cgroup_of_a_live_process_is_reported_when_the_kernel_can() {
        let pidfd = open(own_pid()).expect("pidfd of ourselves");
        let Ok(id) = cgroup_id(&pidfd) else {
            // PIDFD_GET_INFO needs kernel 6.13+; `reported_cgroup` is tested on its own.
            return;
        };
        assert_ne!(id, 0);
        assert_eq!(cgroup_id(&pidfd).expect("second read"), id);
    }

    #[test]
    fn a_reply_without_the_cgroup_bit_is_an_error() {
        let info = PidfdInfo {
            mask: PIDFD_INFO_PID | PIDFD_INFO_CREDS,
            cgroupid: 7,
            ..PidfdInfo::default()
        };
        assert!(reported_cgroup(&info).is_err());
        assert!(reported_cgroup(&PidfdInfo::default()).is_err());
    }

    #[test]
    fn a_reply_with_the_cgroup_bit_returns_the_id() {
        let only = PidfdInfo {
            mask: PIDFD_INFO_CGROUPID,
            cgroupid: 7,
            ..PidfdInfo::default()
        };
        let with_others = PidfdInfo {
            mask: PIDFD_INFO_CGROUPID | PIDFD_INFO_PID,
            ..only
        };
        assert_eq!(reported_cgroup(&only).expect("reported"), 7);
        assert_eq!(reported_cgroup(&with_others).expect("reported"), 7);
    }
}
