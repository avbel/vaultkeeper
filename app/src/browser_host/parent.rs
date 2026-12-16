#[cfg(any(windows, test))]
mod chain;
mod launch;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "linux", test))]
mod linux_rules;
#[cfg(any(target_os = "macos", test))]
mod macos_rules;
#[cfg(windows)]
mod windows;

#[cfg(all(unix, not(target_os = "linux")))]
use vk_ipc::browser::protocol::KnownBrowser;
#[cfg(unix)]
use vk_ipc::browser::protocol::ParentInfo;

#[cfg(unix)]
use crate::cli::HostCaller;

#[cfg(unix)]
pub fn identify(caller: &HostCaller) -> ParentInfo {
    let pid = vk_ipc::parent_pid();
    let executable = vk_ipc::process_executable(pid)
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let browser = identify_browser(pid, caller);
    let browser = (pid > 1 && vk_ipc::parent_pid() == pid)
        .then_some(browser)
        .flatten();
    ParentInfo {
        pid,
        executable,
        browser,
    }
}

/// The signature is checked first; the launch arguments are read from the kernel after it, and
/// `identify` re-checks that the parent did not change in between.
#[cfg(target_os = "macos")]
fn identify_browser(pid: i32, caller: &HostCaller) -> Option<KnownBrowser> {
    let browser = macos_rules::candidates(caller)
        .iter()
        .find(|signer| vk_ipc::check_pid(pid, &macos_rules::requirement(signer)).is_ok())
        .map(|signer| signer.browser)?;
    launch::vet(browser, launch_args(pid), false)
}

/// The arguments `pid` was started with (`KERN_PROCARGS2`); the kernel keeps them per process,
/// and the browser's hardened runtime keeps other programs from rewriting its memory.
#[cfg(target_os = "macos")]
fn launch_args(pid: i32) -> std::io::Result<Vec<String>> {
    use std::{io, ptr};
    let mut argmax: libc::c_int = 0;
    let mut size = size_of::<libc::c_int>();
    let mut name = [libc::CTL_KERN, libc::KERN_ARGMAX];
    // SAFETY: `name` holds the two levels passed as its length, `argmax` and `size` are valid
    // for writes of one c_int and its size, and no new value is set.
    let status = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            2,
            (&raw mut argmax).cast(),
            &raw mut size,
            ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0_u8; usize::try_from(argmax).unwrap_or(0).max(4)];
    let mut size = buffer.len();
    let mut name = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    // SAFETY: `name` holds the three levels passed as its length, `buffer` is writable for
    // `size` bytes, which the call lowers to the bytes written, and no new value is set.
    let status = unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            3,
            buffer.as_mut_ptr().cast(),
            &raw mut size,
            ptr::null_mut(),
            0,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error());
    }
    buffer.truncate(size);
    launch::parse_procargs2(&buffer)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed process arguments"))
}

#[cfg(target_os = "linux")]
use linux::identify_browser;

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn identify_browser(_pid: i32, _caller: &HostCaller) -> Option<KnownBrowser> {
    None
}

#[cfg(windows)]
pub use windows::identify;
