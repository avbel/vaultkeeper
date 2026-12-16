//! The command line another process was started with, split the way Chromium splits its own
//! (`CommandLineToArgvW`). Read from the process's own environment block, so it is only as
//! trustworthy as that process: the caller uses it to refuse risky launches, not to trust one.

use std::{
    ffi::c_void,
    io,
    os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle},
    slice,
};

use windows_sys::Win32::{
    Foundation::LocalFree,
    System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    UI::Shell::CommandLineToArgvW,
};

/// `PROCESSINFOCLASS::ProcessCommandLineInformation` (Windows 8.1 and later).
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
// NTSTATUS values that ask for a larger buffer.
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32.cast_signed();
const STATUS_BUFFER_TOO_SMALL: i32 = 0xC000_0023_u32.cast_signed();
const STATUS_BUFFER_OVERFLOW: i32 = 0x8000_0005_u32.cast_signed();
/// A command line is at most 32767 UTF-16 units; anything asking for more is not one.
const MAX_BYTES: usize = 128 * 1024;

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process: *mut c_void,
        class: u32,
        information: *mut c_void,
        length: u32,
        returned: *mut u32,
    ) -> i32;
}

/// The array `CommandLineToArgvW` returns, freed on drop.
struct ArgvList(*mut *mut u16);

impl Drop for ArgvList {
    fn drop(&mut self) {
        // SAFETY: `CommandLineToArgvW` allocated the array with `LocalAlloc`.
        unsafe {
            LocalFree(self.0.cast::<c_void>());
        }
    }
}

/// `UNICODE_STRING`, which heads the information the call returns.
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

/// The arguments `pid` was started with; the first is the program.
pub fn command_line_of_pid(pid: u32) -> io::Result<Vec<String>> {
    // SAFETY: `OpenProcess` reports failure with a null handle.
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `OpenProcess` returned a handle this process owns.
    let process = unsafe { OwnedHandle::from_raw_handle(raw) };
    // u64 elements keep the buffer aligned for the pointer inside `UnicodeString`.
    let mut buffer = vec![0_u64; 512];
    loop {
        let length = u32::try_from(buffer.len() * 8).map_err(io::Error::other)?;
        let mut returned = 0_u32;
        // SAFETY: the handle is valid, `buffer` is writable for `length` bytes and `returned`
        // is a valid u32.
        let status = unsafe {
            NtQueryInformationProcess(
                process.as_raw_handle(),
                PROCESS_COMMAND_LINE_INFORMATION,
                buffer.as_mut_ptr().cast(),
                length,
                &raw mut returned,
            )
        };
        let wanted = usize::try_from(returned).unwrap_or(usize::MAX);
        let grow = matches!(
            status,
            STATUS_INFO_LENGTH_MISMATCH | STATUS_BUFFER_TOO_SMALL | STATUS_BUFFER_OVERFLOW
        );
        if grow && wanted > buffer.len() * 8 && wanted <= MAX_BYTES {
            buffer = vec![0; wanted.div_ceil(8)];
            continue;
        }
        if status < 0 {
            return Err(io::Error::other(format!(
                "cannot read the process command line: NTSTATUS {status:#x}"
            )));
        }
        break;
    }
    let start = buffer.as_ptr().cast::<u8>();
    let end = start.wrapping_add(buffer.len() * 8);
    // SAFETY: on success the buffer starts with a `UNICODE_STRING`, and it is aligned for it.
    let header = unsafe { &*buffer.as_ptr().cast::<UnicodeString>() };
    let units = usize::from(header.length) / 2;
    if units == 0 {
        return Ok(Vec::new());
    }
    let text_start = header.buffer.cast::<u8>();
    let text_end = text_start.wrapping_add(units * 2);
    // The string must lie inside the buffer the call filled, after the header.
    if text_start < start.wrapping_add(size_of::<UnicodeString>()) || text_end > end {
        return Err(io::Error::other(
            "the command line lies outside the returned buffer",
        ));
    }
    // SAFETY: checked above to be `units` UTF-16 units inside `buffer`, which outlives it.
    let text = unsafe { slice::from_raw_parts(header.buffer, units) };
    split(text)
}

/// Splits a command line as `CommandLineToArgvW` does, which is what Chromium uses.
fn split(text: &[u16]) -> io::Result<Vec<String>> {
    let mut wide = text.to_vec();
    wide.push(0);
    let mut count = 0_i32;
    // SAFETY: `wide` is NUL-terminated and not empty (an empty line would make the call
    // return the current program instead), and `count` is a valid i32.
    let list = ArgvList(unsafe { CommandLineToArgvW(wide.as_ptr(), &raw mut count) });
    if list.0.is_null() {
        return Err(io::Error::last_os_error());
    }
    let count = usize::try_from(count).unwrap_or(0);
    // No argument is longer than the line it was split from.
    let longest = wide.len();
    let args = (0..count)
        .map(|index| {
            // SAFETY: the list holds `count` NUL-terminated strings, alive until `list` drops,
            // and each ends within `longest` units.
            unsafe {
                let arg = *list.0.add(index);
                let len = (0..longest)
                    .take_while(|&offset| *arg.add(offset) != 0)
                    .count();
                String::from_utf16_lossy(slice::from_raw_parts(arg, len))
            }
        })
        .collect();
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().collect()
    }

    #[test]
    fn quotes_are_removed_as_chromium_sees_them() {
        let args = split(&wide(
            r#""C:\Program Files\x\chrome.exe" --lo"ad-extension"=C:\e -x"#,
        ))
        .expect("split");
        assert_eq!(
            args,
            [
                r"C:\Program Files\x\chrome.exe",
                r"--load-extension=C:\e",
                "-x"
            ]
        );
    }

    #[test]
    fn our_own_command_line_reads_back() {
        let args = command_line_of_pid(std::process::id()).expect("own command line");
        let program = args.first().expect("the program");
        assert!(program.to_ascii_lowercase().ends_with(".exe"), "{args:?}");
    }
}
