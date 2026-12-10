//! Paths cross the socket as bytes: the raw OS string on Unix, UTF-8 on Windows.

use std::path::{Path, PathBuf};

#[cfg(unix)]
pub(crate) fn path_bytes(path: &Path) -> Vec<u8> {
    use std::os::unix::ffi::OsStrExt as _;

    path.as_os_str().as_bytes().to_vec()
}

/// Windows has no byte view of a path; the daemon rebuilds it from UTF-8 (steps 1g, 1o).
// Not compiled on Linux, where the weekly mutants job runs, so every mutant would survive there.
#[cfg_attr(test, mutants::skip)]
#[cfg(not(unix))]
pub(crate) fn path_bytes(path: &Path) -> Vec<u8> {
    path.to_string_lossy().into_owned().into_bytes()
}

#[cfg(unix)]
pub(crate) fn os_path(bytes: Vec<u8>) -> PathBuf {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt as _};

    PathBuf::from(OsString::from_vec(bytes))
}

/// Windows has no byte view of a path; the client sends UTF-8 (see [`path_bytes`]).
// Not compiled on Linux, where the weekly mutants job runs, so every mutant would survive there.
#[cfg_attr(test, mutants::skip)]
#[cfg(not(unix))]
pub(crate) fn os_path(bytes: Vec<u8>) -> PathBuf {
    match String::from_utf8(bytes) {
        Ok(text) => PathBuf::from(text),
        Err(error) => PathBuf::from(String::from_utf8_lossy(error.as_bytes()).into_owned()),
    }
}
