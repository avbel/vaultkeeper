//! fs-verity on a file: turn it on and read its digest (linux-ideas.md §12.4). The BPF programs
//! identify Vaultkeeper by this digest; the root helper enables it, and the daemon measures its
//! own executable to learn whether the running build is enrolled.

use std::{fs::File, os::fd::AsRawFd, path::Path};

use crate::consts::{
    FS_IOC_ENABLE_VERITY, FS_IOC_MEASURE_VERITY, FS_VERITY_HASH_ALG_SHA256, FS_VERITY_SHA256_SIZE,
    FsverityEnableArg,
};

pub type Digest = [u8; FS_VERITY_SHA256_SIZE];

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum VerityError {
    /// The file has no verity (ENODATA): never enabled, so never enrolled.
    #[error("the file has no fs-verity")]
    NotEnabled,
    /// The filesystem cannot do verity (EOPNOTSUPP), as ext4 without the `verity` feature.
    #[error("the filesystem does not support fs-verity")]
    Unsupported,
    /// Verity uses another hash than SHA-256.
    #[error("the file's fs-verity hash is not SHA-256")]
    OtherHash,
    #[error("{0}")]
    Io(String),
}

fn io_error(what: &str, path: &Path, error: &std::io::Error) -> VerityError {
    match error.raw_os_error() {
        Some(libc::ENODATA) => VerityError::NotEnabled,
        Some(libc::EOPNOTSUPP | libc::ENOTTY) => VerityError::Unsupported,
        _ => VerityError::Io(format!("{what} {}: {error}", path.display())),
    }
}

/// The SHA-256 fs-verity digest of `path`.
pub fn measure(path: &Path) -> Result<Digest, VerityError> {
    let file = File::open(path).map_err(|error| io_error("open", path, &error))?;
    measure_file(&file, path)
}

/// As [`measure`] on an open file; `path` only names it in errors.
pub fn measure_file(file: &File, path: &Path) -> Result<Digest, VerityError> {
    #[repr(C)]
    struct Request {
        algorithm: u16,
        size: u16,
        digest: [u8; 64],
    }
    let mut request = Request {
        algorithm: 0,
        size: 64,
        digest: [0; 64],
    };
    // SAFETY: `request` is a writable fsverity_digest header followed by room for `size` bytes,
    // which is what the ioctl fills.
    let result = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            FS_IOC_MEASURE_VERITY as libc::Ioctl,
            &raw mut request,
        )
    };
    if result != 0 {
        return Err(io_error("measure", path, &std::io::Error::last_os_error()));
    }
    if u32::from(request.algorithm) != FS_VERITY_HASH_ALG_SHA256
        || usize::from(request.size) != FS_VERITY_SHA256_SIZE
    {
        return Err(VerityError::OtherHash);
    }
    let mut digest = [0; FS_VERITY_SHA256_SIZE];
    digest.copy_from_slice(&request.digest[..FS_VERITY_SHA256_SIZE]);
    Ok(digest)
}

/// Turns verity on (SHA-256, 4 KiB blocks, no salt): the file becomes read-only for good. An
/// already enabled file is fine (EEXIST). Fails with ETXTBSY while anyone has it open for writing.
pub fn enable(path: &Path) -> Result<(), VerityError> {
    let file = File::open(path).map_err(|error| io_error("open", path, &error))?;
    enable_file(&file, path)
}

/// As [`enable`] on a file opened read-only; `path` only names it in errors.
pub fn enable_file(file: &File, path: &Path) -> Result<(), VerityError> {
    let arg = FsverityEnableArg {
        version: 1,
        hash_algorithm: FS_VERITY_HASH_ALG_SHA256,
        block_size: 4096,
        ..FsverityEnableArg::default()
    };
    // SAFETY: `arg` is a fully initialised fsverity_enable_arg with no salt or signature
    // pointers; the kernel only reads it.
    let result = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            FS_IOC_ENABLE_VERITY as libc::Ioctl,
            &raw const arg,
        )
    };
    if result == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EEXIST) {
        return Ok(());
    }
    Err(io_error("enable verity on", path, &error))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Docker, CI and most ext4 roots lack verity: the probe must say so, not fail oddly.
    #[test]
    fn a_plain_file_has_no_verity_or_no_support() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("plain");
        std::fs::write(&path, b"x").expect("write");
        let result = measure(&path);
        assert!(
            matches!(
                result,
                Err(VerityError::NotEnabled | VerityError::Unsupported)
            ),
            "{result:?}"
        );
    }
}
