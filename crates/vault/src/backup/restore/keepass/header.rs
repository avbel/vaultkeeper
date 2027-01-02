//! A check of the unencrypted header before the `keepass` crate reads it. The header is the
//! file's own claim, made before any password is checked, and the crate trusts two things in it:
//! the length of each number (a short one panics, which ends a release build) and the cost of the
//! key derivation (which may ask for any amount of memory and time).

use crate::BackupProblem;

const SIGNATURE_2: &[u8] = b"\x67\xfb\x4b\xb5";
const ENTRIES_START: usize = 12;

const END: u8 = 0;
const COMPRESSION: u8 = 3;
const TRANSFORM_ROUNDS: u8 = 6;
const INNER_STREAM: u8 = 10;
const KDF_PARAMETERS: u8 = 11;
const PUBLIC_DATA: u8 = 12;

/// 26 s on an M2 Max (1.3 s for 100 million rounds).
const MAX_AES_ROUNDS: u64 = 2_000_000_000;
const MAX_ARGON2_MEMORY: u64 = 2 << 30;
/// Memory times iterations; 45 s on an M2 Max with one lane (2.8 s for 4 GiB).
const MAX_ARGON2_WORK: u64 = 64 << 30;
const MAX_ARGON2_LANES: u64 = 256;

pub(super) fn check(data: &[u8]) -> Result<(), BackupProblem> {
    let major = data.get(10..12).and_then(number);
    let (Some(SIGNATURE_2), Some(version @ (3 | 4))) = (data.get(4..8), major) else {
        return Err(BackupProblem::KeePassVersion);
    };
    let length_bytes = if version == 3 { 2 } else { 4 };
    let mut reader = Reader {
        rest: data.get(ENTRIES_START..).unwrap_or_default(),
    };
    loop {
        let kind = reader.byte()?;
        let value = reader.block(length_bytes)?;
        match (version, kind) {
            (_, END) => return Ok(()),
            (_, COMPRESSION) | (3, INNER_STREAM) => expect_length(value, 4)?,
            (3, TRANSFORM_ROUNDS) => {
                expect_length(value, 8)?;
                check_aes(number(value))?;
            }
            (4, KDF_PARAMETERS) => check_kdf(value)?,
            (4, PUBLIC_DATA) => dictionary(value, |_, _| Ok(()))?,
            _ => {}
        }
    }
}

fn check_kdf(value: &[u8]) -> Result<(), BackupProblem> {
    let mut memory = 0;
    let mut iterations = 0;
    dictionary(value, |name, value| {
        // A name may repeat, and the crate takes the last one.
        match name {
            b"M" => memory = memory.max(number(value).unwrap_or(u64::MAX)),
            b"I" => iterations = iterations.max(number(value).unwrap_or(u64::MAX)),
            b"P" if number(value).is_none_or(|lanes| lanes > MAX_ARGON2_LANES) => {
                return Err(BackupProblem::KeePassKdf);
            }
            b"R" => check_aes(number(value))?,
            _ => {}
        }
        Ok(())
    })?;
    if memory > MAX_ARGON2_MEMORY || memory.saturating_mul(iterations) > MAX_ARGON2_WORK {
        return Err(BackupProblem::KeePassKdf);
    }
    Ok(())
}

fn check_aes(rounds: Option<u64>) -> Result<(), BackupProblem> {
    if rounds.is_none_or(|rounds| rounds > MAX_AES_ROUNDS) {
        return Err(BackupProblem::KeePassKdf);
    }
    Ok(())
}

/// Walks a KDBX 4 variant dictionary, checking the length of every number in it.
fn dictionary<'a>(
    value: &'a [u8],
    mut each: impl FnMut(&'a [u8], &'a [u8]) -> Result<(), BackupProblem>,
) -> Result<(), BackupProblem> {
    let mut reader = Reader {
        rest: value.get(2..).ok_or(BackupProblem::KeePassUnreadable)?,
    };
    loop {
        let kind = reader.byte()?;
        if kind == END {
            return Ok(());
        }
        let name = reader.block(4)?;
        let value = reader.block(4)?;
        match kind {
            0x04 | 0x0c => expect_length(value, 4)?,
            0x05 | 0x0d => expect_length(value, 8)?,
            _ => {}
        }
        each(name, value)?;
    }
}

fn expect_length(value: &[u8], length: usize) -> Result<(), BackupProblem> {
    if value.len() == length {
        Ok(())
    } else {
        Err(BackupProblem::KeePassUnreadable)
    }
}

/// Little-endian, at most 8 bytes.
fn number(bytes: &[u8]) -> Option<u64> {
    let mut buffer = [0; 8];
    buffer.get_mut(..bytes.len())?.copy_from_slice(bytes);
    Some(u64::from_le_bytes(buffer))
}

struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, BackupProblem> {
        self.take(1).map(|bytes| bytes[0])
    }

    /// A value after its length.
    fn block(&mut self, length_bytes: usize) -> Result<&'a [u8], BackupProblem> {
        let length = number(self.take(length_bytes)?)
            .and_then(|length| usize::try_from(length).ok())
            .ok_or(BackupProblem::KeePassUnreadable)?;
        self.take(length)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], BackupProblem> {
        let (taken, rest) = self
            .rest
            .split_at_checked(length)
            .ok_or(BackupProblem::KeePassUnreadable)?;
        self.rest = rest;
        Ok(taken)
    }
}
