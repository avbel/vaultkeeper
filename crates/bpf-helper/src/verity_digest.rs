//! The fs-verity file digest computed in user space (SHA-256, 4 KiB blocks, no salt), as
//! `fsverity digest` does: the helper checks the release signature over it before it turns verity
//! on, so root never makes a file read-only for good on an unverified request.
//! Algorithm: Documentation/filesystems/fsverity.rst, "Merkle tree" and "File digest computation".

use std::io::Read;

use sha2::{Digest as _, Sha256};

const BLOCK: usize = 4096;
const HASH: usize = 32;
const LOG_BLOCK: u8 = 12;
const SHA256_ALG: u8 = 1;

/// The digest `FS_IOC_MEASURE_VERITY` reports once verity is enabled with the same parameters.
pub fn file_digest(mut reader: impl Read) -> std::io::Result<[u8; 32]> {
    let mut level: Vec<[u8; HASH]> = Vec::new();
    let mut size: u64 = 0;
    let mut block = vec![0_u8; BLOCK];
    loop {
        let filled = read_block(&mut reader, &mut block)?;
        if filled == 0 {
            break;
        }
        size += filled as u64;
        block[filled..].fill(0);
        level.push(Sha256::digest(&block).into());
        if filled < BLOCK {
            break;
        }
    }
    // Each level packs the hashes below it into zero-padded blocks until one hash remains; a file
    // of one block has the hash of that block as its root.
    let root = if size == 0 {
        [0; HASH]
    } else {
        while level.len() > 1 {
            level = level
                .chunks(BLOCK / HASH)
                .map(|hashes| {
                    let mut packed = vec![0_u8; BLOCK];
                    for (slot, hash) in packed.chunks_mut(HASH).zip(hashes) {
                        slot.copy_from_slice(hash);
                    }
                    Sha256::digest(&packed).into()
                })
                .collect();
        }
        level[0]
    };
    let mut descriptor = [0_u8; 256];
    descriptor[0] = 1;
    descriptor[1] = SHA256_ALG;
    descriptor[2] = LOG_BLOCK;
    descriptor[8..16].copy_from_slice(&size.to_le_bytes());
    descriptor[16..16 + HASH].copy_from_slice(&root);
    Ok(Sha256::digest(descriptor).into())
}

fn read_block(reader: &mut impl Read, block: &mut [u8]) -> std::io::Result<usize> {
    let mut filled = 0;
    while filled < block.len() {
        match reader.read(&mut block[filled..])? {
            0 => break,
            read => filled += read,
        }
    }
    Ok(filled)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic content of `len` bytes.
    pub(crate) fn content(len: usize) -> Vec<u8> {
        (0..len)
            .map(|index| u8::try_from((index * 31 + index / 4096) % 251).unwrap_or(0))
            .collect()
    }

    /// Expected values from `fsverity digest --hash-alg sha256 --block-size 4096` (fsverity-utils
    /// 1.6, Debian 13) over the same content.
    #[test]
    fn matches_fsverity_utils() {
        for (len, expected) in EXPECTED {
            let digest = file_digest(content(*len).as_slice()).expect("digest");
            assert_eq!(vk_linux::bpf::hex(&digest), *expected, "length {len}");
        }
    }

    const EXPECTED: &[(usize, &str)] = &[
        (
            0,
            "3d248ca542a24fc62d1c43b916eae5016878e2533c88238480b26128a1f1af95",
        ),
        (
            1,
            "b803429503d95915829b29fdbc8bbad142f3abfd11b1cadf5526582e685c0551",
        ),
        (
            4095,
            "8f13f67ed43a2020003f2bafa8e87ca51023a628568b67aab402be6034c2dbdb",
        ),
        (
            4096,
            "35bee561c5795a8044fe6cb352e9149fa1ab4445092438d6da1d9cf7dac6b653",
        ),
        (
            4097,
            "a29d9620c80a98f4e8cc460e02a4f0fed4df09c5a85b61dd427b3bfd2f612bff",
        ),
        (
            8192,
            "0bc8dcb76d569dd9e537a52c5831671fe9527e41df4310e7dbb4a9fd7c196c76",
        ),
        (
            524_288,
            "1965090465f4bd1fdd1669a94b57ccb19b4113154653d8563f32c8fc2e212a2d",
        ),
        (
            524_289,
            "151d35267d9d4e0508b9a9e9b76feecb7fb5c08434f1dfbbd93a1c6f051793b3",
        ),
        (
            67_108_869,
            "10ab3f24c88c6b67152b895b5e7683f224e946803002a0db4452b20c55fd6eac",
        ),
        (
            1_000_000,
            "d06dc0a363068d1adbbea1d8ca38fe5157d157b6ba78aa1fb0960981ccb0177c",
        ),
    ];
}
