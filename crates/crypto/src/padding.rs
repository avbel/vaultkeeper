//! The PKCS#7-style padding of Bitwarden's COSE objects (sdk-internal `keys/utils.rs`
//! `pad_bytes`/`unpad_bytes`): the last N bytes all hold N, and there is always at least one.

use zeroize::Zeroizing;

use crate::{Error, Result};

/// Pads to `max(min_len, bytes.len() + 1)`. Callers keep `min_len - bytes.len()` within 255, the
/// most a single pad byte can count; a larger gap is capped there.
pub(crate) fn pad(bytes: &[u8], min_len: usize) -> Zeroizing<Vec<u8>> {
    let pad_len = min_len
        .saturating_sub(bytes.len())
        .clamp(1, usize::from(u8::MAX));
    let pad_byte = u8::try_from(pad_len).unwrap_or(u8::MAX);
    // Exact capacity: a reallocation would leave an unzeroized copy behind.
    let mut padded = Zeroizing::new(Vec::with_capacity(bytes.len() + pad_len));
    padded.extend_from_slice(bytes);
    padded.resize(bytes.len() + pad_len, pad_byte);
    padded
}

/// Strips the padding. Like upstream, only the last byte is read: it must be between 1 and the
/// length of the input.
pub(crate) fn unpad(padded: &[u8]) -> Result<&[u8]> {
    let (&last, _) = padded.split_last().ok_or(Error::InvalidPadding)?;
    if last == 0 {
        return Err(Error::InvalidPadding);
    }
    padded
        .len()
        .checked_sub(usize::from(last))
        .and_then(|end| padded.get(..end))
        .ok_or(Error::InvalidPadding)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pads_to_the_minimum_with_at_least_one_byte() {
        assert_eq!(pad(&[0, 0], 4).as_slice(), [0, 0, 2, 2]);
        assert_eq!(pad(&[7; 4], 4).as_slice(), [7, 7, 7, 7, 1]);
        assert_eq!(pad(&[], 3).as_slice(), [3, 3, 3]);
        assert_eq!(pad(&[9; 70], 65).len(), 71);
    }

    // R5 of the V2 plan: a DataEnvelope pads to max(64, len + 1).
    #[test]
    fn envelope_lengths_pad_like_upstream() {
        for (len, padded_len, pad_byte) in [
            (63, 64, 1),
            (64, 65, 1),
            (65, 66, 1),
            (128, 129, 1),
            (10, 64, 54),
        ] {
            let padded = pad(&vec![0xAA; len], 64);
            assert_eq!(padded.len(), padded_len, "length {len}");
            assert_eq!(padded.last(), Some(&pad_byte), "length {len}");
            assert_eq!(unpad(&padded).expect("own padding").len(), len);
        }
    }

    #[test]
    fn unpad_rejects_impossible_padding() {
        for bad in [&[][..], &[0], &[1, 2, 3, 5], &[5, 5, 5, 0]] {
            assert!(matches!(unpad(bad), Err(Error::InvalidPadding)), "{bad:?}");
        }
        assert_eq!(unpad(&[3, 3, 3]).expect("all padding"), &[] as &[u8]);
    }
}
