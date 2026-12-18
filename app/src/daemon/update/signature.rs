//! Release asset signatures for the updater: the crypto lives in `vk_release_sig` (shared with
//! the Linux BPF helper); this module adds the release policy. The trusted comment of an update
//! asset is `vaultkeeper <version> <asset name>`, and the asset must be newer than the running app.

use std::path::Path;

use ed25519_dalek::VerifyingKey;

use super::release::{self, Release, Version};

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("the embedded update key is still the placeholder; updates are refused")]
    PlaceholderKey,
    #[error("the signature file is malformed: {0}")]
    Format(String),
    #[error("the signature does not match the asset")]
    Invalid,
    #[error("the trusted comment is malformed: {0}")]
    Comment(String),
    #[error("the signature is for version {signed}, not {expected}")]
    VersionMismatch { signed: Version, expected: Version },
    #[error("the update {signed} is not newer than {current}")]
    Downgrade { signed: Version, current: Version },
    #[error("the signature covers {signed:?}, not {expected:?}")]
    AssetMismatch { signed: String, expected: String },
}

impl From<vk_release_sig::Error> for VerifyError {
    fn from(error: vk_release_sig::Error) -> Self {
        match error {
            vk_release_sig::Error::PlaceholderKey => Self::PlaceholderKey,
            vk_release_sig::Error::Format(why) => Self::Format(why),
            vk_release_sig::Error::Invalid => Self::Invalid,
        }
    }
}

/// The release-signing key embedded in the binary; `Err(PlaceholderKey)` until the real key is
/// generated, which must refuse every update.
pub fn public_key() -> Result<VerifyingKey, VerifyError> {
    Ok(vk_release_sig::public_key()?)
}

/// Verifies `asset` against its `signature` file and that the trusted comment names `release`'s
/// version and asset, newer than the running app.
pub fn verify(asset: &Path, signature: &Path, release: &Release) -> Result<(), VerifyError> {
    verify_with(asset, signature, release, &public_key()?)
}

fn verify_with(
    asset: &Path,
    signature_path: &Path,
    release: &Release,
    key: &VerifyingKey,
) -> Result<(), VerifyError> {
    let text = std::fs::read_to_string(signature_path)
        .map_err(|error| VerifyError::Format(error.to_string()))?;
    let comment = parse_comment(&vk_release_sig::verify_file(asset, &text, key)?)?;
    check_comment(&comment, release)
}

struct TrustedComment {
    version: Version,
    asset: String,
}

fn check_comment(comment: &TrustedComment, release: &Release) -> Result<(), VerifyError> {
    if comment.version != release.version {
        return Err(VerifyError::VersionMismatch {
            signed: comment.version,
            expected: release.version,
        });
    }
    let current = Version::current();
    if comment.version <= current {
        return Err(VerifyError::Downgrade {
            signed: comment.version,
            current,
        });
    }
    let expected = release::asset_name(release.version);
    if comment.asset != expected {
        return Err(VerifyError::AssetMismatch {
            signed: comment.asset.clone(),
            expected,
        });
    }
    Ok(())
}

fn parse_comment(text: &str) -> Result<TrustedComment, VerifyError> {
    let malformed = || VerifyError::Comment(text.to_owned());
    let rest = text.strip_prefix("vaultkeeper ").ok_or_else(malformed)?;
    let (version, asset) = rest.split_once(' ').ok_or_else(malformed)?;
    let version = version.parse().map_err(|_| malformed())?;
    Ok(TrustedComment {
        version,
        asset: asset.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use ed25519_dalek::SigningKey;
    use url::Url;

    use super::*;

    const SECRET: [u8; 32] = [7_u8; 32];

    fn release(version: Version) -> Release {
        let base = "https://github.com/avbel/vaultkeeper/releases/download";
        Release {
            version,
            asset: Url::parse(&format!("{base}/x/asset")).expect("url"),
            asset_size: 1,
            signature: Some(Url::parse(&format!("{base}/x/asset.minisig")).expect("url")),
            page: Url::parse("https://github.com/avbel/vaultkeeper").expect("url"),
        }
    }

    fn sign_text(secret: &[u8; 32], asset: &[u8], comment: &str) -> String {
        vk_release_sig::sign_for_tests(secret, &vk_release_sig::sha512(asset), comment)
    }

    fn signed_asset(
        dir: &Path,
        secret: &[u8; 32],
        asset: &[u8],
        comment: &str,
    ) -> (PathBuf, PathBuf) {
        let asset_path = dir.join("asset");
        std::fs::write(&asset_path, asset).expect("asset");
        let signature_path = dir.join("asset.minisig");
        std::fs::write(&signature_path, sign_text(secret, asset, comment)).expect("signature");
        (asset_path, signature_path)
    }

    fn test_key() -> VerifyingKey {
        SigningKey::from_bytes(&SECRET).verifying_key()
    }

    #[test]
    fn accepts_a_good_signature() {
        let dir = tempfile::tempdir().expect("temp dir");
        let version: Version = "99.0.0".parse().expect("version");
        let comment = format!("vaultkeeper {version} {}", release::asset_name(version));
        let (asset, signature) = signed_asset(dir.path(), &SECRET, b"payload", &comment);
        verify_with(&asset, &signature, &release(version), &test_key()).expect("valid");
    }

    #[test]
    fn refuses_a_tampered_asset() {
        let dir = tempfile::tempdir().expect("temp dir");
        let version: Version = "99.0.0".parse().expect("version");
        let comment = format!("vaultkeeper {version} {}", release::asset_name(version));
        let (asset, signature) = signed_asset(dir.path(), &SECRET, b"payload", &comment);
        std::fs::write(&asset, b"tampered").expect("tamper");
        assert!(matches!(
            verify_with(&asset, &signature, &release(version), &test_key()),
            Err(VerifyError::Invalid)
        ));
    }

    #[test]
    fn refuses_a_downgrade() {
        let dir = tempfile::tempdir().expect("temp dir");
        let version = Version::current();
        let comment = format!("vaultkeeper {version} {}", release::asset_name(version));
        let (asset, signature) = signed_asset(dir.path(), &SECRET, b"payload", &comment);
        assert!(matches!(
            verify_with(&asset, &signature, &release(version), &test_key()),
            Err(VerifyError::Downgrade { .. })
        ));
    }

    #[test]
    fn refuses_a_swapped_asset_name() {
        let dir = tempfile::tempdir().expect("temp dir");
        let version: Version = "99.0.0".parse().expect("version");
        // A different asset name under a valid signature for the same version.
        let other = if cfg!(windows) {
            format!("Vaultkeeper-v{version}-arm64.app.zip")
        } else {
            format!("Vaultkeeper-v{version}-x64-setup.exe")
        };
        let comment = format!("vaultkeeper {version} {other}");
        let (asset, signature) = signed_asset(dir.path(), &SECRET, b"payload", &comment);
        assert!(matches!(
            verify_with(&asset, &signature, &release(version), &test_key()),
            Err(VerifyError::AssetMismatch { .. })
        ));
    }

    #[test]
    fn the_placeholder_key_refuses_everything() {
        let dir = tempfile::tempdir().expect("temp dir");
        let version: Version = "99.0.0".parse().expect("version");
        let comment = format!("vaultkeeper {version} {}", release::asset_name(version));
        let (asset, signature) = signed_asset(dir.path(), &SECRET, b"payload", &comment);
        assert!(matches!(public_key(), Err(VerifyError::PlaceholderKey)));
        assert!(matches!(
            verify(&asset, &signature, &release(version)),
            Err(VerifyError::PlaceholderKey)
        ));
    }

    #[test]
    fn rejects_a_wrong_key_and_a_mangled_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let version: Version = "99.0.0".parse().expect("version");
        let comment = format!("vaultkeeper {version} {}", release::asset_name(version));
        let (asset, signature) = signed_asset(dir.path(), &SECRET, b"payload", &comment);

        let other = SigningKey::from_bytes(&[9_u8; 32]).verifying_key();
        assert!(matches!(
            verify_with(&asset, &signature, &release(version), &other),
            Err(VerifyError::Invalid)
        ));

        std::fs::write(&signature, "not a minisign file").expect("mangle");
        assert!(matches!(
            verify_with(&asset, &signature, &release(version), &test_key()),
            Err(VerifyError::Format(_))
        ));
    }
}
