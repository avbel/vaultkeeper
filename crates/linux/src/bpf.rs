//! What the BPF helper (`vaultkeeper-bpf`) and the app share (linux-plan.md 4b, 4c): its install
//! path, D-Bus names, and the status file it writes for unprivileged readers. The pinned maps stay
//! root-only; the daemon learns the state from this file, measures its own executable, and
//! proves enforcement with a canary.

use std::fmt::Write as _;

pub const HELPER_PATH: &str = "/usr/local/libexec/vaultkeeper/vaultkeeper-bpf";
pub const STATUS_FILE: &str = "/run/vaultkeeper-bpf/status";
pub const BUS_NAME: &str = "io.github.avbel.VaultkeeperBpf";
pub const OBJECT_PATH: &str = "/io/github/avbel/VaultkeeperBpf";
pub const INTERFACE: &str = "io.github.avbel.VaultkeeperBpf1";
/// The program and status-file ABI both sides must agree on.
pub const ABI: u32 = 1;

pub type Digest = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledBuild {
    pub digest: Digest,
    /// The signed release version; `None` for a build enrolled with `--unsigned`.
    pub version: Option<String>,
}

/// The helper's status file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Status {
    pub abi: u32,
    pub helper_version: String,
    /// The programs are attached.
    pub enforcing: bool,
    pub enrolled: Vec<EnrolledBuild>,
}

impl Status {
    #[must_use]
    pub fn render(&self) -> String {
        let mut out = format!(
            "abi {}\nhelper {}\nenforcing {}\n",
            self.abi,
            self.helper_version,
            if self.enforcing { "yes" } else { "no" }
        );
        for build in &self.enrolled {
            let _ = writeln!(
                out,
                "enrolled {} {}",
                hex(&build.digest),
                build.version.as_deref().unwrap_or("unsigned")
            );
        }
        out
    }

    /// Unknown lines are skipped, so a newer helper may add fields.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut status = Self::default();
        let mut abi = None;
        for line in text.lines() {
            let mut words = line.split_whitespace();
            match (words.next(), words.next(), words.next()) {
                (Some("abi"), Some(value), None) => {
                    abi = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad abi line {line:?}"))?,
                    );
                }
                (Some("helper"), Some(value), None) => value.clone_into(&mut status.helper_version),
                (Some("enforcing"), Some(value), None) => status.enforcing = value == "yes",
                (Some("enrolled"), Some(digest), Some(version)) => {
                    let digest =
                        parse_digest(digest).ok_or_else(|| format!("bad digest in {line:?}"))?;
                    status.enrolled.push(EnrolledBuild {
                        digest,
                        version: (version != "unsigned").then(|| version.to_owned()),
                    });
                }
                _ => {}
            }
        }
        status.abi = abi.ok_or("the status file has no abi line")?;
        Ok(status)
    }

    #[must_use]
    pub fn enrolled(&self, digest: &Digest) -> Option<&EnrolledBuild> {
        self.enrolled.iter().find(|build| &build.digest == digest)
    }
}

#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

#[must_use]
pub fn parse_digest(text: &str) -> Option<Digest> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_round_trips_and_skips_unknown_lines() {
        let status = Status {
            abi: ABI,
            helper_version: "0.9.0".to_owned(),
            enforcing: true,
            enrolled: vec![
                EnrolledBuild {
                    digest: [0xab; 32],
                    version: Some("0.9.0".to_owned()),
                },
                EnrolledBuild {
                    digest: [1; 32],
                    version: None,
                },
            ],
        };
        let text = status.render() + "future field\n";
        assert_eq!(Status::parse(&text), Ok(status.clone()));
        assert!(
            status
                .enrolled(&[1; 32])
                .is_some_and(|build| build.version.is_none())
        );
        assert!(status.enrolled(&[2; 32]).is_none());
    }

    #[test]
    fn a_status_without_abi_or_with_a_bad_digest_is_an_error() {
        assert!(Status::parse("enforcing yes\n").is_err());
        assert!(Status::parse("abi 1\nenrolled zz 0.9.0\n").is_err());
    }

    #[test]
    fn digests_parse_only_from_64_hex_digits() {
        assert_eq!(parse_digest(&hex(&[0x5a; 32])), Some([0x5a; 32]));
        assert_eq!(parse_digest("5a"), None);
        assert_eq!(parse_digest(&"g".repeat(64)), None);
    }
}
