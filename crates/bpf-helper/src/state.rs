//! The helper's own record of enrolled builds and registered users, kept by root in
//! `/var/lib/vaultkeeper-bpf/state`. Pinned maps vanish at reboot; `load` fills them from here.
//! One tab-separated record per line.

use std::{cmp::Ordering, fmt, fmt::Write as _, str::FromStr};

use vk_linux::bpf::{Digest, hex, parse_digest};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(pub u32, pub u32, pub u32);

impl Version {
    /// The form the BPF map stores: `major << 16 | minor << 8 | patch`, each part capped.
    #[must_use]
    pub fn packed(self) -> u32 {
        (self.0.min(0xffff) << 16) | (self.1.min(0xff) << 8) | self.2.min(0xff)
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

impl FromStr for Version {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let mut parts = text.split('.').map(str::parse::<u32>);
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(Ok(major)), Some(Ok(minor)), Some(Ok(patch)), None) => {
                Ok(Self(major, minor, patch))
            }
            _ => Err(format!("not a version: {text:?}")),
        }
    }
}

/// An enrolled build. `version` is `None` for a build enrolled with `--unsigned`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub digest: Digest,
    pub version: Option<Version>,
    pub enrolled_at: u64,
}

/// A protected directory as the kernel sees it: superblock device (`major << 20 | minor`) and
/// inode number.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Key {
    pub dev: u32,
    pub ino: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub uid: u32,
    pub data: Key,
    pub run: Key,
    /// Shown by `verify` and checked there for extra hard links; the key is what protects.
    pub data_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct State {
    pub enrolled: Vec<Entry>,
    pub users: Vec<User>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnrollError {
    #[error("Vaultkeeper {offered} is older than the enrolled {newest}; enrol a newer build")]
    Downgrade { newest: Version, offered: Version },
}

impl State {
    /// Adds a build. Signed builds may only move forward: the new version and the newest one
    /// below it stay (the second for the time between an upgrade and the restart), older ones go,
    /// so an old release with a known flaw stops being an identity. A new unsigned build replaces
    /// the previous unsigned one.
    pub fn enroll(&mut self, entry: Entry) -> Result<(), EnrollError> {
        if let Some(offered) = entry.version
            && let Some(newest) = self.newest_signed()
            && offered < newest
        {
            return Err(EnrollError::Downgrade { newest, offered });
        }
        self.enrolled.retain(|old| old.digest != entry.digest);
        match entry.version {
            None => self.enrolled.retain(|old| old.version.is_some()),
            Some(offered) => {
                self.enrolled.retain(|old| old.version != Some(offered));
                let previous = self
                    .enrolled
                    .iter()
                    .filter_map(|old| old.version)
                    .filter(|version| *version < offered)
                    .max();
                self.enrolled
                    .retain(|old| old.version.is_none() || old.version == previous);
            }
        }
        self.enrolled.push(entry);
        self.enrolled.sort_by(|a, b| match (a.version, b.version) {
            (Some(a), Some(b)) => b.cmp(&a),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        });
        Ok(())
    }

    #[must_use]
    pub fn newest_signed(&self) -> Option<Version> {
        self.enrolled.iter().filter_map(|entry| entry.version).max()
    }

    #[must_use]
    pub fn user(&self, uid: u32) -> Option<&User> {
        self.users.iter().find(|user| user.uid == uid)
    }

    pub fn set_user(&mut self, user: User) {
        self.users.retain(|old| old.uid != user.uid);
        self.users.push(user);
        self.users.sort_by_key(|user| user.uid);
    }

    #[must_use]
    pub fn render(&self) -> String {
        let mut out = String::from("# vaultkeeper-bpf state; written by the helper\n");
        for entry in &self.enrolled {
            let version = entry
                .version
                .map_or_else(|| "unsigned".to_owned(), |version| version.to_string());
            let _ = writeln!(
                out,
                "enrolled\t{}\t{version}\t{}",
                hex(&entry.digest),
                entry.enrolled_at
            );
        }
        for user in &self.users {
            let _ = writeln!(
                out,
                "user\t{}\t{}\t{}\t{}\t{}\t{}",
                user.uid, user.data.dev, user.data.ino, user.run.dev, user.run.ino, user.data_path
            );
        }
        out
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let mut state = Self::default();
        for line in text.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let fields: Vec<&str> = line.split('\t').collect();
            let bad = || format!("bad state line {line:?}");
            let number = |text: &str| text.parse::<u64>().map_err(|_| bad());
            let small = |text: &str| text.parse::<u32>().map_err(|_| bad());
            match fields.as_slice() {
                ["enrolled", digest, version, at] => state.enrolled.push(Entry {
                    digest: parse_digest(digest).ok_or_else(bad)?,
                    version: if *version == "unsigned" {
                        None
                    } else {
                        Some(version.parse().map_err(|_| bad())?)
                    },
                    enrolled_at: number(at)?,
                }),
                ["user", uid, data_dev, data_ino, run_dev, run_ino, path] => {
                    state.users.push(User {
                        uid: small(uid)?,
                        data: Key {
                            dev: small(data_dev)?,
                            ino: number(data_ino)?,
                        },
                        run: Key {
                            dev: small(run_dev)?,
                            ino: number(run_ino)?,
                        },
                        data_path: (*path).to_owned(),
                    });
                }
                _ => return Err(bad()),
            }
        }
        Ok(state)
    }

    /// What the status file says about enrolled builds.
    #[must_use]
    pub fn status_builds(&self) -> Vec<vk_linux::bpf::EnrolledBuild> {
        self.enrolled
            .iter()
            .map(|entry| vk_linux::bpf::EnrolledBuild {
                digest: entry.digest,
                version: entry.version.map(|version| version.to_string()),
            })
            .collect()
    }
}

/// The trusted comment of a release's fs-verity signature: `vaultkeeper <version> <triple>
/// fsverity` (scripts/sign-update-asset.sh, release.yml). Returns the version.
pub fn signed_version(comment: &str, triple: &str) -> Result<Version, String> {
    let malformed = || format!("unexpected trusted comment {comment:?}");
    let rest = comment.strip_prefix("vaultkeeper ").ok_or_else(malformed)?;
    let (version, rest) = rest.split_once(' ').ok_or_else(malformed)?;
    let signed_triple = rest.strip_suffix(" fsverity").ok_or_else(malformed)?;
    if signed_triple != triple {
        return Err(format!(
            "the signature is for {signed_triple}, this system is {triple}"
        ));
    }
    version.parse()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(byte: u8, version: &str) -> Entry {
        Entry {
            digest: [byte; 32],
            version: Some(version.parse().expect("version")),
            enrolled_at: u64::from(byte),
        }
    }

    fn unsigned(byte: u8) -> Entry {
        Entry {
            digest: [byte; 32],
            version: None,
            enrolled_at: 0,
        }
    }

    fn versions(state: &State) -> Vec<String> {
        state
            .enrolled
            .iter()
            .map(|entry| {
                entry
                    .version
                    .map_or_else(|| "unsigned".to_owned(), |version| version.to_string())
            })
            .collect()
    }

    #[test]
    fn enrolling_keeps_the_new_and_the_previous_release() {
        let mut state = State::default();
        state.enroll(signed(1, "0.9.0")).expect("first");
        state.enroll(signed(2, "0.9.1")).expect("upgrade");
        state.enroll(signed(3, "0.10.0")).expect("upgrade");
        assert_eq!(versions(&state), ["0.10.0", "0.9.1"]);
    }

    #[test]
    fn an_older_release_is_refused_and_the_same_one_is_replaced() {
        let mut state = State::default();
        state.enroll(signed(1, "0.9.1")).expect("first");
        assert_eq!(
            state.enroll(signed(2, "0.9.0")),
            Err(EnrollError::Downgrade {
                newest: Version(0, 9, 1),
                offered: Version(0, 9, 0)
            })
        );
        state
            .enroll(signed(3, "0.9.1"))
            .expect("same version, new digest");
        assert_eq!(state.enrolled.len(), 1);
        assert_eq!(state.enrolled[0].digest, [3; 32]);
    }

    #[test]
    fn one_unsigned_build_at_a_time_next_to_the_releases() {
        let mut state = State::default();
        state.enroll(signed(1, "0.9.0")).expect("release");
        state.enroll(unsigned(2)).expect("dev");
        state.enroll(unsigned(3)).expect("dev again");
        assert_eq!(versions(&state), ["0.9.0", "unsigned"]);
        assert_eq!(state.enrolled[1].digest, [3; 32]);
    }

    #[test]
    fn state_round_trips() {
        let mut state = State::default();
        state.enroll(signed(1, "0.9.0")).expect("release");
        state.enroll(unsigned(2)).expect("dev");
        state.set_user(User {
            uid: 1000,
            data: Key {
                dev: 8 << 20 | 1,
                ino: 42,
            },
            run: Key { dev: 35, ino: 7 },
            data_path: "/home/me/.local/share/vaultkeeper".to_owned(),
        });
        assert_eq!(State::parse(&state.render()), Ok(state));
        assert!(State::parse("enrolled\tzz\t1.0.0\t0\n").is_err());
    }

    #[test]
    fn the_signed_comment_names_version_triple_and_purpose() {
        let triple = "x86_64-unknown-linux-gnu";
        assert_eq!(
            signed_version(
                "vaultkeeper 0.9.0 x86_64-unknown-linux-gnu fsverity",
                triple
            ),
            Ok(Version(0, 9, 0))
        );
        assert!(
            signed_version(
                "vaultkeeper 0.9.0 aarch64-unknown-linux-gnu fsverity",
                triple
            )
            .is_err()
        );
        assert!(signed_version("vaultkeeper 0.9.0 vaultkeeper-v0.9.0.tar.gz", triple).is_err());
        assert!(signed_version("other 0.9.0 x86_64-unknown-linux-gnu fsverity", triple).is_err());
    }

    #[test]
    fn versions_pack_into_the_map_value() {
        assert_eq!(Version(0, 9, 1).packed(), 0x0000_0901);
        assert_eq!(Version(1, 2, 3).packed(), 0x0001_0203);
    }
}
