//! When each paired browser last used the vault (a fill, a save, a passkey or a generated
//! password), for the Paired browsers list in Settings. Kept apart from `browsers.json`, which
//! decides trust and is not rewritten on every fill, and from the remembered logins, which go with
//! log out: this describes the pairing, not the account.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read as _},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::os::fs::write_private;

const MAX_FILE_BYTES: u64 = 64 * 1024;
const MAX_KEYS: usize = 256;
/// A browser's time is rewritten at most this often, so a burst of fills is one write.
const RESOLUTION_SECS: u64 = 60;

/// Unix seconds throughout.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Usage {
    /// When recording began; a pairing older than this may have been used before it.
    pub since: u64,
    /// Paired public key (base64) -> last use.
    pub used: BTreeMap<String, u64>,
}

impl Usage {
    /// The file as it is, or `None` when it is missing or unreadable. For the Settings window.
    #[must_use]
    pub fn read(path: &Path) -> Option<Self> {
        let file = fs::File::open(path).ok()?;
        let mut data = Vec::new();
        file.take(MAX_FILE_BYTES + 1).read_to_end(&mut data).ok()?;
        if data.len() as u64 > MAX_FILE_BYTES {
            return None;
        }
        let usage: Self = serde_json::from_slice(&data).ok()?;
        (usage.used.len() <= MAX_KEYS).then_some(usage)
    }
}

/// The daemon's copy. A failed write is logged and changes nothing else: this is for display.
#[derive(Debug)]
pub struct UsageStore {
    usage: Usage,
    path: PathBuf,
}

impl UsageStore {
    /// A missing or unreadable file starts recording now, and is written at once so the start
    /// survives a restart.
    #[must_use]
    pub fn load(path: &Path, now: u64) -> Self {
        let store = Self {
            usage: Usage::read(path).unwrap_or(Usage {
                since: now,
                used: BTreeMap::new(),
            }),
            path: path.to_path_buf(),
        };
        if !path.exists() {
            store.write();
        }
        store
    }

    pub fn record(&mut self, key: &str, now: u64) {
        if self
            .usage
            .used
            .get(key)
            .is_some_and(|last| last.abs_diff(now) < RESOLUTION_SECS)
        {
            return;
        }
        if !self.usage.used.contains_key(key) && self.usage.used.len() >= MAX_KEYS {
            tracing::warn!("too many browsers to record their last use");
            return;
        }
        self.usage.used.insert(key.to_owned(), now);
        self.write();
    }

    /// Keeps only the browsers still paired.
    pub fn retain_keys(&mut self, paired: &[String]) {
        let before = self.usage.used.len();
        self.usage.used.retain(|key, _| paired.contains(key));
        if self.usage.used.len() != before {
            self.write();
        }
    }

    fn write(&self) {
        let written = serde_json::to_vec(&self.usage)
            .map_err(io::Error::other)
            .and_then(|data| write_private(&self.path, &data));
        if let Err(error) = written {
            tracing::warn!(%error, "cannot record when a browser last used the vault");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "key-a";
    const OTHER: &str = "key-b";

    fn path(dir: &tempfile::TempDir) -> PathBuf {
        dir.path().join("browser-usage.json")
    }

    #[test]
    fn recording_starts_when_the_file_is_first_made_and_that_start_stays() {
        let dir = tempfile::tempdir().expect("directory");
        let _ = UsageStore::load(&path(&dir), 1_000);
        assert_eq!(
            Usage::read(&path(&dir)),
            Some(Usage {
                since: 1_000,
                used: BTreeMap::new()
            })
        );
        let _ = UsageStore::load(&path(&dir), 5_000);
        assert_eq!(Usage::read(&path(&dir)).expect("usage").since, 1_000);
    }

    #[test]
    fn a_use_is_written_at_most_once_a_minute_per_browser() {
        let dir = tempfile::tempdir().expect("directory");
        let mut store = UsageStore::load(&path(&dir), 1_000);
        store.record(KEY, 2_000);
        store.record(KEY, 2_059);
        store.record(OTHER, 2_030);
        let read = Usage::read(&path(&dir)).expect("usage");
        assert_eq!(read.used[KEY], 2_000);
        assert_eq!(read.used[OTHER], 2_030);
        store.record(KEY, 2_060);
        assert_eq!(Usage::read(&path(&dir)).expect("usage").used[KEY], 2_060);
        // A clock set back far enough is written too, so the list never shows a future time.
        store.record(KEY, 100);
        assert_eq!(Usage::read(&path(&dir)).expect("usage").used[KEY], 100);
    }

    #[test]
    fn removed_pairings_lose_their_time() {
        let dir = tempfile::tempdir().expect("directory");
        let mut store = UsageStore::load(&path(&dir), 1_000);
        store.record(KEY, 2_000);
        store.record(OTHER, 2_000);
        store.retain_keys(&[OTHER.to_owned()]);
        let read = Usage::read(&path(&dir)).expect("usage");
        assert_eq!(read.used.keys().collect::<Vec<_>>(), [OTHER]);
    }

    #[test]
    fn a_corrupt_file_starts_over_from_now() {
        let dir = tempfile::tempdir().expect("directory");
        fs::write(path(&dir), b"{not json").expect("corrupt");
        assert_eq!(Usage::read(&path(&dir)), None);
        let mut store = UsageStore::load(&path(&dir), 3_000);
        store.record(KEY, 3_100);
        let read = Usage::read(&path(&dir)).expect("usage");
        assert_eq!((read.since, read.used[KEY]), (3_000, 3_100));
    }
}
