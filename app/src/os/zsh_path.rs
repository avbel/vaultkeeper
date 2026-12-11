//! On macOS, puts the bundled `vaultkeeper` on Zsh's PATH (Zsh is the default macOS shell), so
//! turning on CLI access needs no manual shell setup.

use std::{
    ffi::OsString,
    fs::OpenOptions,
    io::{self, Write},
    path::{Path, PathBuf},
};

use crate::hooks::ShellPath;

const MARKER: &str = "# Added by Vaultkeeper: puts the vaultkeeper CLI on PATH";

pub struct ZshProfile;

impl ShellPath for ZshProfile {
    /// A development build (`cargo run`) is left out so it never edits the shell profile.
    fn add_cli(&self) {
        let (Some(directory), Some(zshrc)) = (bundled_exe_dir(), zshrc()) else {
            return;
        };
        match add_to(&zshrc, &directory) {
            Ok(Outcome::Added) => {
                tracing::info!(path = %zshrc.display(), "added vaultkeeper to PATH");
            }
            Ok(Outcome::AlreadyPresent) => {}
            Err(error) => {
                tracing::warn!(%error, path = %zshrc.display(), "cannot add vaultkeeper to PATH");
            }
        }
    }

    fn configured_in(&self) -> Option<PathBuf> {
        let (directory, zshrc) = bundled_exe_dir().zip(zshrc())?;
        let profile = std::fs::read(&zshrc).ok()?;
        puts_on_path(&String::from_utf8_lossy(&profile), &directory).then_some(zshrc)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Added,
    AlreadyPresent,
}

/// `export PATH='<dir>':"$PATH"`, single-quoted so sh, Bash and Zsh take the directory as is.
#[must_use]
pub fn export_line(directory: &str) -> String {
    format!("export PATH='{}':\"$PATH\"", quoted(directory))
}

#[must_use]
pub fn exe_dir() -> Option<String> {
    std::env::current_exe()
        .ok()?
        .parent()?
        .to_str()
        .map(str::to_owned)
}

/// Appends the PATH line unless a line already puts `directory` on PATH, so a line the user wrote
/// themselves counts. Appending keeps the file's other content, owner and mode, and writes through
/// a symlinked dotfile.
pub fn add_to(zshrc: &Path, directory: &str) -> io::Result<Outcome> {
    let existing = match std::fs::read(zshrc) {
        Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error),
    };
    if puts_on_path(&existing, directory) {
        return Ok(Outcome::AlreadyPresent);
    }
    let separator = if existing.is_empty() {
        ""
    } else if existing.ends_with('\n') {
        "\n"
    } else {
        "\n\n"
    };
    let block = format!("{separator}{MARKER}\n{}\n", export_line(directory));
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(zshrc)?
        .write_all(block.as_bytes())?;
    Ok(Outcome::Added)
}

fn quoted(directory: &str) -> String {
    directory.replace('\'', "'\\''")
}

/// A line that is not a comment, mentions PATH and names the directory, as written or in the
/// escaped form [`export_line`] writes for a directory with a `'` in it.
fn puts_on_path(profile: &str, directory: &str) -> bool {
    let escaped = quoted(directory);
    profile.lines().map(str::trim_start).any(|line| {
        !line.starts_with('#')
            && line.contains("PATH")
            && (line.contains(directory) || line.contains(&escaped))
    })
}

fn bundled_exe_dir() -> Option<String> {
    exe_dir().filter(|directory| cfg!(target_os = "macos") && is_lasting_bundle_dir(directory))
}

/// A bundle run where it was downloaded or from its disk image has a path that is gone after
/// quitting or ejecting, so it must not go into the profile.
fn is_lasting_bundle_dir(directory: &str) -> bool {
    directory.ends_with(".app/Contents/MacOS")
        && !vk_platform::install_kind::is_temporary_location(Path::new(directory))
}

fn zshrc() -> Option<PathBuf> {
    zshrc_in(std::env::var_os("ZDOTDIR"), std::env::var_os("HOME"))
}

/// Zsh reads `$ZDOTDIR/.zshrc` when `ZDOTDIR` is set and not empty, else `~/.zshrc`.
fn zshrc_in(zdotdir: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    [zdotdir, home]
        .into_iter()
        .flatten()
        .find(|directory| !directory.is_empty())
        .map(|directory| PathBuf::from(directory).join(".zshrc"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &str = "/Applications/Vaultkeeper.app/Contents/MacOS";
    const LINE: &str = "export PATH='/Applications/Vaultkeeper.app/Contents/MacOS':\"$PATH\"";
    const QUOTED_DIR: &str = "/Users/o'neil/Vaultkeeper.app/Contents/MacOS";

    fn profile(content: Option<&str>) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join(".zshrc");
        if let Some(content) = content {
            std::fs::write(&path, content).expect("write profile");
        }
        (dir, path)
    }

    fn read(path: &Path) -> String {
        std::fs::read_to_string(path).expect("read profile")
    }

    fn add(path: &Path, directory: &str) -> Outcome {
        add_to(path, directory).expect("update profile")
    }

    #[test]
    fn creates_a_missing_profile() {
        let (_dir, path) = profile(None);
        assert_eq!(add(&path, DIR), Outcome::Added);
        assert_eq!(read(&path), format!("{MARKER}\n{LINE}\n"));
    }

    #[test]
    fn appends_after_existing_content_with_a_blank_line() {
        let (_dir, path) = profile(Some("alias ll='ls -l'"));
        assert_eq!(add(&path, DIR), Outcome::Added);
        assert_eq!(
            read(&path),
            format!("alias ll='ls -l'\n\n{MARKER}\n{LINE}\n")
        );
    }

    #[test]
    fn adds_the_line_once() {
        let (_dir, path) = profile(Some("setopt autocd\n"));
        add(&path, DIR);
        let first = read(&path);
        assert_eq!(add(&path, DIR), Outcome::AlreadyPresent);
        assert_eq!(read(&path), first);
    }

    #[test]
    fn adds_a_directory_with_a_quote_once() {
        let (_dir, path) = profile(None);
        assert_eq!(add(&path, QUOTED_DIR), Outcome::Added);
        assert_eq!(add(&path, QUOTED_DIR), Outcome::AlreadyPresent);
        assert_eq!(read(&path).matches(MARKER).count(), 1);
    }

    #[test]
    fn keeps_a_line_the_user_wrote() {
        let own = "export PATH=\"/Applications/Vaultkeeper.app/Contents/MacOS:$PATH\"\n";
        let (_dir, path) = profile(Some(own));
        assert_eq!(add(&path, DIR), Outcome::AlreadyPresent);
        assert_eq!(read(&path), own);
    }

    #[test]
    fn a_commented_out_line_does_not_count() {
        let (_dir, path) = profile(Some(&format!("  # {LINE}\n")));
        assert_eq!(add(&path, DIR), Outcome::Added);
    }

    #[test]
    fn an_alias_to_the_binary_does_not_count() {
        let alias = "alias vk='/Applications/Vaultkeeper.app/Contents/MacOS/vaultkeeper'\n";
        let (_dir, path) = profile(Some(alias));
        assert_eq!(add(&path, DIR), Outcome::Added);
    }

    #[test]
    fn export_line_escapes_single_quotes() {
        assert_eq!(
            export_line(QUOTED_DIR),
            "export PATH='/Users/o'\\''neil/Vaultkeeper.app/Contents/MacOS':\"$PATH\""
        );
    }

    #[test]
    fn only_a_lasting_app_bundle_counts() {
        assert!(is_lasting_bundle_dir(DIR));
        assert!(is_lasting_bundle_dir(
            "/Users/me/Applications/Vaultkeeper.app/Contents/MacOS"
        ));
        assert!(!is_lasting_bundle_dir("/Users/me/vaultkeeper/target/debug"));
        assert!(!is_lasting_bundle_dir(
            "/private/var/folders/x/T/AppTranslocation/1A2B/d/Vaultkeeper.app/Contents/MacOS"
        ));
        assert!(!is_lasting_bundle_dir(
            "/Volumes/Vaultkeeper/Vaultkeeper.app/Contents/MacOS"
        ));
    }

    #[test]
    fn zdotdir_wins_unless_empty() {
        let home = Some(OsString::from("/Users/me"));
        assert_eq!(
            zshrc_in(Some(OsString::from("/Users/me/.config/zsh")), home.clone()),
            Some(PathBuf::from("/Users/me/.config/zsh/.zshrc"))
        );
        assert_eq!(
            zshrc_in(Some(OsString::new()), home.clone()),
            Some(PathBuf::from("/Users/me/.zshrc"))
        );
        assert_eq!(
            zshrc_in(None, home),
            Some(PathBuf::from("/Users/me/.zshrc"))
        );
        assert_eq!(zshrc_in(None, None), None);
    }
}
