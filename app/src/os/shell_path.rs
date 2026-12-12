//! On macOS, puts the bundled `vaultkeeper` on the shells' PATH, so turning on CLI access needs
//! no manual shell setup: Zsh (the default macOS shell) always, Bash when it is the login shell,
//! and fish when it has a config directory (many fish users keep Zsh as their login shell).

use std::{
    ffi::OsString,
    fs::OpenOptions,
    io::{self, Write},
    path::{Path, PathBuf},
};

use crate::hooks::ShellPath;

const MARKER: &str = "# Added by Vaultkeeper: puts the vaultkeeper CLI on PATH";
/// The fish snippet's file in `conf.d`; fish reads every file there at start.
const FISH_FILE: &str = "vaultkeeper.fish";

pub struct ShellProfiles;

impl ShellPath for ShellProfiles {
    /// A development build (`cargo run`) is left out so it never edits a shell profile.
    fn add_cli(&self) {
        let Some(directory) = bundled_exe_dir() else {
            return;
        };
        let home = std::env::var_os("HOME");
        let bash = login_shell_is_bash()
            .then(|| bash_profile(home.as_deref()))
            .flatten();
        for profile in [zshrc(), bash].into_iter().flatten() {
            log_outcome(&profile, add_to(&profile, &directory));
        }
        if let Some(fish) = fish_config_dir(std::env::var_os("XDG_CONFIG_HOME"), home) {
            let file = fish.join("conf.d").join(FISH_FILE);
            log_outcome(&file, write_fish_snippet(&file, &directory));
        }
    }

    /// The startup file of the shell most likely in use: fish's snippet, Bash's profile, then
    /// Zsh's.
    fn configured_in(&self) -> Option<PathBuf> {
        let directory = bundled_exe_dir()?;
        let home = std::env::var_os("HOME");
        let fish = fish_config_dir(std::env::var_os("XDG_CONFIG_HOME"), home.clone())
            .map(|fish| fish.join("conf.d").join(FISH_FILE));
        let bash = login_shell_is_bash()
            .then(|| bash_profile(home.as_deref()))
            .flatten();
        [fish, bash, zshrc()].into_iter().flatten().find(|file| {
            std::fs::read(file)
                .is_ok_and(|profile| puts_on_path(&String::from_utf8_lossy(&profile), &directory))
        })
    }
}

fn log_outcome(path: &Path, outcome: io::Result<Outcome>) {
    match outcome {
        Ok(Outcome::Added) => tracing::info!(path = %path.display(), "added vaultkeeper to PATH"),
        Ok(Outcome::AlreadyPresent) => {}
        Err(error) => {
            tracing::warn!(%error, path = %path.display(), "cannot add vaultkeeper to PATH");
        }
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
pub fn add_to(profile: &Path, directory: &str) -> io::Result<Outcome> {
    let existing = match std::fs::read(profile) {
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
        .open(profile)?
        .write_all(block.as_bytes())?;
    Ok(Outcome::Added)
}

/// The whole snippet file is ours, so it is rewritten when the app moved.
fn write_fish_snippet(file: &Path, directory: &str) -> io::Result<Outcome> {
    let snippet = fish_snippet(directory);
    if std::fs::read_to_string(file).is_ok_and(|existing| existing == snippet) {
        return Ok(Outcome::AlreadyPresent);
    }
    if let Some(conf_d) = file.parent() {
        std::fs::create_dir_all(conf_d)?;
    }
    std::fs::write(file, snippet)?;
    Ok(Outcome::Added)
}

fn fish_snippet(directory: &str) -> String {
    let directory = fish_quoted(directory);
    format!(
        "{MARKER}\nif not contains -- '{directory}' $PATH\n    set -gx PATH '{directory}' $PATH\nend\n"
    )
}

/// Inside fish's single quotes only `\\` and `\'` are escapes.
fn fish_quoted(directory: &str) -> String {
    directory.replace('\\', "\\\\").replace('\'', "\\'")
}

fn quoted(directory: &str) -> String {
    directory.replace('\'', "'\\''")
}

/// A line that is not a comment, mentions PATH and names the directory, as written or in the
/// escaped forms [`export_line`] and [`fish_snippet`] write for a directory with a `'` in it.
fn puts_on_path(profile: &str, directory: &str) -> bool {
    let escaped = [quoted(directory), fish_quoted(directory)];
    profile.lines().map(str::trim_start).any(|line| {
        !line.starts_with('#')
            && line.contains("PATH")
            && (line.contains(directory) || escaped.iter().any(|form| line.contains(form)))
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

/// launchd gives apps the user's login shell in `SHELL`.
fn login_shell_is_bash() -> bool {
    std::env::var_os("SHELL").is_some_and(|shell| Path::new(&shell).ends_with("bash"))
}

/// A Bash login shell (every new Terminal window on macOS) reads only the first of these that
/// exists, so a new `.bash_profile` would hide an existing `.profile`.
fn bash_profile(home: Option<&std::ffi::OsStr>) -> Option<PathBuf> {
    let home = PathBuf::from(home.filter(|home| !home.is_empty())?);
    let candidates = [".bash_profile", ".bash_login", ".profile"].map(|name| home.join(name));
    let existing = candidates.iter().find(|file| file.exists()).cloned();
    existing.or_else(|| Some(home.join(".bash_profile")))
}

/// fish's config directory, when fish has one.
fn fish_config_dir(xdg_config_home: Option<OsString>, home: Option<OsString>) -> Option<PathBuf> {
    let config = xdg_config_home
        .filter(|directory| !directory.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            home.filter(|home| !home.is_empty())
                .map(|home| PathBuf::from(home).join(".config"))
        })?;
    Some(config.join("fish")).filter(|fish| fish.is_dir())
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
    fn bash_gets_the_first_profile_it_reads_or_a_new_bash_profile() {
        let home = tempfile::tempdir().expect("home");
        let pick = || bash_profile(Some(home.path().as_os_str())).expect("a profile");
        assert_eq!(pick(), home.path().join(".bash_profile"));
        std::fs::write(home.path().join(".profile"), "").expect("write");
        assert_eq!(pick(), home.path().join(".profile"), "never hide .profile");
        std::fs::write(home.path().join(".bash_login"), "").expect("write");
        assert_eq!(pick(), home.path().join(".bash_login"));
        std::fs::write(home.path().join(".bash_profile"), "").expect("write");
        assert_eq!(pick(), home.path().join(".bash_profile"));
        assert_eq!(bash_profile(None), None);
    }

    #[test]
    fn fish_needs_its_config_directory_and_honours_xdg() {
        let home = tempfile::tempdir().expect("home");
        let home_os = Some(home.path().as_os_str().to_owned());
        assert_eq!(fish_config_dir(None, home_os.clone()), None);
        let fish = home.path().join(".config/fish");
        std::fs::create_dir_all(&fish).expect("mkdir");
        assert_eq!(fish_config_dir(None, home_os.clone()), Some(fish));
        let xdg = tempfile::tempdir().expect("xdg");
        assert_eq!(
            fish_config_dir(Some(xdg.path().as_os_str().to_owned()), home_os.clone()),
            None
        );
        std::fs::create_dir(xdg.path().join("fish")).expect("mkdir");
        assert_eq!(
            fish_config_dir(Some(xdg.path().as_os_str().to_owned()), home_os),
            Some(xdg.path().join("fish"))
        );
    }

    #[test]
    fn the_fish_snippet_quotes_for_fish_and_is_rewritten_when_the_app_moves() {
        assert_eq!(
            fish_snippet(r"/Users/o'neil\x/Vaultkeeper.app/Contents/MacOS"),
            format!(
                "{MARKER}\nif not contains -- '/Users/o\\'neil\\\\x/Vaultkeeper.app/Contents/MacOS' $PATH\n    set -gx PATH '/Users/o\\'neil\\\\x/Vaultkeeper.app/Contents/MacOS' $PATH\nend\n"
            )
        );
        let fish = tempfile::tempdir().expect("fish");
        let file = fish.path().join("conf.d").join(FISH_FILE);
        assert_eq!(
            write_fish_snippet(&file, DIR).expect("write"),
            Outcome::Added
        );
        assert_eq!(
            write_fish_snippet(&file, DIR).expect("write"),
            Outcome::AlreadyPresent
        );
        assert!(puts_on_path(&read(&file), DIR));
        assert_eq!(
            write_fish_snippet(&file, QUOTED_DIR).expect("write"),
            Outcome::Added
        );
        assert!(puts_on_path(&read(&file), QUOTED_DIR));
        assert!(!read(&file).contains(DIR));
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
