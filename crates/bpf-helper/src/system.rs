//! The helper's root operations: install, enrol, register, load (linux-ideas.md §12.5). State
//! lives in [`STATE_FILE`]; the maps mirror it while the programs are loaded, and the status
//! file tells unprivileged processes what is enforced.
#![allow(
    clippy::print_stdout,
    clippy::print_stderr,
    reason = "a command-line tool run by an administrator: its output is the interface"
)]

use std::{
    fs::{self, File, OpenOptions},
    io::Write as _,
    os::unix::fs::{MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _},
    path::{Path, PathBuf},
    process::Command,
};

use vk_linux::bpf::{ABI, HELPER_PATH, STATUS_FILE, Status, hex};

use vk_linux::bpf_advice as advice;

use crate::{
    programs,
    state::{self, Entry, Key, State, User, Version},
    templates, verity_digest,
};

pub const STATE_FILE: &str = "/var/lib/vaultkeeper-bpf/state";
const LOCK_FILE: &str = "/var/lib/vaultkeeper-bpf/lock";
/// The triple the release signature must name.
pub const TRIPLE: &str = env!("VK_TARGET");

/// Exit codes (also documented in `--help` through the messages).
pub mod exit {
    pub const FAILED: i32 = 1;
    pub const USAGE: i32 = 2;
    pub const NOT_ROOT: i32 = 3;
    pub const NO_BPF_LSM: i32 = 4;
    pub const LOAD_FAILED: i32 = 5;
    pub const NO_VERITY: i32 = 6;
    pub const SIGNATURE: i32 = 7;
}

#[derive(Debug)]
pub struct Failure {
    pub code: i32,
    pub message: String,
}

impl Failure {
    fn new(code: i32, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

impl From<std::io::Error> for Failure {
    fn from(error: std::io::Error) -> Self {
        Self::new(exit::FAILED, error.to_string())
    }
}

impl From<programs::Error> for Failure {
    fn from(error: programs::Error) -> Self {
        Self::new(exit::FAILED, error.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Failure>;

pub fn require_root() -> Result<()> {
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } == 0 {
        Ok(())
    } else {
        Err(Failure::new(
            exit::NOT_ROOT,
            "run this as root (sudo vaultkeeper-bpf …)",
        ))
    }
}

fn pin_dir() -> &'static Path {
    Path::new(programs::PIN_DIR)
}

pub fn read_state() -> Result<State> {
    match fs::read_to_string(STATE_FILE) {
        Ok(text) => State::parse(&text).map_err(|why| Failure::new(exit::FAILED, why)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
        Err(error) => Err(error.into()),
    }
}

/// Creates `dir` and each missing parent with `dir_mode`, whatever the umask: on Fedora the
/// installer creates /usr/local/share/dbus-1 too, and a 0700 parent hid the D-Bus service file
/// from dbus-broker. Existing directories (/etc/systemd/system and the like) keep their mode.
fn create_dirs(dir: &Path, dir_mode: u32) -> Result<()> {
    let missing: Vec<&Path> = dir.ancestors().take_while(|path| !path.exists()).collect();
    for path in missing.into_iter().rev() {
        match fs::create_dir(path) {
            Ok(()) => fs::set_permissions(path, fs::Permissions::from_mode(dir_mode))?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

/// Writes `contents` next to `path` and renames it over, so a reader never sees half a file.
fn write_atomic(path: &Path, contents: &str, mode: u32, dir_mode: u32) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| Failure::new(exit::FAILED, "no parent dir"))?;
    create_dirs(dir, dir_mode)?;
    let temp = dir.join(format!(
        ".{}.{}.new",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("file"),
        std::process::id()
    ));
    let _ = fs::remove_file(&temp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&temp)?;
    file.write_all(contents.as_bytes())?;
    file.sync_all()?;
    fs::set_permissions(&temp, fs::Permissions::from_mode(mode))?;
    fs::rename(&temp, path)?;
    Ok(())
}

/// Holds an exclusive lock on the state for one read-modify-write: D-Bus calls run in parallel
/// and the CLI may run at the same time.
struct StateLock {
    _file: File,
}

impl StateLock {
    fn take() -> Result<Self> {
        let path = Path::new(LOCK_FILE);
        let dir = path
            .parent()
            .ok_or_else(|| Failure::new(exit::FAILED, "no state dir"))?;
        if !dir.exists() {
            fs::create_dir_all(dir)?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        }
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(path)?;
        // SAFETY: flock takes a descriptor this File owns; the lock is released when it closes.
        if unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&file), libc::LOCK_EX) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self { _file: file })
    }
}

fn save_state(state: &State) -> Result<()> {
    write_atomic(Path::new(STATE_FILE), &state.render(), 0o600, 0o700)
}

fn write_status(enforcing: bool, state: &State) -> Result<()> {
    let status = Status {
        abi: ABI,
        helper_version: env!("CARGO_PKG_VERSION").to_owned(),
        enforcing,
        enrolled: state.status_builds(),
    };
    write_atomic(Path::new(STATUS_FILE), &status.render(), 0o644, 0o755)
}

/// Brings the maps and the status file in line with `state` after a change.
fn publish(state: &State) -> Result<()> {
    save_state(state)?;
    let loaded = programs::loaded(pin_dir());
    if loaded {
        programs::set_enrolled(pin_dir(), &state.enrolled)?;
        for user in &state.users {
            programs::set_user(pin_dir(), user)?;
        }
    }
    write_status(loaded, state)
}

pub fn lsm_check() -> Result<()> {
    vk_linux::probes::lsm_has("bpf").map(drop).map_err(|_| {
        let list = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
        Failure::new(
            exit::NO_BPF_LSM,
            advice::lsm_fix(vk_linux::distro::detect(), &list),
        )
    })
}

pub fn load() -> Result<()> {
    require_root()?;
    lsm_check()?;
    let _lock = StateLock::take()?;
    let mut state = read_state()?;
    refresh_keys(&mut state);
    save_state(&state)?;
    if let Err(error) = programs::load(pin_dir(), &state) {
        // load() detached the old programs first, so nothing is enforced now.
        let _ = write_status(false, &state);
        return Err(Failure::new(
            exit::LOAD_FAILED,
            format!(
                "the programs did not load ({error}); this kernel may lack a BPF LSM function \
                 they need (6.12 or newer is required). Details: journalctl -u vaultkeeper-bpf"
            ),
        ));
    }
    write_status(true, &state)
}

/// Inode keys do not survive a reboot: the runtime dir is a new tmpfs directory, and a device
/// number can change (btrfs anonymous devices, disk order). At load the data dir's key is taken
/// again from its path, if it is still the user's private directory, and the runtime dir stays
/// unprotected until the daemon registers it after login.
fn refresh_keys(state: &mut State) {
    for user in &mut state.users {
        let path = Path::new(&user.data_path);
        let private = fs::symlink_metadata(path).is_ok_and(|meta| {
            let shared = meta.mode() & 0o077 != 0;
            meta.is_dir() && meta.uid() == user.uid && !shared
        });
        user.data = if private {
            key_of(path).unwrap_or_default()
        } else {
            Key::default()
        };
        user.run = Key::default();
    }
}

pub fn unload() -> Result<()> {
    require_root()?;
    let _lock = StateLock::take()?;
    programs::unload(pin_dir())?;
    write_status(false, &read_state()?)
}

/// The mount holding `path`: the superblock device (`major << 20 | minor`, as the kernel's
/// `s_dev`), the filesystem type and the source device. `stat`'s `st_dev` is not used: btrfs
/// reports the subvolume's anonymous device there.
pub fn mount_of(path: &Path) -> Result<(u32, String, String)> {
    let real = fs::canonicalize(path)?;
    let info = fs::read_to_string("/proc/self/mountinfo")?;
    let mut best: Option<(usize, (u32, String, String))> = None;
    for line in info.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<&str> = left.split(' ').collect();
        let rest: Vec<&str> = right.split(' ').collect();
        let (Some(dev), Some(point), Some(fstype), Some(source)) =
            (fields.get(2), fields.get(4), rest.first(), rest.get(1))
        else {
            continue;
        };
        let point = unescape(point);
        if !real.starts_with(&point) {
            continue;
        }
        let Some((major, minor)) = dev.split_once(':') else {
            continue;
        };
        let (Ok(major), Ok(minor)) = (major.parse::<u32>(), minor.parse::<u32>()) else {
            continue;
        };
        let depth = Path::new(&point).components().count();
        // A later line at the same depth is mounted on top of the earlier one.
        if best
            .as_ref()
            .is_none_or(|(best_depth, _)| depth >= *best_depth)
        {
            best = Some((
                depth,
                (
                    (major << 20) | minor,
                    (*fstype).to_owned(),
                    unescape(source),
                ),
            ));
        }
    }
    best.map(|(_, mount)| mount)
        .ok_or_else(|| Failure::new(exit::FAILED, format!("no mount holds {}", real.display())))
}

/// mountinfo escapes space, tab, newline and backslash as `\\ooo`.
fn unescape(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && let Ok(value) = u8::from_str_radix(&text[index + 1..index + 4], 8)
        {
            out.push(value);
            index += 4;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn key_of(path: &Path) -> Result<Key> {
    let meta = fs::metadata(path)?;
    Ok(Key {
        dev: mount_of(path)?.0,
        ino: meta.ino(),
    })
}

/// The release signature of the binary at `real`: `share/vaultkeeper/vaultkeeper.verity.minisig`
/// next to its `bin/`, over the line `fsverity digest --compact` prints.
fn signed_version(real: &Path, digest: &[u8; 32]) -> Result<Version> {
    let signature = real
        .parent()
        .and_then(Path::parent)
        .map(|prefix| prefix.join("share/vaultkeeper/vaultkeeper.verity.minisig"))
        .ok_or_else(|| Failure::new(exit::SIGNATURE, "the binary has no install prefix"))?;
    let text = fs::read_to_string(&signature).map_err(|error| {
        Failure::new(
            exit::SIGNATURE,
            format!(
                "no release signature at {} ({error}); a build without one can only be enrolled \
                 with --unsigned",
                signature.display()
            ),
        )
    })?;
    let key = vk_release_sig::public_key().map_err(|error| {
        Failure::new(
            exit::SIGNATURE,
            format!("{error}: this helper cannot check release builds; use --unsigned on a development machine"),
        )
    })?;
    let line = format!("{}\n", hex(digest));
    let comment = vk_release_sig::verify(&vk_release_sig::sha512(line.as_bytes()), &text, &key)
        .map_err(|error| {
            Failure::new(
                exit::SIGNATURE,
                format!("the release signature does not match this binary: {error}"),
            )
        })?;
    state::signed_version(&comment, TRIPLE).map_err(|why| Failure::new(exit::SIGNATURE, why))
}

/// Enrols the binary at `path`. The digest is computed and the signature checked before verity
/// is turned on, so root makes only a release binary read-only for good. `owner`: the uid that
/// asked over D-Bus; the file must belong to it or to root, and nobody else may write it.
pub fn enroll(path: &Path, unsigned: bool, owner: Option<u32>) -> Result<Entry> {
    require_root()?;
    let real = fs::canonicalize(path)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&real)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Failure::new(
            exit::FAILED,
            format!("{} is not a file", real.display()),
        ));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(Failure::new(
            exit::FAILED,
            format!(
                "{} is writable by others; refusing to enrol it",
                real.display()
            ),
        ));
    }
    if let Some(uid) = owner
        && meta.uid() != 0
        && meta.uid() != uid
    {
        return Err(Failure::new(
            exit::FAILED,
            format!("{} belongs to another user", real.display()),
        ));
    }
    let digest = verity_digest::file_digest(&file)?;
    let version = if unsigned {
        None
    } else {
        Some(signed_version(&real, &digest)?)
    };
    match vk_linux::verity::enable_file(&file, &real) {
        Ok(()) => {}
        Err(vk_linux::verity::VerityError::Unsupported) => {
            let (_, fstype, source) = mount_of(&real)?;
            let message = if fstype == "ext4" {
                advice::ext4_fix(&source)
            } else {
                format!(
                    "the {fstype} filesystem holding {} has no fs-verity",
                    real.display()
                )
            };
            return Err(Failure::new(exit::NO_VERITY, message));
        }
        Err(error) => return Err(Failure::new(exit::FAILED, error.to_string())),
    }
    let measured = vk_linux::verity::measure_file(&file, &real)
        .map_err(|error| Failure::new(exit::FAILED, error.to_string()))?;
    if measured != digest {
        return Err(Failure::new(
            exit::FAILED,
            format!(
                "the kernel measured {} but the file hashed to {}; was it changed meanwhile?",
                hex(&measured),
                hex(&digest)
            ),
        ));
    }
    let entry = Entry {
        digest,
        version,
        enrolled_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs()),
    };
    let _lock = StateLock::take()?;
    let mut state = read_state()?;
    state
        .enroll(entry.clone())
        .map_err(|error| Failure::new(exit::SIGNATURE, error.to_string()))?;
    publish(&state)?;
    Ok(entry)
}

/// A user's protected directories as the kernel will see them. The data dir must be a real
/// directory of `uid` that only it can enter; the runtime dir must be
/// `/run/user/<uid>/vaultkeeper`.
pub fn user_for(uid: u32, data_dir: &Path, runtime_dir: &Path) -> Result<User> {
    let check = |path: &Path| -> Result<PathBuf> {
        let real = fs::canonicalize(path)?;
        if real != path {
            return Err(Failure::new(
                exit::FAILED,
                format!("{} is not a canonical path", path.display()),
            ));
        }
        let meta = fs::symlink_metadata(&real)?;
        if !meta.is_dir() || meta.uid() != uid || meta.mode() & 0o077 != 0 {
            return Err(Failure::new(
                exit::FAILED,
                format!(
                    "{} must be a directory of uid {uid} with mode 700",
                    real.display()
                ),
            ));
        }
        Ok(real)
    };
    let data = check(data_dir)?;
    // The caller check of Register is advisory (a program can send the call and then exec an
    // enrolled build), so a first registration is held to Vaultkeeper's own folder name; moving
    // it later needs the administrator.
    if data.file_name().is_none_or(|name| name != "vaultkeeper") {
        return Err(Failure::new(
            exit::FAILED,
            format!("{} is not a Vaultkeeper data folder", data.display()),
        ));
    }
    let run = check(runtime_dir)?;
    if run != Path::new(&format!("/run/user/{uid}/vaultkeeper")) {
        return Err(Failure::new(
            exit::FAILED,
            format!("{} is not this user's runtime directory", run.display()),
        ));
    }
    let data_path = data
        .to_str()
        .filter(|text| !text.contains(['\t', '\n']))
        .ok_or_else(|| Failure::new(exit::FAILED, "the data dir path is not plain text"))?
        .to_owned();
    Ok(User {
        uid,
        data: key_of(&data)?,
        run: key_of(&run)?,
        data_path,
    })
}

pub fn store_user(user: User) -> Result<()> {
    let _lock = StateLock::take()?;
    let mut state = read_state()?;
    state.set_user(user);
    publish(&state)
}

fn run(program: &str, args: &[&str]) -> Result<()> {
    let status = Command::new(program).args(args).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(Failure::new(
            exit::FAILED,
            format!("{program} {} failed ({status})", args.join(" ")),
        ))
    }
}

fn reload_dbus() {
    let reloaded = run(
        "busctl",
        &[
            "call",
            "org.freedesktop.DBus",
            "/org/freedesktop/DBus",
            "org.freedesktop.DBus",
            "ReloadConfig",
        ],
    );
    if let Err(failure) = reloaded {
        eprintln!(
            "warning: could not reload the system bus ({}); a reboot does it",
            failure.message
        );
    }
}

/// The binary `install` enrols when none is named: `bin/vaultkeeper` of the prefix the helper
/// was started from (`<keg>/libexec/vaultkeeper-bpf` or `/usr/libexec/vaultkeeper/vaultkeeper-bpf`).
#[must_use]
pub fn default_app(helper: &Path) -> Option<PathBuf> {
    let dir = helper.parent()?;
    [
        dir.join("../bin/vaultkeeper"),
        dir.join("../../bin/vaultkeeper"),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

fn write_files() -> Result<()> {
    let own = std::env::current_exe()?;
    if fs::canonicalize(&own)? != Path::new(HELPER_PATH) {
        let contents = fs::read(&own)?;
        let target = Path::new(HELPER_PATH);
        let dir = target
            .parent()
            .ok_or_else(|| Failure::new(exit::FAILED, "bad helper path"))?;
        fs::create_dir_all(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755))?;
        let temp = dir.join(".vaultkeeper-bpf.new");
        let _ = fs::remove_file(&temp);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o755)
            .open(&temp)?;
        file.write_all(&contents)?;
        file.sync_all()?;
        fs::rename(&temp, target)?;
    }
    for (path, contents) in [
        (templates::LOAD_UNIT_PATH, templates::load_unit()),
        (templates::DBUS_UNIT_PATH, templates::dbus_unit()),
        (templates::DBUS_POLICY_PATH, templates::dbus_policy()),
        (templates::DBUS_SERVICE_PATH, templates::dbus_service()),
        (templates::POLKIT_POLICY_PATH, templates::polkit_policy()),
    ] {
        write_atomic(Path::new(path), &contents, 0o644, 0o755)?;
    }
    run("systemctl", &["daemon-reload"])?;
    reload_dbus();
    run("systemctl", &["enable", templates::LOAD_UNIT])?;
    // Restart, not start: an update must replace programs that are already attached.
    run("systemctl", &["restart", templates::LOAD_UNIT]).map_err(|failure| {
        Failure::new(
            exit::LOAD_FAILED,
            format!(
                "{}; see journalctl -u {}",
                failure.message,
                templates::LOAD_UNIT
            ),
        )
    })
}

pub fn install(app: Option<&Path>, unsigned: bool) -> Result<()> {
    require_root()?;
    lsm_check()?;
    let started_from = fs::canonicalize(std::env::current_exe()?)?;
    let app = match app {
        Some(app) => app.to_owned(),
        None => default_app(&started_from).ok_or_else(|| {
            Failure::new(
                exit::USAGE,
                "no vaultkeeper binary next to this helper; name it: vaultkeeper-bpf install <path>",
            )
        })?,
    };
    write_files()?;
    let entry = enroll(&app, unsigned, None)?;
    println!(
        "Installed. Enrolled {} ({}).",
        fs::canonicalize(&app)?.display(),
        entry.version.map_or_else(
            || "unsigned developer build".to_owned(),
            |v| format!("Vaultkeeper {v}")
        )
    );
    println!("Restart Vaultkeeper: it registers its folders when it starts.");
    if unsigned {
        println!(
            "warning: an unsigned build is enrolled; anyone who can run that file gets its access."
        );
    }
    Ok(())
}

pub fn update() -> Result<()> {
    require_root()?;
    lsm_check()?;
    write_files()?;
    println!("Updated the helper and reloaded the programs.");
    Ok(())
}

pub fn uninstall() -> Result<()> {
    require_root()?;
    let _ = run("systemctl", &["disable", "--now", templates::LOAD_UNIT]);
    let _ = run("systemctl", &["stop", templates::DBUS_UNIT]);
    programs::unload(pin_dir())?;
    for path in [
        templates::LOAD_UNIT_PATH,
        templates::DBUS_UNIT_PATH,
        templates::DBUS_POLICY_PATH,
        templates::DBUS_SERVICE_PATH,
        templates::POLKIT_POLICY_PATH,
        STATUS_FILE,
        STATE_FILE,
        LOCK_FILE,
    ] {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => eprintln!("warning: could not remove {path}: {error}"),
        }
    }
    for dir in [
        Path::new(STATUS_FILE).parent(),
        Path::new(STATE_FILE).parent(),
    ]
    .into_iter()
    .flatten()
    {
        let _ = fs::remove_dir(dir);
    }
    // The D-Bus service folders the installer may have created, while they are empty.
    for dir in Path::new(templates::DBUS_SERVICE_PATH)
        .ancestors()
        .skip(1)
        .take_while(|dir| *dir != Path::new("/usr/local/share"))
    {
        if fs::remove_dir(dir).is_err() {
            break;
        }
    }
    let _ = run("systemctl", &["daemon-reload"]);
    reload_dbus();
    // Last: the running binary may be this very file.
    let _ = fs::remove_file(HELPER_PATH);
    let _ = Path::new(HELPER_PATH).parent().map(fs::remove_dir);
    println!(
        "Removed. Files that got fs-verity stay read-only until they are deleted (brew cleanup does)."
    );
    Ok(())
}

/// Files under `dir` (three levels) with more than one name: a hard link made before the
/// protection existed keeps a copy readable outside the data dir.
fn extra_links(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(meta) = entry.metadata() else { continue };
        if meta.is_dir() && depth > 0 {
            extra_links(&entry.path(), depth - 1, out);
        } else if meta.is_file() && meta.nlink() > 1 {
            out.push(entry.path());
        }
    }
}

pub fn verify() -> Result<()> {
    require_root()?;
    let lsm = fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let lockdown = fs::read_to_string("/sys/kernel/security/lockdown").unwrap_or_default();
    println!("LSM list:  {}", lsm.trim());
    println!("Lockdown:  {}", lockdown.trim());
    let dir = pin_dir();
    if programs::loaded(dir) {
        let (abi, generation, denials) = programs::status(dir)?;
        println!(
            "Programs:  loaded (abi {abi}, generation {generation}, {denials} denials so far)"
        );
        for name in programs::program_names(dir) {
            println!("  {name}");
        }
    } else {
        println!("Programs:  not loaded");
    }
    let state = read_state()?;
    println!("Enrolled builds:");
    for entry in &state.enrolled {
        println!(
            "  {} {}",
            hex(&entry.digest),
            entry
                .version
                .map_or_else(|| "unsigned".to_owned(), |version| version.to_string())
        );
    }
    println!("Protected users:");
    for user in &state.users {
        println!("  uid {} {}", user.uid, user.data_path);
        let mut links = Vec::new();
        extra_links(Path::new(&user.data_path), 3, &mut links);
        for link in links {
            println!(
                "    warning: {} has another hard link outside; delete that link",
                link.display()
            );
        }
    }
    println!("The app proves enforcement itself: Settings → System protection runs a canary.");
    Ok(())
}

pub fn status() -> Result<()> {
    match fs::read_to_string(STATUS_FILE) {
        Ok(text) => {
            print!("{text}");
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            Err(Failure::new(exit::FAILED, "not installed (no status file)"))
        }
        Err(error) => Err(error.into()),
    }
}

/// Reads `/proc/<pid>/exe` of a D-Bus caller and says whether that build is enrolled; `pidfd`
/// (from the bus, or opened before the read) proves the pid still names the same process.
pub fn caller_enrolled(pid: u32, pidfd: Option<&std::os::fd::OwnedFd>) -> Result<bool> {
    use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
    let opened;
    let pidfd = if let Some(fd) = pidfd {
        fd
    } else {
        // SAFETY: pidfd_open takes a pid and flags and returns a new descriptor or -1.
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        let fd = i32::try_from(fd)
            .ok()
            .filter(|fd| *fd >= 0)
            .ok_or_else(|| {
                Failure::new(
                    exit::FAILED,
                    format!("caller {pid}: {}", std::io::Error::last_os_error()),
                )
            })?;
        // SAFETY: the descriptor was just returned to us and is owned by nothing else.
        opened = unsafe { OwnedFd::from_raw_fd(fd) };
        &opened
    };
    let exe = File::open(format!("/proc/{pid}/exe"))?;
    let digest = match vk_linux::verity::measure_file(&exe, Path::new("caller")) {
        Ok(digest) => digest,
        Err(
            vk_linux::verity::VerityError::NotEnabled | vk_linux::verity::VerityError::Unsupported,
        ) => {
            return Ok(false);
        }
        Err(error) => return Err(Failure::new(exit::FAILED, error.to_string())),
    };
    // SAFETY: signal 0 checks that the pidfd's process is alive; no signal is sent.
    let alive = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            pidfd.as_raw_fd(),
            0,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    } == 0;
    if !alive {
        return Ok(false);
    }
    Ok(read_state()?
        .enrolled
        .iter()
        .any(|entry| entry.digest == digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_directory_the_helper_creates_gets_the_mode() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("share/dbus-1/system-services/x.service");
        write_atomic(&file, "x", 0o644, 0o750).expect("write");
        for sub in ["share", "share/dbus-1", "share/dbus-1/system-services"] {
            let mode = fs::metadata(dir.path().join(sub)).expect("dir").mode() & 0o777;
            assert_eq!(mode, 0o750, "{sub}");
        }
        let kept = fs::metadata(dir.path()).expect("dir").mode() & 0o777;
        assert_ne!(kept, 0o750, "an existing directory keeps its mode");
    }

    #[test]
    fn only_a_vaultkeeper_folder_can_be_registered() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let decoy = dir.path().canonicalize().expect("real").join("decoy");
        std::fs::create_dir(&decoy).expect("decoy");
        std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o700)).expect("mode");
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        let failure = user_for(uid, &decoy, Path::new("/nonexistent")).expect_err("refused");
        assert!(
            failure.message.contains("not a Vaultkeeper data folder"),
            "{}",
            failure.message
        );
    }

    #[test]
    fn mountinfo_escapes_are_decoded() {
        assert_eq!(unescape("/mnt/with\\040space"), "/mnt/with space");
        assert_eq!(unescape("/plain"), "/plain");
    }

    #[test]
    fn the_root_mount_is_found_for_any_path() {
        let (_, fstype, _) = mount_of(Path::new("/")).expect("mount of /");
        assert_ne!(fstype, "");
    }

    #[test]
    fn the_default_app_is_bin_vaultkeeper_of_the_prefix() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::create_dir_all(dir.path().join("libexec/vaultkeeper")).expect("libexec");
        std::fs::create_dir_all(dir.path().join("bin")).expect("bin");
        std::fs::write(dir.path().join("bin/vaultkeeper"), b"").expect("app");
        let helper = dir.path().join("libexec/vaultkeeper-bpf");
        assert!(default_app(&helper).is_some_and(|app| app.ends_with("bin/vaultkeeper")));
        let deb = dir.path().join("libexec/vaultkeeper/vaultkeeper-bpf");
        assert!(default_app(&deb).is_some());
        assert!(default_app(Path::new("/nonexistent/libexec/vaultkeeper-bpf")).is_none());
    }
}
