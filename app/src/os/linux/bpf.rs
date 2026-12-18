//! The app's side of the BPF protection (linux-plan.md 4c): it registers its folders with the
//! `vaultkeeper-bpf` service at start, asks it to enrol this build, and refuses to start with a
//! clear message when the protection already locks this build out of its own folder.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use vk_linux::bpf::{BUS_NAME, HELPER_PATH, INTERFACE, OBJECT_PATH};

/// Enrolment waits for the user in the polkit dialog.
const ENROLL_BUDGET: Duration = Duration::from_secs(300);
/// Long enough for the polkit dialog that a moved data folder brings up; otherwise it answers
/// at once.
const REGISTER_BUDGET: Duration = Duration::from_secs(120);

async fn call<R>(
    method: &str,
    body: &(impl serde::Serialize + zbus::zvariant::DynamicType),
) -> anyhow::Result<R>
where
    R: for<'de> serde::Deserialize<'de> + zbus::zvariant::Type,
{
    let connection = zbus::Connection::system().await?;
    let reply = connection
        .call_method(Some(BUS_NAME), OBJECT_PATH, Some(INTERFACE), method, body)
        .await
        .map_err(|error| match error {
            zbus::Error::MethodError(_, Some(text), _) => anyhow::anyhow!(text),
            zbus::Error::FDO(fdo) => match *fdo {
                zbus::fdo::Error::ServiceUnknown(_) => anyhow::anyhow!(
                    "the BPF protection is not installed; install it with: sudo \"$(command -v vaultkeeper)\" security install"
                ),
                zbus::fdo::Error::AccessDenied(text) | zbus::fdo::Error::Failed(text) => {
                    anyhow::anyhow!(text)
                }
                other => anyhow::anyhow!(other.to_string()),
            },
            other => anyhow::Error::from(other),
        })?;
    Ok(reply.body().deserialize()?)
}

/// Asks the helper to enrol the binary at `path`; polkit asks for the administrator. Returns the
/// enrolled digest.
pub async fn enroll(path: PathBuf) -> anyhow::Result<String> {
    let path = path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("the binary's path is not text"))?
        .to_owned();
    tokio::time::timeout(ENROLL_BUDGET, call::<String>("Enroll", &(path,)))
        .await
        .map_err(|_| anyhow::anyhow!("no answer to the enrolment request"))?
}

/// The real binary to enrol: the running one, resolved through symlinks (Homebrew's `opt` link
/// leads to the Cellar keg, which holds the signature next to it).
pub fn own_binary() -> anyhow::Result<PathBuf> {
    Ok(std::env::current_exe()?.canonicalize()?)
}

/// Runs `work` to its end on a thread of its own: `zbus::block_on` must not run on a thread
/// already inside a tokio runtime.
fn block_on<T: Send + 'static>(
    work: impl std::future::Future<Output = anyhow::Result<T>> + Send + 'static,
) -> anyhow::Result<T> {
    std::thread::Builder::new()
        .name("vaultkeeper-bpf".to_owned())
        .spawn(move || zbus::block_on(work))?
        .join()
        .map_err(|_| anyhow::anyhow!("the request to vaultkeeper-bpf panicked"))?
}

fn enforcing() -> bool {
    std::fs::read_to_string(vk_linux::bpf::STATUS_FILE)
        .ok()
        .and_then(|text| vk_linux::bpf::Status::parse(&text).ok())
        .is_some_and(|status| status.enforcing)
}

/// Protects this user's data and runtime folders. Only when the helper runs; a failure is
/// logged and the probe that follows reports what is in effect.
pub fn register(data_dir: &Path, socket_dir: &Path) {
    if !enforcing() {
        return;
    }
    let (Ok(data), Ok(run)) = (data_dir.canonicalize(), socket_dir.canonicalize()) else {
        tracing::warn!("cannot resolve the folders to protect");
        return;
    };
    let (Some(data), Some(run)) = (
        data.to_str().map(str::to_owned),
        run.to_str().map(str::to_owned),
    ) else {
        tracing::warn!("the folders to protect have paths that are not text");
        return;
    };
    let registered = block_on(async move {
        tokio::time::timeout(REGISTER_BUDGET, call::<()>("Register", &(data, run)))
            .await
            .map_err(|_| anyhow::anyhow!("vaultkeeper-bpf did not answer"))?
    });
    match registered {
        Ok(()) => tracing::info!("folders registered with vaultkeeper-bpf"),
        Err(error) => tracing::warn!(%error, "cannot register the folders with vaultkeeper-bpf"),
    }
}

/// The helper shipped next to this binary (`<prefix>/libexec/vaultkeeper-bpf`).
fn shipped_helper() -> Option<PathBuf> {
    let exe = own_binary().ok()?;
    let prefix = exe.parent()?.parent()?;
    [
        prefix.join("libexec/vaultkeeper-bpf"),
        prefix.join("libexec/vaultkeeper/vaultkeeper-bpf"),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

/// The helper to run: for `install` the shipped one first, so an upgrade installs its own
/// helper; for the rest the installed one first.
#[must_use]
pub fn helper(command: &str) -> Option<PathBuf> {
    let installed = Some(PathBuf::from(HELPER_PATH)).filter(|path| path.is_file());
    if command == "install" {
        shipped_helper().or(installed)
    } else {
        installed.or_else(shipped_helper)
    }
}

/// The message when the protection keeps this build out of its own folder.
fn locked_out_text(enroll_error: Option<&anyhow::Error>) -> String {
    let exe = own_binary().map_or_else(
        |_| "<path of vaultkeeper>".to_owned(),
        |exe| exe.display().to_string(),
    );
    let failed = enroll_error
        .map(|error| format!("Enrolling it did not work: {error}\n"))
        .unwrap_or_default();
    format!(
        "This Vaultkeeper build is not enrolled for the BPF protection, which keeps unknown programs out of Vaultkeeper's folder.\n{failed}Enrol it with:  vaultkeeper security enroll\nor, without a password dialog:  sudo {HELPER_PATH} enroll {exe}\n"
    )
}

/// Before anything reads the data folder: when the protection refuses this build (it is not
/// enrolled, typically right after an upgrade), `interactive` asks the helper to enrol it (the
/// polkit dialog) and checks again; otherwise, or when that fails, the start is refused with the
/// way out.
pub fn ensure_access(data_dir: &Path, interactive: bool) -> anyhow::Result<()> {
    let refused = |dir: &Path| {
        std::fs::read_dir(dir)
            .err()
            .is_some_and(|error| error.raw_os_error() == Some(libc::EPERM))
    };
    if !refused(data_dir) {
        return Ok(());
    }
    if vk_linux::bpf_probe::own_build_enrolled() {
        anyhow::bail!(
            "The BPF protection refuses this Vaultkeeper although it is enrolled: it was started under a debugger, strace or a seccomp supervisor. Start it normally.\n"
        );
    }
    // One dialog per build and login session: a launch that only forwards a command (a
    // shortcut, a second click) after a cancelled dialog gets the text instead.
    if !interactive || !first_ask() {
        anyhow::bail!(locked_out_text(None));
    }
    tracing::warn!("the BPF protection refuses this build; asking to enrol it");
    let enrolled = own_binary().and_then(|exe| block_on(enroll(exe)));
    match enrolled {
        Ok(digest) if !refused(data_dir) => {
            tracing::info!(%digest, "this build is enrolled");
            Ok(())
        }
        Ok(_) => anyhow::bail!(locked_out_text(Some(&anyhow::anyhow!(
            "the folder is still refused after enrolment"
        )))),
        Err(error) => anyhow::bail!(locked_out_text(Some(&error))),
    }
}

/// True the first time this build asks to be enrolled in this login session; the mark lives in
/// `$XDG_RUNTIME_DIR`, outside the protected folder.
fn first_ask() -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") else {
        return true;
    };
    let Ok(exe) = own_binary() else {
        return true;
    };
    let identity = std::fs::metadata(&exe).map_or_else(
        |_| exe.display().to_string(),
        |meta| format!("{} {} {}", exe.display(), meta.len(), meta.mtime()),
    );
    let mark = PathBuf::from(runtime).join("vaultkeeper-enroll-asked");
    if std::fs::read_to_string(&mark).is_ok_and(|text| text == identity) {
        return false;
    }
    let _ = std::fs::write(&mark, identity);
    true
}

/// `vaultkeeper security install|verify|uninstall`: runs the helper when root, else prints the
/// command to run.
pub fn forward(command: &str) -> anyhow::Result<String> {
    let helper = helper(command).ok_or_else(|| {
        anyhow::anyhow!(
            "vaultkeeper-bpf is not installed and not shipped next to this binary; install Vaultkeeper from its release archive or package"
        )
    })?;
    let mut args = vec![command.to_owned()];
    if command == "install" {
        args.push(own_binary()?.display().to_string());
    }
    // SAFETY: geteuid has no preconditions.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(format!(
            "Run as root:\n  sudo {} {}\n",
            helper.display(),
            args.join(" ")
        ));
    }
    let status = std::process::Command::new(&helper).args(&args).status()?;
    anyhow::ensure!(
        status.success(),
        "{} {command} failed ({status})",
        helper.display()
    );
    Ok(String::new())
}
