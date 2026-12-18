//! The BPF protection as this process sees it (linux-ideas.md §12.9), strongest evidence last:
//! the kernel runs BPF LSM programs, the helper says they are attached, this build's fs-verity
//! digest is enrolled, and a plain program is refused the data folder (the canary). The steps
//! are pure over their inputs so every verdict tests on any host; [`probe`] gathers the inputs
//! on Linux.

use crate::bpf::{ABI, Digest, Status};

/// Why the steps stopped, or that all of them passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protection {
    /// `bpf` is missing from the kernel's LSM list; holds the list.
    NoBpfLsm(String),
    /// No status file: the helper is not installed, or its service never ran.
    NotInstalled,
    /// The helper is installed but its programs are detached.
    Stopped,
    /// The helper speaks another program ABI than this build.
    Incompatible { helper_abi: u32 },
    /// This build's digest is not enrolled; `None` when the binary has no fs-verity at all.
    NotEnrolled { digest: Option<Digest> },
    /// Everything else holds but a plain program could still read the data folder: this user's
    /// folders are not registered (the daemon registers them when it starts).
    NotRegistered,
    /// The canary could not run or gave no verdict; holds what it saw.
    CanaryFailed(String),
    /// Enforced for this build; `version` is its signed release, `None` for a developer build.
    Active { version: Option<String> },
}

/// Prefixes of [`Protection::reason`] that the app's catalog matches on.
pub const NOT_ENROLLED_WHY: &str = "this build is not enrolled";
pub const NOT_INSTALLED_WHY: &str = "the vaultkeeper-bpf helper is not installed";
pub const NOT_REGISTERED_WHY: &str = "this user's folders are not protected yet";

impl Protection {
    #[must_use]
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Active { .. })
    }

    /// The probe's reason in the chains' `why` style.
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            Self::NoBpfLsm(list) => format!("the kernel's LSM list lacks bpf ({})", list.trim()),
            Self::NotInstalled => NOT_INSTALLED_WHY.to_owned(),
            Self::Stopped => "the vaultkeeper-bpf service is stopped".to_owned(),
            Self::Incompatible { helper_abi } => format!(
                "the installed helper speaks ABI {helper_abi}, this build {ABI}; run its update"
            ),
            Self::NotEnrolled { digest: None } => {
                format!("{NOT_ENROLLED_WHY} (its file has no fs-verity)")
            }
            Self::NotEnrolled { digest: Some(_) } => NOT_ENROLLED_WHY.to_owned(),
            Self::NotRegistered => {
                format!("{NOT_REGISTERED_WHY}; Vaultkeeper registers them when it starts")
            }
            Self::CanaryFailed(seen) => format!("the self-test failed: {seen}"),
            Self::Active {
                version: Some(version),
            } => format!("enforcing; Vaultkeeper {version} enrolled"),
            Self::Active { version: None } => "enforcing; a developer build is enrolled".to_owned(),
        }
    }
}

/// What a plain program got when it tried the canary file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Canary {
    Denied,
    Read,
    Failed(String),
}

/// The inputs of the steps. `own_digest`: `Ok(None)` when the binary has no fs-verity.
#[derive(Debug, Clone)]
pub struct Inputs<'a> {
    pub lsm_list: &'a str,
    pub status: Option<&'a str>,
    pub own_digest: Result<Option<Digest>, String>,
}

/// Runs the steps; `canary` runs only when everything before it holds.
pub fn evaluate(inputs: &Inputs<'_>, canary: impl FnOnce() -> Canary) -> Protection {
    if !inputs.lsm_list.trim().split(',').any(|name| name == "bpf") {
        return Protection::NoBpfLsm(inputs.lsm_list.trim().to_owned());
    }
    let Some(status) = inputs.status else {
        return Protection::NotInstalled;
    };
    let status = match Status::parse(status) {
        Ok(status) => status,
        Err(why) => return Protection::CanaryFailed(format!("unreadable status file: {why}")),
    };
    if status.abi != ABI {
        return Protection::Incompatible {
            helper_abi: status.abi,
        };
    }
    if !status.enforcing {
        return Protection::Stopped;
    }
    let digest = match &inputs.own_digest {
        Ok(Some(digest)) => *digest,
        Ok(None) => return Protection::NotEnrolled { digest: None },
        Err(why) => return Protection::CanaryFailed(format!("cannot measure this build: {why}")),
    };
    let Some(build) = status.enrolled(&digest) else {
        return Protection::NotEnrolled {
            digest: Some(digest),
        };
    };
    match canary() {
        Canary::Denied => Protection::Active {
            version: build.version.clone(),
        },
        Canary::Read => Protection::NotRegistered,
        Canary::Failed(why) => Protection::CanaryFailed(why),
    }
}

/// The canary file in the data folder.
pub const CANARY_FILE: &str = ".canary";

/// Reads `cat`'s outcome: refused with EPERM is the verdict that counts; any other failure is
/// not evidence either way.
#[must_use]
pub fn canary_verdict(success: bool, stderr: &str) -> Canary {
    if success {
        Canary::Read
    } else if stderr.contains("Operation not permitted") {
        Canary::Denied
    } else {
        Canary::Failed(format!("cat failed otherwise: {}", stderr.trim()))
    }
}

/// The whole probe on this system. `data_dir` holds the canary; `with_canary` false skips it
/// (a process under Landlock cannot run `cat`) and reports `Denied` in its place, for callers
/// that keep the startup verdict.
#[cfg(target_os = "linux")]
#[must_use]
pub fn probe(data_dir: &std::path::Path, with_canary: bool) -> Protection {
    let lsm_list = std::fs::read_to_string("/sys/kernel/security/lsm").unwrap_or_default();
    let status = std::fs::read_to_string(crate::bpf::STATUS_FILE).ok();
    let own_digest = match crate::verity::measure(std::path::Path::new("/proc/self/exe")) {
        Ok(digest) => Ok(Some(digest)),
        Err(crate::verity::VerityError::NotEnabled | crate::verity::VerityError::Unsupported) => {
            Ok(None)
        }
        Err(error) => Err(error.to_string()),
    };
    let inputs = Inputs {
        lsm_list: &lsm_list,
        status: status.as_deref(),
        own_digest,
    };
    evaluate(&inputs, || {
        if with_canary {
            run_canary(data_dir)
        } else {
            Canary::Denied
        }
    })
}

/// `/bin/cat <data_dir>/.canary` with a one-second limit. The file is written first when
/// missing; only an enrolled build may, so this runs after the digest step.
#[cfg(target_os = "linux")]
fn run_canary(data_dir: &std::path::Path) -> Canary {
    use std::{
        io::Read as _,
        os::unix::fs::OpenOptionsExt as _,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let path = data_dir.join(CANARY_FILE);
    if !path.exists() {
        let created = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut file| std::io::Write::write_all(&mut file, b"vaultkeeper canary\n"));
        if let Err(error) = created {
            return Canary::Failed(format!("cannot write {}: {error}", path.display()));
        }
    }
    // The C locale: the verdict reads cat's English error text.
    let child = Command::new("/bin/cat")
        .arg(&path)
        .env("LC_ALL", "C")
        .env_remove("LANGUAGE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(error) => return Canary::Failed(format!("cannot run /bin/cat: {error}")),
    };
    let deadline = Instant::now() + Duration::from_secs(1);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Canary::Failed("cat did not finish within a second".to_owned());
            }
            Err(error) => return Canary::Failed(error.to_string()),
        }
    };
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    canary_verdict(status.success(), &stderr)
}

static ENFORCED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The daemon's startup verdict alone.
#[must_use]
pub fn startup_verdict() -> bool {
    ENFORCED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Records the daemon's verdict for [`enforced`].
pub fn set_enforced(active: bool) {
    ENFORCED.store(active, std::sync::atomic::Ordering::Relaxed);
}

/// Whether the daemon found the protection active at startup and the helper still says it
/// enforces: the BPF ptrace gate then stands in for Yama and non-dumpable (`is_hardened`).
#[must_use]
pub fn enforced() -> bool {
    ENFORCED.load(std::sync::atomic::Ordering::Relaxed) && status_enforcing()
}

/// The helper's status file says the programs are attached.
#[must_use]
pub fn status_enforcing() -> bool {
    std::fs::read_to_string(crate::bpf::STATUS_FILE)
        .ok()
        .and_then(|text| Status::parse(&text).ok())
        .is_some_and(|status| status.enforcing)
}

/// This build's digest is in the helper's enrolled list.
#[cfg(target_os = "linux")]
#[must_use]
pub fn own_build_enrolled() -> bool {
    let Ok(digest) = crate::verity::measure(std::path::Path::new("/proc/self/exe")) else {
        return false;
    };
    std::fs::read_to_string(crate::bpf::STATUS_FILE)
        .ok()
        .and_then(|text| Status::parse(&text).ok())
        .is_some_and(|status| status.enrolled(&digest).is_some())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf::EnrolledBuild;

    const LSM: &str = "lockdown,capability,landlock,yama,bpf\n";

    fn status(enforcing: bool, enrolled: &[(Digest, Option<&str>)]) -> String {
        Status {
            abi: ABI,
            helper_version: "0.9.0".to_owned(),
            enforcing,
            enrolled: enrolled
                .iter()
                .map(|(digest, version)| EnrolledBuild {
                    digest: *digest,
                    version: version.map(str::to_owned),
                })
                .collect(),
        }
        .render()
    }

    fn run(lsm: &str, status: Option<&str>, digest: Option<Digest>, canary: Canary) -> Protection {
        let inputs = Inputs {
            lsm_list: lsm,
            status,
            own_digest: Ok(digest),
        };
        evaluate(&inputs, || canary)
    }

    #[test]
    fn each_missing_step_names_itself() {
        let never = || unreachable!("the canary runs last");
        let inputs = |lsm, status| Inputs {
            lsm_list: lsm,
            status,
            own_digest: Ok(Some([1; 32])),
        };
        assert_eq!(
            evaluate(&inputs("landlock,yama\n", None), never),
            Protection::NoBpfLsm("landlock,yama".to_owned())
        );
        assert_eq!(
            evaluate(&inputs(LSM, None), never),
            Protection::NotInstalled
        );
        let stopped = status(false, &[([1; 32], None)]);
        assert_eq!(
            evaluate(&inputs(LSM, Some(&stopped)), never),
            Protection::Stopped
        );
        let other = "abi 2\nenforcing yes\n";
        assert_eq!(
            evaluate(&inputs(LSM, Some(other)), never),
            Protection::Incompatible { helper_abi: 2 }
        );
        let enrolled_other = status(true, &[([9; 32], Some("0.9.0"))]);
        assert_eq!(
            evaluate(&inputs(LSM, Some(&enrolled_other)), never),
            Protection::NotEnrolled {
                digest: Some([1; 32])
            }
        );
        assert_eq!(
            run(LSM, Some(&enrolled_other), None, Canary::Denied),
            Protection::NotEnrolled { digest: None }
        );
    }

    #[test]
    fn the_canary_decides_once_everything_else_holds() {
        let text = status(true, &[([1; 32], Some("0.9.0"))]);
        assert_eq!(
            run(LSM, Some(&text), Some([1; 32]), Canary::Denied),
            Protection::Active {
                version: Some("0.9.0".to_owned())
            }
        );
        assert_eq!(
            run(LSM, Some(&text), Some([1; 32]), Canary::Read),
            Protection::NotRegistered
        );
        assert!(matches!(
            run(LSM, Some(&text), Some([1; 32]), Canary::Failed("timeout".to_owned())),
            Protection::CanaryFailed(why) if why == "timeout"
        ));
    }

    #[test]
    fn cat_outcomes_become_verdicts() {
        assert_eq!(canary_verdict(true, ""), Canary::Read);
        assert_eq!(
            canary_verdict(false, "/bin/cat: x: Operation not permitted\n"),
            Canary::Denied
        );
        assert!(matches!(
            canary_verdict(false, "/bin/cat: x: No such file or directory\n"),
            Canary::Failed(_)
        ));
    }

    #[test]
    fn reasons_carry_the_prefixes_the_catalog_matches() {
        assert!(
            Protection::NotEnrolled { digest: None }
                .reason()
                .starts_with(NOT_ENROLLED_WHY)
        );
        assert_eq!(Protection::NotInstalled.reason(), NOT_INSTALLED_WHY);
        assert!(
            Protection::NotRegistered
                .reason()
                .starts_with(NOT_REGISTERED_WHY)
        );
        assert!(Protection::Active { version: None }.is_active());
    }
}
