//! `vaultkeeper run` as a process: what the command it starts receives and returns. Resolution
//! through the running app is covered in daemon_ipc.rs.

#![cfg(unix)]
#![allow(clippy::unwrap_used)]

use std::{
    path::PathBuf,
    process::{Command, Output},
};

const BIN: &str = env!("CARGO_BIN_EXE_vaultkeeper");

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("vk-cli-run-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// `--skip-security-issues` keeps a CI machine without a login session from refusing.
fn run(options: &[&str], command: &[&str], env: &[(&str, &str)]) -> Output {
    Command::new(BIN)
        .arg("run")
        .arg("--skip-security-issues")
        .args(options)
        .arg("--")
        .args(command)
        .envs(env.iter().copied())
        .output()
        .unwrap()
}

#[test]
fn the_command_gets_env_file_values_and_its_status_is_returned() {
    let dir = TempDir::new("env");
    let env_file = dir.0.join("app.env");
    std::fs::write(&env_file, "GREETING='hello there'\nPLAIN=from-file\n").unwrap();
    let output = run(
        &["--env-file", env_file.to_str().unwrap()],
        &["sh", "-c", r#"printf '%s|%s' "$GREETING" "$PLAIN"; exit 7"#],
        &[("PLAIN", "inherited")],
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "hello there|from-file"
    );
    assert_eq!(output.status.code(), Some(7), "{output:?}");
}

#[test]
fn env_files_resolve_from_the_working_directory_and_the_command_runs_there() {
    let dir = TempDir::new("subdir");
    let deeper = dir.0.join("services").join("api");
    std::fs::create_dir_all(&deeper).unwrap();
    std::fs::write(dir.0.join("shared.env"), "FROM_PARENT=parent\n").unwrap();
    std::fs::write(deeper.join("local.env"), "FROM_HERE=here\n").unwrap();
    let output = Command::new(BIN)
        .args([
            "run",
            "--skip-security-issues",
            "--env-file",
            "../../shared.env",
            "--env-file",
            "local.env",
            "--",
            "sh",
            "-c",
            r#"printf '%s|%s|%s' "$FROM_PARENT" "$FROM_HERE" "$(basename "$PWD")""#,
        ])
        .current_dir(&deeper)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "parent|here|api");
}

/// Linux sets umask 077 and both core limits to 0 in its other processes; the command must see
/// the caller's values. A host whose hard core limit is already 0 cannot show the core half.
#[test]
fn the_command_keeps_the_caller_s_umask_and_core_limit() {
    let script = format!(
        r#"umask 027; ulimit -c 1024 2>/dev/null; export BEFORE="$(ulimit -c)"; exec '{BIN}' run --skip-security-issues -- sh -c 'printf "%s|%s|%s" "$(umask)" "$BEFORE" "$(ulimit -c)"'"#
    );
    let output = Command::new("sh").args(["-c", &script]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let [umask, before, after] = stdout.split('|').collect::<Vec<_>>()[..] else {
        panic!("unexpected output {stdout:?}");
    };
    assert_eq!(umask, "0027");
    assert_eq!(after, before, "core limit");
    if before != "0" {
        assert_eq!(before, "1024");
    }
}

#[test]
fn security_flags_after_the_double_dash_belong_to_the_command() {
    let output = run(
        &[],
        &[
            "sh",
            "-c",
            r#"printf '%s' "$*""#,
            "sh",
            "--skip-security-issues",
        ],
        &[],
    );
    assert_eq!(
        String::from_utf8_lossy(&output.stdout),
        "--skip-security-issues"
    );
}

#[test]
fn a_bad_reference_stops_the_command_from_starting() {
    let dir = TempDir::new("bad");
    let marker = dir.0.join("started");
    let output = run(
        &[],
        &["touch", marker.to_str().unwrap()],
        &[("TOKEN", "vk://missing-field")],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("TOKEN holds an invalid reference"),
        "{stderr}"
    );
    assert!(!marker.exists(), "the command must not run");
}

#[test]
fn a_command_that_cannot_start_is_reported() {
    let output = run(&[], &["/nonexistent/vk-run-command"], &[]);
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("cannot start /nonexistent/vk-run-command")
    );
}

/// The pseudo-language stands for any system language other than English.
#[cfg(target_os = "linux")]
#[test]
fn the_command_line_stays_english() {
    let output = Command::new(BIN)
        .args(["security", "status"])
        .env("VK_LOCALE", "pseudo")
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_ne!(stdout, "");
    assert!(!stdout.contains("[!!"), "{stdout}");
}
