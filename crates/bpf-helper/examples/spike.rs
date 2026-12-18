//! The 4a spike: load the programs and drive their maps directly, without the helper's state
//! file. Run as root on a test machine only.
//!   spike load | unload | status
//!   spike enable-verity <path> | measure <path>
//!   spike enroll <paths of executables with verity…> (replaces the set)
//!   spike register <uid> <data dir> <runtime dir>
#![allow(clippy::print_stdout, reason = "a test tool")]

#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use std::path::Path;
    use vaultkeeper_bpf::{
        programs,
        state::{Entry, Key, State, User},
        system,
    };

    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = Path::new(programs::PIN_DIR);
    let arg = |index: usize| -> Result<&str, Box<dyn std::error::Error>> {
        args.get(index)
            .map(String::as_str)
            .ok_or_else(|| "missing argument".into())
    };
    let failure = |failure: system::Failure| failure.message;
    match arg(0)? {
        "load" => programs::load(dir, &State::default())?,
        "unload" => programs::unload(dir)?,
        "status" => println!(
            "{:?} programs {:?}",
            programs::status(dir)?,
            programs::program_names(dir)
        ),
        "enable-verity" => vk_linux::verity::enable(Path::new(arg(1)?))?,
        "measure" => println!(
            "{}",
            vk_linux::bpf::hex(&vk_linux::verity::measure(Path::new(arg(1)?))?)
        ),
        "enroll" => {
            let mut set = Vec::new();
            for path in &args[1..] {
                set.push(Entry {
                    digest: vk_linux::verity::measure(Path::new(path))?,
                    version: None,
                    enrolled_at: 0,
                });
            }
            programs::set_enrolled(dir, &set)?;
        }
        "register" => {
            let key = |path: &str| -> Result<Key, Box<dyn std::error::Error>> {
                use std::os::unix::fs::MetadataExt as _;
                Ok(Key {
                    dev: system::mount_of(Path::new(path)).map_err(failure)?.0,
                    ino: std::fs::metadata(path)?.ino(),
                })
            };
            programs::set_user(
                dir,
                &User {
                    uid: arg(1)?.parse()?,
                    data: key(arg(2)?)?,
                    run: key(arg(3)?)?,
                    data_path: arg(2)?.to_owned(),
                },
            )?;
        }
        other => return Err(format!("unknown command {other}").into()),
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn main() {}
