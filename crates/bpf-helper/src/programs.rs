//! Loading, pinning and unloading the LSM programs, and writing their maps. The programs stay
//! attached after the loader exits because their links are pinned under [`PIN_DIR`]; removing
//! the pins detaches them (fail-open).

use std::{
    fs,
    mem::MaybeUninit,
    os::unix::fs::DirBuilderExt as _,
    path::{Path, PathBuf},
};

use crate::state::{Entry, Key, State, User};
use libbpf_rs::{
    MapCore as _, MapFlags, MapHandle,
    skel::{OpenSkel as _, Skel as _, SkelBuilder as _},
};

#[allow(
    clippy::pedantic,
    clippy::nursery,
    clippy::all,
    clippy::restriction,
    unsafe_op_in_unsafe_fn
)]
mod skel {
    include!(concat!(env!("OUT_DIR"), "/vaultkeeper.skel.rs"));
}

/// Where the links and maps are pinned.
pub const PIN_DIR: &str = "/sys/fs/bpf/vaultkeeper";
/// The program ABI (`VK_ABI` in the C source); bumped when a map layout changes.
pub const ABI: u32 = 1;

const MAPS: [&str; 3] = ["enrolled", "prefixes", "status"];

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("BPF: {0}")]
    Bpf(#[from] libbpf_rs::Error),
    #[error("{0}")]
    Io(#[from] std::io::Error),
    #[error("the programs are not loaded (no pins under {PIN_DIR})")]
    NotLoaded,
}

pub type Result<T> = std::result::Result<T, Error>;

/// Flag of a build enrolled with `--unsigned` (`enrolled_value.flags`).
pub const FLAG_UNSIGNED: u32 = 1;

fn enrolled_value(entry: &Entry) -> [u8; 16] {
    let mut value = [0; 16];
    let (version, flags) = entry
        .version
        .map_or((0, FLAG_UNSIGNED), |version| (version.packed(), 0));
    value[..4].copy_from_slice(&version.to_ne_bytes());
    value[4..8].copy_from_slice(&flags.to_ne_bytes());
    value[8..].copy_from_slice(&entry.enrolled_at.to_ne_bytes());
    value
}

fn write_key(key: Key, out: &mut [u8]) {
    out[..4].copy_from_slice(&key.dev.to_ne_bytes());
    out[8..16].copy_from_slice(&key.ino.to_ne_bytes());
}

/// `struct roots`: the data dir's key, then the runtime dir's.
fn roots_value(user: &User) -> [u8; 32] {
    let mut value = [0; 32];
    write_key(user.data, &mut value[..16]);
    write_key(user.run, &mut value[16..]);
    value
}

fn pin(dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}

/// Whether the programs are loaded (their status map is pinned).
#[must_use]
pub fn loaded(dir: &Path) -> bool {
    pin(dir, "status").exists()
}

/// Loads and attaches every program, pins links and maps under `dir`, and fills the maps.
/// Anything pinned before is removed first, so a reload never leaves two generations attached.
pub fn load(dir: &Path, state: &State) -> Result<()> {
    unload(dir)?;
    let mut object = MaybeUninit::uninit();
    let open = skel::VaultkeeperSkelBuilder::default().open(&mut object)?;
    let mut skel = open.load()?;
    fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(dir)?;
    let result = (|| -> Result<()> {
        skel.maps.enrolled.pin(pin(dir, "enrolled"))?;
        skel.maps.prefixes.pin(pin(dir, "prefixes"))?;
        skel.maps.status.pin(pin(dir, "status"))?;
        for entry in &state.enrolled {
            skel.maps
                .enrolled
                .update(&entry.digest, &enrolled_value(entry), MapFlags::ANY)?;
        }
        for user in &state.users {
            skel.maps.prefixes.update(
                &user.uid.to_ne_bytes(),
                &roots_value(user),
                MapFlags::ANY,
            )?;
        }
        write_status(&skel.maps.status, 1)?;
        for program in skel.object_mut().progs_mut() {
            let name = program.name().to_string_lossy().into_owned();
            let mut link = program.attach_lsm()?;
            link.pin(pin(dir, &format!("link_{name}")))?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = unload(dir);
    }
    result
}

fn write_status(map: &dyn libbpf_rs::MapCore, generation: u32) -> Result<()> {
    let mut value = [0_u8; 16];
    value[..4].copy_from_slice(&ABI.to_ne_bytes());
    value[4..8].copy_from_slice(&generation.to_ne_bytes());
    map.update(&0_u32.to_ne_bytes(), &value, MapFlags::ANY)?;
    Ok(())
}

/// Removes every pin under `dir`: the links detach and the maps go with the last reference.
pub fn unload(dir: &Path) -> Result<()> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    for entry in entries {
        fs::remove_file(entry?.path())?;
    }
    fs::remove_dir(dir)?;
    Ok(())
}

fn handle(dir: &Path, name: &str) -> Result<MapHandle> {
    if !loaded(dir) {
        return Err(Error::NotLoaded);
    }
    Ok(MapHandle::from_pinned_path(pin(dir, name))?)
}

/// The status counters: (abi, generation, denials).
pub fn status(dir: &Path) -> Result<(u32, u32, u64)> {
    let map = handle(dir, "status")?;
    let value = map
        .lookup(&0_u32.to_ne_bytes(), MapFlags::ANY)?
        .unwrap_or_default();
    let word = |range: std::ops::Range<usize>| value.get(range).unwrap_or(&[]).to_vec();
    let abi = u32::from_ne_bytes(word(0..4).try_into().unwrap_or([0; 4]));
    let generation = u32::from_ne_bytes(word(4..8).try_into().unwrap_or([0; 4]));
    let denials = u64::from_ne_bytes(word(8..16).try_into().unwrap_or([0; 8]));
    Ok((abi, generation, denials))
}

/// Makes running tasks measure themselves again (after an enrolment change).
fn bump_generation(dir: &Path) -> Result<()> {
    let (_, generation, denials) = status(dir)?;
    let map = handle(dir, "status")?;
    let mut value = [0_u8; 16];
    value[..4].copy_from_slice(&ABI.to_ne_bytes());
    // Never 0, the generation of a fresh verdict.
    let next = match generation.wrapping_add(1) {
        0 => 1,
        next => next,
    };
    value[4..8].copy_from_slice(&next.to_ne_bytes());
    value[8..].copy_from_slice(&denials.to_ne_bytes());
    map.update(&0_u32.to_ne_bytes(), &value, MapFlags::ANY)?;
    Ok(())
}

/// Replaces the enrolled set in the loaded maps.
pub fn set_enrolled(dir: &Path, enrolled: &[Entry]) -> Result<()> {
    let map = handle(dir, "enrolled")?;
    let keys: Vec<Vec<u8>> = map.keys().collect();
    for key in keys {
        if !enrolled.iter().any(|entry| entry.digest[..] == key[..]) {
            map.delete(&key)?;
        }
    }
    for entry in enrolled {
        map.update(&entry.digest, &enrolled_value(entry), MapFlags::ANY)?;
    }
    bump_generation(dir)
}

/// Sets or replaces one user's protected directories.
pub fn set_user(dir: &Path, user: &User) -> Result<()> {
    let map = handle(dir, "prefixes")?;
    map.update(&user.uid.to_ne_bytes(), &roots_value(user), MapFlags::ANY)?;
    Ok(())
}

pub fn remove_user(dir: &Path, uid: u32) -> Result<()> {
    let map = handle(dir, "prefixes")?;
    match map.delete(&uid.to_ne_bytes()) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == libbpf_rs::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Names of the programs in the object, for `verify`.
#[must_use]
pub fn program_names(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .map(|entries| {
            let mut names: Vec<String> = entries
                .filter_map(|entry| {
                    let name = entry.ok()?.file_name().into_string().ok()?;
                    name.strip_prefix("link_").map(str::to_owned)
                })
                .collect();
            names.sort();
            names
        })
        .unwrap_or_default()
}

/// The maps every load pins, for `verify`.
#[must_use]
pub const fn map_names() -> [&'static str; 3] {
    MAPS
}
