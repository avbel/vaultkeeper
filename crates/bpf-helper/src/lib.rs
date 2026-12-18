//! The root helper behind Vaultkeeper's BPF LSM protection (linux-plan.md 4b): it loads the
//! programs of `bpf/vaultkeeper.bpf.c`, keeps their maps, and enrols release builds.
//! Everything that needs the kernel is Linux-only; argument parsing, state, templates and texts
//! are portable so they test on every host.

pub mod cli;
#[cfg(target_os = "linux")]
pub mod programs;
#[cfg(target_os = "linux")]
pub mod service;
pub mod state;
#[cfg(target_os = "linux")]
pub mod system;
pub mod templates;
pub mod verity_digest;
