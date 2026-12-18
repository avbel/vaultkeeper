//! Loads the real programs. Root only, on a kernel with `bpf` in its LSM list, on a test
//! machine: `sudo -E cargo test -p vaultkeeper-bpf --test root -- --ignored`.
#![cfg(target_os = "linux")]

use std::path::Path;

use vaultkeeper_bpf::{
    programs,
    state::{Entry, State, Version},
};

#[test]
#[ignore = "needs root and the BPF LSM"]
fn programs_load_fill_their_maps_and_unload() {
    let dir = Path::new("/sys/fs/bpf/vaultkeeper-test");
    let mut state = State::default();
    state
        .enroll(Entry {
            digest: [7; 32],
            version: Some(Version(0, 9, 0)),
            enrolled_at: 1,
        })
        .expect("enroll");
    programs::load(dir, &state).expect("load");
    let result = std::panic::catch_unwind(|| {
        assert!(programs::loaded(dir));
        let (abi, generation, denials) = programs::status(dir).expect("status");
        assert_eq!((abi, generation, denials), (programs::ABI, 1, 0));
        assert!(programs::program_names(dir).len() >= 19);
        programs::set_enrolled(dir, &state.enrolled).expect("set enrolled");
        assert_eq!(programs::status(dir).expect("status").1, 2);
    });
    programs::unload(dir).expect("unload");
    assert!(!programs::loaded(dir));
    result.expect("checks");
}
