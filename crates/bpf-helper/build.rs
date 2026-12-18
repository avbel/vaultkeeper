//! Compiles bpf/vaultkeeper.bpf.c with clang and generates the libbpf-rs skeleton. Linux only:
//! the helper is an empty binary elsewhere, so the macOS and Windows checks skip clang.

fn main() {
    println!("cargo:rerun-if-changed=bpf/vaultkeeper.bpf.c");
    println!("cargo:rerun-if-changed=bpf/vmlinux.h");
    // The release signature names the target triple; the helper accepts only its own.
    println!(
        "cargo:rustc-env=VK_TARGET={}",
        std::env::var("TARGET").expect("cargo sets TARGET")
    );
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    #[cfg(target_os = "linux")]
    build();
}

#[cfg(target_os = "linux")]
fn build() {
    let out = std::path::PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR is set"));
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        _ => "x86",
    };
    libbpf_cargo::SkeletonBuilder::new()
        .source("bpf/vaultkeeper.bpf.c")
        .obj(out.join("vaultkeeper.bpf.o"))
        .clang_args([
            "-Ibpf".to_owned(),
            format!("-D__TARGET_ARCH_{arch}"),
            "-Wall".to_owned(),
            "-Werror".to_owned(),
        ])
        .build_and_generate(out.join("vaultkeeper.skel.rs"))
        .expect("bpf/vaultkeeper.bpf.c compiles");
}
