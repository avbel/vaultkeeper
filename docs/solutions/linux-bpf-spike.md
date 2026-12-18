# BPF LSM spike (linux-plan.md 4a)

Programs: `crates/bpf-helper/bpf/vaultkeeper.bpf.c`. Loader: `crates/bpf-helper/examples/spike.rs` (also the helper's `programs` module).
Run the example as root on a test machine only: `cargo build -p vaultkeeper-bpf --examples`, then `sudo target/debug/examples/spike load | enroll <exe…> | register <uid> <data dir> <runtime dir> | status | unload`.

## Design changes the spike made (2026-12-17)

These replace parts of linux-ideas.md §12.3; the advisor review of that section found the gaps.

- **Protected places are inodes, not paths.** `prefixes[uid]` holds `{s_dev, i_ino}` of the data dir and the runtime dir; hooks walk `dentry->d_parent` (at most 12 levels). The path design was bypassed by `unshare -Urm` + a bind mount of the data dir, and by renaming an ancestor (`~/.local`); neither changes the dentries. No `bpf_path_d_path` on the hot path. `s_dev` is the superblock device from /proc/self/mountinfo, not `stat`'s `st_dev` (btrfs reports the subvolume's anonymous device there).
- **Hooks:** `file_open`, `path_{unlink,rmdir,mkdir,mknod,symlink,link,rename,truncate,chmod,chown}`; `path_mknod` also covers socket squatting (a Unix bind creates the socket inode through it), so `socket_bind` is gone. `unix_stream_connect` (listener inode under the runtime dir, `ssh-agent.sock` exempt), `ptrace_access_check` (attach mode only: read mode is what xdg-desktop-portal uses on `/proc/<pid>/root`, and the daemon's non-dumpable flag covers it), `task_kill`, `task_setrlimit` (prlimit), `bprm_committed_creds`, `task_alloc`, `mmap_file`, `file_mprotect`.
- **Code injection:** a Vaultkeeper task may map executable code only from files of root that only root can write (not on FUSE) or from enrolled files. `LD_PRELOAD`/`LD_AUDIT`/`LD_LIBRARY_PATH` libraries and user-installed GPU or Vulkan layers are refused; ld.so ignores the refused preload, and the task stays trusted (the code never ran).
- **Exec under a tracer or a seccomp user-notification filter** gives an untrusted verdict (the tracer was attached before the process became Vaultkeeper; a notifier can answer `getrandom`/`open` with chosen data).
- **Verdicts:** task storage, set at exec, copied to new tasks in `task_alloc`, measured lazily by a task in its own hooks; a `generation` counter in `status` re-measures after an enrolment change.
- **Never measure another task.** `bpf_get_task_exe_file` takes the task's `alloc_lock`; `ptrace_may_access` and `do_prlimit` hold that lock around their hooks. Measuring the target there spins the CPU forever (it happened on the dev host: soft lockup, reboot). Hooks about another task read only cached verdicts, for the caller too in those two hooks (two Vaultkeeper processes checking each other would take the locks in opposite orders).
- **Kernel 6.12 specifics:** `bpf_dynptr_from_mem` takes map memory only (the digest buffer is the calling task's task storage; per-CPU memory could be reused by a task that preempts it); `vma->vm_file` in `file_mprotect` is untrusted, so mprotect allows only root's code to gain exec; `task_kill`'s `cred` is not NULL for an ordinary `kill()`.
- **Status for unprivileged processes** comes from a root-written status file and the D-Bus `Status()`, not pinned maps (pins are 0600; `unprivileged_bpf_disabled` is 2 on Debian).

## Results

### Dev host: Debian 13, kernel 6.12.122 (cloud VM, lockdown none, no Secure Boot)

Root on ext4 without `verity`; tests on a loop-mounted ext4 made with `mkfs.ext4 -O verity`. Stand-ins for Vaultkeeper: copies of `cat` and `python3` with verity enabled and enrolled.

| Check | Result |
|---|---|
| Load and attach all 19 programs | ok (verifier accepts; kfuncs `bpf_get_task_exe_file`, `bpf_put_file`, `bpf_path_d_path`, `bpf_get_fsverity_digest` present) |
| `FS_IOC_ENABLE_VERITY` on the root ext4 | `EOPNOTSUPP` (no `verity` feature), as expected |
| `cat` of a data file as the user | denied (`EPERM`); enrolled stand-in and root read it |
| `ls`, `ln` (hard link out), `mv` of a file and of the data dir, `rm`, `chmod`, `touch` inside | denied |
| `unshare -Urm` + bind mount of the data dir, then `cat` | denied |
| `strace` of the enrolled binary | runs, but the traced process is untrusted: data file denied |
| seccomp `SECCOMP_RET_USER_NOTIF` filter, then exec of the enrolled binary | untrusted: denied |
| `LD_PRELOAD` of a user-owned `.so` into the enrolled binary | mapping refused, ld.so ignores the preload, the binary still reads its file; the constructor never runs |
| `socat` to `cli.sock` | denied; to `ssh-agent.sock` allowed; enrolled client allowed |
| A plain process binding a socket in the runtime dir | denied |
| `gdb -p`, `/proc/<pid>/mem`, `prlimit --core` on the enrolled process | denied |
| `kill -STOP`, `pkill`, `tgkill` of a thread | denied; `systemctl --user stop` of a unit running it and root's `kill -9` work |
| A process started before the programs were loaded | recognised on its first own access; its threads protected |
| `openat` latency, 1 M opens (ns/open, with → without programs) | `/etc/passwd` 6404 → 5737; a file in `$HOME` 6193 → 5863; 9 levels deep on the loop fs 7976 → 6872; enrolled process opening its data file 7797. Single runs on a noisy cloud VM: under about 1 µs per open, within its noise |

### VMs (to be run by the user, checklist §13)

- [ ] `vm-fedora-gnome`, btrfs, Secure Boot **on** (lockdown integrity): load/attach result
- [ ] `vm-fedora-gnome`, Secure Boot **off**
- [ ] `vm-kubuntu` (ext4): `EOPNOTSUPP` until `tune2fs -O verity` + reboot, then the table above
- [ ] `vm-omarchy` (btrfs under LUKS, `linux-omarchy` 7.2): the table above; then `linux-lts` and `linux-hardened` through `omarchy kernel set`: which kfuncs or LSM entries disappear
- [ ] Each VM: the Homebrew prefix path, and whether `brew install` changes the binary (`fsverity digest` of the installed file vs the release artifact; `readelf -l` interpreter): a changed file cannot match the signed digest
- [ ] Each VM: Slint/winit/Mesa start of the real app with the programs loaded (no mapping refusals in `journalctl -k`); MDWE with Mesa (decision 11)
- [ ] `openat` latency as above on real hardware

## How 4b–4d were built, and where they differ from the plan (2026-12-17)

- **Helper** (`crates/bpf-helper`, binary `vaultkeeper-bpf`): `install [--unsigned] [path] | update | enroll [--unsigned] <path> | verify | uninstall | load | unload | status | serve`. Root state lives in `/var/lib/vaultkeeper-bpf/state` (enrolled digests and registered users); `load` refills the maps from it at boot. `/run/vaultkeeper-bpf/status` is the world-readable status the app reads. The pinned maps stay root-only.
- **Enrolment order:** the helper computes the fs-verity digest in user space (`verity_digest.rs`, tested against fsverity-utils), checks the release signature, and only then turns verity on (on the same descriptor) and compares with `FS_IOC_MEASURE_VERITY`. So root never makes an arbitrary file read-only because a caller asked.
- **Signed digest:** the signed content is the line `fsverity digest --compact` prints (`<hex>\n`), and the trusted comment is `vaultkeeper <version> <triple> fsverity`. The helper checks the triple and uses the version for ordering; it does not run the binary to ask its `--version`.
- **Enrolment rules:** the new release and the newest one below it stay enrolled, older ones are dropped, and a downgrade is refused. A new `--unsigned` build replaces the previous unsigned one.
- **D-Bus** `io.github.avbel.VaultkeeperBpf1`:
  - `Enroll(path)` needs polkit `…bpf.enroll` (auth_admin_keep). The file must belong to the caller or root and be writable by no one else.
  - `Register(data_dir, runtime_dir)` works only for a caller whose `/proc/<pid>/exe` is enrolled, checked through the bus's pidfd. The run dir must be `/run/user/<uid>/vaultkeeper`, and both dirs must be mode 700 and owned by the caller. It needs `…bpf.register`; a changed data dir needs `…bpf.enroll`.
  - `Status()` returns the status file.
  - The service exits after 60 s idle. dbus-broker activates only through systemd, so the activation file names `SystemdService=vaultkeeper-bpf-dbus.service`.
- **After the review** (Fable, medium effort; findings fixed):
  - Inode keys are not trusted across boots. `load` takes the data dir's key again from its path (still owned by the user, mode 700), and the runtime dir stays unprotected until the daemon registers it after login.
  - A moved data dir is decided by path and needs `…bpf.enroll`.
  - The first registration must name a folder called `vaultkeeper`. The Register caller check stays advisory, because a program can send the call and then exec an enrolled build.
  - State writes hold an `flock`.
  - `serve` stays up while a call waits on polkit.
  - The canary runs `cat` with `LC_ALL=C`.
  - The startup enrol prompt comes once per build and login session (a mark in `$XDG_RUNTIME_DIR`). An enrolled build that is refused (traced, or under a seccomp supervisor) is told so instead.
  - `security install` uses the shipped helper and always names the binary.
  - `is_hardened()` re-reads the status file, so it no longer counts a stopped protection.
- **Not static musl:** the helper links libelf and zlib dynamically. Debian's libelf-dev has no static archive, and vendoring elfutils needs autotools in CI. `packaging/linux/allowed-libs.txt` now lists `libelf.so.1` and `libz.so.1`; the Homebrew formula's runtime packages need them too.
- **`vmlinux.h`** is this host's Debian 6.12 dump, not Fedora 45's. CO-RE relocates field offsets, but a kfunc missing on another kernel only shows when `load` fails there.
- **App:**
  - The daemon registers its folders over the system bus before its security report. The report's "bpf" row runs the probe (LSM list → status file → own digest → canary `/bin/cat data_dir/.canary` expecting EPERM).
  - A Re-check under Landlock cannot run `cat`, so it keeps the startup verdict.
  - A build the protection refuses (typically after an upgrade) is caught before anything reads the data dir. The daemon start then asks to enrol it (polkit dialog); the CLI prints the commands and exits 78.
  - `vaultkeeper security install|verify|uninstall` run the helper as root or print the sudo command. `security enroll` calls `Enroll`.
  - Settings shows "Enroll…" for a not-enrolled build and "Install…" (copies the command) otherwise.
  - `is_hardened()` also holds when the daemon found the protection active.
- **`ensure_private_dir`** no longer chmods a directory whose mode is already 0700. The gate refuses even a no-op chmod from an unknown build, which hid the explanation behind a bare EPERM.
- **Unload is not instant:** after `unload` removes the pins, the links detach a moment later. A command right after `systemctl stop vaultkeeper-bpf` may still be refused once.

### Checked on the dev host
- The helper CLI: load, a signed enrol refused for lack of a signature, unsigned enrol, status, verify, exit codes.
- D-Bus on the real system bus:
  - Status works.
  - Register from a non-enrolled caller is refused ("only an enrolled …").
  - From an enrolled caller it reaches polkit, which refuses without a login session.
  - A bad run dir gets its own message.
  - Enroll needs admin.
  - `serve` exits when idle.
- The app's probe: Off before registration, Active after it, `ls` of the data dir refused. A non-enrolled build gets the explanation (exit 78) and the Enroll row.
- The release signature: `sign-update-asset.sh` with the fsverity comment verifies with `vk_release_sig::verify`, and a changed digest fails. `bundle-linux.sh` lays out `libexec/vaultkeeper-bpf` and the digest, and refuses a digest that no longer matches the binary.
- Not checked here: Register succeeding through polkit (needs a graphical session; the gate itself was proven in 4a through direct map writes), the polkit dialog, and Homebrew or rpm changing the binary after signing (brp-strip, patchelf) — VM checklist §12/§13.

## Open points

- The whole binary is trusted in every role (daemon, UI, CLI, browser host), and anyone can run it with any arguments; only the daemon needs the data dir. A separate daemon executable with its own digest class would shrink that (advisor finding; a design change, not part of 4a–4d).
- A hard link made before the helper was installed keeps a second name outside the data dir. `verify` reports files in the data dir with more than one link.
- Packages: every Linux package ships the helper. The deb, rpm and PKGBUILD install /usr/libexec/vaultkeeper/vaultkeeper-bpf and /usr/share/vaultkeeper/vaultkeeper.verity(.minisig); the tarball (and so Homebrew) uses libexec/ and share/ inside its folder.
- The release key (2026-12-18): the public half is `RELEASE_PUBLIC_KEY_HEX` in `crates/release-sig`; the private half is the `UPDATE_SIGNING_KEY` secret, which `scripts/check-signing-key.sh` checks against it in every release.
