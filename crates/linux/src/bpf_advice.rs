//! What to do when the system cannot run the BPF protection yet: the kernel command line lacks
//! `bpf` in its LSM list, or the filesystem of the binary has no fs-verity. Texts per detected
//! distribution; the distribution only picks the text, the probes decide. Shared by the helper's
//! messages and the app's "bpf" row.

use crate::distro::Distro;

/// The LSM list of the supported systems with `bpf` added.
const LSM_OMARCHY: &str = "landlock,lockdown,yama,integrity,bpf";
const LSM_UBUNTU: &str = "landlock,lockdown,yama,integrity,apparmor,bpf";
const LSM_FEDORA: &str = "lockdown,capability,landlock,yama,selinux,bpf";

#[must_use]
pub fn lsm_fix(distro: Distro, current: &str) -> String {
    let current = current.trim();
    match distro {
        Distro::Omarchy => format!(
            "The kernel's LSM list ({current}) lacks bpf. Add it with a Limine drop-in, then reboot:\n\
             \x20 echo 'KERNEL_CMDLINE[default]+=\" lsm={LSM_OMARCHY}\"' | sudo tee /etc/limine-entry-tool.d/90-vaultkeeper.conf\n\
             \x20 sudo omarchy-refresh-limine\n\
             Then run this install again."
        ),
        Distro::Ubuntu => format!(
            "The kernel's LSM list ({current}) lacks bpf. Add lsm={LSM_UBUNTU} to \
             GRUB_CMDLINE_LINUX_DEFAULT in /etc/default/grub, then:\n\
             \x20 sudo update-grub\n\
             Reboot and run this install again."
        ),
        Distro::Fedora => format!(
            "The kernel's LSM list ({current}) lacks bpf. Add it, then reboot:\n\
             \x20 sudo grubby --update-kernel=ALL --args=\"lsm={LSM_FEDORA}\"\n\
             Then run this install again."
        ),
        Distro::OtherArch | Distro::Other => format!(
            "The kernel's LSM list ({current}) lacks bpf. Add bpf to the lsm= list on your boot \
             loader's kernel command line (keep the entries already there: lsm={current},bpf), \
             reboot, and run this install again."
        ),
    }
}

/// ext4 has fs-verity only with the `verity` feature, which the kernel picks up at mount time.
#[must_use]
pub fn ext4_fix(device: &str) -> String {
    format!(
        "The filesystem holding Vaultkeeper (ext4 on {device}) has no fs-verity. Turn it on, then \
         reboot:\n\
         \x20 sudo tune2fs -O verity {device}\n\
         Then run this install again. (btrfs, as on Fedora and Omarchy, needs nothing.)"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_system_gets_its_boot_loader_command() {
        assert!(lsm_fix(Distro::Omarchy, "x").contains("omarchy-refresh-limine"));
        assert!(lsm_fix(Distro::Ubuntu, "x").contains("update-grub"));
        assert!(lsm_fix(Distro::Fedora, "x").contains("grubby --update-kernel=ALL"));
        assert!(lsm_fix(Distro::Other, "landlock,yama\n").contains("lsm=landlock,yama,bpf"));
        assert!(ext4_fix("/dev/sda2").contains("tune2fs -O verity /dev/sda2"));
    }
}
