//! The files `install` writes (linux-plan.md 4b). Paths are for an install by hand or through
//! Homebrew: units and the D-Bus policy under /etc, the activation file under /usr/local; polkit
//! reads actions from /usr/share only.

use vk_linux::bpf::{BUS_NAME, HELPER_PATH};

pub const LOAD_UNIT_PATH: &str = "/etc/systemd/system/vaultkeeper-bpf.service";
pub const DBUS_UNIT_PATH: &str = "/etc/systemd/system/vaultkeeper-bpf-dbus.service";
pub const DBUS_POLICY_PATH: &str = "/etc/dbus-1/system.d/io.github.avbel.VaultkeeperBpf.conf";
pub const DBUS_SERVICE_PATH: &str =
    "/usr/local/share/dbus-1/system-services/io.github.avbel.VaultkeeperBpf.service";
pub const POLKIT_POLICY_PATH: &str =
    "/usr/share/polkit-1/actions/io.github.avbel.vaultkeeper.policy";

pub const LOAD_UNIT: &str = "vaultkeeper-bpf.service";
pub const DBUS_UNIT: &str = "vaultkeeper-bpf-dbus.service";

pub const ACTION_ENROLL: &str = "io.github.avbel.vaultkeeper.bpf.enroll";
pub const ACTION_REGISTER: &str = "io.github.avbel.vaultkeeper.bpf.register";
pub const ACTION_QUICK_UNLOCK: &str = "io.github.avbel.vaultkeeper.quick-unlock";

/// Attaches the programs at boot, before anyone logs in; `stop` detaches them (recovery:
/// `systemctl stop vaultkeeper-bpf`, or `systemd.mask=vaultkeeper-bpf.service` at boot).
#[must_use]
pub fn load_unit() -> String {
    format!(
        "[Unit]
Description=Vaultkeeper BPF LSM protection
Documentation=https://github.com/avbel/vaultkeeper
After=local-fs.target sys-fs-bpf.mount
Before=systemd-user-sessions.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={HELPER_PATH} load
ExecStop={HELPER_PATH} unload

[Install]
WantedBy=multi-user.target
"
    )
}

/// The D-Bus service, started on demand: dbus-broker activates system services through systemd
/// units only.
#[must_use]
pub fn dbus_unit() -> String {
    format!(
        "[Unit]
Description=Vaultkeeper BPF helper (D-Bus)
Documentation=https://github.com/avbel/vaultkeeper

[Service]
Type=dbus
BusName={BUS_NAME}
ExecStart={HELPER_PATH} serve
NoNewPrivileges=yes
PrivateTmp=yes
"
    )
}

#[must_use]
pub fn dbus_service() -> String {
    format!(
        "[D-BUS Service]
Name={BUS_NAME}
Exec={HELPER_PATH} serve
User=root
SystemdService={DBUS_UNIT}
"
    )
}

#[must_use]
pub fn dbus_policy() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <policy user="root">
    <allow own="{BUS_NAME}"/>
  </policy>
  <policy context="default">
    <allow send_destination="{BUS_NAME}"/>
  </policy>
</busconfig>
"#
    )
}

/// Enrolment asks for the administrator once per session; registering the caller's own
/// directories needs nothing in the active session (the helper also requires the caller to be an
/// enrolled build); quick unlock (chain C7) asks for the user's own password.
#[must_use]
pub fn polkit_policy() -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <vendor>Vaultkeeper</vendor>
  <vendor_url>https://github.com/avbel/vaultkeeper</vendor_url>

  <action id="{ACTION_ENROLL}">
    <description>Let a Vaultkeeper version open its protected files</description>
    <message>Authentication is required to let this version of Vaultkeeper open its protected files</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
  </action>

  <action id="{ACTION_REGISTER}">
    <description>Protect your Vaultkeeper folders</description>
    <message>Authentication is required to protect your Vaultkeeper folders</message>
    <defaults>
      <allow_any>no</allow_any>
      <allow_inactive>no</allow_inactive>
      <allow_active>yes</allow_active>
    </defaults>
  </action>

  <action id="{ACTION_QUICK_UNLOCK}">
    <description>Unlock Vaultkeeper</description>
    <message>Authentication is required to unlock Vaultkeeper</message>
    <defaults>
      <allow_any>auth_self</allow_any>
      <allow_inactive>auth_self</allow_inactive>
      <allow_active>auth_self</allow_active>
    </defaults>
  </action>
</policyconfig>
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units_run_the_installed_helper() {
        assert!(load_unit().contains(&format!("ExecStart={HELPER_PATH} load")));
        assert!(load_unit().contains(&format!("ExecStop={HELPER_PATH} unload")));
        assert!(dbus_unit().contains(&format!("BusName={BUS_NAME}")));
        assert!(dbus_service().contains(&format!("SystemdService={DBUS_UNIT}")));
    }

    /// The copies in packaging/linux are what reviewers and packagers read; they must match.
    /// `VK_BLESS=1 cargo test -p vaultkeeper-bpf templates` rewrites them.
    #[test]
    fn packaging_copies_match() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/linux");
        for (name, contents) in [
            ("vaultkeeper-bpf.service", load_unit()),
            ("vaultkeeper-bpf-dbus.service", dbus_unit()),
            ("io.github.avbel.VaultkeeperBpf.conf", dbus_policy()),
            ("io.github.avbel.VaultkeeperBpf.service", dbus_service()),
            ("io.github.avbel.vaultkeeper.policy", polkit_policy()),
        ] {
            let path = dir.join(name);
            if std::env::var_os("VK_BLESS").is_some() {
                std::fs::write(&path, &contents).expect("write packaging copy");
            }
            let copy = std::fs::read_to_string(&path).unwrap_or_default();
            assert_eq!(copy, contents, "{name} differs; run with VK_BLESS=1");
        }
    }

    #[test]
    fn the_policy_names_every_action_with_its_default() {
        let policy = polkit_policy();
        for action in [ACTION_ENROLL, ACTION_REGISTER, ACTION_QUICK_UNLOCK] {
            assert!(
                policy.contains(&format!("<action id=\"{action}\">")),
                "{action}"
            );
        }
        assert!(policy.contains("<allow_active>auth_admin_keep</allow_active>"));
        assert!(dbus_policy().contains(&format!("<allow own=\"{BUS_NAME}\"/>")));
    }
}
