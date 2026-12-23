//! The language is process-wide, so switching it is tested in a process of its own.

use vk_i18n::{active_code, msg, revision, set_language, t};

#[test]
fn switching_changes_every_lookup_and_bumps_the_revision() {
    assert_eq!(active_code(), "en", "English until `init` asks the system");
    let kept = msg("tray-open-vault");
    let before = revision();

    assert!(set_language(Some("pseudo")));
    assert_eq!(revision(), before + 1);
    assert!(t("tray-open-vault").starts_with("[!! "));
    assert_eq!(kept.to_string(), t("tray-open-vault"));
    assert_eq!(kept.english(), "Open vault");

    assert!(!set_language(Some("pseudo")), "already shown");
    assert_eq!(revision(), before + 1);

    assert!(set_language(Some("xx")), "an unknown code means System");
    assert_eq!(active_code(), "en");
    assert!(!set_language(None));
    assert_eq!(kept.to_string(), "Open vault");
}
