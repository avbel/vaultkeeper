//! Bridges the Slint `I18n` global to `vk-i18n`.

use crate::ui::I18n;

/// Wires a component's `I18n` global callbacks to `vk-i18n` and updates its revision counter.
///
/// Works for both `ComponentHandle` windows and `TrayIcon` (`SystemTrayIcon`, which exposes
/// `global::<I18n>()` without implementing `ComponentHandle`). Call after creating the component
/// and before showing it so initial bindings resolve to localized text.
pub fn bind(i18n: &I18n<'_>) {
    i18n.on_t(|_rev, key| vk_i18n::t(key.as_str()).into());
    i18n.on_t1(|_rev, key, name, value| {
        vk_i18n::t1(key.as_str(), name.as_str(), value.as_str()).into()
    });
    i18n.on_t2(|_rev, key, n1, v1, n2, v2| {
        vk_i18n::t2(
            key.as_str(),
            n1.as_str(),
            v1.as_str(),
            n2.as_str(),
            v2.as_str(),
        )
        .into()
    });
    i18n.on_t3(|_rev, key, n1, v1, n2, v2, n3, v3| {
        vk_i18n::t3(
            key.as_str(),
            n1.as_str(),
            v1.as_str(),
            n2.as_str(),
            v2.as_str(),
            n3.as_str(),
            v3.as_str(),
        )
        .into()
    });
    i18n.on_tn(|_rev, key, name, count| {
        vk_i18n::tn(key.as_str(), name.as_str(), i64::from(count)).into()
    });
    i18n.set_rev(vk_i18n::revision());
}
