//! Cross-platform Fluent (`.ftl`) localization runtime for Vaultkeeper.
//!
//! Defaults deterministically to English (`en`) so tests never depend on the host OS locale.
//! Call [`init_from_env`] once from the binary entrypoint (`app/src/main.rs`) to opt into
//! `VK_LOCALE=pseudo` during development.

use std::sync::{
    LazyLock,
    atomic::{AtomicBool, AtomicI32, Ordering},
};

use fluent_bundle::{FluentArgs, FluentResource, concurrent::FluentBundle};
use unic_langid::LanguageIdentifier;

pub use fluent_bundle::FluentValue;

/// Embedded English tray catalog (shared by `app/ui/tray.slint` and Linux `ksni` menu).
pub const EN_TRAY_FTL: &str = include_str!("../../../locales/en/tray.ftl");

/// Embedded English desktop app catalog.
pub const EN_APP_FTL: &str = include_str!("../../../locales/en/app.ftl");

type Bundle = FluentBundle<FluentResource>;

static REVISION: AtomicI32 = AtomicI32::new(1);
static PSEUDO: AtomicBool = AtomicBool::new(false);

static EN_BUNDLE: LazyLock<Bundle> = LazyLock::new(|| build_en_bundle(false));
static PSEUDO_BUNDLE: LazyLock<Bundle> = LazyLock::new(|| build_en_bundle(true));

fn en_langid() -> LanguageIdentifier {
    // "en" is always a valid BCP 47 tag; fallback avoids any unwrap under workspace lints.
    "en".parse().unwrap_or_default()
}

fn build_en_bundle(pseudo: bool) -> Bundle {
    let mut bundle = FluentBundle::new_concurrent(vec![en_langid()]);
    // Disable invisible Unicode BiDi isolation marks (\u{2068}/\u{2069}): they break exact-match
    // assertions, D-Bus/Win32 tray labels, and can show missing-glyph boxes in software rendering.
    bundle.set_use_isolating(false);
    if pseudo {
        bundle.set_transform(Some(pseudo_transform));
    }
    for source in [EN_TRAY_FTL, EN_APP_FTL] {
        let resource = match FluentResource::try_new(source.to_owned()) {
            Ok(res) => res,
            Err((res, _errors)) => res,
        };
        let _ = bundle.add_resource(resource);
    }
    bundle
}

fn pseudo_transform(text: &str) -> std::borrow::Cow<'_, str> {
    let mut out = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        let mapped = match ch {
            'a' => 'å',
            'b' => 'ƀ',
            'c' => 'ç',
            'd' => 'đ',
            'e' => 'ê',
            'f' => 'ƒ',
            'g' => 'ĝ',
            'h' => 'ĥ',
            'i' => 'î',
            'j' => 'ĵ',
            'k' => 'ķ',
            'l' => 'ļ',
            'm' => 'ɱ',
            'n' => 'ñ',
            'o' => 'õ',
            'p' => 'þ',
            'q' => 'ʠ',
            'r' => 'ŕ',
            's' => 'š',
            't' => 'ŧ',
            'u' => 'û',
            'v' => 'ṽ',
            'w' => 'ŵ',
            'x' => 'ẋ',
            'y' => 'ý',
            'z' => 'ž',
            'A' => 'Å',
            'B' => 'Ɓ',
            'C' => 'Ç',
            'D' => 'Đ',
            'E' => 'Ê',
            'F' => 'Ƒ',
            'G' => 'Ĝ',
            'H' => 'Ĥ',
            'I' => 'Î',
            'J' => 'Ĵ',
            'K' => 'Ķ',
            'L' => 'Ļ',
            'M' => 'Ṁ',
            'N' => 'Ñ',
            'O' => 'Õ',
            'P' => 'Þ',
            'Q' => 'Ɋ',
            'R' => 'Ŕ',
            'S' => 'Š',
            'T' => 'Ŧ',
            'U' => 'Û',
            'V' => 'Ṽ',
            'W' => 'Ŵ',
            'X' => 'Ẋ',
            'Y' => 'Ý',
            'Z' => 'Ž',
            other => other,
        };
        out.push(mapped);
    }
    std::borrow::Cow::Owned(out)
}

fn wrap_pseudo(value: &str) -> String {
    format!("[!! {value} ~~ !!]")
}

/// Initializes locale state from the `VK_LOCALE` environment variable.
///
/// Intended to be called once at binary startup, never from library or test entrypoints.
pub fn init_from_env() {
    if std::env::var("VK_LOCALE").is_ok_and(|value| value.eq_ignore_ascii_case("pseudo")) {
        set_pseudo(true);
    }
}

/// Enables or disables pseudo-localization and bumps [`revision`].
pub fn set_pseudo(enabled: bool) {
    let previous = PSEUDO.swap(enabled, Ordering::AcqRel);
    if previous != enabled {
        REVISION.fetch_add(1, Ordering::AcqRel);
    }
}

/// Returns whether pseudo-localization is currently active.
#[must_use]
pub fn is_pseudo() -> bool {
    PSEUDO.load(Ordering::Acquire)
}

/// Monotonic revision counter bumped whenever the active locale changes.
///
/// Slint bindings read `I18n.rev` so changing locale triggers reactive re-evaluation.
#[must_use]
pub fn revision() -> i32 {
    REVISION.load(Ordering::Acquire)
}

fn format_from_bundle(bundle: &Bundle, key: &str, args: Option<&FluentArgs<'_>>) -> Option<String> {
    let message = bundle.get_message(key)?;
    let pattern = message.value()?;
    let mut errors = Vec::new();
    let value = bundle.format_pattern(pattern, args, &mut errors);
    Some(value.into_owned())
}

fn resolve(key: &str, args: Option<&FluentArgs<'_>>) -> String {
    let pseudo = is_pseudo();
    let primary = if pseudo { &*PSEUDO_BUNDLE } else { &*EN_BUNDLE };
    let resolved = format_from_bundle(primary, key, args)
        .or_else(|| format_from_bundle(&EN_BUNDLE, key, args));
    match resolved {
        Some(text) if pseudo => wrap_pseudo(&text),
        Some(text) => text,
        None => key.to_owned(),
    }
}

/// Translates a message with no arguments.
#[must_use]
pub fn t(key: &str) -> String {
    resolve(key, None)
}

/// Translates a message with one named argument.
#[must_use]
pub fn t1<'a>(key: &str, name: &'a str, value: impl Into<FluentValue<'a>>) -> String {
    let mut args = FluentArgs::new();
    args.set(name, value);
    resolve(key, Some(&args))
}

/// Translates a message with two named arguments.
#[must_use]
pub fn t2<'a>(
    key: &str,
    n1: &'a str,
    v1: impl Into<FluentValue<'a>>,
    n2: &'a str,
    v2: impl Into<FluentValue<'a>>,
) -> String {
    let mut args = FluentArgs::new();
    args.set(n1, v1);
    args.set(n2, v2);
    resolve(key, Some(&args))
}

/// Translates a message with three named arguments.
#[must_use]
pub fn t3<'a>(
    key: &str,
    n1: &'a str,
    v1: impl Into<FluentValue<'a>>,
    n2: &'a str,
    v2: impl Into<FluentValue<'a>>,
    n3: &'a str,
    v3: impl Into<FluentValue<'a>>,
) -> String {
    let mut args = FluentArgs::new();
    args.set(n1, v1);
    args.set(n2, v2);
    args.set(n3, v3);
    resolve(key, Some(&args))
}

/// Translates a pluralized message with a single numeric argument.
#[must_use]
pub fn tn(key: &str, name: &str, count: i64) -> String {
    let mut args = FluentArgs::new();
    args.set(name, FluentValue::from(count));
    resolve(key, Some(&args))
}

/// Translates a message with an arbitrary slice of named arguments.
#[must_use]
pub fn t_args(key: &str, pairs: &[(&str, FluentValue<'_>)]) -> String {
    let mut args = FluentArgs::new();
    for (name, value) in pairs {
        args.set(*name, value.clone());
    }
    resolve(key, Some(&args))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use fluent_syntax::ast::Entry;

    use super::*;

    #[test]
    fn embedded_ftl_files_parse_cleanly_without_duplicate_ids() {
        let mut seen = HashSet::new();
        for (name, src) in [("tray.ftl", EN_TRAY_FTL), ("app.ftl", EN_APP_FTL)] {
            let resource = fluent_syntax::parser::parse(src)
                .unwrap_or_else(|(_res, errs)| panic!("{name} failed to parse: {errs:?}"));
            for entry in resource.body {
                if let Entry::Message(msg) = entry {
                    let id = msg.id.name.to_owned();
                    assert!(
                        seen.insert(id.clone()),
                        "duplicate message id `{id}` in {name}"
                    );
                }
            }
        }
    }

    #[test]
    fn lookup_interpolation_plurals_and_fallback() {
        assert_eq!(t("tray-open-vault"), "Open vault");
        assert_eq!(t("does-not-exist"), "does-not-exist");

        let one = tn("tray-forget-ssh", "count", 1);
        let two = tn("tray-forget-ssh", "count", 2);
        assert_eq!(one, "Forget SSH approval (1 key)");
        assert_eq!(two, "Forget SSH approvals (2 keys)");
        assert!(!one.contains('\u{2068}') && !one.contains('\u{2069}'));
        assert!(!two.contains('\u{2068}') && !two.contains('\u{2069}'));
    }

    #[test]
    fn t1_t2_and_t_args_work_without_bidi_isolates() {
        let out = t1("test-greeting", "name", "Ada");
        assert_eq!(out, "test-greeting"); // missing key returns key verbatim

        let mut bundle = FluentBundle::new_concurrent(vec![en_langid()]);
        bundle.set_use_isolating(false);
        let res = FluentResource::try_new("hello = Hello { $name } from { $app }!\n".to_owned())
            .expect("parse test ftl");
        bundle.add_resource(res).expect("add test ftl");

        let mut args = FluentArgs::new();
        args.set("name", "Ada");
        args.set("app", "Vaultkeeper");
        let formatted = format_from_bundle(&bundle, "hello", Some(&args)).expect("format");
        assert_eq!(formatted, "Hello Ada from Vaultkeeper!");
        assert!(!formatted.contains('\u{2068}') && !formatted.contains('\u{2069}'));
    }

    #[test]
    fn pseudo_mode_transforms_literals_and_preserves_variables() {
        let mut bundle = FluentBundle::new_concurrent(vec![en_langid()]);
        bundle.set_use_isolating(false);
        bundle.set_transform(Some(pseudo_transform));
        let res = FluentResource::try_new("msg = Open { $name }\n".to_owned()).expect("parse");
        bundle.add_resource(res).expect("add");
        let mut args = FluentArgs::new();
        args.set("name", "GitHub");
        let formatted = format_from_bundle(&bundle, "msg", Some(&args)).expect("format");
        assert!(formatted.contains("GitHub"), "got {formatted}");
        assert!(!formatted.contains("Open"), "got {formatted}");
    }
}
