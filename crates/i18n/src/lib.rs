//! Cross-platform Fluent (`.ftl`) localization runtime for Vaultkeeper.
//!
//! The language is process-wide and can change while windows are open: [`set_language`] switches
//! it and bumps [`revision`], and a [`Message`] kept instead of its text can be shown again in the
//! new language. Until the binary entrypoint calls [`init`], "System" means English, so tests never
//! depend on the host OS locale.

mod message;

use std::sync::{
    OnceLock,
    atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering},
};

use fluent_bundle::{FluentArgs, FluentResource, concurrent::FluentBundle};
use unic_langid::LanguageIdentifier;

pub use fluent_bundle::FluentValue;
pub use message::{Arg, Message, msg};

/// A language the app ships.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Locale {
    /// BCP 47 tag, stored in the settings file and named like the directory in `locales/`.
    pub code: &'static str,
    /// The language's own name, so its speakers find it whatever the current language is.
    pub name: &'static str,
    /// A native speaker has checked the text. Settings warns about a machine translation otherwise.
    pub verified: bool,
    tray: &'static str,
    app: &'static str,
}

macro_rules! locale {
    ($code:literal, $name:literal) => {
        locale!($code, $name, verified: false)
    };
    ($code:literal, $name:literal, verified: $verified:literal) => {
        Locale {
            code: $code,
            name: $name,
            verified: $verified,
            tray: include_str!(concat!("../../../locales/", $code, "/tray.ftl")),
            app: include_str!(concat!("../../../locales/", $code, "/app.ftl")),
        }
    };
}

/// Every shipped language. English comes first: it is the fallback for a missing message.
pub const LOCALES: &[Locale] = &[
    locale!("en", "English", verified: true),
    locale!("de", "Deutsch"),
    locale!("es", "Español"),
    locale!("fr", "Français"),
    locale!("pt", "Português"),
    locale!("ru", "Русский", verified: true),
];

/// English with accented letters inside `[!! … ~~ !!]`: shows untranslated text and layouts too
/// tight for longer languages. Offered in debug builds only.
pub const PSEUDO: Locale = Locale {
    code: "pseudo",
    name: "Pseudo",
    ..LOCALES[ENGLISH]
};

const ENGLISH: usize = 0;
const PSEUDO_INDEX: usize = LOCALES.len();

type Bundle = FluentBundle<FluentResource>;

static BUNDLES: [OnceLock<Bundle>; LOCALES.len() + 1] =
    [const { OnceLock::new() }; LOCALES.len() + 1];
static REVISION: AtomicI32 = AtomicI32::new(1);
static ACTIVE: AtomicUsize = AtomicUsize::new(ENGLISH);
/// What "System" stands for; the operating system is asked once, by [`init`].
static SYSTEM: AtomicUsize = AtomicUsize::new(ENGLISH);
/// `VK_LOCALE` chose the language, so the setting does not change it.
static FORCED: AtomicBool = AtomicBool::new(false);

fn bundle(index: usize) -> &'static Bundle {
    BUNDLES[index].get_or_init(|| build_bundle(LOCALES.get(index).unwrap_or(&PSEUDO)))
}

fn build_bundle(locale: &Locale) -> Bundle {
    let pseudo = locale.code == PSEUDO.code;
    // "en" is always a valid BCP 47 tag; the default avoids any unwrap under workspace lints.
    let tag = if pseudo {
        LOCALES[ENGLISH].code
    } else {
        locale.code
    };
    let mut bundle = FluentBundle::new_concurrent(vec![tag.parse().unwrap_or_default()]);
    // Disable invisible Unicode BiDi isolation marks (\u{2068}/\u{2069}): they break exact-match
    // assertions, D-Bus/Win32 tray labels, and can show missing-glyph boxes in software rendering.
    bundle.set_use_isolating(false);
    if pseudo {
        bundle.set_transform(Some(pseudo_transform));
    }
    for source in [locale.tray, locale.app] {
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

/// Asks the operating system for its language and honours `VK_LOCALE=<code>`.
///
/// Intended to be called once at binary startup, never from library or test entrypoints.
pub fn init() {
    let system = match_locale(sys_locale::get_locales(), LOCALES);
    SYSTEM.store(system, Ordering::Release);
    let forced = std::env::var("VK_LOCALE")
        .ok()
        .and_then(|code| index_of(&code));
    FORCED.store(forced.is_some(), Ordering::Release);
    activate(forced.unwrap_or(system));
}

/// The languages to choose from, in the order Settings lists them.
pub fn choices() -> impl Iterator<Item = &'static Locale> {
    LOCALES
        .iter()
        .chain(cfg!(debug_assertions).then_some(&PSEUDO))
}

fn index_of(code: &str) -> Option<usize> {
    choices().position(|locale| locale.code.eq_ignore_ascii_case(code))
}

/// Switches to the language with this code, or to the system's for `None` and for a code this
/// build does not ship. Returns whether the shown language changed.
pub fn set_language(code: Option<&str>) -> bool {
    if FORCED.load(Ordering::Acquire) {
        return false;
    }
    activate(
        code.and_then(index_of)
            .unwrap_or_else(|| SYSTEM.load(Ordering::Acquire)),
    )
}

fn activate(index: usize) -> bool {
    let changed = ACTIVE.swap(index, Ordering::AcqRel) != index;
    if changed {
        REVISION.fetch_add(1, Ordering::AcqRel);
    }
    changed
}

/// The code of the language texts are shown in now.
#[must_use]
pub fn active_code() -> &'static str {
    LOCALES
        .get(ACTIVE.load(Ordering::Acquire))
        .map_or(PSEUDO.code, |locale| locale.code)
}

/// Whether a native speaker has checked the language texts are shown in now.
#[must_use]
pub fn active_verified() -> bool {
    LOCALES
        .get(ACTIVE.load(Ordering::Acquire))
        .unwrap_or(&PSEUDO)
        .verified
}

/// The first preferred language that is shipped: the exact tag, else the same language in another
/// region ("pt-BR" and "pt-PT" get "pt") as long as the script does not differ. The POSIX locales
/// "C" and "POSIX" ask for English, not for the next preference.
fn match_locale(preferred: impl IntoIterator<Item = String>, shipped: &[Locale]) -> usize {
    let tags: Vec<LanguageIdentifier> = shipped
        .iter()
        .map(|locale| locale.code.parse().unwrap_or_default())
        .collect();
    preferred
        .into_iter()
        .filter_map(|tag| match tag.as_str() {
            "C" | "POSIX" => LOCALES[ENGLISH].code.parse().ok(),
            tag => tag.parse::<LanguageIdentifier>().ok(),
        })
        .find_map(|wanted| {
            let related = |tag: &LanguageIdentifier| {
                tag.language == wanted.language
                    && (tag.script == wanted.script
                        || tag.script.is_none()
                        || wanted.script.is_none())
            };
            tags.iter()
                .position(|tag| *tag == wanted)
                .or_else(|| tags.iter().position(related))
        })
        .unwrap_or(ENGLISH)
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
    resolve_in(ACTIVE.load(Ordering::Acquire), key, args)
}

fn resolve_in(index: usize, key: &str, args: Option<&FluentArgs<'_>>) -> String {
    let resolved = format_from_bundle(bundle(index), key, args)
        .or_else(|| format_from_bundle(bundle(ENGLISH), key, args));
    match resolved {
        Some(text) if index == PSEUDO_INDEX => wrap_pseudo(&text),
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
mod tests;
