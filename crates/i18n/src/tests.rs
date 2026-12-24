use std::collections::BTreeMap;

use fluent_syntax::ast::{
    Entry, Expression, InlineExpression, Pattern, PatternElement, VariantKey,
};

use super::*;

fn russian() -> Bundle {
    build_bundle(&Locale {
        code: "ru",
        name: "Русский",
        verified: false,
        tray: "",
        app: "items = { $count ->\n    [one] { $count } запись\n    [few] { $count } записи\n   *[many] { $count } записей\n}\n",
    })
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
fn slavic_plurals_follow_the_language_not_english() {
    let bundle = russian();
    let items = |count: i64| {
        let mut args = FluentArgs::new();
        args.set("count", count);
        format_from_bundle(&bundle, "items", Some(&args)).expect("format")
    };
    assert_eq!(items(1), "1 запись");
    assert_eq!(items(3), "3 записи");
    assert_eq!(items(5), "5 записей");
    assert_eq!(items(21), "21 запись");
}

#[test]
fn variables_are_inserted_without_bidi_isolates() {
    let bundle = build_bundle(&Locale {
        code: "en",
        name: "English",
        verified: false,
        tray: "",
        app: "hello = Hello { $name } from { $app }!\n",
    });
    let mut args = FluentArgs::new();
    args.set("name", "Ada");
    args.set("app", "Vaultkeeper");
    let formatted = format_from_bundle(&bundle, "hello", Some(&args)).expect("format");
    assert_eq!(formatted, "Hello Ada from Vaultkeeper!");
}

#[test]
fn pseudo_transforms_literals_and_preserves_variables() {
    let text = msg("copy-copied")
        .with("label", "GitHub")
        .text_in(PSEUDO_INDEX);
    assert!(
        text.starts_with("[!! ") && text.contains("GitHub"),
        "{text}"
    );
    assert!(!text.contains("opied"), "{text}");
}

#[test]
fn a_message_translates_the_messages_inside_it() {
    let message = msg("sync-failed").with("error", msg("error-offline"));
    assert_eq!(message.to_string(), message.english());
    assert_eq!(
        message.to_string(),
        t1("sync-failed", "error", t("error-offline"))
    );
    let pseudo = message.text_in(PSEUDO_INDEX);
    assert_eq!(pseudo.matches("[!! ").count(), 2, "{pseudo}");
    assert_eq!(Message::from("ENOENT").text_in(PSEUDO_INDEX), "ENOENT");
}

const fn shipped(code: &'static str) -> Locale {
    Locale {
        code,
        name: code,
        verified: false,
        tray: "",
        app: "",
    }
}

fn matched(preferred: &[&str]) -> &'static str {
    const SHIPPED: [Locale; 5] = [
        shipped("en"),
        shipped("de"),
        shipped("pt-BR"),
        shipped("ru"),
        shipped("sr-Latn"),
    ];
    SHIPPED[match_locale(preferred.iter().map(|tag| (*tag).to_owned()), &SHIPPED)].code
}

#[test]
fn the_system_language_matches_exactly_then_by_language_then_english() {
    assert_eq!(matched(&["pt-BR"]), "pt-BR");
    assert_eq!(matched(&["pt-PT"]), "pt-BR");
    assert_eq!(matched(&["de-AT", "en-US"]), "de");
    assert_eq!(matched(&["fr-FR", "ru-RU"]), "ru", "the next preference");
    assert_eq!(matched(&["en-GB", "de-DE"]), "en");
    assert_eq!(matched(&["sr-Cyrl-RS"]), "en", "another script");
    assert_eq!(matched(&["ja-JP"]), "en");
    assert_eq!(matched(&["", "not a tag", "de-DE"]), "de");
    assert_eq!(matched(&["C", "de-DE"]), "en", "LC_ALL=C asks for English");
    assert_eq!(matched(&["POSIX", "de-DE"]), "en");
    assert_eq!(matched(&[]), "en");
}

#[test]
fn regional_system_languages_get_the_shipped_one() {
    let shipped = |tag: &str| LOCALES[match_locale([tag.to_owned()], LOCALES)].code;
    for (system, code) in [
        ("en-GB", "en"),
        ("de-AT", "de"),
        ("es-419", "es"),
        ("fr-CA", "fr"),
        ("pt-BR", "pt"),
        ("pt-PT", "pt"),
        ("ru-UA", "ru"),
    ] {
        assert_eq!(shipped(system), code, "{system}");
    }
}

fn in_language(
    code: &str,
    key: &str,
    name: &str,
    value: impl Into<FluentValue<'static>>,
) -> String {
    let index = index_of(code).expect("a shipped language");
    let mut args = FluentArgs::new();
    args.set(name.to_owned(), value);
    resolve_in(index, key, Some(&args))
}

#[test]
fn shipped_plurals_follow_their_language() {
    for (code, count, text) in [
        ("de", 0, "0 Einträge"),
        ("de", 1, "1 Eintrag"),
        ("es", 0, "0 elementos"),
        ("es", 1, "1 elemento"),
        ("fr", 0, "0 élément"),
        ("fr", 2, "2 éléments"),
        ("pt", 0, "0 item"),
        ("pt", 2, "2 itens"),
        ("ru", 0, "0 записей"),
        ("ru", 1, "1 запись"),
        ("ru", 2, "2 записи"),
        ("ru", 5, "5 записей"),
        ("ru", 21, "21 запись"),
    ] {
        assert_eq!(
            in_language(code, "list-bar-item-count", "count", count),
            text,
            "{code}"
        );
    }
}

/// The Linux notification shows only the paragraph after the first blank line, so the reason and
/// the advice have to be in it.
#[test]
fn the_startup_refusal_keeps_its_paragraphs_in_every_language() {
    for locale in LOCALES {
        let text = in_language(locale.code, "os-startup-refusal-linux", "refusal", "REASON");
        let paragraphs: Vec<&str> = text.split("\n\n").collect();
        assert_eq!(paragraphs.len(), 2, "{}: {text}", locale.code);
        let mut lines = paragraphs[1].lines();
        assert_eq!(lines.next(), Some("REASON"), "{}", locale.code);
        assert!(lines.next().is_some(), "{}: {text}", locale.code);
    }
}

/// The variables of each message, sorted: every use, or each name once when the message selects,
/// because languages have different numbers of plural forms.
type Variables = BTreeMap<String, Vec<String>>;

fn pattern_variables(pattern: &Pattern<&str>, out: &mut Vec<String>) {
    for element in &pattern.elements {
        if let PatternElement::Placeable { expression } = element {
            let (Expression::Inline(inline)
            | Expression::Select {
                selector: inline, ..
            }) = expression;
            if let InlineExpression::VariableReference { id } = inline {
                out.push(id.name.to_owned());
            }
            if let Expression::Select { variants, .. } = expression {
                for variant in variants {
                    pattern_variables(&variant.value, out);
                }
            }
        }
    }
}

fn selects(pattern: &Pattern<&str>) -> bool {
    pattern.elements.iter().any(|element| {
        matches!(
            element,
            PatternElement::Placeable {
                expression: Expression::Select { .. }
            }
        )
    })
}

/// "[one] 1 item" is wrong wherever the "one" form also covers 21, so a translation has to
/// print the number itself.
fn has_fixed_one(pattern: &Pattern<&str>) -> bool {
    pattern.elements.iter().any(|element| {
        let PatternElement::Placeable {
            expression: Expression::Select { variants, .. },
        } = element
        else {
            return false;
        };
        variants.iter().any(|variant| {
            matches!(variant.key, VariantKey::Identifier { name: "one" })
                && variant.value.elements.iter().any(|element| {
                    matches!(element, PatternElement::TextElement { value } if value.contains('1'))
                })
        })
    })
}

fn catalog(locale: &Locale, problems: &mut Vec<String>) -> Variables {
    let mut messages = Variables::new();
    for source in [locale.tray, locale.app] {
        let resource = fluent_syntax::parser::parse(source).unwrap_or_else(|(resource, errors)| {
            problems.push(format!("{}: {errors:?}", locale.code));
            resource
        });
        for entry in resource.body {
            let Entry::Message(message) = entry else {
                continue;
            };
            let id = message.id.name.to_owned();
            let mut variables = Vec::new();
            if let Some(pattern) = &message.value {
                pattern_variables(pattern, &mut variables);
                variables.sort();
                if selects(pattern) {
                    variables.dedup();
                }
                if locale.code != "en" && has_fixed_one(pattern) {
                    problems.push(format!("{}: `{id}` writes a fixed 1", locale.code));
                }
            }
            if messages.insert(id.clone(), variables).is_some() {
                problems.push(format!("{}: duplicate `{id}`", locale.code));
            }
        }
    }
    messages
}

fn check_against_english(english: &Locale, locale: &Locale) -> Vec<String> {
    let mut problems = Vec::new();
    let wanted = catalog(english, &mut problems);
    let found = catalog(locale, &mut problems);
    for (id, variables) in &wanted {
        match found.get(id) {
            None => problems.push(format!("{}: missing `{id}`", locale.code)),
            Some(used) if used != variables => problems.push(format!(
                "{}: `{id}` uses {used:?}, English {variables:?}",
                locale.code
            )),
            Some(_) => {}
        }
    }
    for id in found.keys().filter(|id| !wanted.contains_key(*id)) {
        problems.push(format!("{}: unknown `{id}`", locale.code));
    }
    problems
}

#[test]
fn every_catalog_matches_english() {
    for locale in LOCALES {
        assert!(
            locale.code.parse::<LanguageIdentifier>().is_ok(),
            "{} is not a language tag",
            locale.code
        );
        let problems = check_against_english(&LOCALES[ENGLISH], locale);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }
}

#[test]
fn the_catalog_check_finds_what_a_translation_gets_wrong() {
    let english = Locale {
        app: "a = A { $x }\nb = B\nr = { $x }\nn = { $count ->\n    [one] 1 item\n   *[other] { $count } items\n}\n",
        ..shipped("en")
    };
    let translated = Locale {
        app: "a = A { $y }\nc = C\nr = { $x }\n\n    { $x } left over\nn = { $count ->\n    [one] 1 запись\n   *[other] { $count } записей\n}\n",
        ..shipped("ru")
    };
    let problems = check_against_english(&english, &translated).join("\n");
    for expected in [
        "`a` uses",
        "`r` uses",
        "missing `b`",
        "unknown `c`",
        "`n` writes a fixed 1",
    ] {
        assert!(problems.contains(expected), "{expected} in {problems}");
    }
    assert_eq!(check_against_english(&english, &english), [""; 0]);
}
