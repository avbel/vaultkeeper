//! Verifies Fluent key hygiene across all `.slint` and `.rs` files (including platform-gated
//! `#[cfg(target_os = ...)]` blocks that the host compiler does not build):
//! 1. Every message ID in `locales/en/{tray,app}.ftl` parses cleanly, is unique, and is
//!    referenced at least once in `app/ui/*.slint` or `app/src/**/*.rs`.
//! 2. Every direct `vk_i18n::{t,t1,t2,t3,tn}` call with a literal key in `app/src/**/*.rs`
//!    references a known key and passes the exact variable names required by the FTL message.
//! 3. Every message resolves through `vk_i18n` without falling back to the raw key or emitting
//!    BiDi isolating characters.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use fluent_syntax::ast::{Entry, Expression, InlineExpression, Pattern, PatternElement};

fn load_en_messages() -> BTreeMap<String, BTreeSet<String>> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let locales = manifest.join("..").join("locales").join("en");
    let mut messages = BTreeMap::new();
    for file in ["tray.ftl", "app.ftl"] {
        let path = locales.join(file);
        let source = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
        let resource = fluent_syntax::parser::parse(source.as_str())
            .unwrap_or_else(|(_res, errs)| panic!("parse {}: {errs:?}", path.display()));
        for entry in resource.body {
            if let Entry::Message(msg) = entry {
                let id = msg.id.name.to_owned();
                let mut vars = BTreeSet::new();
                if let Some(pattern) = msg.value {
                    collect_pattern_vars(&pattern, &mut vars);
                }
                assert!(
                    messages.insert(id.clone(), vars).is_none(),
                    "duplicate Fluent message id `{id}` in {}",
                    path.display()
                );
            }
        }
    }
    messages
}

fn collect_pattern_vars(pattern: &Pattern<&str>, vars: &mut BTreeSet<String>) {
    for element in &pattern.elements {
        if let PatternElement::Placeable { expression } = element {
            collect_expr_vars(expression, vars);
        }
    }
}

fn collect_expr_vars(expr: &Expression<&str>, vars: &mut BTreeSet<String>) {
    match expr {
        Expression::Inline(inline) => collect_inline_vars(inline, vars),
        Expression::Select { selector, variants } => {
            collect_inline_vars(selector, vars);
            for variant in variants {
                collect_pattern_vars(&variant.value, vars);
            }
        }
    }
}

fn collect_inline_vars(inline: &InlineExpression<&str>, vars: &mut BTreeSet<String>) {
    if let InlineExpression::VariableReference { id } = inline {
        vars.insert(id.name.to_owned());
    }
}

fn walk_files(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|err| panic!("read {}: {err}", dir.display()));
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk_files(&path, ext, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some(ext) {
            out.push(path);
        }
    }
}

fn raw_string_end(src: &str, start: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let prev_is_ident = start
        .checked_sub(1)
        .and_then(|idx| bytes.get(idx))
        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if prev_is_ident {
        return None;
    }
    let mut hashes = 0usize;
    let mut j = start + 1;
    while bytes.get(j) == Some(&b'#') {
        hashes += 1;
        j += 1;
    }
    if bytes.get(j) != Some(&b'"') {
        return None;
    }
    let close = format!("\"{}", "#".repeat(hashes));
    let end_rel = src[j + 1..].find(&close)?;
    Some(j + 1 + end_rel + close.len())
}

/// Strips `//` and `/* ... */` comments while preserving quoted and raw string literals.
fn strip_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_str {
            if ch == b'\\' && i + 1 < bytes.len() {
                out.push(bytes[i] as char);
                let rest = &src[i + 1..];
                if let Some(next) = rest.chars().next() {
                    out.push(next);
                    i += 1 + next.len_utf8();
                    continue;
                }
            }
            if ch == b'"' {
                in_str = false;
            }
            if let Some(c) = src[i..].chars().next() {
                out.push(c);
                i += c.len_utf8();
            }
            continue;
        }
        if ch == b'r'
            && let Some(end) = raw_string_end(src, i)
        {
            out.push_str(&src[i..end]);
            i = end;
            continue;
        }
        if ch == b'\'' {
            // Skip char literal like `'"'` so it does not toggle string mode.
            if let Some(c) = src[i + 1..].chars().next() {
                let end = i + 1 + c.len_utf8();
                if c == '\\' {
                    out.push('\'');
                    i += 1;
                    if let Some(escaped) = src[i..].chars().next() {
                        out.push(escaped);
                        i += escaped.len_utf8();
                    }
                    if let Some(c2) = src[i..].chars().next() {
                        out.push(c2);
                        i += c2.len_utf8();
                    }
                    continue;
                } else if src.as_bytes().get(end) == Some(&b'\'') {
                    out.push_str(&src[i..=end]);
                    i = end + 1;
                    continue;
                }
            }
            out.push('\'');
            i += 1;
            continue;
        }
        if ch == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            let mut depth = 1usize;
            while i + 1 < bytes.len() && depth > 0 {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    depth += 1;
                    i += 2;
                } else if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    depth -= 1;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if let Some(c) = src[i..].chars().next() {
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

/// Collects every simple double-quoted string literal inside `code`.
fn collect_string_literals(code: &str, out: &mut HashSet<String>) {
    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"'
            && let Some((lit, next)) = parse_quoted(code, i)
        {
            out.insert(lit);
            i = next;
            continue;
        }
        if let Some(c) = code[i..].chars().next() {
            i += c.len_utf8();
        }
    }
}

fn parse_quoted(src: &str, start: usize) -> Option<(String, usize)> {
    if src.as_bytes().get(start) != Some(&b'"') {
        return None;
    }
    let mut i = start + 1;
    let mut out = String::new();
    while i < src.len() {
        let ch = src[i..].chars().next()?;
        if ch == '\\' {
            i += 1;
            let esc = src[i..].chars().next()?;
            out.push(esc);
            i += esc.len_utf8();
        } else if ch == '"' {
            return Some((out, i + 1));
        } else {
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    None
}

fn split_top_level_args(src: &str, open_paren: usize) -> Option<Vec<&str>> {
    let bytes = src.as_bytes();
    let mut depth_paren = 1usize;
    let mut depth_brace = 0usize;
    let mut depth_bracket = 0usize;
    let mut in_str = false;
    let mut start = open_paren + 1;
    let mut args = Vec::new();
    let mut i = start;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_str {
            if ch == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if ch == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match ch {
            b'"' => in_str = true,
            b'(' => depth_paren += 1,
            b')' => {
                depth_paren -= 1;
                if depth_paren == 0 {
                    let arg = src[start..i].trim();
                    if !arg.is_empty() {
                        args.push(arg);
                    }
                    return Some(args);
                }
            }
            b'{' => depth_brace += 1,
            b'}' => depth_brace = depth_brace.saturating_sub(1),
            b'[' => depth_bracket += 1,
            b']' => depth_bracket = depth_bracket.saturating_sub(1),
            b',' if depth_paren == 1 && depth_brace == 0 && depth_bracket == 0 => {
                args.push(src[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn unquote_literal(arg: &str) -> Option<String> {
    let arg = arg.trim();
    let (lit, end) = parse_quoted(arg, 0)?;
    (end == arg.len()).then_some(lit)
}

fn validate_t_args_call(
    path: &Path,
    args: &[&str],
    messages: &BTreeMap<String, BTreeSet<String>>,
    errors: &mut Vec<String>,
) {
    if args.len() != 2 {
        errors.push(format!(
            "{}: vk_i18n::t_args expects 2 args, got {}",
            path.display(),
            args.len()
        ));
    } else if let Some(key) = unquote_literal(args[0]) {
        match messages.get(&key) {
            None => errors.push(format!(
                "{}: unknown Fluent key `{key}` in vk_i18n::t_args",
                path.display()
            )),
            Some(defined_vars) => {
                if let Some(slice_body) = args[1]
                    .trim()
                    .strip_prefix('&')
                    .map(str::trim)
                    .and_then(|s| s.strip_prefix('['))
                    .and_then(|s| s.strip_suffix(']'))
                {
                    let synthetic = format!("({slice_body})");
                    if let Some(items) = split_top_level_args(&synthetic, 0) {
                        let mut passed = BTreeSet::new();
                        let mut all_lit = true;
                        for item in items {
                            let Some(inner) = item
                                .trim()
                                .strip_prefix('(')
                                .and_then(|s| s.strip_suffix(')'))
                            else {
                                all_lit = false;
                                continue;
                            };
                            let tuple_syn = format!("({inner})");
                            let Some(pair) = split_top_level_args(&tuple_syn, 0) else {
                                all_lit = false;
                                continue;
                            };
                            if let Some(name) = pair.first().and_then(|a| unquote_literal(a)) {
                                passed.insert(name);
                            } else {
                                all_lit = false;
                            }
                        }
                        if all_lit && &passed != defined_vars {
                            errors.push(format!(
                                "{}: key `{key}` in vk_i18n::t_args passes vars {passed:?}, expected {defined_vars:?}",
                                path.display()
                            ));
                        }
                    }
                }
            }
        }
    }
}

/// `msg("key").with("name", value)…`: the chained names must be the message's variables.
fn validate_msg_chain(
    path: &Path,
    code: &str,
    mut at: usize,
    messages: &BTreeMap<String, BTreeSet<String>>,
    errors: &mut Vec<String>,
) {
    let args_from = |at: usize| {
        let open = at + code[at..].find(|c: char| !c.is_whitespace())?;
        (code.as_bytes()[open] == b'(').then_some(())?;
        let args = split_top_level_args(code, open)?;
        let mut depth = 0_i32;
        let mut quoted = false;
        let mut escaped = false;
        let end = code[open..].find(|c: char| {
            match c {
                _ if escaped => escaped = false,
                '\\' if quoted => escaped = true,
                '"' => quoted = !quoted,
                '(' if !quoted => depth += 1,
                ')' if !quoted => depth -= 1,
                _ => {}
            }
            depth == 0
        })?;
        Some((args, open + end + 1))
    };
    let Some((args, end)) = args_from(at) else {
        return;
    };
    let Some(key) = args.first().and_then(|arg| unquote_literal(arg)) else {
        return;
    };
    at = end;
    let mut passed = BTreeSet::new();
    loop {
        let rest = code[at..].trim_start();
        let Some(chained) = rest.strip_prefix(".with") else {
            break;
        };
        let Some((args, end)) = args_from(code.len() - chained.len()) else {
            break;
        };
        let Some(name) = args.first().and_then(|arg| unquote_literal(arg)) else {
            return;
        };
        passed.insert(name);
        at = end;
    }
    match messages.get(&key) {
        None => errors.push(format!(
            "{}: unknown Fluent key `{key}` in vk_i18n::msg",
            path.display()
        )),
        Some(defined) if &passed != defined => errors.push(format!(
            "{}: key `{key}` in vk_i18n::msg passes vars {passed:?}, expected {defined:?}",
            path.display()
        )),
        Some(_) => {}
    }
}

fn validate_rust_calls(
    path: &Path,
    code: &str,
    messages: &BTreeMap<String, BTreeSet<String>>,
    errors: &mut Vec<String>,
) {
    let needle = "vk_i18n::";
    let mut search = 0;
    while let Some(rel) = code[search..].find(needle) {
        let after = search + rel + needle.len();
        let rest = &code[after..];
        let mut func_len = 0;
        for b in rest.bytes() {
            if b.is_ascii_alphanumeric() || b == b'_' {
                func_len += 1;
            } else {
                break;
            }
        }
        let func = &rest[..func_len];
        if func == "t_args" {
            let mut open = after + func_len;
            while open < code.len() && code.as_bytes()[open].is_ascii_whitespace() {
                open += 1;
            }
            if code.as_bytes().get(open) == Some(&b'(')
                && let Some(args) = split_top_level_args(code, open)
            {
                validate_t_args_call(path, &args, messages, errors);
            }
            search = after + func_len;
            continue;
        }
        if func == "msg" {
            validate_msg_chain(path, code, after + func_len, messages, errors);
            search = after + func_len;
            continue;
        }
        let expected_vars: Option<usize> = match func {
            "t" => Some(0),
            "t1" | "tn" => Some(1),
            "t2" => Some(2),
            "t3" => Some(3),
            _ => None,
        };
        if let Some(var_count) = expected_vars {
            let mut open = after + func_len;
            while open < code.len() && code.as_bytes()[open].is_ascii_whitespace() {
                open += 1;
            }
            if code.as_bytes().get(open) == Some(&b'(')
                && let Some(args) = split_top_level_args(code, open)
            {
                let expected_args = 1 + var_count * 2;
                if args.len() != expected_args {
                    errors.push(format!(
                        "{}: vk_i18n::{func} expects {expected_args} args, got {}",
                        path.display(),
                        args.len()
                    ));
                } else if let Some(key) = unquote_literal(args[0]) {
                    match messages.get(&key) {
                        None => errors.push(format!(
                            "{}: unknown Fluent key `{key}` in vk_i18n::{func}",
                            path.display()
                        )),
                        Some(defined_vars) => {
                            let mut passed = BTreeSet::new();
                            let mut all_lit = true;
                            for idx in 0..var_count {
                                if let Some(name) = unquote_literal(args[1 + idx * 2]) {
                                    passed.insert(name);
                                } else {
                                    all_lit = false;
                                }
                            }
                            if all_lit && &passed != defined_vars {
                                errors.push(format!(
                                    "{}: key `{key}` in vk_i18n::{func} passes vars {passed:?}, expected {defined_vars:?}",
                                    path.display()
                                ));
                            }
                        }
                    }
                }
            }
        }
        search = after + func_len;
    }
}

#[test]
fn all_fluent_keys_are_used_and_all_rust_calls_match() {
    let messages = load_en_messages();
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));

    let mut slint_files = Vec::new();
    walk_files(&manifest.join("ui"), "slint", &mut slint_files);
    slint_files.sort();

    let mut rust_files = Vec::new();
    walk_files(&manifest.join("src"), "rs", &mut rust_files);
    rust_files.sort();

    let mut literals = HashSet::new();
    let mut call_errors = Vec::new();

    for path in &slint_files {
        let src = fs::read_to_string(path).expect("read slint");
        let code = strip_comments(&src);
        collect_string_literals(&code, &mut literals);
    }

    for path in &rust_files {
        let src = fs::read_to_string(path).expect("read rust");
        let code = strip_comments(&src);
        collect_string_literals(&code, &mut literals);
        validate_rust_calls(path, &code, &messages, &mut call_errors);
    }

    assert!(
        call_errors.is_empty(),
        "invalid vk_i18n calls:\n{}",
        call_errors.join("\n")
    );

    let unused: Vec<&String> = messages
        .keys()
        .filter(|key| !literals.contains(*key))
        .collect();
    assert!(
        unused.is_empty(),
        "unused Fluent keys ({}):\n{}",
        unused.len(),
        unused
            .iter()
            .map(|k| k.as_str())
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn every_english_message_resolves_without_isolating_chars() {
    let messages = load_en_messages();
    for (id, vars) in &messages {
        let args: Vec<(&str, vk_i18n::FluentValue<'_>)> = vars
            .iter()
            .map(|var| {
                let value = if matches!(
                    var.as_str(),
                    "count"
                        | "n"
                        | "left"
                        | "active"
                        | "total"
                        | "attempts"
                        | "minutes"
                        | "hours"
                        | "days"
                        | "seconds"
                        | "number"
                        | "pid"
                        | "max"
                        | "items"
                        | "folders"
                        | "attachments"
                ) {
                    vk_i18n::FluentValue::from(2_i64)
                } else {
                    vk_i18n::FluentValue::from("X")
                };
                (var.as_str(), value)
            })
            .collect();
        let rendered = if args.is_empty() {
            vk_i18n::t(id)
        } else {
            vk_i18n::t_args(id, &args)
        };
        assert_ne!(rendered, *id, "key `{id}` fell back to raw id");
        assert!(
            !rendered.contains('\u{2068}') && !rendered.contains('\u{2069}'),
            "key `{id}` contains BiDi isolating characters: {rendered:?}"
        );
    }
}
