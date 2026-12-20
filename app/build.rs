use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::Path;

use fluent_syntax::ast::{Entry, Expression, InlineExpression, Pattern, PatternElement};

fn main() {
    println!("cargo:rerun-if-changed=../locales");
    println!("cargo:rerun-if-changed=ui");
    validate_slint_i18n();

    // Element debug info is what the testing backend's ElementHandle queries use; release builds
    // skip it to keep the binary small.
    let debug = std::env::var("PROFILE").is_ok_and(|profile| profile == "debug");
    let config = slint_build::CompilerConfiguration::new().with_debug_info(debug);
    slint_build::compile_with_config("ui/app.slint", config).expect("compile Slint UI");

    if std::env::var("CARGO_CFG_TARGET_OS").is_ok_and(|os| os == "windows") {
        embed_windows_resources();
    }
}

/// Loads `../locales/en/{tray,app}.ftl` into `message_id -> variable_names`.
fn load_en_messages() -> HashMap<String, HashSet<String>> {
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by Cargo");
    let locales = Path::new(&manifest_dir)
        .join("..")
        .join("locales")
        .join("en");
    let mut messages = HashMap::new();
    for file in ["tray.ftl", "app.ftl"] {
        let path = locales.join(file);
        let source = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
        let resource = fluent_syntax::parser::parse(source.as_str())
            .unwrap_or_else(|(_res, errs)| panic!("parse {}: {errs:?}", path.display()));
        for entry in resource.body {
            if let Entry::Message(msg) = entry {
                let id = msg.id.name.to_owned();
                let mut vars = HashSet::new();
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

fn collect_pattern_vars(pattern: &Pattern<&str>, vars: &mut HashSet<String>) {
    for element in &pattern.elements {
        if let PatternElement::Placeable { expression } = element {
            collect_expr_vars(expression, vars);
        }
    }
}

fn collect_expr_vars(expr: &Expression<&str>, vars: &mut HashSet<String>) {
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

fn collect_inline_vars(inline: &InlineExpression<&str>, vars: &mut HashSet<String>) {
    if let InlineExpression::VariableReference { id } = inline {
        vars.insert(id.name.to_owned());
    }
}

/// Strips `//` line comments and `/* ... */` block comments while preserving string literals.
fn strip_slint_comments(src: &str) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_str {
            if ch == b'\\' && i + 1 < bytes.len() {
                let slice = &src[i..];
                let mut chars = slice.chars();
                if let Some(first) = chars.next() {
                    out.push(first);
                    i += first.len_utf8();
                }
                if let Some(second) = chars.next() {
                    out.push(second);
                    i += second.len_utf8();
                }
                continue;
            }
            if ch == b'"' {
                in_str = false;
            }
            let slice = &src[i..];
            if let Some(c) = slice.chars().next() {
                out.push(c);
                i += c.len_utf8();
            }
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
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        let slice = &src[i..];
        if let Some(c) = slice.chars().next() {
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

/// Parses a single Slint string literal starting at `src[0] == '"'`, returning `(value, rest)`.
fn parse_string_literal(src: &str) -> Option<(String, &str)> {
    let mut chars = src.char_indices();
    let (_, first) = chars.next()?;
    if first != '"' {
        return None;
    }
    let mut value = String::new();
    let mut escaped = false;
    for (idx, ch) in chars {
        if escaped {
            value.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            return Some((value, &src[idx + 1..]));
        }
        value.push(ch);
    }
    None
}

/// Splits top-level comma-separated arguments inside `(...)` starting after `'('`.
fn split_call_args(src: &str) -> Option<Vec<&str>> {
    let mut args = Vec::new();
    let mut depth = 0usize;
    let mut in_str = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in src.char_indices() {
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '(' | '{' | '[' => depth += 1,
            ')' if depth == 0 => {
                args.push(src[start..idx].trim());
                return Some(args);
            }
            ')' | '}' | ']' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                args.push(src[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    None
}

fn validate_slint_i18n() {
    let messages = load_en_messages();
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by Cargo");
    let ui_dir = Path::new(&manifest_dir).join("ui");
    let mut entries: Vec<_> = fs::read_dir(&ui_dir)
        .expect("read app/ui")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "slint"))
        .collect();
    entries.sort();

    let mut errors = Vec::new();
    for path in entries {
        let raw = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
        let code = strip_slint_comments(&raw);
        for (callee, expected_arg_count, var_name_indices) in [
            ("I18n.t(", 2usize, &[][..]),
            ("I18n.t1(", 4usize, &[2][..]),
            ("I18n.t2(", 6usize, &[2, 4][..]),
            ("I18n.t3(", 8usize, &[2, 4, 6][..]),
            ("I18n.tn(", 4usize, &[2][..]),
        ] {
            let mut search = code.as_str();
            while let Some(pos) = search.find(callee) {
                let line = code[..code.len() - search.len() + pos]
                    .bytes()
                    .filter(|&b| b == b'\n')
                    .count()
                    + 1;
                let after = &search[pos + callee.len()..];
                search = after;
                let Some(args) = split_call_args(after) else {
                    errors.push(format!(
                        "{}:{line}: unterminated {callee} call",
                        path.display()
                    ));
                    continue;
                };
                if args.len() != expected_arg_count {
                    errors.push(format!(
                        "{}:{line}: {callee} expects {expected_arg_count} args, got {}",
                        path.display(),
                        args.len()
                    ));
                    continue;
                }
                let Some((key, rem)) = parse_string_literal(args[1]) else {
                    // Dynamic key expression (allowed when a property holds a key).
                    continue;
                };
                if !rem.trim().is_empty() {
                    continue;
                }
                let Some(expected_vars) = messages.get(&key) else {
                    errors.push(format!(
                        "{}:{line}: unknown Fluent key `{key}`",
                        path.display()
                    ));
                    continue;
                };
                let mut passed_vars = HashSet::new();
                let mut dynamic_var = false;
                for &idx in var_name_indices {
                    if let Some((var_name, vrem)) = parse_string_literal(args[idx]) {
                        if vrem.trim().is_empty() {
                            passed_vars.insert(var_name);
                        } else {
                            dynamic_var = true;
                        }
                    } else {
                        dynamic_var = true;
                    }
                }
                if !dynamic_var && passed_vars != *expected_vars {
                    errors.push(format!(
                        "{}:{line}: key `{key}` expects vars {expected_vars:?}, got {passed_vars:?}",
                        path.display()
                    ));
                }
            }
        }
    }
    assert!(
        errors.is_empty(),
        "Slint i18n validation failed:\n{}",
        errors.join("\n")
    );
}

// Splits the workspace version into the four 16-bit fields VERSIONINFO needs, padding with zeros
// and ignoring any pre-release or build-metadata suffix (e.g. "0.1.10-rc.1" -> 0,1,10,0).
fn version_quad(version: &str) -> (u16, u16, u16, u16) {
    let numeric = version.split('-').next().unwrap_or(version);
    let mut parts = numeric.split('.').map(|p| p.parse::<u16>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

// rc.exe and llvm-rc accept forward-slash paths, so Windows backslashes must be flipped before
// they are embedded in a resource string literal.
fn slash(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn embed_windows_resources() {
    let version = env::var("CARGO_PKG_VERSION").expect("CARGO_PKG_VERSION is set by Cargo");
    let (maj, min, pat, bld) = version_quad(&version);
    let manifest_dir = env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by Cargo");
    let windows = Path::new(&manifest_dir)
        .join("..")
        .join("packaging")
        .join("windows");
    let manifest = slash(&windows.join("vaultkeeper.manifest"));
    let icon = slash(&windows.join("vaultkeeper.ico"));

    // 24 is RT_MANIFEST, which needs winuser.h to be named; the numeric form keeps llvm-rc from
    // requiring the Windows SDK headers during cross-checks.
    let rc = format!(
        r#"1 24 "{manifest}"
1 ICON "{icon}"

1 VERSIONINFO
FILEVERSION {maj},{min},{pat},{bld}
PRODUCTVERSION {maj},{min},{pat},{bld}
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName", "Vaultkeeper"
            VALUE "FileDescription", "Vaultkeeper"
            VALUE "FileVersion", "{version}"
            VALUE "InternalName", "vaultkeeper"
            VALUE "OriginalFilename", "vaultkeeper.exe"
            VALUE "ProductName", "Vaultkeeper"
            VALUE "ProductVersion", "{version}"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x409, 1200
    END
END
"#
    );

    let out_dir = env::var("OUT_DIR").expect("OUT_DIR is set by Cargo");
    let rc_path = Path::new(&out_dir).join("vaultkeeper.rc");
    fs::write(&rc_path, rc).expect("write generated resource script");
    embed_resource::compile(&rc_path, embed_resource::NONE)
        .manifest_required()
        .expect("embed Windows resources");
}
