use super::*;

fn parse(args: &[&str]) -> anyhow::Result<Option<RunArgs>> {
    parse_args(&args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>())
}

fn reference(key: &str, field: &str) -> Value {
    Value::Reference(CliFieldRef {
        key: key.to_owned(),
        field: field.to_owned(),
    })
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("vk-run-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&path).expect("temp dir");
        Self(path)
    }

    fn file(&self, name: &str, text: &str) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, text).expect("write");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn options_come_before_the_double_dash_and_the_rest_is_the_command() {
    let parsed = parse(&[
        "--env-file",
        ".env",
        "--allow-private",
        "--env-file=local.env",
        "--",
        "deploy",
        "--allow-private",
        "--",
    ])
    .expect("args")
    .expect("not help");
    assert_eq!(
        parsed,
        RunArgs {
            env_files: vec![".env".into(), "local.env".into()],
            allow_private: true,
            command: ["deploy", "--allow-private", "--"]
                .map(str::to_owned)
                .into(),
        }
    );
    assert_eq!(
        parse(&["--", "env"]).expect("args").expect("not help"),
        RunArgs {
            command: vec!["env".to_owned()],
            ..RunArgs::default()
        }
    );
    assert!(parse(&["--help"]).expect("help").is_none());
}

#[test]
fn a_missing_command_double_dash_or_env_file_is_refused() {
    for bad in [
        &[][..],
        &["--"],
        &["env"],
        &["--env-file"],
        &["--env-file", "--", "env"],
        &["--env-file=", "--", "env"],
        &["--allow-private", "env"],
        &["--mask", "--", "env"],
    ] {
        assert!(parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn references_name_a_key_and_a_field_id() {
    assert_eq!(
        parse_value("vk://abc-123/password"),
        reference("abc-123", "password")
    );
    assert_eq!(
        parse_value("vk://abc/custom:3"),
        reference("abc", "custom:3")
    );
    assert_eq!(parse_value("vk://abc/uri:1"), reference("abc", "uri:1"));
    for plain in ["", "plain", "https://vk://a/b", " vk://a/b", "VK://a/b"] {
        assert_eq!(parse_value(plain), Value::Plain, "{plain:?}");
    }
    for malformed in [
        "vk://",
        "vk://abc",
        "vk://abc/",
        "vk:///password",
        "vk://abc/password/extra",
        "vk://-abc/password",
        "vk://abc/-password",
    ] {
        assert_eq!(parse_value(malformed), Value::Malformed, "{malformed:?}");
    }
}

#[test]
fn env_files_follow_dotenv_syntax_in_order() {
    let dir = TempDir::new("syntax");
    let first = dir.file(
        "first.env",
        "# comment\nexport DB_PASS=vk://db/password\nNAME='first'\nKEEP=\"kept value\"\n",
    );
    let second = dir.file("second.env", "NAME=second\n");
    assert_eq!(
        read_env_files(&[first, second]).expect("parsed"),
        pairs(&[
            ("DB_PASS", "vk://db/password"),
            ("NAME", "first"),
            ("KEEP", "kept value"),
            ("NAME", "second"),
        ])
    );
}

/// What the help text tells users: `$` expands unless the value is single-quoted.
#[test]
fn dollar_signs_expand_unless_single_quoted() {
    let dir = TempDir::new("dollar");
    let file = dir.file(
        "app.env",
        "LITERAL='abc${VK_RUN_UNSET_NAME}'\nEXPANDED=abc${VK_RUN_UNSET_NAME}\n",
    );
    assert_eq!(
        read_env_files(&[file]).expect("parsed"),
        pairs(&[("LITERAL", "abc${VK_RUN_UNSET_NAME}"), ("EXPANDED", "abc")])
    );
}

#[test]
fn a_parse_error_names_the_file_but_never_shows_its_text() {
    let dir = TempDir::new("leak");
    let file = dir.file(
        "app.env",
        "NOTE=\"unterminated\nSTRIPE_KEY=sk_live_PLAINTEXT_SECRET\n",
    );
    let error = format!(
        "{:#}",
        read_env_files(std::slice::from_ref(&file)).expect_err("bad quote")
    );
    assert!(error.contains(&file.display().to_string()), "{error}");
    assert!(!error.contains("PLAINTEXT_SECRET"), "{error}");
    assert!(!error.contains("unterminated"), "{error}");
}

#[test]
fn a_missing_env_file_is_an_error() {
    let error = read_env_files(&["/nonexistent/vk-run.env".into()]).expect_err("missing");
    assert!(
        format!("{error:#}").contains("/nonexistent/vk-run.env"),
        "{error:#}"
    );
}

#[test]
fn files_override_the_inherited_environment() {
    let environment = merge(
        pairs(&[("Db_Pass", "vk://db/password"), ("KEEP", "inherited")]),
        &pairs(&[("DB_PASS", "plain"), ("NEW", "x"), ("NEW", "y")]),
    );
    let values: Vec<_> = environment.into_values().collect();
    if cfg!(windows) {
        assert_eq!(
            values,
            pairs(&[("DB_PASS", "plain"), ("KEEP", "inherited"), ("NEW", "y")])
        );
    } else {
        assert_eq!(
            values,
            pairs(&[
                ("DB_PASS", "plain"),
                ("Db_Pass", "vk://db/password"),
                ("KEEP", "inherited"),
                ("NEW", "y"),
            ])
        );
    }
}

#[test]
fn bare_names_find_only_launchable_files_in_absolute_path_entries() {
    let dir = TempDir::new("pathext");
    let scripts = dir.0.join("scripts");
    let tools = dir.0.join("tools");
    std::fs::create_dir_all(&scripts).expect("scripts");
    std::fs::create_dir_all(&tools).expect("tools");
    std::fs::write(scripts.join("npm.js"), "").expect("js");
    std::fs::write(tools.join("npm.cmd"), "").expect("cmd");
    std::fs::write(tools.join("git.exe"), "").expect("exe");
    let path =
        std::env::join_paths([PathBuf::from("relative"), scripts, tools.clone()]).expect("path");
    let pathext = ".JS;.COM;.EXE;.BAT;.CMD";
    // macOS and Windows match file names without case, so the extension may come back as PATHEXT
    // spells it.
    let found = |program| {
        find_on_path(program, &path, pathext)
            .map(|found| found.display().to_string().to_lowercase())
    };
    let expected = |name: &str| Some(tools.join(name).display().to_string().to_lowercase());
    assert_eq!(found("npm"), expected("npm.cmd"));
    assert_eq!(found("git"), expected("git.exe"));
    assert_eq!(find_on_path("git", &path, ".CMD"), None);
    assert_eq!(found("npm.cmd"), None);
    assert_eq!(found("tools/npm"), None);
    assert_eq!(found("missing"), None);
}

#[tokio::test]
async fn a_malformed_reference_fails_before_any_request_without_showing_it() {
    let unreachable = Endpoint::path("/nonexistent/vk-cli.sock");
    let error = resolve(
        unreachable,
        pairs(&[("TOKEN", "vk://only-a-key-sk_live_x")]),
        false,
    )
    .await
    .expect_err("malformed");
    let text = format!("{error:#}");
    assert!(
        text.starts_with("TOKEN holds an invalid reference"),
        "{text}"
    );
    assert!(!text.contains("sk_live_x"), "{text}");
}

#[tokio::test]
async fn no_references_need_no_app() {
    let unreachable = Endpoint::path("/nonexistent/vk-cli.sock");
    let resolved = resolve(unreachable, pairs(&[("PLAIN", "value")]), false)
        .await
        .expect("nothing to read");
    assert_eq!(resolved.len(), 0);
}
