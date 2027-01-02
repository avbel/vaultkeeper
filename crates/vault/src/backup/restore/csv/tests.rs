use vk_api::models::cipher_type;

use super::{super::document::DocItem, *};

fn items(text: &str) -> Vec<DocItem> {
    parse(text).expect("parses").doc.items
}

fn only(text: &str) -> DocItem {
    let mut items = items(text);
    assert_eq!(items.len(), 1);
    items.remove(0)
}

fn shown(value: Option<&Text>) -> &str {
    value.map_or("", |value| value.as_str())
}

/// name, username, password, totp, first address, notes, folder
fn summary(item: &DocItem) -> [&str; 7] {
    let login = item.login.as_ref().expect("login");
    let uris = login.uris.as_deref().unwrap_or_default();
    [
        shown(item.name.as_ref()),
        shown(login.username.as_ref()),
        shown(login.password.as_ref()),
        shown(login.totp.as_ref()),
        uris.first().map_or("", |uri| shown(uri.uri.as_ref())),
        shown(item.notes.as_ref()),
        item.folder_id.as_deref().unwrap_or_default(),
    ]
}

fn fields(item: &DocItem) -> Vec<(&str, &str, u8)> {
    item.fields
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|field| {
            (
                shown(field.name.as_ref()),
                shown(field.value.as_ref()),
                field.kind,
            )
        })
        .collect()
}

#[test]
fn each_known_export_maps_its_columns() {
    let url = "https://a.example/";
    let cases = [
        (
            "Chrome",
            "name,url,username,password,note\nA,https://a.example/,ada,pw,n\n",
            ["A", "ada", "pw", "", url, "n", ""],
        ),
        (
            "Firefox",
            "\"url\",\"username\",\"password\",\"httpRealm\",\"formActionOrigin\",\"guid\",\"timeCreated\",\"timeLastUsed\",\"timePasswordChanged\"\r\n\"https://a.example/\",\"ada\",\"pw\",,\"https://a.example\",\"{1}\",\"1\",\"2\",\"3\"\r\n",
            ["a.example", "ada", "pw", "", url, "", ""],
        ),
        (
            "Safari",
            "Title,URL,Username,Password,Notes,OTPAuth\nA,https://a.example/,ada,pw,n,otpauth://totp/A?secret=AB\n",
            ["A", "ada", "pw", "otpauth://totp/A?secret=AB", url, "n", ""],
        ),
        (
            "Bitwarden",
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nWork/Mail,1,login,A,n,,0,https://a.example/,ada,pw,ABCD\n",
            ["A", "ada", "pw", "ABCD", url, "n", "Work/Mail"],
        ),
        (
            "LastPass",
            "url,username,password,totp,extra,name,grouping,fav\nhttps://a.example/,ada,pw,ABCD,n,A,Work\\Mail,0\n",
            ["A", "ada", "pw", "ABCD", url, "n", "Work/Mail"],
        ),
        (
            "1Password",
            "Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nA,https://a.example/,ada,pw,ABCD,false,false,,n\n",
            ["A", "ada", "pw", "ABCD", url, "n", ""],
        ),
        (
            "Dashlane",
            "username,username2,username3,title,password,note,url,category,otpUrl\nada,,,A,pw,n,https://a.example/,Work,ABCD\n",
            ["A", "ada", "pw", "ABCD", url, "n", "Work"],
        ),
        (
            "Proton Pass",
            "type,name,url,email,username,password,note,totp,createTime,modifyTime,vault\nlogin,A,https://a.example/,ada@a.example,,pw,n,ABCD,1,2,Personal\n",
            ["A", "ada@a.example", "pw", "ABCD", url, "n", "Personal"],
        ),
        (
            "KeePass 2",
            "\"Account\",\"Login Name\",\"Password\",\"Web Site\",\"Comments\"\n\"A\",\"ada\",\"pw\",\"https://a.example/\",\"n\"\n",
            ["A", "ada", "pw", "", url, "n", ""],
        ),
    ];
    for (app, text, expected) in cases {
        let item = only(text);
        assert_eq!(item.kind, cipher_type::LOGIN, "{app}");
        assert_eq!(summary(&item), expected, "{app}");
        assert_eq!(fields(&item), [], "{app}");
    }
}

/// Written by `keepassxc-cli export -f csv` 2.8.0.
#[test]
fn a_keepassxc_export_drops_the_root_group_and_keeps_quoted_values() {
    let text = r#""Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created"
"Root","Router","admin","p&ss ""q"", é","https://router.example","line one
line two","","0","2026-03-01T10:00:00Z","2027-01-02T15:18:03Z"
"Root/Work/Mail","Mail","ada","new-pass","https://mail.example","","otpauth://totp/Mail:ada?secret=GEZDGNBVGY3TQOJQ&period=30&digits=6&issuer=Mail","0","2026-05-01T10:00:00Z","2027-01-02T15:18:03Z"
"Root/Notes","Safe code","","","","12-34-56","","0","2027-01-02T15:18:03Z","2027-01-02T15:18:03Z"
"#;
    let items = items(text);
    assert_eq!(items.len(), 3);
    assert_eq!(
        summary(&items[0]),
        [
            "Router",
            "admin",
            "p&ss \"q\", é",
            "",
            "https://router.example",
            "line one\nline two",
            ""
        ]
    );
    assert_eq!(items[1].folder_id.as_deref(), Some("Work/Mail"));
    assert_eq!(items[2].kind, cipher_type::SECURE_NOTE);
    assert_eq!(shown(items[2].notes.as_ref()), "12-34-56");
    assert!(items.iter().all(|item| fields(item).is_empty()));
}

#[test]
fn values_of_unknown_columns_become_hidden_fields() {
    let item = only(
        "username,username2,title,password,url,PIN code,Tags\nada,ada2,A,pw,https://a.example,1234,\n",
    );
    assert_eq!(
        fields(&item),
        [("username2", "ada2", 1), ("PIN code", "1234", 1)]
    );
}

#[test]
fn a_second_column_of_the_same_meaning_is_kept_as_a_field() {
    let item = only("name,title,username,password\nA,B,ada,pw\n");
    assert_eq!(shown(item.name.as_ref()), "A");
    assert_eq!(fields(&item), [("title", "B", 1)]);
}

#[test]
fn an_email_next_to_a_username_is_kept_as_a_field() {
    let item = only("name,email,username,password\nA,a@b.c,ada,pw\n");
    assert_eq!(summary(&item)[1], "ada");
    assert_eq!(fields(&item), [("email", "a@b.c", 0)]);
}

#[test]
fn bitwarden_columns_keep_fields_flags_and_every_address() {
    let item = only(
        "folder,favorite,type,name,notes,fields,reprompt,archivedDate,login_uri,login_username,login_password,login_totp\n,1,login,A,,\"pin: 12: 34\nkey: one\ntwo\",1,2026-01-01T00:00:00Z,\"https://a.example,https://b.example\",ada,pw,\n",
    );
    assert!(item.favorite);
    assert_eq!(item.reprompt, 1);
    assert!(item.archived_date.is_some());
    assert_eq!(
        fields(&item),
        [("pin", "12: 34", 1), ("key", "one\ntwo", 1)]
    );
    let uris = item.login.as_ref().and_then(|login| login.uris.as_deref());
    let uris: Vec<&str> = uris
        .unwrap_or_default()
        .iter()
        .map(|uri| shown(uri.uri.as_ref()))
        .collect();
    assert_eq!(uris, ["https://a.example", "https://b.example"]);
}

#[test]
fn a_comma_inside_one_address_does_not_split_it() {
    let item = only("name,url,password\nA,\"https://a.example/?q=1,2\",pw\n");
    assert_eq!(summary(&item)[4], "https://a.example/?q=1,2");
}

#[test]
fn a_lastpass_secure_note_is_a_note() {
    let item =
        only("url,username,password,totp,extra,name,grouping,fav\nhttp://sn,,,,the text,Note,,0\n");
    assert_eq!(item.kind, cipher_type::SECURE_NOTE);
    assert!(item.login.is_none());
    assert_eq!(shown(item.notes.as_ref()), "the text");
}

#[test]
fn semicolons_tabs_and_a_byte_order_mark_are_read() {
    for text in [
        "\u{feff}name;username;password\nA;ada;p,w\n",
        "name\tusername\tpassword\r\nA\tada\tp,w",
    ] {
        assert_eq!(summary(&only(text))[2], "p,w");
    }
}

#[test]
fn spaces_in_a_password_are_kept() {
    assert_eq!(summary(&only("name,password\nA, p w \n"))[2], " p w ");
}

#[test]
fn a_row_with_too_many_values_is_counted_and_blank_rows_are_not() {
    let parsed = parse("name,username,password\nA,ada,p,w\n\n,,\nB,bob,pw\nC,c\n").expect("parses");
    assert_eq!(parsed.unreadable, 1);
    let names: Vec<&str> = parsed
        .doc
        .items
        .iter()
        .map(|item| shown(item.name.as_ref()))
        .collect();
    assert_eq!(names, ["B", "C"]);
}

#[test]
fn a_quote_that_never_closes_refuses_the_file() {
    let refused = parse("name,password\nA,pw\nB,\"open\nC,pw\n").err();
    assert_eq!(refused, Some(BackupProblem::CsvQuote(3)));
}

#[test]
fn a_file_without_known_columns_is_refused() {
    for text in [
        "",
        "hello",
        "date,amount\n1,2\n",
        "password\npw\n",
        "A,ada,pw\n",
    ] {
        assert_eq!(
            parse(text).err(),
            Some(BackupProblem::CsvColumns),
            "{text:?}"
        );
    }
}

#[test]
fn more_rows_or_columns_than_any_export_has_are_refused() {
    let rows = format!("name,password\n{}", "a\n".repeat(MAX_ROWS));
    assert_eq!(parse(&rows).expect("parses").doc.items.len(), MAX_ROWS);
    assert_eq!(
        parse(&format!("{rows}a\n")).err(),
        Some(BackupProblem::TooLarge)
    );
    let wide = format!("name,password\n{}\n", "a,".repeat(MAX_COLUMNS));
    assert_eq!(parse(&wide).err(), Some(BackupProblem::TooLarge));
    let header = format!("password{}\n", ",name".repeat(MAX_COLUMNS));
    assert_eq!(parse(&header).err(), Some(BackupProblem::CsvColumns));
}
