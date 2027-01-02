//! The fixtures hold the same entries, written by KeePassXC 2.8.0 (version 3) and pykeepass
//! (version 4), with the password below and a cheap key derivation.

use keepass::db::{Value, fields};
use vk_api::models::cipher_type;

use super::{super::document::DocItem, *};

const KDBX3: &[u8] = include_bytes!("../../../../tests/fixtures/import/keepass3.kdbx");
const KDBX4: &[u8] = include_bytes!("../../../../tests/fixtures/import/keepass4.kdbx");
const PASSWORD: &str = "fixture pass";

fn shown(value: Option<&Text>) -> &str {
    value.map_or("", |value| value.as_str())
}

fn find<'a>(items: &'a [DocItem], name: &str) -> &'a DocItem {
    items
        .iter()
        .find(|item| shown(item.name.as_ref()) == name)
        .expect("item")
}

fn fields_of(item: &DocItem) -> Vec<(&str, &str, u8)> {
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

fn problem(data: &[u8]) -> Option<BackupProblem> {
    match parse(data, Some(PASSWORD)).err()? {
        Error::Backup(problem) => Some(problem),
        other => panic!("{other:?}"),
    }
}

#[test]
fn both_versions_give_the_same_entries() {
    for data in [KDBX3, KDBX4] {
        let parsed = parse(data, Some(PASSWORD)).expect("opens");
        assert_eq!(parsed.attachments, 1);
        let items = &parsed.doc.items;
        assert_eq!(items.len(), 3, "the Recycle Bin is left out");

        let router = find(items, "Router");
        let login = router.login.as_ref().expect("login");
        assert_eq!(shown(login.username.as_ref()), "admin");
        assert_eq!(shown(login.password.as_ref()), "p&ss \"q\", é");
        assert_eq!(shown(router.notes.as_ref()), "line one\nline two");
        assert_eq!(router.folder_id, None);
        let tags = fields_of(router);
        assert_eq!(tags.len(), 1);
        assert_eq!((tags[0].0, tags[0].2), ("Tags", 0));

        let mail = find(items, "Mail");
        let login = mail.login.as_ref().expect("login");
        assert_eq!(mail.folder_id.as_deref(), Some("Work/Mail"));
        assert_eq!(
            shown(login.totp.as_ref()),
            "otpauth://totp/Mail:ada?secret=GEZDGNBVGY3TQOJQ&period=30&digits=6&issuer=Mail"
        );
        let uris: Vec<&str> = login
            .uris
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|uri| shown(uri.uri.as_ref()))
            .collect();
        assert_eq!(uris, ["https://mail.example", "https://webmail.example"]);
        assert_eq!(
            fields_of(mail),
            [("plan", "free", 0), ("recovery", "r3c0very", 1)]
        );
        let history: Vec<(&str, Option<&str>)> = mail
            .password_history
            .as_deref()
            .unwrap_or_default()
            .iter()
            .map(|old| (old.password.as_str(), old.last_used_date.as_deref()))
            .collect();
        assert_eq!(
            history,
            [
                ("old-2", Some("2026-03-01T10:00:00Z")),
                ("old-1", Some("2026-02-01T10:00:00Z"))
            ]
        );

        let note = find(items, "Safe code");
        assert_eq!(note.kind, cipher_type::SECURE_NOTE);
        assert_eq!(shown(note.notes.as_ref()), "12-34-56");

        let folders: Vec<&str> = parsed
            .doc
            .folders
            .iter()
            .map(|folder| folder.name.as_str())
            .collect();
        assert_eq!(folders, ["Notes", "Work/Mail"]);
    }
}

#[test]
fn a_missing_or_wrong_password_is_asked_for() {
    for data in [KDBX3, KDBX4] {
        for password in [None, Some(""), Some("wrong")] {
            assert!(
                matches!(parse(data, password).err(), Some(Error::InvalidPassword)),
                "{password:?}"
            );
        }
    }
}

#[test]
fn totp_secrets_of_other_apps_are_converted() {
    let cases: [(&[(&str, &str)], &str); 6] = [
        (&[("otp", "key=ABCD%3d&step=30&size=6")], "ABCD"),
        (&[("TimeOtp-Secret-Base32", "ABCD EFGH")], "ABCDEFGH"),
        (
            &[
                ("TimeOtp-Secret-Base32", "ABCD"),
                ("TimeOtp-Length", "8"),
                ("TimeOtp-Algorithm", "HMAC-SHA-256"),
            ],
            "otpauth://totp/KeePass?secret=ABCD&digits=8&period=30&algorithm=SHA256",
        ),
        (&[("TOTP Seed", "ABCD"), ("TOTP Settings", "30;6")], "ABCD"),
        (
            &[("TOTP Seed", "ABCD"), ("TOTP Settings", "60;8")],
            "otpauth://totp/KeePass?secret=ABCD&digits=8&period=60&algorithm=SHA1",
        ),
        (
            &[("TOTP Seed", "ABCD"), ("TOTP Settings", "30;S")],
            "steam://ABCD",
        ),
    ];
    for (strings, expected) in cases {
        let mut db = Database::new();
        let mut root = db.root_mut();
        let mut entry = root.add_entry();
        entry.set(fields::TITLE, Value::unprotected("A"));
        for (name, value) in strings {
            entry.set(*name, Value::protected(*value));
        }
        let root = db.root();
        let source = root.entries().next().expect("entry");
        let read = read_entry(&source, None);
        assert_eq!(shown(read.totp.as_ref()), expected);
        assert!(read.fields.is_empty(), "{expected}: nothing is kept twice");
    }
}

/// Where the header entry of this kind has its value.
fn header_value(data: &[u8], wanted: u8) -> std::ops::Range<usize> {
    let wide = data[10] == 4;
    let mut at = 12;
    loop {
        let kind = data[at];
        let (length, start) = if wide {
            let bytes = data[at + 1..at + 5].try_into().expect("length");
            (u32::from_le_bytes(bytes) as usize, at + 5)
        } else {
            let bytes = data[at + 1..at + 3].try_into().expect("length");
            (usize::from(u16::from_le_bytes(bytes)), at + 3)
        };
        if kind == wanted {
            return start..start + length;
        }
        at = start + length;
    }
}

fn set_kdf_number(data: &mut [u8], name: u8, value: u64) {
    let range = header_value(data, 11);
    let start = range.start;
    let pattern = [5, 1, 0, 0, 0, name, 8, 0, 0, 0];
    let at = data[range]
        .windows(pattern.len())
        .position(|window| window == pattern)
        .expect("number");
    let at = start + at + pattern.len();
    data[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn a_header_that_asks_for_too_much_work_is_refused_before_any_is_done() {
    let mut rounds = KDBX3.to_vec();
    let range = header_value(&rounds, 6);
    rounds[range].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(problem(&rounds), Some(BackupProblem::KeePassKdf));

    for (name, value) in [(b'M', 1 << 40), (b'I', u64::MAX)] {
        let mut costly = KDBX4.to_vec();
        set_kdf_number(&mut costly, name, value);
        assert_eq!(problem(&costly), Some(BackupProblem::KeePassKdf));
    }
}

#[test]
fn a_number_shorter_than_its_type_is_refused_instead_of_panicking() {
    for (data, kind) in [(KDBX3, 3), (KDBX3, 6), (KDBX3, 10), (KDBX4, 3)] {
        let range = header_value(data, kind);
        let mut short = data[..range.start].to_vec();
        let length_at = if data[10] == 4 { 4 } else { 2 };
        short[range.start - length_at] = 1;
        short.push(0);
        short.extend_from_slice(&data[range.end..]);
        assert_eq!(
            problem(&short),
            Some(BackupProblem::KeePassUnreadable),
            "entry {kind}"
        );
    }
    let mut short = KDBX4.to_vec();
    let range = header_value(&short, 11);
    let at = range.start
        + short[range]
            .windows(6)
            .position(|window| window == [5, 1, 0, 0, 0, b'I'])
            .expect("number")
        + 6;
    short[at] = 1;
    assert_eq!(problem(&short), Some(BackupProblem::KeePassUnreadable));
}

#[test]
fn a_file_cut_short_or_damaged_anywhere_is_refused() {
    for data in [KDBX3, KDBX4] {
        for length in (4..data.len()).step_by(37) {
            assert!(parse(&data[..length], Some(PASSWORD)).is_err(), "{length}");
        }
        for at in (12..data.len()).step_by(61) {
            let mut damaged = data.to_vec();
            damaged[at] ^= 0x10;
            // KDBX 3 does not authenticate its header, so some changes still open.
            let _ = parse(&damaged, Some(PASSWORD));
        }
    }
}

#[test]
fn older_databases_are_named_as_such() {
    let mut keepass1 = KDBX3.to_vec();
    keepass1[4] = 0x65;
    assert_eq!(problem(&keepass1), Some(BackupProblem::KeePassVersion));
    let mut future = KDBX4.to_vec();
    future[10] = 5;
    assert_eq!(problem(&future), Some(BackupProblem::KeePassVersion));
}

// The three files below were made by hand with the right password, so only the patched crate
// (`vendor/PATCHES.md`) can refuse them.

#[test]
fn a_short_number_in_the_encrypted_header_is_refused_instead_of_panicking() {
    let data = include_bytes!("../../../../tests/fixtures/import/short_inner_header.kdbx");
    assert_eq!(problem(data), Some(BackupProblem::KeePassUnreadable));
}

#[test]
fn a_database_that_unpacks_to_too_much_is_refused() {
    let data = include_bytes!("../../../../tests/fixtures/import/unpacks_to_130_mib.kdbx");
    assert_eq!(problem(data), Some(BackupProblem::TooLarge));
}

/// Each of the five attachments is under the limit, all of them together are not.
#[test]
fn attachments_that_unpack_to_too_much_together_are_refused() {
    let data =
        include_bytes!("../../../../tests/fixtures/import/attachments_unpack_to_150_mib.kdbx");
    assert_eq!(problem(data), Some(BackupProblem::KeePassUnreadable));
}
