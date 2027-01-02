use std::{fs, io::Write as _, path::Path};

use serde_json::{Value, json};
use vk_api::models::Cipher;
use vk_crypto::{EncString, Kdf};
use zeroize::Zeroizing;
use zip::{ZipWriter, write::SimpleFileOptions};

use super::{
    document::{DocFolder, DocItem, Document},
    plan::{self, Existing, FolderRef, Owners, Target},
    request::cipher_request,
    source::{self, Opened, Passwords, ZipKind},
};
use crate::{
    BackupProblem, Error,
    backup::{
        archive::{Archive, random_password},
        envelope,
        export::{self, ArchiveNote},
    },
    keys::KeyRing,
    model::{CLI_ACCESS_FIELD, SSH_SKIP_APPROVAL_FIELD},
    store::tests::temp_root,
    testutil::{self, ring},
};

const ITEM_ID: &str = "11111111-1111-1111-1111-111111111111";

/// A login in the shape Bitwarden's plain JSON export writes (bitwarden-exporters json.rs).
fn bitwarden_login() -> Value {
    json!({
        "id": ITEM_ID,
        "folderId": "f1",
        "organizationId": null,
        "collectionIds": null,
        "name": "Bank",
        "notes": "the notes",
        "type": 1,
        "login": {
            "username": "ada",
            "password": "s3cret",
            "uris": [
                {"uri": "https://bank.example", "match": 3},
                {"uri": "https://second.example", "match": null}
            ],
            "totp": "GEZDGNBVGY3TQOJQ",
            "fido2Credentials": [{
                "credentialId": "cred-1",
                "keyType": "public-key",
                "keyAlgorithm": "ECDSA",
                "keyCurve": "P-256",
                "keyValue": "key-value",
                "rpId": "bank.example",
                "userHandle": "handle",
                "userName": "ada",
                "counter": "0",
                "rpName": "Bank",
                "userDisplayName": "Ada",
                "discoverable": "true",
                "creationDate": "2026-01-02T03:04:05.000Z"
            }]
        },
        "favorite": true,
        "reprompt": 1,
        "fields": [
            {"name": "pin", "value": "1234", "type": 1, "linkedId": null},
            {"name": "user", "value": null, "type": 3, "linkedId": 100},
            {"name": CLI_ACCESS_FIELD, "value": "true", "type": 2, "linkedId": null}
        ],
        "passwordHistory": [
            {"password": "old", "lastUsedDate": "2026-01-01T00:00:00.000Z"}
        ],
        "revisionDate": "2026-02-01T00:00:00.000Z",
        "creationDate": "2026-01-01T00:00:00.000Z",
        "deletedDate": null
    })
}

fn doc_item(value: Value) -> DocItem {
    serde_json::from_value(value).expect("item")
}

/// What the server would store for the request, read back through the export like a vault item.
fn stored(request: &vk_api::models::CipherRequest) -> Cipher {
    let mut value = serde_json::to_value(request).expect("request");
    value["id"] = json!("22222222-2222-2222-2222-222222222222");
    value["revisionDate"] = json!("2026-03-01T00:00:00.000Z");
    serde_json::from_value(value).expect("cipher")
}

fn exported(cipher: &Cipher, keys: &KeyRing) -> Value {
    let item = export::item(cipher, keys)
        .expect("decrypts")
        .expect("known type");
    serde_json::to_value(&item).expect("json")
}

#[test]
fn a_restored_login_reads_back_as_the_file_had_it() {
    let keys = ring();
    let item = doc_item(bitwarden_login());
    let request = cipher_request(&item, Some("vault-folder".into()), &keys, true).expect("request");
    assert!(request.organization_id.is_none());
    assert!(request.key.is_some(), "a key of its own");
    assert!(
        !serde_json::to_string(&request)
            .expect("json")
            .contains("s3cret")
    );
    let back = exported(&stored(&request), &keys);
    let original = bitwarden_login();
    for key in [
        "name",
        "notes",
        "type",
        "login",
        "favorite",
        "reprompt",
        "fields",
        "passwordHistory",
    ] {
        assert_eq!(back[key], original[key], "{key}");
    }
    assert_eq!(back["folderId"], "vault-folder");
}

#[test]
fn a_file_of_unknown_origin_loses_vaultkeepers_marker_fields() {
    let keys = ring();
    let mut value = bitwarden_login();
    value["type"] = json!(5);
    value["login"] = Value::Null;
    value["sshKey"] = json!({"privateKey": "PRIVATE", "publicKey": "ssh-ed25519 AAA", "keyFingerprint": "SHA256:x"});
    value["fields"] = json!([
        {"name": SSH_SKIP_APPROVAL_FIELD, "value": "true", "type": 2, "linkedId": null},
        {"name": "note", "value": "kept", "type": 0, "linkedId": null}
    ]);
    let item = doc_item(value);
    let request = cipher_request(&item, None, &keys, false).expect("request");
    let back = exported(&stored(&request), &keys);
    assert_eq!(
        back["fields"],
        json!([{"name": "note", "value": "kept", "type": 0, "linkedId": null}])
    );
    assert_eq!(back["sshKey"]["privateKey"], "PRIVATE");
}

#[test]
fn cards_identities_and_notes_keep_their_values() {
    let keys = ring();
    let card = json!({"cardholderName": "Ada L", "brand": "Visa", "number": "4111111111111111",
        "expMonth": "1", "expYear": "2030", "code": "123"});
    let identity = json!({"title": "Dr", "firstName": "Ada", "middleName": null, "lastName": "L",
        "address1": "1 Way", "address2": null, "address3": null, "city": "London", "state": null,
        "postalCode": "N1", "country": "GB", "company": null, "email": "ada@example.com",
        "phone": null, "ssn": "123-45", "username": "ada", "passportNumber": "P1",
        "licenseNumber": null});
    for (kind, key, data) in [(3, "card", card), (4, "identity", identity)] {
        let item = doc_item(json!({"type": kind, "name": "x", key: data.clone()}));
        let back = exported(
            &stored(&cipher_request(&item, None, &keys, false).expect("request")),
            &keys,
        );
        assert_eq!(back[key], data, "{key}");
    }
    let note = doc_item(json!({"type": 2, "name": "", "notes": "text", "secureNote": {"type": 0}}));
    let back = exported(
        &stored(&cipher_request(&note, None, &keys, false).expect("request")),
        &keys,
    );
    assert_eq!(back["name"], "--", "Bitwarden's name for an unnamed item");
    assert_eq!(back["secureNote"], json!({"type": 0}));
}

fn write_file(dir: &Path, name: &str, contents: &str) -> std::path::PathBuf {
    fs::create_dir_all(dir).expect("dir");
    let path = dir.join(name);
    fs::write(&path, contents).expect("write");
    path
}

fn plain_export(items: &[Value]) -> String {
    json!({"encrypted": false, "folders": [{"id": "f1", "name": "Money"}], "items": items})
        .to_string()
}

fn open(
    path: &Path,
    given: Option<&str>,
    stored: Option<&str>,
    keys: &KeyRing,
) -> crate::Result<Opened> {
    source::open(path, &Passwords { given, stored }, keys)
}

fn pbkdf2() -> Kdf {
    Kdf::Pbkdf2 {
        iterations: std::num::NonZeroU32::new(5000).expect("non-zero"),
    }
}

#[test]
fn plain_and_password_protected_files_open() {
    let keys = ring();
    let dir = temp_root();
    let plain = plain_export(&[bitwarden_login()]);
    let opened = open(
        &write_file(&dir, "plain.json", &plain),
        None,
        Some("stored"),
        &keys,
    )
    .expect("plain");
    assert_eq!(opened.doc.items.len(), 1);
    assert_eq!(opened.doc.folders[0].name.as_str(), "Money");
    assert!(!opened.trusted);

    let sealed = envelope::seal(&plain, "file pw", pbkdf2()).expect("sealed");
    let path = write_file(&dir, "sealed.json", &sealed);
    assert!(matches!(
        open(&path, None, None, &keys),
        Err(Error::InvalidPassword)
    ));
    assert!(matches!(
        open(&path, Some("nope"), None, &keys),
        Err(Error::InvalidPassword)
    ));
    assert!(matches!(
        open(&path, None, Some("nope"), &keys),
        Err(Error::InvalidPassword)
    ));
    let typed = open(&path, Some("file pw"), Some("nope"), &keys).expect("typed");
    assert!(!typed.trusted);
    let stored = open(&path, Some(""), Some("file pw"), &keys).expect("stored");
    assert!(
        stored.trusted,
        "the stored backup password proves the file is the user's"
    );
    fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn what_is_not_an_export_is_refused() {
    let keys = ring();
    let dir = temp_root();
    for (name, text) in [
        ("list.json", "[1, 2]"),
        ("other.json", r#"{"name": "x"}"#),
        ("bin.json", "\u{0}PK"),
        ("notes.txt", "some text"),
    ] {
        let refused = open(&write_file(&dir, name, text), None, None, &keys).err();
        assert!(
            matches!(refused, Some(Error::Backup(BackupProblem::NotAnExport))),
            "{name}"
        );
    }
    let table = write_file(&dir, "bank.CSV", "date,amount\n1,2\n");
    assert!(matches!(
        open(&table, None, None, &keys).err(),
        Some(Error::Backup(BackupProblem::CsvColumns))
    ));
    assert!(matches!(
        open(&dir, None, None, &keys),
        Err(Error::Backup(BackupProblem::NotAFile))
    ));
    fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn an_account_restricted_export_opens_only_with_the_accounts_key() {
    let keys = ring();
    let mut cipher = testutil::login(ITEM_ID, "Bank", "ada", "s3cret", &keys);
    cipher.folder_id = Some("f1".into());
    let mut item = serde_json::to_value(&cipher).expect("cipher");
    item["collectionIds"] = Value::Null;
    let validation = EncString::encrypt(b"5b3a1e4c-guid", &keys.user())
        .expect("enc")
        .to_string();
    let folder = testutil::folder("f1", "Money", &keys);
    let file = json!({
        "encrypted": true,
        "encKeyValidation_DO_NOT_EDIT": validation,
        "folders": [{"id": folder.id, "name": folder.name}],
        "items": [item],
    })
    .to_string();
    let dir = temp_root();
    let path = write_file(&dir, "restricted.json", &file);
    let opened = open(&path, None, None, &keys).expect("same account");
    assert!(opened.trusted);
    assert_eq!(opened.doc.folders[0].name.as_str(), "Money");
    let login = opened.doc.items[0].login.as_ref().expect("login");
    assert_eq!(
        login.password.as_deref().map(String::as_str),
        Some("s3cret")
    );

    let refused = open(&path, None, None, &ring()).err();
    assert!(matches!(
        refused,
        Some(Error::Backup(BackupProblem::OtherKey))
    ));
    fs::remove_dir_all(dir).expect("cleanup");
}

fn archive_with(dir: &Path, name: &str, entries: &[(&str, &[u8])]) -> Zeroizing<String> {
    fs::create_dir_all(dir).expect("dir");
    let password = random_password().expect("password");
    let mut archive =
        Archive::create(&dir.join(name), password.clone(), chrono::Utc::now()).expect("zip");
    for (item, bytes) in entries {
        let (item, file) = item.split_once('/').expect("item/file");
        archive
            .add(item, file, 0, |out| Ok(out.write_all(bytes)?))
            .expect("entry");
    }
    archive.finish().expect("finish");
    password
}

fn own_backup(
    dir: &Path,
    stem: &str,
    items: Vec<Value>,
    zip_name: &str,
    password: &str,
) -> std::path::PathBuf {
    let note = ArchiveNote {
        archive_name: zip_name.to_owned(),
        password: Zeroizing::new(password.to_owned()),
        created: chrono::Utc::now(),
    };
    let keys = ring();
    let marker = export::build(
        &export::Contents {
            folders: vec![],
            ciphers: vec![],
        },
        &keys,
        Some(&note),
    )
    .expect("note");
    let mut document: Value = serde_json::from_str(&marker.json).expect("json");
    let mut all = items;
    all.extend(document["items"].as_array().cloned().unwrap_or_default());
    document["items"] = Value::Array(all);
    write_file(dir, &format!("{stem}.json"), &document.to_string())
}

#[test]
fn a_vaultkeeper_backup_finds_its_zip_by_its_own_name() {
    let keys = ring();
    let dir = temp_root();
    let stem = "vaultkeeper-backup_a@b.c-h_20261210-030405";
    let zip_name = format!("{stem}_attachments.zip");
    let password = archive_with(
        &dir,
        &zip_name,
        &[(&format!("{ITEM_ID}/scan.pdf"), b"%PDF")],
    );
    // A note left in the vault by an earlier web-vault import names another zip: an ordinary item.
    let older = own_backup(&dir, "older", vec![], "older_attachments.zip", "old");
    let older_items: Value =
        serde_json::from_str(&fs::read_to_string(&older).expect("read")).expect("json");
    let older_note = older_items["items"][0].clone();
    let path = own_backup(
        &dir,
        stem,
        vec![bitwarden_login(), older_note],
        &zip_name,
        &password,
    );

    let opened = open(&path, None, None, &keys).expect("opens");
    assert_eq!(
        opened.doc.items.len(),
        2,
        "only the matching note is taken out"
    );
    let source = opened.attachments.expect("zip");
    assert!(matches!(source.kind, ZipKind::Own { .. }));
    assert_eq!(source.entries.len(), 1);
    assert_eq!(
        (
            source.entries[0].owner.as_str(),
            source.entries[0].file_name.as_str()
        ),
        (ITEM_ID, "scan.pdf")
    );

    let key = vk_crypto::SymmetricKey::generate();
    let out = dir.join("encrypted");
    source::encrypt_entry(&source, &source.entries[0], &key, &out).expect("encrypted");
    let encrypted = fs::read(&out).expect("read");
    assert_eq!(
        &*vk_crypto::enc_buffer::decrypt_bytes(&key, &encrypted).expect("decrypts"),
        b"%PDF"
    );

    let picked_zip = open(&dir.join(&zip_name), None, None, &keys).err();
    assert!(matches!(
        picked_zip,
        Some(Error::Backup(BackupProblem::OwnZip))
    ));

    let renamed = dir.join("renamed.json");
    fs::copy(&path, &renamed).expect("copy");
    let renamed = open(&renamed, None, None, &keys).expect("opens");
    assert!(
        renamed.attachments_missing,
        "a renamed backup no longer finds its zip"
    );
    assert_eq!(
        renamed.doc.items.len(),
        3,
        "its note stays, with the zip password"
    );

    fs::remove_file(dir.join(&zip_name)).expect("remove zip");
    let without = open(&path, None, None, &keys).expect("opens");
    assert!(without.attachments_missing);
    assert!(without.attachments.is_none());
    fs::remove_dir_all(dir).expect("cleanup");
}

#[test]
fn a_bitwarden_zip_reads_its_data_and_attachment_entries() {
    let keys = ring();
    let dir = temp_root();
    fs::create_dir_all(&dir).expect("dir");
    let path = dir.join("bitwarden_export.zip");
    let mut zip = ZipWriter::new(fs::File::create(&path).expect("zip"));
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    zip.start_file("data.json", options).expect("entry");
    zip.write_all(plain_export(&[bitwarden_login()]).as_bytes())
        .expect("write");
    zip.add_directory("attachments/", options).expect("dir");
    zip.start_file("attachments/Bank/scan.pdf", options)
        .expect("entry");
    zip.write_all(b"%PDF").expect("write");
    zip.start_file("attachments/Bank/nested/x.txt", options)
        .expect("entry");
    zip.write_all(b"x").expect("write");
    zip.finish().expect("finish");

    let opened = open(&path, None, None, &keys).expect("opens");
    assert_eq!(opened.doc.items.len(), 1);
    let source = opened.attachments.expect("zip");
    assert!(matches!(source.kind, ZipKind::Bitwarden));
    let names: Vec<(&str, &str)> = source
        .entries
        .iter()
        .map(|entry| (entry.owner.as_str(), entry.file_name.as_str()))
        .collect();
    assert_eq!(names, [("Bank", "scan.pdf")]);
    fs::remove_dir_all(dir).expect("cleanup");
}

fn existing(id: &str, item: &DocItem, in_trash: bool) -> Existing {
    Existing {
        id: id.to_owned(),
        in_trash,
        editable: true,
        fingerprint: Some(plan::fingerprint(item)),
        attachment_names: Vec::new(),
    }
}

#[test]
fn items_match_by_id_then_by_content_counted_as_a_multiset() {
    let same =
        || doc_item(json!({"type": 2, "name": "note", "notes": "text", "secureNote": {"type": 0}}));
    let mut by_id = doc_item(bitwarden_login());
    by_id.notes = None;
    let items = vec![
        by_id,
        same(),
        same(),
        doc_item(json!({"type": 2, "name": "other"})),
    ];
    let vault = vec![
        existing(
            ITEM_ID,
            &doc_item(json!({"type": 2, "name": "changed since"})),
            false,
        ),
        existing("v2", &same(), true),
    ];
    assert_eq!(
        plan::match_existing(&items, &vault),
        [
            Target::SameId(0),
            Target::SameContent(1),
            Target::Create,
            Target::Create
        ]
    );
}

/// A rerun must find what an earlier run restored: the item as the vault holds it after the
/// restore hashes like the file's item, however the request normalised it.
#[test]
fn a_restored_item_fingerprints_like_the_files_item() {
    let keys = ring();
    let cases = [
        bitwarden_login(),
        json!({"type": 2, "name": null, "notes": "unnamed"}),
        json!({"type": 2, "name": "no secureNote object"}),
        json!({"type": 1, "name": "no login object"}),
        json!({"type": 1, "name": "uris", "login": {"uris": [
            {"uri": " https://padded.example ", "match": null},
            {"uri": "   ", "match": 2},
            {"uri": null, "match": null}
        ]}}),
        json!({"type": 3, "name": "card", "card": {"brand": "Visa", "number": "4111", "unknownKey": "x"}}),
        json!({"type": 4, "name": "identity", "identity": {"firstName": "Ada", "extra": "y"}}),
        json!({"type": 5, "name": "ssh", "sshKey": {"privateKey": "PRIVATE"}}),
    ];
    for case in cases {
        let item = doc_item(case.clone());
        let request = cipher_request(&item, None, &keys, false).expect("request");
        let restored = doc_item(exported(&stored(&request), &keys));
        assert_eq!(
            plan::fingerprint(&item),
            plan::fingerprint(&restored),
            "{case}"
        );
    }
}

#[test]
fn existing_attachment_names_are_numbered_like_the_zips() {
    let owners = Owners::new(&ZipKind::Bitwarden, &[]);
    let names = ["a.pdf", "a.pdf", "my.scan.pdf", "README", "README"].map(str::to_owned);
    assert_eq!(
        owners.spelled(&names),
        ["a.pdf", "a_1.pdf", "myscan.pdf", "README", "README_1"]
    );
}

#[test]
fn bitwarden_zip_owners_leave_out_deleted_and_organization_items() {
    let items = vec![
        doc_item(json!({"type": 2, "name": "Twin"})),
        doc_item(json!({"type": 2, "name": "Twin", "organizationId": "org"})),
        doc_item(json!({"type": 2, "name": "Twin", "deletedDate": "2026-01-01T00:00:00.000Z"})),
    ];
    assert_eq!(
        Owners::new(&ZipKind::Bitwarden, &items).owner("Twin"),
        Some(0)
    );
}

#[test]
fn the_fingerprint_ignores_ids_dates_empty_values_and_markers() {
    let base = bitwarden_login();
    let mut other = base.clone();
    other["id"] = json!("other");
    other["folderId"] = Value::Null;
    other["revisionDate"] = json!("2027-01-01T00:00:00.000Z");
    other["passwordHistory"] = Value::Null;
    other["notes"] = json!("the notes");
    other["fields"].as_array_mut().expect("fields").pop();
    other["login"]["totp"] = json!("GEZDGNBVGY3TQOJQ");
    let mut empty_vs_null = base.clone();
    empty_vs_null["login"]["fido2Credentials"][0]["rpName"] = json!("");
    assert_eq!(
        plan::fingerprint(&doc_item(base.clone())),
        plan::fingerprint(&doc_item(other))
    );
    assert_eq!(
        plan::fingerprint(&doc_item(base.clone())),
        plan::fingerprint(&doc_item(empty_vs_null))
    );
    let mut changed = base.clone();
    changed["login"]["password"] = json!("new");
    assert_ne!(
        plan::fingerprint(&doc_item(base)),
        plan::fingerprint(&doc_item(changed))
    );
}

#[test]
fn folders_are_matched_by_name_and_created_only_when_used() {
    let folder = |id: &str, name: &str| DocFolder {
        id: id.to_owned(),
        name: Zeroizing::new(name.to_owned()),
    };
    let file = [
        folder("a", "Money"),
        folder("b", "Work"),
        folder("c", "Work"),
        folder("d", "Unused"),
    ];
    let plan = plan::plan_folders(
        &file,
        &["a", "b", "c"],
        &[("v1".to_owned(), "Money".to_owned())],
    );
    assert_eq!(plan.to_create, ["Work"]);
    assert_eq!(plan.assign["a"], FolderRef::Existing("v1".to_owned()));
    assert_eq!(plan.assign["b"], FolderRef::New(0));
    assert_eq!(plan.assign["c"], FolderRef::New(0));
    assert!(!plan.assign.contains_key("d"));
}

#[test]
fn bitwarden_zip_names_follow_getdecryptedexportzip() {
    assert_eq!(
        plan::bitwarden_folder_name("Bank: main/old"),
        "Bank_ main_old"
    );
    assert_eq!(plan::bitwarden_folder_name("a__b?"), "a_b_");
    assert_eq!(plan::bitwarden_file_name("my.scan.v2.pdf"), "myscanv2.pdf");
    assert_eq!(plan::bitwarden_file_name("a:b.txt"), "a_b.txt");
    assert_eq!(plan::bitwarden_file_name("README"), "README");

    let items: Vec<DocItem> = ["Bank", "Twin", "Twin", "Solo_1"]
        .iter()
        .map(|name| doc_item(json!({"type": 2, "name": name})))
        .collect();
    let owners = Owners::new(&ZipKind::Bitwarden, &items);
    assert_eq!(owners.owner("Bank"), Some(0));
    assert_eq!(owners.owner("Twin"), None, "a repeated name is not guessed");
    assert_eq!(owners.owner("Twin_1"), None);
    assert_eq!(owners.owner("Solo_1"), Some(3));
    assert_eq!(owners.owner("Missing"), None);
}

#[test]
fn an_empty_document_has_no_items() {
    let doc: Document = serde_json::from_str(r#"{"items": []}"#).expect("doc");
    assert!(doc.items.is_empty() && doc.folders.is_empty());
}
