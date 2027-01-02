//! Files of other password managers imported into a real Vaultwarden: what the server sends back
//! after a fresh sync, and a second import that adds nothing.

#![allow(clippy::unwrap_used, clippy::too_many_lines)]

use crate::support;

use std::path::{Path, PathBuf};

use support::{KdfChoice, TestVault, env, register};
use vk_vault::{
    VaultService,
    model::{CopyField, Filter, ItemData, ItemKind, ItemSummary, RestoreRequest},
};
use zeroize::Zeroizing;

/// `keepassxc-cli export -f csv` (2.8.0) of the database in `keepass3.kdbx`, without its Recycle Bin.
const KEEPASSXC_CSV: &str = r#""Group","Title","Username","Password","URL","Notes","TOTP","Icon","Last Modified","Created"
"Root","Router","admin","p&ss ""q"", é","https://router.example","line one
line two","","0","2026-03-01T10:00:00Z","2027-01-02T15:18:03Z"
"Root/Work/Mail","Mail","ada","new-pass","https://mail.example","","otpauth://totp/Mail:ada?secret=GEZDGNBVGY3TQOJQ&period=30&digits=6&issuer=Mail","0","2026-05-01T10:00:00Z","2027-01-02T15:18:03Z"
"Root/Notes","Safe code","","","","12-34-56","","0","2027-01-02T15:18:03Z","2027-01-02T15:18:03Z"
"#;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/import")
        .join(name)
}

#[tokio::test(flavor = "multi_thread")]
async fn csv_and_keepass_files_import_once_and_read_back_from_the_server() {
    let env = env();
    let keepass = Some("fixture pass");
    for (file, password) in [
        (None, None),
        (Some("keepass3.kdbx"), keepass),
        (Some("keepass4.kdbx"), keepass),
    ] {
        let account = register(&env, KdfChoice::Pbkdf2).await;
        let importer = TestVault::new();
        importer.login(&env.vw, &account).await;
        let path = file.map_or_else(
            || {
                let path = importer.data_dir.join("export.csv");
                std::fs::write(&path, KEEPASSXC_CSV).unwrap();
                path
            },
            fixture,
        );
        let label = file.unwrap_or("csv");
        let request = || RestoreRequest {
            file: path.clone(),
            password: password.map(|password| Zeroizing::new(password.to_owned())),
        };
        let first = importer.vault.restore_backup(request()).await.unwrap();
        assert_eq!(
            (first.restored, first.folders_created, first.skipped_items),
            (3, 2, 0),
            "{label}: {first:?}"
        );
        assert_eq!(
            first.skipped_attachments,
            usize::from(file.is_some()),
            "{label}"
        );
        assert_eq!(first.stopped, None, "{label}");

        // A device that never saw the file.
        let reader = TestVault::new();
        reader.login(&env.vw, &account).await;
        let vault = &reader.vault;
        let items = vault.search("", &Filter::default()).unwrap();
        assert_eq!(items.len(), 3, "{label}");
        let find =
            |name: &str| -> &ItemSummary { items.iter().find(|item| &*item.name == name).unwrap() };
        let reveal = |item: &ItemSummary, field| vault.reveal(&item.id, field).unwrap();
        let folder = |item: &ItemSummary| {
            let id = item.folder_id.clone()?;
            let folders = vault.folders().unwrap();
            let folder = folders.iter().find(|folder| folder.id == id).unwrap();
            Some(folder.name.to_string())
        };

        let router = find("Router");
        assert_eq!(folder(router), None, "{label}");
        assert_eq!(&*router.subtitle, "admin");
        assert_eq!(
            reveal(router, CopyField::Password).as_str(),
            "p&ss \"q\", é"
        );
        assert_eq!(
            reveal(router, CopyField::Notes).as_str(),
            "line one\nline two"
        );

        let mail = find("Mail");
        assert_eq!(folder(mail).as_deref(), Some("Work/Mail"), "{label}");
        assert_eq!(reveal(mail, CopyField::Password).as_str(), "new-pass");
        let code = vault.totp(&mail.id, 59).unwrap().code;
        assert_eq!(code.as_str(), "263420", "{label}");
        let ItemData::Login { uris, .. } = vault.draft(&mail.id).unwrap().data else {
            panic!("{label}: not a login");
        };
        let history = vault.password_history(&mail.id).unwrap();
        if file.is_some() {
            assert_eq!(uris.len(), 2, "{label}");
            let old: Vec<&str> = history.iter().map(|old| old.password.as_str()).collect();
            assert_eq!(old, ["old-2", "old-1"], "{label}");
        } else {
            assert_eq!(uris.len(), 1);
            assert!(history.is_empty());
        }

        let note = find("Safe code");
        assert_eq!(note.kind, ItemKind::SecureNote, "{label}");
        assert_eq!(folder(note).as_deref(), Some("Notes"), "{label}");

        let second = importer.vault.restore_backup(request()).await.unwrap();
        assert_eq!(
            (
                second.restored,
                second.folders_created,
                second.already_present
            ),
            (0, 0, 3),
            "{label}: {second:?}"
        );
    }
}
