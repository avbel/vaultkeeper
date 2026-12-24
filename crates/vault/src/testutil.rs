//! Builders for encrypted server data in unit tests. Ciphertext comes straight from vk-crypto,
//! never from this crate's encrypt module, so decrypt paths are checked independently.

use serde_json::{Value, json};
use vk_api::models::{
    Attachment, Card, Cipher, Field, Folder, Identity, Login, LoginUri, PasswordHistory, Profile,
    SecureNote, SshKey, SyncResponse,
};
use vk_crypto::{EncString, SymmetricKey};

use crate::keys::KeyRing;

pub(crate) const USER_ID: &str = "3bef05d6-9070-48b4-b320-a5d425eec9fd";

/// The vk-crypto test vectors (sdk-internal), read in place.
pub(crate) mod vectors {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use serde_json::Value;
    use vk_api::models::{
        AccountKeys, AccountSecurityState, PublicKeyEncryptionKeyPair, SignatureKeyPair,
    };
    use vk_crypto::SymmetricKey;

    use crate::{keys::KeyRing, store::KnownState};

    pub(crate) fn load(path: &str) -> Value {
        let full = format!(
            "{}/../crypto/tests/vectors/{path}",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(&std::fs::read_to_string(full).unwrap()).unwrap()
    }

    pub(crate) fn text<'a>(json: &'a Value, pointer: &str) -> &'a str {
        json.pointer(pointer).and_then(Value::as_str).unwrap()
    }

    pub(crate) fn v2_user() -> Value {
        load("users/v2-pbkdf2-blob.json")
    }

    pub(crate) fn user_key(user: &Value) -> SymmetricKey {
        let bytes = STANDARD
            .decode(text(user, "/rawCryptographicState/userKey"))
            .unwrap();
        SymmetricKey::from_bytes(&bytes).unwrap()
    }

    const V2: &str = "/account/accountCryptographicState/V2";

    pub(crate) fn private_key(user: &Value) -> &str {
        text(user, &format!("{V2}/private_key"))
    }

    /// The account keys as Vaultwarden's profile lists them.
    pub(crate) fn account_keys(user: &Value) -> AccountKeys {
        let part = |name: &str| Some(text(user, &format!("{V2}/{name}")).to_owned());
        AccountKeys {
            public_key_encryption_key_pair: Some(PublicKeyEncryptionKeyPair {
                wrapped_private_key: part("private_key"),
                public_key: Some(text(user, "/rawCryptographicState/publicKey").to_owned()),
                signed_public_key: part("signed_public_key"),
            }),
            signature_key_pair: Some(SignatureKeyPair {
                wrapped_signing_key: part("signing_key"),
                verifying_key: Some(text(user, "/rawCryptographicState/verifyingKey").to_owned()),
                signature_algorithm: Some("ed25519".to_owned()),
            }),
            security_state: Some(AccountSecurityState {
                security_state: part("security_state"),
                security_version: Some(2),
            }),
        }
    }

    /// The vector account's ring, verified as V2.
    pub(crate) fn v2_ring(user: &Value) -> KeyRing {
        KeyRing::build(user_key(user), Some(private_key(user)), &[], None)
            .unwrap()
            .with_state(KnownState {
                v2: true,
                security_version: Some(2),
            })
    }
}

pub(crate) fn ring() -> KeyRing {
    KeyRing::build(SymmetricKey::generate(), None, &[], None).unwrap()
}

// Every encrypted field of the wire models is an `Option<String>`.
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn enc(plain: &str, key: &SymmetricKey) -> Option<String> {
    Some(
        EncString::encrypt(plain.as_bytes(), key)
            .unwrap()
            .to_string(),
    )
}

/// A cipher with its own item key wrapped by the ring's user key; returns it with the item key.
pub(crate) fn keyed(id: &str, kind: u8, name: &str, ring: &KeyRing) -> (Cipher, SymmetricKey) {
    let item = SymmetricKey::generate();
    let cipher = Cipher {
        id: id.into(),
        r#type: kind,
        name: enc(name, &item),
        key: Some(
            EncString::encrypt(&item.to_bytes(), &ring.user())
                .unwrap()
                .to_string(),
        ),
        edit: true,
        view_password: true,
        revision_date: "2026-11-08T17:00:59.321Z".into(),
        ..Cipher::default()
    };
    (cipher, item)
}

pub(crate) fn login(
    id: &str,
    name: &str,
    username: &str,
    password: &str,
    ring: &KeyRing,
) -> Cipher {
    let (mut cipher, item) = keyed(id, 1, name, ring);
    cipher.notes = enc("login notes", &item);
    cipher.login = Some(Login {
        username: enc(username, &item),
        password: enc(password, &item),
        password_revision_date: None,
        totp: enc("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", &item),
        uris: Some(vec![
            LoginUri {
                uri: enc("https://Example.com/login", &item),
                r#match: Some(3),
                uri_checksum: crate::passthrough::uri_checksum("https://Example.com/login", &item)
                    .ok(),
                ..LoginUri::default()
            },
            LoginUri {
                uri: enc("https://second.example.org", &item),
                r#match: None,
                uri_checksum: crate::passthrough::uri_checksum("https://second.example.org", &item)
                    .ok(),
                ..LoginUri::default()
            },
        ]),
        ..Login::default()
    });
    cipher.fields = Some(vec![
        Field {
            r#type: 1,
            name: enc("pin", &item),
            value: enc("4321", &item),
            linked_id: None,
            ..Field::default()
        },
        Field {
            r#type: 2,
            name: enc("flag", &item),
            value: enc("true", &item),
            linked_id: None,
            ..Field::default()
        },
    ]);
    cipher.password_history = Some(vec![PasswordHistory {
        password: enc("older", &item).unwrap(),
        last_used_date: "2026-01-01T00:00:00.000Z".into(),
        ..PasswordHistory::default()
    }]);
    cipher
}

/// Encrypted directly with the user key, the way items made before per-item keys are.
pub(crate) fn legacy_login(id: &str, name: &str, password: &str, ring: &KeyRing) -> Cipher {
    let user = &ring.user();
    Cipher {
        id: id.into(),
        r#type: 1,
        name: enc(name, user),
        login: Some(Login {
            username: enc("legacy-user", user),
            password: enc(password, user),
            ..Login::default()
        }),
        edit: true,
        view_password: true,
        revision_date: "2026-11-08T17:00:59.321Z".into(),
        ..Cipher::default()
    }
}

pub(crate) fn note(id: &str, name: &str, ring: &KeyRing) -> Cipher {
    let (mut cipher, item) = keyed(id, 2, name, ring);
    cipher.notes = enc("note body", &item);
    cipher.secure_note = Some(SecureNote::default());
    cipher
}

pub(crate) fn card(id: &str, name: &str, ring: &KeyRing) -> Cipher {
    let (mut cipher, item) = keyed(id, 3, name, ring);
    cipher.card = Some(Card {
        cardholder_name: enc("Ada Lovelace", &item),
        brand: enc("Visa", &item),
        number: enc("4111111111114242", &item),
        exp_month: enc("12", &item),
        exp_year: enc("2031", &item),
        code: enc("123", &item),
        ..Card::default()
    });
    cipher
}

pub(crate) fn identity(id: &str, name: &str, email: &str, ring: &KeyRing) -> Cipher {
    let (mut cipher, item) = keyed(id, 4, name, ring);
    cipher.identity = Some(Identity {
        first_name: enc("Ada", &item),
        last_name: enc("Lovelace", &item),
        email: if email.is_empty() {
            None
        } else {
            enc(email, &item)
        },
        phone: enc("+44 20 7946 0000", &item),
        username: enc("ada.l", &item),
        ssn: enc("078-05-1120", &item),
        ..Identity::default()
    });
    cipher
}

pub(crate) fn ssh(id: &str, name: &str, ring: &KeyRing) -> Cipher {
    let (mut cipher, item) = keyed(id, 5, name, ring);
    cipher.ssh_key = Some(SshKey {
        private_key: enc(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n",
            &item,
        ),
        public_key: enc("ssh-ed25519 AAAAC3Nza test@example", &item),
        key_fingerprint: enc("SHA256:fingerprint", &item),
        ..SshKey::default()
    });
    cipher
}

/// A bank account under the wire names the official clients write, with one property this client
/// does not model.
pub(crate) fn bank_account(id: &str, name: &str, ring: &KeyRing) -> (Cipher, SymmetricKey) {
    let (mut cipher, item) = keyed(id, 6, name, ring);
    let record = json!({
        "bankName": enc("First Bank", &item),
        "nameOnAccount": enc("Ada Lovelace", &item),
        "accountType": enc("savings", &item),
        "accountNumber": enc("000123456789", &item),
        "routingNumber": enc("021000021", &item),
        "branchNumber": null,
        "pin": enc("2468", &item),
        "iban": enc("GB33BUKB20201555555555", &item),
        "futureBank": enc("kept", &item),
    });
    let Value::Object(record) = record else {
        unreachable!("a JSON object literal");
    };
    cipher.bank_account = Some(record);
    (cipher, item)
}

pub(crate) fn attachment(id: &str, file_name: &str, key: &SymmetricKey) -> Attachment {
    Attachment {
        id: id.into(),
        url: None,
        file_name: enc(file_name, key),
        key: Some(
            EncString::encrypt(&SymmetricKey::generate().to_bytes(), key)
                .unwrap()
                .to_string(),
        ),
        size: Some("1234".into()),
        size_name: Some("1.21 KB".into()),
    }
}

pub(crate) fn folder(id: &str, name: &str, ring: &KeyRing) -> Folder {
    Folder {
        id: id.into(),
        name: enc(name, &ring.user()).unwrap(),
        revision_date: "2026-11-08T17:00:59.321Z".into(),
    }
}

pub(crate) fn profile() -> Profile {
    Profile {
        id: USER_ID.into(),
        email: "user@example.com".into(),
        name: None,
        key: None,
        private_key: None,
        organizations: Vec::new(),
        account_keys: None,
    }
}

pub(crate) fn sync(ciphers: Vec<Cipher>, folders: Vec<Folder>) -> SyncResponse {
    SyncResponse {
        profile: profile(),
        folders,
        collections: Vec::new(),
        ciphers,
        sends: Vec::new(),
        user_decryption: None,
    }
}
