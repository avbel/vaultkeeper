//! V2 (COSE) account vectors from sdk-internal's `test-vectors` and `cipher/blob/v1.rs`, copied
//! unchanged into `tests/vectors` (see `tests/vectors/PROVENANCE.md`). Every expected value is
//! upstream's. Groups as in `docs/solutions/v2-encryption-plan.md` §7.1: A (keys and type 7),
//! B (DataEnvelope), C (signatures).

use std::num::NonZeroU32;

use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
};
use ciborium::Value;
use coset::{
    AsCborValue, CborSerializable, CoseEncrypt0, CoseKeyBuilder, CoseSign1, Label,
    RegisteredLabelWithPrivate, iana,
};
use serde::Deserialize;
use serde_json::Value as Json;
use vk_crypto::{
    ContentFormat, ContentKey, DataEnvelope, DataEnvelopeNamespace, EncString, Error, Kdf,
    KeyAlgorithm, MasterKey, PrivateKey, PublicKey, SendKey, SymmetricKey,
    signing::{
        SecurityState, SignedPublicKey, SigningKey, SigningNamespace, VerifyingKey, verify_signed,
    },
};

fn load(path: &str) -> Json {
    let full = format!("{}/tests/vectors/{path}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&full).expect("vector file is readable");
    serde_json::from_str(&text).expect("vector file is JSON")
}

fn text<'a>(json: &'a Json, pointer: &str) -> &'a str {
    json.pointer(pointer)
        .and_then(Json::as_str)
        .unwrap_or_else(|| panic!("{pointer} is a string"))
}

fn b64(text: &str) -> Vec<u8> {
    STANDARD.decode(text).expect("vector base64")
}

fn enc(text: &str) -> EncString {
    text.parse().expect("vector EncString parses")
}

const V2_USERS: [&str; 2] = ["users/v2-argon2id-blob.json", "users/v2-pbkdf2-blob.json"];

fn user_key(user: &Json) -> SymmetricKey {
    SymmetricKey::from_bytes(&b64(text(user, "/rawCryptographicState/userKey")))
        .expect("the vector user key parses")
}

fn private_key(user: &Json, key: &SymmetricKey) -> PrivateKey {
    let wrapped = enc(text(
        user,
        "/account/accountCryptographicState/V2/private_key",
    ));
    PrivateKey::from_pkcs8_der(
        &wrapped
            .decrypt_as(key, ContentFormat::Pkcs8)
            .expect("decrypts"),
    )
    .expect("PKCS#8")
}

fn nz(value: u64) -> NonZeroU32 {
    NonZeroU32::new(u32::try_from(value).expect("fits")).expect("non-zero")
}

fn kdf(user: &Json) -> Kdf {
    let kdf = &user["unlockMethods"][0]["masterPasswordUnlock"]["master_password_unlock"]["kdf"];
    if let Some(pbkdf2) = kdf.get("pBKDF2") {
        return Kdf::Pbkdf2 {
            iterations: nz(pbkdf2["iterations"].as_u64().expect("iterations")),
        };
    }
    let argon = &kdf["argon2id"];
    Kdf::Argon2id {
        iterations: nz(argon["iterations"].as_u64().expect("iterations")),
        memory_mib: nz(argon["memory"].as_u64().expect("memory")),
        parallelism: nz(argon["parallelism"].as_u64().expect("parallelism")),
    }
}

// --- Group A: keys and type 7 -------------------------------------------------------------

#[test]
fn master_password_unwraps_the_padded_cose_user_key() {
    for path in V2_USERS {
        let user = load(path);
        let unlock = "/unlockMethods/0/masterPasswordUnlock";
        let master_key = MasterKey::derive(
            text(&user, &format!("{unlock}/password")).as_bytes(),
            text(&user, &format!("{unlock}/master_password_unlock/salt")),
            &kdf(&user),
        )
        .expect("valid KDF");
        let wrapped = enc(text(
            &user,
            &format!("{unlock}/master_password_unlock/masterKeyWrappedUserKey"),
        ));
        assert!(
            matches!(wrapped, EncString::AesCbc256HmacSha256 { .. }),
            "{path}"
        );
        let key = master_key.decrypt_user_key(&wrapped).expect("unwraps");
        assert_eq!(key.algorithm(), KeyAlgorithm::XAes256Gcm, "{path}");
        assert_eq!(
            key.to_bytes().as_slice(),
            b64(text(&user, "/rawCryptographicState/userKey")),
            "{path}"
        );
        assert_eq!(
            key.key_id().expect("a COSE key has an id").to_string(),
            text(&user, "/rawCryptographicState/userKeyId"),
            "{path}"
        );
        assert_eq!(
            master_key.server_hash(text(&user, &format!("{unlock}/password")).as_bytes()),
            text(&user, "/masterPasswordAuthenticationHash"),
            "{path}"
        );
    }
}

#[test]
fn the_decrypted_key_unlock_method_is_the_raw_user_key() {
    let user = load("users/v2-pbkdf2-blob.json");
    assert_eq!(
        text(&user, "/unlockMethods/1/decryptedKey/decrypted_user_key"),
        text(&user, "/rawCryptographicState/userKey")
    );
}

#[test]
fn the_user_key_byte_form_is_padded_canonical_cose() {
    for path in V2_USERS {
        let user = load(path);
        let raw = b64(text(&user, "/rawCryptographicState/userKey"));
        assert!(raw.len() > 64, "{path}: longer than any AES-CBC key");
        let key = user_key(&user);
        assert!(key.is_cose());
        assert_eq!(
            key.to_bytes().as_slice(),
            raw,
            "{path}: byte-exact round trip"
        );
    }
}

#[test]
fn private_and_signing_keys_decrypt_with_their_content_types() {
    for path in V2_USERS {
        let user = load(path);
        let key = user_key(&user);
        let private = enc(text(
            &user,
            "/account/accountCryptographicState/V2/private_key",
        ));
        assert_eq!(
            private
                .decrypt_as(&key, ContentFormat::Pkcs8)
                .expect("decrypts")
                .as_slice(),
            b64(text(&user, "/rawCryptographicState/privateKey")),
            "{path}"
        );
        assert!(matches!(
            private.decrypt_as(&key, ContentFormat::CoseKey),
            Err(Error::UnsupportedContentType)
        ));
        let signing = enc(text(
            &user,
            "/account/accountCryptographicState/V2/signing_key",
        ));
        assert_eq!(
            signing
                .decrypt_as(&key, ContentFormat::CoseKey)
                .expect("decrypts")
                .as_slice(),
            b64(text(&user, "/rawCryptographicState/signingKey")),
            "{path}"
        );
        // Neither is a key EncString::unwrap_key accepts.
        assert!(matches!(
            private.unwrap_key(&key),
            Err(Error::UnsupportedContentType)
        ));
        // The public key of the decrypted private key is the account's.
        let public =
            PublicKey::from_spki_der(&b64(text(&user, "/rawCryptographicState/publicKey")))
                .expect("SPKI");
        assert_eq!(private_key(&user, &key).public_key(), public, "{path}");
    }
}

#[test]
fn folder_names_and_cipher_keys_decrypt() {
    for path in V2_USERS {
        let user = load(path);
        let key = user_key(&user);
        let folder = &user["vault"]["folders"][0];
        assert_eq!(
            enc(text(folder, "/encrypted/name"))
                .decrypt_string(&key)
                .expect("decrypts")
                .as_str(),
            text(folder, "/decrypted/name"),
            "{path}"
        );
        for cipher in user["vault"]["ciphers"].as_array().expect("ciphers") {
            let cipher_key = enc(text(cipher, "/encrypted/key"))
                .unwrap_key(&key)
                .expect("the cipher key unwraps");
            assert_eq!(cipher_key.algorithm(), KeyAlgorithm::AesCbcHmac);
            assert_eq!(
                cipher_key.to_bytes().as_slice(),
                b64(text(cipher, "/keys/cipherKey")),
                "{path}"
            );
        }
    }
}

#[test]
fn the_send_seed_is_an_octet_stream_and_derives_the_send_key() {
    let user = load("users/v2-argon2id-blob.json");
    let key = user_key(&user);
    let send = &user["vault"]["sends"][0];
    let send_seed = enc(text(send, "/encrypted/key"))
        .decrypt_as(&key, ContentFormat::OctetStream)
        .expect("decrypts");
    assert_eq!(
        send_seed.as_slice(),
        STANDARD_NO_PAD
            .decode(text(send, "/decrypted/key"))
            .expect("seed")
    );
    let send_key = SendKey::from_seed(&send_seed).expect("16-byte seed");
    assert_eq!(
        enc(text(send, "/encrypted/name"))
            .decrypt_string(send_key.key())
            .expect("decrypts")
            .as_str(),
        text(send, "/decrypted/name")
    );
}

#[test]
fn a_v2_member_opens_the_organization_key() {
    let org = load("organizations/example-org.json");
    let member = &org["members"][2];
    assert_eq!(text(member, "/userVectorName"), "v2-argon2id-blob");
    let user = load("users/v2-argon2id-blob.json");
    let private = private_key(&user, &user_key(&user));
    let org_key = enc(text(member, "/organizationKeySealedToMember"))
        .decrypt_with_private_key(&private)
        .expect("decrypts");
    assert_eq!(org_key.as_slice(), b64(text(&org, "/organizationKey")));
}

#[test]
fn emergency_access_works_both_ways() {
    let v1 = load("users/v1-pbkdf2-password.json");
    let v2 = load("users/v2-argon2id-blob.json");
    let v1_private =
        PrivateKey::from_pkcs8_der(&b64(text(&v1, "/rawCryptographicState/privateKey")))
            .expect("PKCS#8");
    let v2_private = private_key(&v2, &user_key(&v2));

    // A V2 grantor's user key travels as its padded COSE bytes.
    let grant = load("emergency-access/v2-grants-v1.json");
    let bytes = enc(text(&grant, "/grantorUserKeySealedToGrantee"))
        .decrypt_with_private_key(&v1_private)
        .expect("decrypts");
    let grantor_key = SymmetricKey::from_bytes(&bytes).expect("a COSE user key");
    assert_eq!(
        grantor_key.to_bytes().as_slice(),
        b64(text(&v2, "/rawCryptographicState/userKey"))
    );

    let grant = load("emergency-access/v1-grants-v2.json");
    let bytes = enc(text(&grant, "/grantorUserKeySealedToGrantee"))
        .decrypt_with_private_key(&v2_private)
        .expect("decrypts");
    let grantor_key = SymmetricKey::from_bytes(&bytes).expect("an AES-CBC user key");
    assert_eq!(
        grantor_key.to_bytes().as_slice(),
        b64(text(&v1, "/rawCryptographicState/userKey"))
    );
}

#[test]
fn type7_round_trips_under_the_user_key() {
    let key = user_key(&load("users/v2-pbkdf2-blob.json"));
    for text in ["", "a", "exactly thirty-two bytes long!!!", "pässwörd ✓"] {
        let encrypted = EncString::encrypt_text(text, &key).expect("encrypts");
        let reparsed: EncString = encrypted.to_string().parse().expect("own output parses");
        assert!(encrypted.to_string().starts_with("7."));
        assert_eq!(
            reparsed.decrypt_string(&key).expect("decrypts").as_str(),
            text
        );
        assert!(matches!(
            reparsed.unwrap_key(&key),
            Err(Error::UnsupportedContentType)
        ));
    }
    let seed = EncString::encrypt_octets(&[7; 16], &key).expect("encrypts");
    assert_eq!(
        seed.decrypt_as(&key, ContentFormat::OctetStream)
            .expect("decrypts")
            .as_slice(),
        [7; 16]
    );
    assert!(matches!(
        EncString::encrypt(b"no content type", &key),
        Err(Error::ContentFormatRequired)
    ));
}

#[test]
fn wrap_key_follows_upstream_rules() {
    let user = user_key(&load("users/v2-pbkdf2-blob.json"));
    let other = SymmetricKey::generate_xaes_256_gcm();
    let cipher_key = SymmetricKey::generate();

    // AES-CBC key under a COSE key: type 7 legacy-key over the 64 raw bytes.
    let wrapped = EncString::wrap_key(&cipher_key, &user).expect("wraps");
    assert_eq!(
        wrapped
            .decrypt_as(&user, ContentFormat::LegacyKey)
            .expect("decrypts")
            .as_slice(),
        cipher_key.to_bytes().as_slice()
    );
    assert_eq!(
        wrapped.unwrap_key(&user).expect("unwraps").to_bytes(),
        cipher_key.to_bytes()
    );

    // COSE key under a COSE key: type 7 cose-key over the unpadded encoding; the unwrapped key's
    // byte form is the padded canonical one.
    let wrapped = EncString::wrap_key(&other, &user).expect("wraps");
    let unpadded = wrapped
        .decrypt_as(&user, ContentFormat::CoseKey)
        .expect("decrypts");
    assert!(unpadded.len() < other.to_bytes().len());
    assert_eq!(
        wrapped.unwrap_key(&user).expect("unwraps").to_bytes(),
        other.to_bytes()
    );

    // COSE key under an AES-CBC key: type 2 over the padded byte form.
    let wrapped = EncString::wrap_key(&user, &cipher_key).expect("wraps");
    assert!(matches!(wrapped, EncString::AesCbc256HmacSha256 { .. }));
    assert_eq!(
        wrapped.unwrap_key(&cipher_key).expect("unwraps").to_bytes(),
        user.to_bytes()
    );
}

fn folder_name(user: &Json) -> EncString {
    enc(text(&user["vault"]["folders"][0], "/encrypted/name"))
}

fn cose_body(encrypted: &EncString) -> CoseEncrypt0 {
    let EncString::CoseEncrypt0 { data } = encrypted else {
        panic!("expected type 7, got {encrypted:?}");
    };
    CoseEncrypt0::from_slice(data).expect("COSE_Encrypt0")
}

fn type7(message: CoseEncrypt0) -> EncString {
    EncString::CoseEncrypt0 {
        data: message.to_vec().expect("serializes"),
    }
}

#[test]
fn type7_decrypt_errors_are_typed() {
    let user = load("users/v2-pbkdf2-blob.json");
    let key = user_key(&user);
    let name = folder_name(&user);

    // Another XAES key: a different key id.
    assert!(matches!(
        name.decrypt(&SymmetricKey::generate_xaes_256_gcm()),
        Err(Error::WrongKeyId)
    ));
    // An AES-CBC key can't open XAES-256-GCM.
    assert!(matches!(
        name.decrypt(&SymmetricKey::generate()),
        Err(Error::UnsupportedCoseAlgorithm(-70010))
    ));
    // A type-2 string under a COSE key.
    let type2 = EncString::encrypt(b"x", &SymmetricKey::generate()).expect("encrypts");
    assert!(matches!(type2.decrypt(&key), Err(Error::WrongKeyType)));

    // The algorithm of another key type, and an unknown one.
    for (alg, expected_wrong_type) in [(-70000, true), (3, true), (-70011, true), (-99_999, false)]
    {
        let mut message = cose_body(&name);
        message.protected.original_data = None;
        message.protected.header.alg = Some(if alg == 3 {
            RegisteredLabelWithPrivate::Assigned(iana::Algorithm::A256GCM)
        } else {
            RegisteredLabelWithPrivate::PrivateUse(alg)
        });
        let result = type7(message).decrypt(&key);
        if expected_wrong_type {
            assert!(
                matches!(result, Err(Error::WrongKeyType)),
                "{alg}: {result:?}"
            );
        } else {
            assert!(
                matches!(result, Err(Error::UnsupportedCoseAlgorithm(-99_999))),
                "{result:?}"
            );
        }
    }

    // A 23-byte nonce.
    let mut message = cose_body(&name);
    message.unprotected.iv.pop();
    assert!(matches!(
        type7(message).decrypt(&key),
        Err(Error::MalformedCose(_))
    ));

    // A flipped tag byte, and a flipped protected header byte (the AAD).
    let mut message = cose_body(&name);
    if let Some(last) = message.ciphertext.as_mut().and_then(|ct| ct.last_mut()) {
        *last ^= 1;
    }
    assert!(matches!(type7(message).decrypt(&key), Err(Error::Decrypt)));
    let mut message = cose_body(&name);
    message.protected.original_data = None;
    message
        .protected
        .header
        .rest
        .push((Label::Int(-99), Value::from(1)));
    assert!(matches!(type7(message).decrypt(&key), Err(Error::Decrypt)));

    // No content type, and one Vaultkeeper does not know.
    let mut message = cose_body(&name);
    message.protected.original_data = None;
    message.protected.header.content_type = None;
    assert!(matches!(
        type7(message).decrypt(&key),
        Err(Error::ContentFormatRequired)
    ));
    let mut message = cose_body(&name);
    message.protected.original_data = None;
    message.protected.header.content_type = Some(coset::ContentType::Text(
        "application/x.bitwarden.not-a-format".to_owned(),
    ));
    assert!(matches!(
        type7(message).decrypt(&key),
        Err(Error::UnsupportedContentType)
    ));
}

#[test]
fn type7_parse_errors_are_typed() {
    let name = folder_name(&load("users/v2-pbkdf2-blob.json")).to_string();
    let body = b64(name.strip_prefix("7.").expect("type 7"));
    let truncated = format!("7.{}", STANDARD.encode(&body[..body.len() - 5]));
    let trailing = format!("7.{}", STANDARD.encode([&body[..], &[0]].concat()));
    let mut deep = vec![0x81u8; 40];
    deep.push(0);
    let deep = format!("7.{}", STANDARD.encode(deep));
    let too_long = format!("7.{}", "A".repeat(1 << 20));
    for text in [
        "7.AAAA".to_owned(),
        truncated,
        trailing,
        deep,
        format!("{name}|AAAA"),
        "7.ABC".to_owned(),
        too_long,
    ] {
        let result = text.parse::<EncString>();
        assert!(
            matches!(
                result,
                Err(Error::MalformedCose(_) | Error::MalformedEncString(_))
            ),
            "{}: {result:?}",
            &text[..text.len().min(40)]
        );
    }
}

#[test]
fn key_bytes_reject_other_cose_algorithms_and_bad_padding() {
    let user = load("users/v2-pbkdf2-blob.json");
    let raw = b64(text(&user, "/rawCryptographicState/userKey"));
    // alg -70010 is 3a 00 01 11 79; -70000 is 3a 00 01 11 6f.
    let alg = raw
        .windows(5)
        .position(|window| window == [0x3a, 0x00, 0x01, 0x11, 0x79])
        .expect("the XAES alg");
    let mut xchacha = raw.clone();
    xchacha[alg + 4] = 0x6f;
    assert!(matches!(
        SymmetricKey::from_bytes(&xchacha),
        Err(Error::UnsupportedKeyAlgorithm(-70000))
    ));
    // A content-encryption key can't pose as a user key.
    let cek = load("cipher-blob/v1-envelopes.json");
    assert!(matches!(
        SymmetricKey::from_bytes(&b64(text(&cek, "/vectors/0/cek"))),
        Err(Error::UnsupportedKeyAlgorithm(3))
    ));
    let mut bad_padding = raw.clone();
    if let Some(last) = bad_padding.last_mut() {
        *last = 0;
    }
    assert!(matches!(
        SymmetricKey::from_bytes(&bad_padding),
        Err(Error::InvalidPadding)
    ));
    assert!(matches!(
        SymmetricKey::from_bytes(&raw[..40]),
        Err(Error::InvalidKeyLength(40))
    ));
    let mut not_a_key = vec![0x80u8; 70];
    not_a_key.push(1);
    assert!(matches!(
        SymmetricKey::from_bytes(&not_a_key),
        Err(Error::MalformedCose(_))
    ));
}

#[test]
fn the_master_key_never_unwraps_type7() {
    let user = load("users/v2-pbkdf2-blob.json");
    let master = MasterKey::derive(
        b"password",
        "user@example.com",
        &Kdf::Pbkdf2 {
            iterations: nz(5_000),
        },
    )
    .expect("valid KDF");
    assert!(matches!(
        master.decrypt_user_key(&folder_name(&user)),
        Err(Error::UnsupportedEncType(7))
    ));
}

// --- Group B: DataEnvelope --------------------------------------------------------------------

#[derive(Deserialize)]
struct Versioned {
    version: String,
    content: Blob,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Blob {
    name: String,
    notes: Option<String>,
    type_data: Value,
}

fn map_text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value
        .as_map()?
        .iter()
        .find(|(label, _)| label.as_text() == Some(key))
        .and_then(|(_, value)| value.as_text())
}

// The expected values are the `test_blob_*` functions of upstream `cipher/blob/v1.rs`.
const BLOB_EXPECTED: [(&str, &str, &str, &str); 8] = [
    (
        "SECURE_NOTE",
        "Test Secure Note",
        "Some notes",
        "secureNote",
    ),
    ("LOGIN", "Test Login", "Login notes", "login"),
    ("CARD", "Test Card", "Card notes", "card"),
    ("IDENTITY", "Test Identity", "Identity notes", "identity"),
    ("SSH_KEY", "Test SSH Key", "SSH key notes", "sshKey"),
    (
        "BANK_ACCOUNT",
        "Test Bank Account",
        "Bank account notes",
        "bankAccount",
    ),
    ("PASSPORT", "Test Passport", "Passport notes", "passport"),
    (
        "DRIVERS_LICENSE",
        "Test Driver's License",
        "Driver's license notes",
        "driversLicense",
    ),
];

#[test]
fn upstream_blob_envelopes_unseal() {
    let vectors = load("cipher-blob/v1-envelopes.json");
    for vector in vectors["vectors"].as_array().expect("vectors") {
        let name = text(vector, "/name");
        let (_, expected_name, notes, kind) = BLOB_EXPECTED
            .iter()
            .find(|(vector_name, ..)| *vector_name == name)
            .expect("an expected blob");
        let cek = ContentKey::from_bytes(&b64(text(vector, "/cek"))).expect("the CEK parses");
        assert_eq!(
            cek.to_bytes().as_slice(),
            b64(text(vector, "/cek")),
            "{name}"
        );
        let envelope: DataEnvelope = text(vector, "/envelope").parse().expect("base64");
        assert_eq!(envelope.to_string(), text(vector, "/envelope"));
        let sealed: Versioned = envelope
            .unseal(DataEnvelopeNamespace::VaultItem, &cek)
            .expect("unseals");
        assert_eq!(sealed.version, "1", "{name}");
        assert_eq!(sealed.content.name, *expected_name);
        assert_eq!(sealed.content.notes.as_deref(), Some(*notes));
        assert_eq!(map_text(&sealed.content.type_data, "type"), Some(*kind));
        if name == "LOGIN" {
            assert_eq!(
                map_text(&sealed.content.type_data, "username"),
                Some("testuser@example.com")
            );
            assert_eq!(
                map_text(&sealed.content.type_data, "password"),
                Some("p@ssw0rd123")
            );
        }
    }
}

#[test]
fn envelope_errors_are_typed() {
    let vectors = load("cipher-blob/v1-envelopes.json");
    let cek = ContentKey::from_bytes(&b64(text(&vectors, "/vectors/0/cek"))).expect("CEK");
    let other = ContentKey::from_bytes(&b64(text(&vectors, "/vectors/1/cek"))).expect("CEK");
    let envelope: DataEnvelope = text(&vectors, "/vectors/0/envelope")
        .parse()
        .expect("base64");
    assert!(matches!(
        envelope.unseal::<Value>(DataEnvelopeNamespace::VaultItem, &other),
        Err(Error::WrongKeyId)
    ));
    let mut tampered = envelope.as_bytes().to_vec();
    if let Some(last) = tampered.last_mut() {
        *last ^= 1;
    }
    let tampered: DataEnvelope = STANDARD.encode(&tampered).parse().expect("base64");
    assert!(matches!(
        tampered.unseal::<Value>(DataEnvelopeNamespace::VaultItem, &cek),
        Err(Error::Decrypt)
    ));
    assert!(matches!(
        "@@@".parse::<DataEnvelope>(),
        Err(Error::MalformedCose(_))
    ));
}

#[test]
fn envelopes_round_trip_and_wrap_under_both_key_kinds() {
    let cek = ContentKey::generate();
    for item in ["", "short", &"long ".repeat(100)] {
        let envelope =
            DataEnvelope::seal(item, DataEnvelopeNamespace::VaultItem, &cek).expect("seals");
        let reparsed: DataEnvelope = envelope.to_string().parse().expect("base64");
        let opened: String = reparsed
            .unseal(DataEnvelopeNamespace::VaultItem, &cek)
            .expect("unseals");
        assert_eq!(opened, item);
    }
    for wrapping in [
        SymmetricKey::generate(),
        SymmetricKey::generate_xaes_256_gcm(),
    ] {
        let wrapped = cek.wrap(&wrapping).expect("wraps");
        let unwrapped = ContentKey::unwrap(&wrapped, &wrapping).expect("unwraps");
        assert_eq!(unwrapped.to_bytes(), cek.to_bytes());
        assert_eq!(unwrapped.key_id(), cek.key_id());
    }
}

#[test]
fn user_vector_blob_ciphers_unseal_end_to_end() {
    for path in V2_USERS {
        let user = load(path);
        let key = user_key(&user);
        for cipher in user["vault"]["ciphers"].as_array().expect("ciphers") {
            let data: Json =
                serde_json::from_str(text(cipher, "/encrypted/data")).expect("data is JSON");
            assert_eq!(data["format_version"], 1);
            let cipher_key = enc(text(cipher, "/encrypted/key"))
                .unwrap_key(&key)
                .expect("key");
            let cek = ContentKey::unwrap(&enc(text(&data, "/wrapped_cek")), &cipher_key)
                .expect("the CEK unwraps");
            let envelope: DataEnvelope = text(&data, "/envelope").parse().expect("base64");
            let sealed: Versioned = envelope
                .unseal(DataEnvelopeNamespace::VaultItem, &cek)
                .expect("unseals");
            let decrypted = &cipher["decrypted"];
            assert_eq!(sealed.version, "1");
            assert_eq!(sealed.content.name, text(decrypted, "/name"), "{path}");
            assert_eq!(sealed.content.notes.as_deref(), decrypted["notes"].as_str());
            assert_eq!(map_text(&sealed.content.type_data, "type"), Some("login"));
            assert_eq!(
                map_text(&sealed.content.type_data, "username"),
                Some(text(decrypted, "/login/username"))
            );
            assert_eq!(
                map_text(&sealed.content.type_data, "password"),
                Some(text(decrypted, "/login/password"))
            );
        }
    }
}

// --- Group C: signatures ----------------------------------------------------------------------

fn verifying_key(user: &Json) -> VerifyingKey {
    let signing = SigningKey::unwrap(
        &enc(text(
            user,
            "/account/accountCryptographicState/V2/signing_key",
        )),
        &user_key(user),
    )
    .expect("the signing key unwraps");
    signing.verifying_key()
}

#[test]
fn the_derived_verifying_key_is_the_accounts() {
    for path in V2_USERS {
        let user = load(path);
        let key = verifying_key(&user);
        assert_eq!(
            key.key_id().to_string(),
            text(&user, "/rawCryptographicState/signingKeyId")
        );
        assert_eq!(
            key.to_cose().expect("encodes"),
            b64(text(&user, "/rawCryptographicState/verifyingKey")),
            "{path}"
        );
        let parsed =
            VerifyingKey::from_cose(&b64(text(&user, "/rawCryptographicState/verifyingKey")))
                .expect("parses");
        assert_eq!(parsed, key);
    }
}

#[test]
fn security_state_and_signed_public_key_verify() {
    for path in V2_USERS {
        let user = load(path);
        let key = verifying_key(&user);
        let state = SecurityState::verify(
            text(
                &user,
                "/account/accountCryptographicState/V2/security_state",
            ),
            &key,
        )
        .expect("verifies");
        assert_eq!(
            Some(state.version()),
            user["account"]["securityVersion"].as_u64()
        );
        let public = SignedPublicKey::verify(
            text(
                &user,
                "/account/accountCryptographicState/V2/signed_public_key",
            ),
            &key,
        )
        .expect("verifies");
        assert_eq!(
            public,
            private_key(&user, &user_key(&user)).public_key(),
            "{path}"
        );
        assert_eq!(
            public.to_spki_der().expect("DER"),
            b64(text(&user, "/rawCryptographicState/publicKey"))
        );
    }
}

/// Upstream's wrapped signing key, re-wrapped by us, holds the same COSE_Key bytes.
#[test]
fn a_signing_key_wraps_to_upstreams_cose_key() {
    for path in V2_USERS {
        let user = load(path);
        let user_key = user_key(&user);
        let upstream = enc(text(
            &user,
            "/account/accountCryptographicState/V2/signing_key",
        ));
        let rewrapped = SigningKey::unwrap(&upstream, &user_key)
            .expect("unwraps")
            .wrap(&user_key)
            .expect("wraps");
        assert_eq!(
            rewrapped
                .decrypt_as(&user_key, ContentFormat::CoseKey)
                .expect("cose-key content"),
            upstream
                .decrypt_as(&user_key, ContentFormat::CoseKey)
                .expect("cose-key content"),
            "{path}"
        );
    }
}

/// A V1 account upgraded to V2 gets a new signing key that signs its public key and the initial
/// security state; both verify, and carry the protected header layout of upstream's objects.
#[test]
fn a_new_signing_key_signs_what_upstream_verifies() {
    let user = load(V2_USERS[0]);
    let user_key = user_key(&user);
    let public = private_key(&user, &user_key).public_key();
    let signing = SigningKey::generate();
    let unwrapped =
        SigningKey::unwrap(&signing.wrap(&user_key).expect("wraps"), &user_key).expect("unwraps");
    assert_eq!(unwrapped.key_id(), signing.key_id());
    let verifying = unwrapped.verifying_key();
    assert_eq!(verifying, signing.verifying_key());

    let signed_public = SignedPublicKey::sign(&public, &signing).expect("signs");
    assert_eq!(
        SignedPublicKey::verify(&signed_public, &verifying).expect("verifies"),
        public
    );
    let signed_state = SecurityState::sign_initial(&signing).expect("signs");
    let state = SecurityState::verify(&signed_state, &verifying).expect("verifies");
    assert_eq!(
        Some(state.version()),
        user["account"]["securityVersion"].as_u64()
    );

    for (ours, field) in [
        (signed_public, "signed_public_key"),
        (signed_state, "security_state"),
    ] {
        let ours = CoseSign1::from_slice(&b64(&ours)).expect("COSE_Sign1");
        let upstream = sign1(&user, field);
        assert_eq!(ours.protected.header.alg, upstream.protected.header.alg);
        assert_eq!(
            ours.protected.header.content_type,
            upstream.protected.header.content_type
        );
        assert_eq!(
            ours.protected.header.rest, upstream.protected.header.rest,
            "{field}"
        );
        assert_eq!(ours.protected.header.key_id, signing.key_id().as_bytes());
        assert_eq!(ours.payload.is_some(), upstream.payload.is_some());
    }
    assert_eq!(
        CoseSign1::from_slice(&b64(&SecurityState::sign_initial(&signing).expect("signs")))
            .expect("COSE_Sign1")
            .payload,
        sign1(&user, "security_state").payload,
        "the CBOR of the initial state is upstream's"
    );
}

fn sign1(user: &Json, field: &str) -> CoseSign1 {
    let bytes = b64(text(
        user,
        &format!("/account/accountCryptographicState/V2/{field}"),
    ));
    CoseSign1::from_slice(&bytes).expect("COSE_Sign1")
}

fn verify_state(message: CoseSign1, key: &VerifyingKey) -> Result<SecurityState, Error> {
    SecurityState::verify(&STANDARD.encode(message.to_vec().expect("serializes")), key)
}

#[test]
fn tampered_signatures_fail() {
    let user = load("users/v2-argon2id-blob.json");
    let key = verifying_key(&user);

    // A flipped byte in the payload, then in the signature.
    let mut message = sign1(&user, "security_state");
    if let Some(byte) = message
        .payload
        .as_mut()
        .and_then(|payload| payload.last_mut())
    {
        *byte ^= 1;
    }
    assert!(matches!(
        verify_state(message, &key),
        Err(Error::InvalidSignature)
    ));
    let mut message = sign1(&user, "security_state");
    if let Some(byte) = message.signature.get_mut(100) {
        *byte ^= 1;
    }
    assert!(matches!(
        verify_state(message, &key),
        Err(Error::InvalidSignature)
    ));

    // The namespace changed in the protected header breaks the signature; a signature made for
    // another namespace is refused before it is checked.
    let mut message = sign1(&user, "security_state");
    message.protected.original_data = None;
    for (label, value) in &mut message.protected.header.rest {
        if *label == Label::Int(-80000) {
            *value = Value::from(1);
        }
    }
    assert!(matches!(
        SignedPublicKey::verify(
            &STANDARD.encode(message.to_vec().expect("serializes")),
            &key
        ),
        Err(Error::InvalidSignature)
    ));
    let signed_key = b64(text(
        &user,
        "/account/accountCryptographicState/V2/signed_public_key",
    ));
    assert!(matches!(
        verify_signed::<Value>(&signed_key, &key, SigningNamespace::SecurityState),
        Err(Error::SignatureNamespace)
    ));

    // Another algorithm.
    let mut message = sign1(&user, "security_state");
    message.protected.original_data = None;
    message.protected.header.alg =
        Some(RegisteredLabelWithPrivate::Assigned(iana::Algorithm::EdDSA));
    assert!(matches!(
        verify_state(message, &key),
        Err(Error::UnsupportedSignatureAlgorithm)
    ));

    // The other vector's key.
    let other = verifying_key(&load("users/v2-pbkdf2-blob.json"));
    assert!(matches!(
        verify_state(sign1(&user, "security_state"), &other),
        Err(Error::InvalidSignature)
    ));
}

#[test]
fn only_ml_dsa_44_signing_keys_are_accepted() {
    let ed25519 = CoseKeyBuilder::new_okp_key()
        .key_id(vec![1; 16])
        .algorithm(iana::Algorithm::EdDSA)
        .param(-4, Value::Bytes(vec![2; 32]))
        .param(-1, Value::from(6))
        .build()
        .to_vec()
        .expect("encodes");
    assert!(matches!(
        SigningKey::from_cose(&ed25519),
        Err(Error::UnsupportedSignatureAlgorithm)
    ));
    // The upstream vector key, as a value, still parses after a round trip through coset.
    let user = load("users/v2-pbkdf2-blob.json");
    let raw = b64(text(&user, "/rawCryptographicState/signingKey"));
    let value = coset::CoseKey::from_slice(&raw)
        .expect("COSE_Key")
        .to_cbor_value()
        .expect("CBOR");
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&value, &mut bytes).expect("encodes");
    assert!(SigningKey::from_cose(&bytes).is_ok());
}
