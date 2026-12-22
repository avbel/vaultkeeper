# Plan: V2 account encryption in Vaultkeeper

Spec pin: `bitwarden/sdk-internal` commit `42c83915711d555a032d577a8f6b05f1efafde8a` ("REF"). This is the npm `gitHead` of `@bitwarden/sdk-internal` 0.2.0-main.1277, which web vault 2026.11.5 pins, and Vaultwarden 1.38 bundles that web vault. Every `sdk:` reference below is `path:line` at REF. Vaultwarden references (`vw:`) are to 1.38.0 (d9c15a5).

## 0. Why this is urgent

- Clients commit `d27ae4afb3` "Remove v1 master password registration" (2026-11-18) is in `web-v2026.11.5` (173 commits ahead, 0 behind) and in `desktop-v2026.11.1`. **Every account registered through Vaultwarden 1.38's bundled web vault is a V2 account.** Vaultkeeper cannot open any new Vaultwarden account today.
- Vaultwarden refuses a V2 login from clients below 2026.10.1, or below 2026.10.2 for desktop device types (`vw:src/api/identity.rs:618-670`). Vaultkeeper sends `2025.12.0` (`/home/andrey/projects/vaultkeeper/crates/api/src/http.rs:58`), so a V2 user currently gets "Please update your app to continue using Bitwarden".
- Existing V1 accounts are not upgraded automatically on Vaultwarden. The client-side auto-upgrade (`force-upgrade-v2-encryption`, clients `2592ccf7ad`) defaults to false and is not in Vaultwarden's `SUPPORTED_FEATURE_FLAGS` (`vw:src/config.rs:1576`). V1 accounts stay V1 unless the user upgrades them: in an official client by rotating keys, or in Vaultkeeper with Settings › General › Upgrade.

---

## 1. Wire formats (normative, at REF)

### 1.1 Account state of a V2 account

| Item | Where it arrives | Format |
|---|---|---|
| User key, wrapped by the master key | `token.key`, `profile.key`, `userDecryptionOptions.masterPasswordUnlock.masterKeyWrappedUserKey` | **Type 2** (AES-CBC-HMAC under the stretched master key). The plaintext is the **padded COSE_Key** (69 bytes in the vectors). |
| User key itself | — | COSE_Key map: `1(kty)=4 Symmetric`, `2(kid)=bstr16`, `3(alg)=-70010` (XAES-256-GCM) or `-70000` (XChaCha20-Poly1305), `4(key_ops)=[3,4,5,6]`, `-1(k)=bstr32`. Padded PKCS7-style to at least 65 bytes, always with ≥1 pad byte, so it can never be confused with a 32- or 64-byte legacy key. See `sdk:crates/bitwarden-crypto/src/keys/symmetric_crypto_key.rs:474` (`to_encoded`), `:517` (`to_encoded_raw`), `:682` (`TryFrom<&BitwardenLegacyKeyBytes>`: 32/64 bytes means legacy, more than 64 means unpad then COSE), `:831` (`pad_key`), `sdk:crates/bitwarden-crypto/src/keys/utils.rs:22-48` (`pad_bytes`/`unpad_bytes`), `sdk:crates/bitwarden-crypto/src/cose/mod.rs:130-244` (COSE_Key parse rules). Vector: `test-vectors/users/v2-pbkdf2-blob.json` → `rawCryptographicState.userKey` = `a5 01 04 02 50 <kid> 03 3a00011179 04 84 03 04 05 06 20 58 20 <k> 01`. |
| User key id | `userDecryptionOptions.masterPasswordUnlock.containedKeyId` and `userKeyId` (`vw:src/api/user_decryption.rs:39,51-52`) | Lowercase hex of the 16-byte kid (for example `"fd91ab64…"`). |
| Private key | `token.privateKey`, `profile.privateKey`, `accountKeys.publicKeyEncryptionKeyPair.wrappedPrivateKey` | **Type 7** under the user key, content type `284` (application/pkcs8), plaintext RSA-2048 PKCS#8 DER. |
| Signing key | `accountKeys.signatureKeyPair.wrappedSigningKey` | Type 7, content type `101` (application/cose-key). Plaintext is a COSE_Key: ML-DSA-44 = `kty 7 (AKP)`, alg ML-DSA-44, kid, `pub`, `priv` (a 32-byte seed); or Ed25519 = OKP, `crv 6`, `d`. See `sdk:crates/bitwarden-crypto/src/signing/signing_key.rs:180-200`. |
| Verifying key | `accountKeys.signatureKeyPair.verifyingKey` | COSE_Key bytes, base64. **Never trusted.** It is re-derived from the decrypted signing key. |
| Signed public key | `accountKeys.publicKeyEncryptionKeyPair.signedPublicKey` | base64 COSE_Sign1, namespace `1`. Payload CBOR `{algorithm: 0 (RsaOaepSha1), contentFormat: 0 (Spki), publicKey: bstr}`. See `sdk:crates/bitwarden-crypto/src/keys/signed_public_key.rs`. |
| Security state | `accountKeys.securityState.securityState` / `.securityVersion` | base64 COSE_Sign1, namespace `2`. Payload CBOR `{version: u64}`. New accounts have version 2. See `sdk:crates/bitwarden-core/src/key_management/security_state.rs:33-36,52-70`. |

V2 detection follows `sdk:crates/bitwarden-core/src/key_management/account_cryptographic_state.rs:143-195`: the private key is type 7, and then the signing key, the signed public key and the security state are all required. Unlock rules are in `:479-596` (`set_to_context`):
- a user key that is not XAES gives `WrongUserKeyType`;
- unwrap failures give `WrongUserKey`;
- a signature failure gives `TamperedData`.

New V2 state (`:331-351` `make()`) is an XAES user key, RSA-2048, ML-DSA-44 and security version 2.

### 1.2 Type 7 EncString (`Cose_Encrypt0_B64`)

- Text form: `"7." + base64(COSE_Encrypt0)`, exactly one part (`sdk:crates/bitwarden-crypto/src/enc_string/symmetric.rs:139-156`). The COSE array is untagged (`0x83 …`).
- Protected header:
  - `1 alg` = `-70010` XAES-256-GCM, `-70000` XChaCha20-Poly1305, or `-70011` AES-CBC-HMAC AEAD (decrypt only; upstream "enable encryption after Feb 2027", `sdk:crates/bitwarden-crypto/src/cose/mod.rs:33-45`);
  - `3 content type`;
  - `4 kid` (16 bytes, must equal the key's id, otherwise `WrongCoseKeyId`).
- Unprotected header: `5 iv` = a 24-byte nonce for both XAES and XChaCha.
- Ciphertext: AEAD output with the 16-byte tag appended. AAD = COSE `Enc_structure("Encrypt0", protected-bstr-as-received, h'')`.
- Code: `sdk:crates/bitwarden-crypto/src/cose/symmetric.rs:701-870` (XChaCha `701`, XAES `791-870`, CBC-HMAC AEAD `874`). Key-type dispatch: `sdk:…/enc_string/symmetric.rs:446-476` (encrypt) and `:479-520` (decrypt).
- Content types seen in vectors:
  - `"application/x.bitwarden.utf8-padded"`: text. It is padded to `32*(1+len/32)` and unpadded on decrypt (`sdk:…/cose/symmetric.rs:237-330`).
  - `"application/x.bitwarden.legacy-key"`: a wrapped 64-byte cipher key.
  - `42`: octet-stream (Send seed).
  - `284`: pkcs8.
  - `101`: cose-key.
  - Constants are in `sdk:…/cose/mod.rs:33-126`. `sdk:crates/bitwarden-crypto/src/content_format.rs:17-40`.
- Key wrapping (`sdk:crates/bitwarden-crypto/src/store/context.rs:224-306` unwrap, `:470-513` wrap):
  - a CBC-HMAC wrapper produces type 2 over `to_encoded()` (padded);
  - an XAES/XChaCha wrapper produces type 7 over the raw, unpadded encoding, with content type legacy-key for a 64-byte key or cose-key for a COSE key.
  - `generate_symmetric_key` (`:531`) still makes 64-byte CBC-HMAC keys. **Cipher keys and attachment keys stay 64-byte CBC-HMAC under a V2 user key.**
- RSA (type 4) wrapping of a V2 user key carries the padded COSE bytes (`sdk:crates/bitwarden-crypto/src/enc_string/asymmetric.rs:185-196`). Vector: `test-vectors/emergency-access/v2-grants-v1.json`.

What a V2 account holds (confirmed against `test-vectors/users/v2-argon2id-blob.json`):

| Object | Encryption |
|---|---|
| Folder name | type 7 utf8-padded under the user key |
| `cipher.key` | type 7 legacy-key under the user key |
| Send `key` (16-byte seed) | type 7 octet-stream under the user key |
| Send fields | type 2 under the HKDF send key (unchanged) |
| Attachment `key` and `fileName` | type 2 under the cipher key (unchanged) |
| Attachment file | EncArrayBuffer type 2 (unchanged; `sdk:crates/bitwarden-vault/src/cipher/attachment.rs:49-61`) |
| Org keys | type 4 under our RSA key (unchanged) |
| Org ciphers | legacy field-level (unchanged) |

### 1.3 Blob ciphers (personal items when the security version is at least 2)

- Format selection: `should_use_blob_encryption = organization_id.is_none() && security_version >= 2` (`sdk:crates/bitwarden-vault/src/cipher/cipher_client/mod.rs:48-53`; `BLOB_SECURITY_VERSION=2` at `security_state.rs:36`).
- Decrypt dispatches on the format (`sdk:crates/bitwarden-vault/src/cipher/cipher.rs:1658-1681`), **so official clients read legacy field-level items in V2 accounts too.**
- `cipher.data` holds a JSON string `{"format_version":1,"wrapped_cek":"2.…","envelope":"<base64 COSE_Encrypt0>"}` (`sdk:crates/bitwarden-vault/src/cipher/blob/sealed.rs:35-90`). It counts as a blob only if it is a JSON object with a `format_version` key (same rule as `vw:src/db/models/cipher.rs:67-76`). In a blob cipher, `name`, `notes`, `fields`, `passwordHistory` and every per-type object are null.
- `wrapped_cek`: type 2 under the cipher key, over a padded COSE_Key with `alg 3` (A256GCM), kid, `key_ops [4]`, k32, padded to 65 bytes. Vector `TEST_VECTOR_*_CEK` in `sdk:crates/bitwarden-vault/src/cipher/blob/v1.rs` tests.
- DataEnvelope (`sdk:crates/bitwarden-crypto/src/safe/data_envelope.rs:25,115-160,211-260`):
  - COSE_Encrypt0, protected `{1: 3 (A256GCM), 3: "application/x.bitwarden.cbor-padded", 4: cek-kid, -80002: 2 (DataEnvelope), -80001: 1 (VaultItem)}`;
  - unprotected `{5: 12-byte nonce}`;
  - plaintext = CBOR padded with `pad_bytes(data, 64)`: to max(64, len+1) bytes, always at least one pad byte, each pad byte equal to the pad count (see review correction R5).
  - Unseal checks the kid, the namespaces (missing ones are accepted), the content type, and that the alg equals the CEK alg.
- Plaintext CBOR is an adjacently tagged versioned enum `{"version":"1","content":CipherBlobV1}` (`sdk:…/cipher/blob/mod.rs:21-48`).
- `CipherBlobV1` (`sdk:…/cipher/blob/v1.rs`), camelCase:
  - top level: `name`, `notes`, `typeData` (internally tagged `"type"`: login | card | identity | secureNote | sshKey | bankAccount | passport | driversLicense), `fields`, `passwordHistory` (both skipped when empty);
  - typed members: fido2 `counter: u64`, `discoverable: bool`, `creationDate: DateTime`; `passwordHistory.lastUsedDate: DateTime`; `uris[].match: u8`; `field.type: u8`; `linkedId: u32`; `secureNoteType: u8`; `sshKey.{privateKey,publicKey,fingerprint}: String`, which are required.
- Official clients enforce `uriChecksum` when the security version is at least 2 (`cipher.rs:815`). We already write checksums for legacy items.

### 1.4 Signed objects

- COSE_Sign1:
  - protected header: `alg` (ML-DSA-44 IANA `-48`, or EdDSA `-8`), `kid`, content type CBOR, `-80000: namespace`;
  - payload: CBOR;
  - `Sig_structure("Signature1", protected, h'', payload)`.
- `sdk:crates/bitwarden-crypto/src/signing/signed_object.rs:87-115`; namespaces in `signing/namespace.rs` (`SignedPublicKey=1`, `SecurityState=2`).
- ML-DSA-44 is pure FIPS 204 with an empty context (`sdk:crates/bitwarden-crypto-primitives/src/ml_dsa_44.rs:61-63`).
- The verifying key comes from the seed (`signing_key.rs:195-197`).

---

## 2. Scope

### Release A: "V2 accounts open and work, personal item edits come next" (Phases 0–4)

Must work for a V2 account:
- Password login (PBKDF2 and Argon2id), all 2FA flows, the new-device OTP, login with device (both requesting and approving), and remembered 2FA.
- Unlock with the master password, PIN (local envelope) and biometric/Touch ID. Lock, auto-lock, account switching, and offline unlock from the cache.
- Sync, websocket notifications, the offline cache, search, the list, reveal, copy, autofill and TOTP for **all item types, in blob and legacy format**. SSH agent keys, attachment download, the password report, and backup export.
- Folders: create, rename and delete (type 7 text).
- Sends: list, create and edit (type 7 seed wrap).
- Organization items: full read and write (unchanged legacy format under the org key).
- Emergency access:
  - as grantor: confirm, which RSA-wraps the padded COSE user key;
  - as grantee: view of a V2 grantor, including blob items.
- Signature and security-state verification, failing closed (Phase 4).

Refused with a clear message in Release A (write gate):
- creating or updating **personal** items, browser "save login", passkey registration, backup restore into the personal vault, and share-to-org of a blob item;
- persisting the counter of an imported counting passkey. The assertion still succeeds; a warning is logged.

### Release B (Phase 5)

Personal item writes in **blob format**: create, update, browser save, passkeys and their counter, restore, share-to-org of blob items, and attachment upload to blob items.

Why blobs and not legacy writes: Vaultwarden would accept legacy writes (`vw:src/api/core/ciphers.rs:803-830`) and REF clients would read them. But `security_state.rs:5-21` states that a client at security version N+1 "will reject all items that are in format version A". Legacy writes would become invisible to official clients after a future version bump. Blob writes match what official clients do today.

### Out of scope, and behaviour when met

| Situation | Behaviour |
|---|---|
| V2 registration | Vaultkeeper has no registration UI. Nothing to do. |
| V1→V2 upgrade, or key rotation done elsewhere (including an admin reset) | Detected on sync (§5.6): the vault locks with "keys changed" and the next unlock uses the new key. The server's `v2UpgradeToken` is ignored. |
| V1→V2 upgrade started in Vaultkeeper | Added after Release B (2026-12-21): Settings › General › Upgrade, or after a master-password unlock or login when the server turns on `force-upgrade-v2-encryption` (Vaultwarden never does). Same request and skip rules as the official clients' `V2KeyRotationMigration`; see the architecture doc, "Upgrading to V2 here". |
| Password or KDF change | Vaultkeeper does not offer it. Unchanged. |
| TDE or Key Connector V2 | Already unsupported. Unchanged. |
| Server-side PIN (`PasswordProtectedKeyEnvelope`) | Not used. Our PIN is local (`/home/andrey/projects/vaultkeeper/crates/vault/src/vault/pin.rs:32-40`). |
| Emergency **takeover** of a V2 grantor | Read-only view works. Takeover stays disabled for V2 grantors ("use the official app") until open question Q3 is resolved. |
| Item Sends (`seal_blob_for_item_sends`) and unknown Send types | Listed as unsupported, as today. |
| Blob `format_version != 1` or envelope version other than `"1"` | Item shown with the placeholder "Item saved by a newer Bitwarden version" and read-only. |
| Verified security version > 2 | Vault opens **read-only**: the personal-write gate stays on, with its own message. |

---

## 3. Client-version header and other 1.38 gating

- New value: `CLIENT_VERSION = "2026.11.1"` in `/home/andrey/projects/vaultkeeper/crates/api/src/http.rs:58`. It must be at least 2026.10.2 because we send desktop device type 7. It matches the official desktop release that already ships V2-only registration. Also update `/home/andrey/projects/vaultkeeper/crates/api/tests/fixtures/capture.py:15` and the doc comment at `http.rs:56-57`.
- **Ship the bump together with Release A, never before.** If the header is bumped alone, V2 users log in and only see undecryptable items. Until then, Phase 0 maps the refusal to an honest message.
- Where Vaultwarden 1.38 checks the client version:
  - `check_client_version` runs after the credentials check in `sso_login` (`identity.rs:347,368`), `password_login` (`:480`), `passkey_login` (`:558`) and `user_api_key_login` (`:837`);
  - **not on the refresh-token grant.** An existing session therefore survives a V1→V2 upgrade done elsewhere, which is why §5.6 exists;
  - a missing header gives `version_header_missing` for every account.
- Other version gating in Vaultwarden: only `/sync` hiding SSH-key ciphers below 2024.12.0. That is already satisfied.
- Feature flags (`vw:src/config.rs:1576`) only feed `/config` for official clients. Relevant ones:
  - `pm-27278-v2-password-registration` and `enable-account-encryption-v2-jit-password-registration` mattered only for clients 2026.6.4–2026.11.1. Newer clients register V2 without a flag;
  - `pm-32009-new-item-types` (bank account, driver's license, passport) is already supported;
  - `force-upgrade-v2-encryption` is not supported by Vaultwarden.

  Vaultkeeper reads none of these flags, so nothing changes.

---

## 4. Crate and module design

### 4.1 `vk-crypto` (`/home/andrey/projects/vaultkeeper/crates/crypto`)

New modules: `cose.rs` (COSE_Key, Encrypt0 and Sign1 over `coset`), `padding.rs`, `envelope.rs` (DataEnvelope), `signing.rs`, `content_format.rs`. `keys.rs` and `enc_string.rs` change.

```rust
// keys.rs — public name kept so ~25 call sites compile unchanged
pub struct SymmetricKey(Inner);
enum Inner {
    AesCbcHmac { enc: Zeroizing<[u8; 32]>, mac: Option<Zeroizing<[u8; 32]>> }, // today's layout
    XAes256Gcm(CoseKey32),
    XChaCha20Poly1305(CoseKey32),
}
struct CoseKey32 { k: Zeroizing<[u8; 32]>, id: KeyId, ops: KeyOps, encoded: Zeroizing<Vec<u8>> }
pub struct KeyId([u8; 16]);           // Display = lowercase hex (server format)
pub enum KeyAlgorithm { AesCbcHmac, XAes256Gcm, XChaCha20Poly1305 }

impl SymmetricKey {
    pub fn generate() -> Self;                         // unchanged: 64-byte CBC-HMAC
    pub fn from_bytes(b: &[u8]) -> Result<Self>;       // 32|64 → legacy; >64 → unpad + COSE parse
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>>;      // legacy raw | padded COSE (verbatim `encoded`)
    pub fn algorithm(&self) -> KeyAlgorithm;
    pub fn key_id(&self) -> Option<&KeyId>;
    pub fn is_cose(&self) -> bool;
}

// enc_string.rs
pub enum EncString { AesCbc256{..}, AesCbc256HmacSha256{..}, Rsa2048OaepSha1{..},
                     CoseEncrypt0 { data: Vec<u8> } }          // type 7, kept opaque
impl EncString {
    pub fn encrypt(pt: &[u8], key: &SymmetricKey) -> Result<Self>;      // type 2 only; COSE key → Err(ContentFormatRequired)
    pub fn encrypt_text(pt: &str, key: &SymmetricKey) -> Result<Self>;  // type 2 | type 7 utf8-padded
    pub fn encrypt_octets(pt: &[u8], key: &SymmetricKey) -> Result<Self>; // type 2 | type 7 octet-stream (Send seed)
    pub fn wrap_key(k: &SymmetricKey, wrapping: &SymmetricKey) -> Result<Self>; // §1.2 wrap rules
    pub fn unwrap_key(&self, wrapping: &SymmetricKey) -> Result<SymmetricKey>;  // by type + content type
    pub fn decrypt(&self, key: &SymmetricKey) -> Result<Zeroizing<Vec<u8>>>;    // unpads utf8-padded
    pub fn decrypt_string(&self, key: &SymmetricKey) -> Result<Zeroizing<String>>;
}
pub struct DataEnvelope;   // seal/unseal<T: Serialize/DeserializeOwned>(namespace, cek) over A256GCM
pub struct ContentKey;     // A256GCM COSE key (CEK); deliberately NOT a SymmetricKey variant
pub mod signing { pub struct SigningKey; pub struct VerifyingKey; pub fn verify_signed<T>(..) }
```

Key-type dispatch rules:

| EncString | Key | Result |
|---|---|---|
| type 0 | 32-byte key | existing behaviour |
| type 2 | CBC-HMAC key | existing behaviour |
| type 2 | COSE key | `Error::WrongKeyType` |
| type 7 | XAES / XChaCha | decrypt, after checking alg = key alg, kid = key id, nonce length 24 |
| type 7 | CBC-HMAC key | alg `-70011` decrypt only (optional, §8 Q6); else `UnsupportedCoseAlgorithm` |
| type 4 | — | unchanged |

`unwrap_key` decodes:
- type 2 plaintext through `from_bytes`;
- type 7 with content type legacy-key through `from_bytes`;
- type 7 with content type cose-key through an unpadded COSE parse.

`SymmetricKey::from_bytes` rejects alg A256GCM with `UnsupportedKeyAlgorithm`, so a CEK can never pose as a user key.

New `vk_crypto::Error` variants:
- `WrongKeyType`
- `WrongKeyId`
- `UnsupportedKeyAlgorithm(i64)`
- `UnsupportedCoseAlgorithm(i64)`
- `MalformedCose(&'static str)`
- `InvalidPadding`
- `ContentFormatRequired`
- `UnsupportedContentType`
- `InvalidSignature`
- `UnsupportedSignatureAlgorithm`
- `SignatureNamespace`

Add every new `&'static str` detail to `/home/andrey/projects/vaultkeeper/crates/crypto/src/details.rs:28` (`MALFORMED_DETAILS`), and the variants to `CryptoErrorDto` in `/home/andrey/projects/vaultkeeper/crates/ipc/src/dto/error.rs:88-104,287+`.

**Zeroization**
- Keys are held in `Zeroizing`.
- After a COSE_Key parse, walk `coset::CoseKey.params` and zeroize every `ciborium::Value::Bytes` before drop, because coset does not do it. The input buffer is `Zeroizing<Vec<u8>>`.
- Enable the `zeroize` features of `xaes-256-gcm`, `chacha20poly1305` and `ml-dsa`.
- Expand the ML-DSA signing key from its seed only long enough to derive the verifying key, then drop it.
- Blob plaintext decodes into structs whose strings are `Zeroizing<String>` (zeroize's `serde` feature), straight from a `Zeroizing<Vec<u8>>` CBOR buffer, with no `ciborium::Value` copy.

**No panics on hostile input** (release builds use `panic = "abort"`, so a panic would let a server crash the app)
- Use fallible APIs only and no slice indexing.
- Size caps: EncString at most 1 MiB, `cipher.data` at most 500 000 chars (the same limit as `vw:ciphers.rs:394`), CBOR recursion limit 32 (`ciborium::de::from_reader_with_recursion_limit`).
- Unpad mirrors upstream (last byte n, `1 <= n <= len`).
- Never derive behaviour from the server-sent `verifyingKey` or `securityVersion`.
- `fill_random` may keep its `expect`, which is not reachable from input.

**Encoding.** We only need to *encode* COSE keys for the CEK and for tests. The user key's `to_bytes()` returns the decrypted bytes **verbatim**, so the seal-store input key material, PIN, biometric, RSA wraps and KeyRing slot round-trips are byte-stable. No re-encoding happens.

### 4.2 `vk-api` (`/home/andrey/projects/vaultkeeper/crates/api`)

- `models.rs`:
  - add `Profile.account_keys: Option<AccountKeys>` with nested `publicKeyEncryptionKeyPair{wrappedPrivateKey, publicKey, signedPublicKey}`, `signatureKeyPair{wrappedSigningKey, verifyingKey, signatureAlgorithm?}` and `securityState{securityState, securityVersion}`. Put `#[serde(default)]` on all of them; the real 1.37 sync fixtures send `signedPublicKey: null`;
  - `CipherRequest.name: Option<String>` with `skip_serializing_if` (it is `String` at `:403`);
  - add `CipherRequest.data: Option<String>`.
- `client.rs:771-780` `cipher_body`: no change (`encryptedFor` is already set). Do not send `encryptedByKeyId`: Vaultwarden checks it only when present (`vw:ciphers.rs:385-386`).
- Identity error parsing: keep the server's `error` code (`invalid_client_version`) so that the vault crate can map it without string-matching the English description. Confirm how `vk_api::Error::Server` is built in `crates/api/src/login.rs` (see Q7).

### 4.3 `vk-vault` (`/home/andrey/projects/vaultkeeper/crates/vault`)

**New `src/blob.rs`.** It mirrors `CipherBlobV1` exactly, as serde structs with the upstream attributes. It provides:
- `is_blob(&Cipher)`;
- `open(&Cipher, &KeyRing) -> Result<Opened>`. `Opened` is a **projection**: a legacy-shaped `Cipher` whose fields are re-encrypted locally, type 2 under the item key, with `extra["data"]` removed;
- `seal_request(&CipherRequest, item_key) -> Result<CipherRequest>` (Phase 5).

The projection keeps today's memory posture, where fields stay encrypted in `Entry` and are decrypted on reveal. It also keeps every read path (`index.rs:231-285`, reveal, record, export, the SSH agent) unchanged.

**`index.rs` `Entry`.**
- Add `wire: Option<Box<Cipher>>`, the server JSON, for blob items only.
- `Entry::new` (`:68`) projects blobs. On failure it shows a placeholder: the existing `UNDECRYPTABLE`, or "newer format" with `editable=false` for unknown versions.
- `to_json` (`:692-720`) writes `wire` when present, so `vault.json` stays byte-for-byte the server JSON and no `cache_format` bump is needed.
- `all_ciphers` (`:467`) keeps returning projections, which export needs.

**`keys.rs` `KeyRing`.**
- Hold `AccountCrypto { user_key_id, security_version: Option<u64> (verified), signatures: Verified | Unverified }`.
- `personal_writes() -> WriteMode { Legacy, Blob, Refused(reason) }`. Release A: COSE user key gives `Refused(NotYet)`. Release B: COSE user key with security version at most 2 gives `Blob`. A version above 2 gives `Refused(NewerSecurityVersion)`.
- Replace `encrypt_text_bytes(&key.to_bytes(), base)` with `EncString::wrap_key` at `encrypt.rs:64,106` and `new_item_key` (`:172`).
- Route folder-name and Send-seed encryption through `encrypt_text` / `encrypt_octets`.

**Session** (`/home/andrey/projects/vaultkeeper/crates/vault/src/vault/session.rs`):
- `wrong_key_as_invalid_password` (`:225,659,676`) must map **only** a MAC/AEAD failure to `InvalidPassword`. `UnsupportedKeyAlgorithm` / `MalformedCose` after a successful type-2 decrypt becomes `Error::UnsupportedEncryption(KeyAlgorithm)`.
- `install_unlocked` (`:666-720`) then verifies the V2 state against the cached `profile.account_keys`, which works offline.

**Sealed store** (`/home/andrey/projects/vaultkeeper/crates/vault/src/sealed_store.rs:1-10,86-93,313`):
- No on-disk migration: for V1 keys `to_bytes()` is unchanged.
- For V2 the HKDF input key material is the 69-byte padded COSE encoding, which is stable because it is kept verbatim. Document this in the module header.
- A user-key change (rotation or V1→V2) makes `refresh_token.enc` undecryptable. The existing path (`sync.rs:192-196`) deletes it and asks the user to log in again. Accept that, and message it (§5).

**PIN** (`pin.rs:108-130`):
- The envelope wraps `to_bytes()` with type 2 under the CBC-HMAC PIN key, which already works for COSE bytes.
- New behaviour: if the PIN-opened key fails the private-key check after a rotation elsewhere, forget the PIN and return `PinUnavailable` instead of `InvalidPassword`.
- Biometric: the same path through `unlock_with_user_key` (`:598-604`).

**Unchanged byte paths** (they work as-is once `SymmetricKey` handles COSE):
- `device_login.rs:219-246` (RSA → `from_bytes`)
- `auth_requests.rs:153-156` and `emergency.rs:196-198` (RSA over `to_bytes()`)
- `emergency.rs:219-224`
- `attachments.rs:78-79,220` (cipher keys stay CBC-HMAC)

**Writes, Phase 5** (`encrypt.rs`): after `build`:
- if `organization_id.is_none() && keys.personal_writes()==Blob`, call `blob::seal_request`. It:
  - decrypts every EncString of the request with the item key;
  - validates and normalizes RFC 3339 dates, the u64 counter, the bool discoverable flag and the required SSH fields;
  - builds `CipherBlobV1` and seals it;
  - sets `data`, sets `name=None`, and nulls the per-type objects, `fields`, `passwordHistory` and `notes`;
- otherwise strip any carried `data` from the top-level extras so that a legacy write is never misread as a blob (add `"data"` to the handling at `encrypt.rs:31`).

The CEK is new on every save, as upstream does (`sdk:…/cipher/blob/encryption.rs:89-148`).

---

## 5. UX and error messages

Add `Error::UnsupportedEncryption(UnsupportedEncryption)` (`/home/andrey/projects/vaultkeeper/crates/vault/src/error.rs`), `WireError::UnsupportedEncryption` (`ipc/src/dto/error.rs:52-72`), a match arm in `/home/andrey/projects/vaultkeeper/app/src/viewmodel.rs:439` and ftl keys in `/home/andrey/projects/vaultkeeper/locales/en/app.ftl` (after `:954`).

| Key | Text (proposal) |
|---|---|
| `error-account-v2-unsupported` (Phase 0) | Vaultkeeper can't open this account yet: it uses Bitwarden's newer account encryption. Update Vaultkeeper, or use the official Bitwarden apps for now. |
| `error-key-algorithm-unsupported` | This account's encryption key uses an algorithm Vaultkeeper doesn't support ({ $alg }). |
| `error-account-keys-tampered` | The server sent account keys whose signature doesn't check out, so the vault was not unlocked. Contact your server administrator. |
| `error-account-keys-changed` | Your account's encryption keys changed on another device. Unlock again with your master password. |
| `error-v2-writes-not-yet` (Release A) | Editing items in your personal vault isn't supported for accounts with the new encryption yet. Organization items, folders and Sends still work. |
| `error-security-version-newer` | This account's security level (version { $version }) is newer than Vaultkeeper supports, so the vault is read-only. |
| `item-newer-format` (placeholder name) | Item saved by a newer Bitwarden version |
| `error-item-newer-format` | This item was saved in a newer format. Edit it in the official Bitwarden app. |
| `error-emergency-takeover-v2` | Taking over an account with the new encryption isn't supported yet. Use the official Bitwarden app. |

---

## 6. Phases

### Phase 0: fail clearly (small; can ship in the next patch release)

Changes:
- `crates/api`: keep `invalid_client_version` as a typed error.
- `crates/vault/src/vault/session.rs` `login_error` (`:814-827`): map it to `UnsupportedEncryption(AccountV2)`.
- Defence for servers that don't check the version:
  - if `token.privateKey` or `profile.privateKey` starts with `"7."`, or `profile.account_keys.securityState` is present, refuse with the same error before anything is saved;
  - in `sync.rs` `install_synced` (`:62-98`), a private key that changed to type 7 for a logged-in account **locks the vault** with `error-account-keys-changed`.
- Add the error plumbing above and the ftl strings.

Acceptance:
- Unit tests over the 1.38 error JSON and over the vector `token`/`sync` shapes.
- An e2e that registers a V2 account (§7.2) and checks the clear message with header `2025.12.0`.
- `scripts/check.sh` passes.

### Phase 1: `vk-crypto` V2 primitives (depends on nothing)

New dependencies, added under `[workspace.dependencies]` in `/home/andrey/projects/vaultkeeper/Cargo.toml` and used by `crates/crypto/Cargo.toml`:

| Crate | Version | Notes |
|---|---|---|
| `coset` | `0.4.2` | same crate as upstream; pulls `ciborium-io` |
| `ciborium` | `0.2.2` | |
| `xaes-256-gcm` | `0.1.0` | features `zeroize`; uses aead 0.6, aes 0.9, aes-gcm 0.11, all already in the lock |
| `chacha20poly1305` | `0.11.0` | features `zeroize`; adds poly1305 0.9 |
| `aes-gcm` | — | already a workspace dependency (`0.11.1`) |
| `zeroize` | — | add feature `serde` |

Work:
- Implement §4.1 except signing.
- Rewrite the `"7.ABC" is rejected` test in `enc_string.rs` to expect `MalformedCose`.

Acceptance:
- All of §7.1 groups A and B pass.
- Every type-7 decrypt error case is a typed error.
- A proptest or fuzz smoke test over the EncString, COSE_Key and Encrypt0 parsers finds no panics.

### Phase 2: DataEnvelope and blob codec (depends on Phase 1)

Work:
- `vk-crypto` `envelope.rs` and `ContentKey`.
- `vk-vault` `blob.rs`: decode, and the projection only.

Acceptance:
- Every `TEST_VECTOR_<TYPE>_CEK`/`_ENVELOPE` in `sdk:…/blob/v1.rs` decodes to the upstream expected struct.
- Both user-vector blob ciphers (`v2-*-blob.json`) project, and their decrypted fields equal `vault.ciphers[i].decrypted`.
- `format_version: 2` and `"version": "2"` give the "newer format" placeholder.

### Phase 3: vault integration for reads, and Release A (depends on Phases 1 and 2)

Work:
- Models (§4.2).
- KeyRing and session changes, PIN, biometric, device login, auth-request approve, emergency view and grantor confirm.
- Folder and Send writes with type 7.
- The `Entry` projection and the `wire` cache.
- Rotation detection in `install_synced`: if `profile.key` changed and the cached or new private key no longer decrypts under the in-memory user key, lock with `error-account-keys-changed`.
- The personal-write gate, including the browser save path and the passkey counter skip.
- `CLIENT_VERSION` bump (§3).

Acceptance:
- Every e2e in §7.2 except "personal writes" passes.
- Existing e2e suites (`crates/vault/tests/e2e_*.rs`) stay green on V1 accounts.
- Manual check with a web-vault-made account (§7.3).

### Phase 4: signatures and security state (depends on Phase 1; ship in Release A if it is ready, otherwise as the first patch)

Dependencies:
- `ml-dsa = "0.1.3"` (MSRV 1.87 ≤ 1.99; features `zeroize`).
- `ed25519-dalek = "2.2.0"`, which is already in `Cargo.lock` through `ssh-key 0.6.7`, so no new crates.

Work, at unlock (`install_unlocked`):
- unwrap the signing key (type 7, cose-key);
- derive the verifying key;
- verify the signed public key: namespace 1, payload algorithm RsaOaepSha1, and its SPKI equal to the public key of our decrypted private key;
- verify the security state: namespace 2;
- record the verified `security_version`;
- failure gives `error-account-keys-tampered`, failing closed as in `account_cryptographic_state.rs` `set_to_context`.

Acceptance (§7.1 group C):
- `rawCryptographicState.verifyingKey` equals our derived key (compare the COSE public bytes).
- Both vectors verify.
- A flipped byte in the payload, signature or namespace fails.
- An unknown signature algorithm gives `UnsupportedSignatureAlgorithm`.

### Phase 5: blob writes, Release B (depends on Phases 3 and 4)

Work:
- `blob::seal_request` and the `CipherRequest` changes.
- Lift the gate.
- Share-to-org of blob items: `for_share` plus stripping `data`.
- Restore and passkey counter.

Acceptance:
- Round trip with our encoder and decoder.
- The interop harness (§7.1 group D) decrypts our sealed outputs for all 8 types.
- e2e create, edit and attach on V2.
- The web vault shows Vaultkeeper's edits (§7.3).

### Phase 6: documentation

- Update `/home/andrey/projects/vaultkeeper/docs/solutions/vaultkeeper-architecture.md` (V2 key model, projection, write modes, spec pin REF).
- Add a "spec bump" checklist that is run whenever `tests/e2e/compose.yaml` moves to a new Vaultwarden release.

---

## 7. Testing

### 7.1 Vectors (the project rule is upstream vectors, never self-computed)

- Copy from sdk-internal@REF into `/home/andrey/projects/vaultkeeper/crates/crypto/tests/vectors/` (license `GPL-3.0-only OR LicenseRef-Bitwarden-SDK`, compatible; keep a `PROVENANCE.md` with the commit and paths):
  - `test-vectors/users/v2-argon2id-blob.json` and `v2-pbkdf2-blob.json`;
  - `v1-pbkdf2-password.json`;
  - `test-vectors/emergency-access/v1-grants-v2.json` and `v2-grants-v1.json`;
  - `test-vectors/organizations/example-org.json`;
  - the `TEST_VECTOR_*` constants from `bitwarden-vault/src/cipher/blob/v1.rs` tests.
- **A (keys and type 7):**
  - master password → `masterKeyWrappedUserKey` → equals `rawCryptographicState.userKey`. Run once per KDF and mark it slow; the other tests start from `unlockMethods[].decryptedKey`;
  - the private key decrypts to `privateKey`;
  - the signing key decrypts to `signingKey`;
  - the folder name gives `"Test Folder"`;
  - `cipher.key` unwraps to `keys.cipherKey`;
  - the Send key gives the seed `Pgui0FK85cNhBGWHAlBHBw`;
  - the org vector: the V2 member decrypts the org key;
  - both emergency directions decrypt;
  - negatives: wrong kid, alg mismatch, a 23-byte nonce, a flipped tag, bad padding, truncated CBOR, deep nesting.
- **B (blob):** every v1.rs CEK/envelope pair, and the user-vector ciphers end to end (§Phase 2).
- **C (signatures):** §Phase 4.
- **D (throwaway sdk-internal program; interop and coverage gaps, not committed to the workspace):**
  - Check out sdk-internal at REF outside the repo and add an `#[ignore]` test inside `crates/bitwarden-vault`, because `CipherBlobV1` is `pub(crate)`. It prints JSON for:
    - a blob for each of the 8 types with every field set (uris with match, fields including linked, password history, fido2);
    - an XChaCha user key (`make(XChaCha20Poly1305)` still works at REF) with type-7 text, octet, legacy-key, pkcs8 and cose-key samples;
    - Ed25519-signed state;
    - tampered variants.
  - Commit the *outputs* as vectors, plus the generator source under `docs/solutions/v2-vectors-generator/` for reproducibility.
  - The reverse direction (Phase 5): the same program reads `target/v2-interop/*.json` written by an `#[ignore]` vk test and unseals them. This is run by hand before Release B.

### 7.2 e2e (`/home/andrey/projects/vaultkeeper/crates/vault/tests`, Vaultwarden `1.38.0` image)

- `support::register_v2(env, vector)` in `/home/andrey/projects/vaultkeeper/crates/vault/tests/support/mod.rs` (next to `register`, `:87-150`). The release image has no `/test/seeder`, which needs `unsafe_test_mode` (`vw:src/api/test_seeder.rs:1-16`). Steps:
  1. Pick a unique email and use the vector password.
  2. Derive the master key and re-wrap the vector's padded user key as type 2.
  3. Send `register/send-verification-email`.
  4. Post `register/finish` in the current format (`vw:src/api/core/accounts.rs:114-158,234-344,453-474`):
     - `masterPasswordAuthentication{kdf,salt=email,hash}`;
     - `masterPasswordUnlock{kdf,salt,masterKeyWrappedUserKey,containedKeyId=userKeyId}`;
     - `accountKeys{userKeyEncryptedAccountPrivateKey, accountPublicKey, publicKeyEncryptionKeyPair{wrappedPrivateKey, publicKey, signedPublicKey}, signatureKeyPair{signatureAlgorithm:"mldsa44", wrappedSigningKey, verifyingKey}, securityState{securityState, securityVersion:2}}`.
  5. Upload the vector's encrypted folder and ciphers. The `data` blob and `key` are independent of the email; send them through `RawSession::api` with `encryptedFor`.
- New `crates/vault/tests/e2e_v2.rs`. Each step's expected values are the vector's `decrypted` values:
  1. login and unlock with the PBKDF2 and Argon2id vectors;
  2. list, search and reveal;
  3. lock, then PIN unlock, then offline unlock;
  4. folder create and rename;
  5. Send create and read;
  6. org item read and write in an org where the V2 user is a member;
  7. device login, approving from a V2 session;
  8. emergency view (V1 grantee ↔ V2 grantor);
  9. client-version refusal before the bump (Phase 0);
  10. a key change elsewhere: rotate through `RawSession` by posting a new `profile.key`/private key, then expect a lock and a re-unlock;
  11. Release B: create, edit and attach on blob items; then read back with `RawSession`, check that `data` is present, and decrypt with the harness.
- `scripts/e2e.sh` needs no change. Keep the `vaultwarden/server:1.38.0` pin.

### 7.3 Manual check with a real V2 account

1. Run `KEEP_E2E_STACK=1 scripts/e2e.sh <none>`.
2. Open `http://localhost:$VW_PORT`. The bundled web 2026.11.5 registers V2 only.
3. Create items of all 8 types, with custom fields, password history, a passkey (through webauthn.io in a browser using the official extension, optional), an attachment, a folder and a text Send.
4. Log in with Vaultkeeper and check every item, TOTP, the attachment and the SSH key.
5. Release B: edit in Vaultkeeper, reload the web vault, and check fields, URIs (checksums enforced at version 2) and attachments.
6. Capture a sanitized `sync_v2.json` and `token_v2.json` with `capture.py` (header updated) for `crates/api` model tests.

---

## 8. Risks and open questions

1. **Spec drift.** sdk main has moved past REF: Ed25519 signing removed (`b364dd82`), CBC-HMAC AEAD type-7 encryption planned after Feb 2027, a streaming attachment module (`crates/bitwarden-crypto/src/stream`), and future blob versions. Mitigation: the REF pin, unknown-version placeholders, the security-version write gate, and the bump checklist (Phase 6).
2. **Projection cost and memory.** Each unlock and sync re-encrypts blob fields and keeps `wire` copies. Measure on a 5k-item vault (scripts `measure-*.sh`). If it is too slow, project lazily per `Entry` on first access.
3. **Emergency takeover of a V2 grantor.** The bytes would be right: a type-2 master-key wrap of the padded COSE key. It is unknown whether official clients or Vaultwarden expect extra steps (`containedKeyId`, a V2 state check). It stays disabled until an e2e proves that the web vault can unlock after a takeover.
4. **Rotation detection false positives.** A changed `profile.key` alone also happens on a password change. Lock only when the private key no longer opens under the current user key.
5. **XChaCha and Ed25519 accounts.** They are possible only if an admin enabled `pm-27278` for clients 2026.6.4–~2026.7, before XAES became the default (`d661e5c091`, 2026-07-23). Support is cheap; keep it.
6. **Type 7 with a CBC-HMAC key (`-70011`).** Decrypt only, and optional for Release A. Implement it if the interop generator shows REF clients emit it (they shouldn't before Feb 2027).
7. **Identity error shape.** Confirm in `/home/andrey/projects/vaultkeeper/crates/api/src/login.rs` that the OAuth `error` field (`invalid_client_version`) reaches `vk_api::Error`. Otherwise add a variant rather than matching on English text.
8. **Date normalization for blobs.** chrono's RFC 3339 parse is strict. A malformed date stored by another client would make our seal refuse the save rather than write a blob that official clients can't unseal. Decide: normalize, or refuse with a message (recommended: refuse with `error-item-newer-format`-style wording).
9. **Official Bitwarden server.** It uses the same formats and the same version validator, but is not covered by e2e.
10. **Logging in again after an upgrade elsewhere.** This is inherent to the new user key: the sealed refresh token can't be re-sealed without the old key at unlock time. It is accepted and messaged.

### Critical Files for Implementation
- /home/andrey/projects/vaultkeeper/crates/crypto/src/keys.rs
- /home/andrey/projects/vaultkeeper/crates/crypto/src/enc_string.rs
- /home/andrey/projects/vaultkeeper/crates/vault/src/index.rs
- /home/andrey/projects/vaultkeeper/crates/vault/src/vault/session.rs
- /home/andrey/projects/vaultkeeper/crates/vault/src/encrypt.rs

---

## 9. Review corrections (binding; they override the sections above where they differ)

The plan was reviewed against sdk-internal@REF, Vaultwarden 1.38.0 and the Vaultkeeper code on 2026-12-21. Apply these.

- **R1. Verify the account state everywhere, before a KeyRing is installed.** Add one `verify_account_state` function. Call it on password login, device login, password, PIN and biometric unlock, and sync, before `create_account` / `store_login_secrets` (session.rs:425-480) and in `build_synced` (sync.rs:306-315), not only in `install_unlocked`.
  - Store the account-keys strings (wrapped signing key, signed public key, security state) in `AccountRecord`, updated together with key and private_key (sync.rs:75-85), not only in vault.json. `Profile` needs the `account_keys` field.
  - The structural check is Release A, even if signature verification slips: a type-7 private key requires the signing key, the signed public key and the security state (account_cryptographic_state.rs:143-195).
  - Signature verification (Phase 4) is also a Release A requirement. Release A does not ship without it.
- **R2. Prevent downgrades and rollbacks.**
  - Persist a per-account "is V2" flag and the highest verified security version.
  - Refuse V1 state for an account known to be V2, or a lower security version, with `error-account-keys-tampered`. Only logging out and back in resets this.
  - V1 state that carries signature or security-state fields is inconsistent: refuse it, as upstream does.
- **R3. Recognise the key change after an upgrade done in another client.**
  - For the private-key check after PIN, biometric or password unlock, map `WrongKeyType`, `WrongKeyId`, `UnsupportedCoseAlgorithm` and AEAD/MAC failures to "key changed", so the PIN is forgotten (pin.rs:143-148) and the biometric enrollment is invalidated (ipc/src/server/dispatch.rs:455-476).
  - Add an e2e: a V1 account with a PIN set is upgraded to V2 (R11), and the PIN unlock then reports that the key changed.
- **R4. Paths missing from §4.**
  - `seal_local`/`open_local` (vault/src/vault/browser.rs:152-169, used by the browser's generated-password history) must use `encrypt_octets` and decrypt type 7.
  - `KeyRing::cipher_key` (vault/src/keys.rs:158-167) must use `unwrap_key`, which accepts only legacy-key or cose-key content.
  - `decrypt_private_key` (keys.rs:178-181) must require content type pkcs8 for type 7.
  - `MasterKey::decrypt_user_key` (crypto/src/keys.rs:68-79) rejects a type-7 input.
  - Grep for every other `EncString::encrypt` / `to_bytes` use under the user key before finishing Phase 3.
- **R5. DataEnvelope padding** is `pad_bytes(cbor, 64)`: pad to max(64, len+1), with the pad byte equal to the pad count (data_envelope.rs:389-392, keys/utils.rs:25-36). Test lengths 63, 64, 65 and 128.
- **R6. V2 user keys are XAES-256-GCM only**, as upstream at REF (account_cryptographic_state.rs:531-536).
  - Refuse XChaCha20-Poly1305 user keys with `UnsupportedEncryption`.
  - Drop the `chacha20poly1305` dependency and Ed25519 signing from scope. ML-DSA-44 is the only signature algorithm; any other gives `UnsupportedSignatureAlgorithm`.
- **R7. `SymmetricKey::to_bytes` is always the padded COSE encoding.** Pad a key unwrapped from unpadded type-7 cose-key content on ingest (as upstream `to_encoded` does). This keeps the Linux key slot round-trip (vault/src/keys.rs:41-70) from aborting.
  - Canonicalise the bytes on ingest, so the sealed-store derivation is stable whichever path delivered the key. Say so in the sealed_store module header.
- **R8. Keep `wire` in sync.** `apply_batch` (index.rs:524-583) and the trash path (writes.rs:142) must also apply folder, deleted and archived changes to `Entry.wire`.
  - Export and backup use the projection (decrypted content).
  - A backup that stores the server JSON uses `wire`. Check which one each backup path needs.
- **R9. Detect a key change in `build_synced`, before `KeyRing::build`.** Otherwise an organization arriving in the same sync makes `decrypt_private_key` fail first.
- **R10. Phase 0 and API model tests** use fixtures built from Vaultwarden's own JSON builders (vw user.rs:356-384, identity.rs:738-758) until a real capture exists. The vectors contain no token or sync JSON.
- **R11. Rotation and upgrade in e2e** use `POST /api/accounts/key-management/rotate-user-account-keys` (vw accounts.rs:1676-1800). Re-wrap every owned cipher, folder and Send; `v2UpgradeToken` covers the V1→V2 case.
- **R12. Older CEK types.** At REF, unsealing also accepts XAES and legacy XChaCha CEKs (data_envelope.rs:179-189). Release A reads A256GCM CEKs only and shows the "newer format" placeholder for the others. This is documented, not an error.
- **Nits.**
  - The stream module exists at REF but is unused by vault code.
  - "§5.6" in §2 means the R9 key-change detection.
  - Only `v2-argon2id-blob` has a Send.
  - The vector attachment has no file body, so the attachment e2e uploads a fresh one.
  - A type-7 decrypt requires a content type. Algorithm -70011 is out of scope (it uses a thumbprint kid and a 16-byte nonce).
  - The Phase 4 SPKI check compares the RSA modulus and exponent, not DER bytes.
  - `register_v2` uses the current body shape with `containedKeyId`. Both KDFs must match, and both salts are the lowercased email. It reuses the existing verification-token step.
