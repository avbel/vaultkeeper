# Provenance of the V2 test vectors

Copied verbatim from [bitwarden/sdk-internal](https://github.com/bitwarden/sdk-internal) at commit
`42c83915711d555a032d577a8f6b05f1efafde8a` (the `gitHead` of `@bitwarden/sdk-internal`
0.2.0-main.1277, which the web vault bundled with Vaultwarden 1.38.0 pins). The expected values are
upstream's; none are computed by Vaultkeeper. License: `GPL-3.0-only OR LicenseRef-Bitwarden-SDK`.

| File | Upstream path |
|---|---|
| `users/v2-argon2id-blob.json` | `test-vectors/users/v2-argon2id-blob.json` |
| `users/v2-pbkdf2-blob.json` | `test-vectors/users/v2-pbkdf2-blob.json` |
| `users/v1-pbkdf2-password.json` | `test-vectors/users/v1-pbkdf2-password.json` |
| `emergency-access/v1-grants-v2.json` | `test-vectors/emergency-access/v1-grants-v2.json` |
| `emergency-access/v2-grants-v1.json` | `test-vectors/emergency-access/v2-grants-v1.json` |
| `organizations/example-org.json` | `test-vectors/organizations/example-org.json` |
| `cipher-blob/v1-envelopes.json` | the `TEST_VECTOR_<TYPE>_CEK` / `_ENVELOPE` constants of `crates/bitwarden-vault/src/cipher/blob/v1.rs`, collected into JSON unchanged; the expected plaintexts are the `test_blob_*` functions of the same file |

The tests that read them are in `crates/crypto/tests/v2_vectors.rs`.
