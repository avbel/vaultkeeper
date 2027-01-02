//! The master password: changing it, and asking the server for its hint.

use serde_json::json;

use super::{Client, key_rotation::MasterPasswordUnlockData};
use crate::{Error, Result};

/// How Vaultwarden starts the error that carries the hint when it can't send mail.
const SHOWN_HINT_PREFIX: &str = "Your password hint is: ";

/// A new master password for the account. Neither password is in it, only what the KDF made of
/// them.
pub struct MasterPasswordChange<'a> {
    pub current_hash: &'a str,
    pub new_hash: &'a str,
    /// Replaces the stored hint; empty removes it.
    pub hint: &'a str,
    /// The unchanged user key under the new stretched master key.
    pub unlock: MasterPasswordUnlockData,
}

impl Client {
    /// `POST /api/accounts/password`. The server then ends every session of the account, this
    /// one included.
    ///
    /// The new password goes in both forms: `authenticationData` and `unlockData`, which
    /// Vaultwarden 1.38 and the official server prefer and check, and the older
    /// `newMasterPasswordHash` and `key`, the only ones Vaultwarden 1.37 reads.
    pub async fn change_master_password(
        &self,
        access_token: &str,
        change: &MasterPasswordChange<'_>,
    ) -> Result<()> {
        let url = self.transport.endpoint(&["api", "accounts", "password"])?;
        let unlock = &change.unlock;
        let body = json!({
            "masterPasswordHash": change.current_hash,
            "masterPasswordHint": change.hint,
            "authenticationData": {
                "salt": unlock.salt,
                "kdf": unlock.kdf,
                "masterPasswordAuthenticationHash": change.new_hash,
            },
            "unlockData": unlock,
            "newMasterPasswordHash": change.new_hash,
            "key": unlock.master_key_wrapped_user_key,
        });
        self.call_empty(
            self.transport
                .post(url)
                .bearer_auth(access_token)
                .json(&body),
        )
        .await
    }

    /// `POST /api/accounts/password-hint`, without a session. `None` when the server mails the
    /// hint; it answers the same for an unknown address. A Vaultwarden without mail puts the hint
    /// in an error instead, when its admin allows that.
    pub async fn request_password_hint(&self, email: &str) -> Result<Option<String>> {
        let url = self
            .transport
            .endpoint(&["api", "accounts", "password-hint"])?;
        let request = self.transport.post(url).json(&json!({ "email": email }));
        match self.call_empty(request).await {
            Ok(()) => Ok(None),
            Err(Error::Server {
                status: 400,
                message,
            }) => match message.strip_prefix(SHOWN_HINT_PREFIX) {
                Some(hint) => Ok(Some(hint.to_owned())),
                None => Err(Error::Server {
                    status: 400,
                    message,
                }),
            },
            Err(error) => Err(error),
        }
    }
}
